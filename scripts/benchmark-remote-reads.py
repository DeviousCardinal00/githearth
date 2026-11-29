#!/usr/bin/env python3
"""Compare Git clone/fetch with immutable reads through the API and remote CLI."""
import argparse
import base64
from collections import deque
from contextlib import contextmanager
from ipaddress import ip_address
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

CAP = 1024 * 1024
MISSING_PATH = "benchmark-missing.txt"
LOOPBACK_OPT_IN = "GITHEARTH_ALLOW_LOOPBACK_HTTP"
API_SAMPLE_REQUESTS = 2
# Smart HTTP v2 uses info/refs, ls-refs, then fetch for these fixture histories.
GIT_DISCOVERY_REQUESTS = 2
GIT_TRANSFER_REQUESTS = 3


def require(condition, message):
    if not condition:
        raise ValueError(message)


@contextmanager
def deadline(seconds):
    def timed_out(signum, frame):
        raise TimeoutError(f"command exceeded {seconds:g} seconds")

    previous = signal.signal(signal.SIGALRM, timed_out)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class Sample:
    def __init__(self, timeout):
        self.timeout = timeout
        self.cpu_seconds = 0
        self.peak_rss_bytes = 0
        self.started = time.perf_counter()
        self.first_file_ms = None

    def first_file(self):
        self.first_file_ms = self.elapsed_ms()

    def elapsed_ms(self):
        return (time.perf_counter() - self.started) * 1000

    def run(self, label, command, env, stdin=None, first_bytes=None):
        with subprocess.Popen(
            command, env=env, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
        ) as process:
            try:
                with deadline(self.timeout):
                    if stdin:
                        process.stdin.write(stdin)
                        process.stdin.close()
                    prefix = b""
                    if first_bytes:
                        prefix = process.stdout.read(first_bytes)
                        if len(prefix) == first_bytes:
                            self.first_file()
                    output = prefix + process.stdout.read()
                    _, status, usage = os.wait4(process.pid, 0)
                    process.returncode = os.waitstatus_to_exitcode(status)
            except BaseException:
                if process.returncode is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
                raise
        require(process.returncode == 0, f"{label} failed (exit {process.returncode})")
        self.cpu_seconds += usage.ru_utime + usage.ru_stime
        self.peak_rss_bytes = max(self.peak_rss_bytes,
                                  usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024))
        return output


def interface_bytes(interface):
    if not interface:
        return None
    directory = Path("/sys/class/net") / interface / "statistics"
    return [int((directory / f"{direction}_bytes").read_text()) for direction in ("rx", "tx")]


def valid_url(url, schemes):
    require(not any(ord(char) < 33 or ord(char) == 127 or char in "\\?#" for char in url),
            "use a server or Git URL without whitespace, control characters, backslashes,"
            " query or fragment")
    parsed = urlsplit(url)
    require(parsed.scheme in schemes and (parsed.hostname or parsed.scheme == "file")
            and parsed.username is None and parsed.password is None,
            "use a server or Git URL without embedded credentials")
    if parsed.scheme == "http":
        require(re.fullmatch(r"(?:[0-9.]+|\[[0-9a-fA-F:]+\])(?::[0-9]+)?", parsed.netloc),
                "HTTPS is required for remote servers")
        try:
            loopback = ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = False
        require(loopback, "HTTPS is required for remote servers")
        require(os.getenv(LOOPBACK_OPT_IN) == "1",
                f"loopback HTTP requires {LOOPBACK_OPT_IN}=1")
    return parsed.scheme


class RequestBudget:
    def __init__(self, per_minute):
        self.per_minute = per_minute
        self.recent = deque()
        self.used = 0

    @contextmanager
    def reserve(self, count):
        while self.recent:
            finished, previous_count = self.recent[0]
            remaining = finished + 60 - time.monotonic()
            if remaining <= 0:
                self.recent.popleft()
                self.used -= previous_count
            elif self.used + count <= self.per_minute:
                break
            else:
                time.sleep(remaining)
        try:
            yield
        finally:
            # Charge until a minute after the last possible request in the workload.
            self.recent.append((time.monotonic(), count))
            self.used += count


def normalized_patch(patch):
    # Git's abbreviated blob IDs can vary with object count and configuration.
    return re.sub(rb"^index [0-9a-f]+\.\.[0-9a-f]+[^\n]*\n", b"", patch, flags=re.M)


class Benchmark:
    def __init__(self, args, workspace):
        self.args = args
        self.workspace = workspace
        self.fixture = json.loads(args.fixture.read_text())
        self.source = args.fixture.resolve().parent / "repo"
        self.methods = ["git", "api", "cli"] if args.method == "all" else [args.method]
        self.env = {key: value for key, value in os.environ.items()
                    if key not in {"GITHEARTH_TOKEN", "BENCHMARK_GIT_USER", "BENCHMARK_GIT_TOKEN",
                                   "BENCHMARK_GIT_HEADER"}
                    and not key.startswith(("GIT_TRACE", "GIT_CONFIG"))}
        self.local_git_env = dict(self.env, GIT_TERMINAL_PROMPT="0",
                                  GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_ASKPASS"):
            self.local_git_env.pop(key, None)
        self.git_env = dict(self.local_git_env,
                            GIT_CEILING_DIRECTORIES=str(workspace.resolve().parent))
        self.git_network_options = []
        self.git_budget = None
        self.api_budget = None
        if "git" in self.methods:
            require(args.git_url, "--git-url is required for Git measurements")
            scheme = valid_url(args.git_url, {"file", "http", "https"})
            self.git_env["GIT_ALLOW_PROTOCOL"] = scheme
            if scheme != "file":
                require(args.git_requests_per_minute >= GIT_TRANSFER_REQUESTS,
                        f"--git-requests-per-minute must be at least {GIT_TRANSFER_REQUESTS}")
                self.git_budget = RequestBudget(args.git_requests_per_minute)
                self.git_network_options = ["-c", "http.followRedirects=false"]
                if scheme == "http":
                    self.git_env.update(no_proxy="*", NO_PROXY="*")
                user, secret = os.getenv("BENCHMARK_GIT_USER"), os.getenv("BENCHMARK_GIT_TOKEN")
                require(bool(user) == bool(secret), "set both Git credential variables")
                if user:
                    credentials = base64.b64encode(f"{user}:{secret}".encode()).decode()
                    self.git_env["BENCHMARK_GIT_HEADER"] = f"Authorization: Basic {credentials}"
                    self.git_network_options += ["--config-env=http.extraHeader=BENCHMARK_GIT_HEADER"]

        self.token = os.getenv("GITHEARTH_TOKEN")
        if set(self.methods) & {"api", "cli"}:
            require(args.server and args.repository and self.token,
                    "remote measurements require --server, --repository and GITHEARTH_TOKEN")
            self.api_scheme = valid_url(args.server, {"http", "https"})
            require(args.api_requests_per_minute >= API_SAMPLE_REQUESTS,
                    f"--api-requests-per-minute must be at least {API_SAMPLE_REQUESTS}")
            self.api_budget = RequestBudget(args.api_requests_per_minute)
            require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository)
                    and not {".", ".."}.intersection(args.repository.split("/")),
                    "--repository must be org/repo")
            org, repo = args.repository.split("/")
            self.endpoint = f"{args.server.rstrip('/')}/api/v1/organizations/{org}/repositories/{repo}"
            require("\n" not in self.token and "\r" not in self.token, "invalid API token")

        self.base, self.head = self.fixture["base"], self.fixture["head"]
        self.revision = f"git:sha1:{self.head}"
        self.paths = self.fixture["read_paths"]
        self.compare_path = f"/compare/{self.base}...{self.head}"
        self.seed = workspace / "seed"
        setup = Sample(args.timeout)
        self.blobs = [self.expected_blob(setup, path) for path in self.paths]
        self.patch = normalized_patch(self.git(setup, self.diff_args(self.source)))

    def git(self, sample, args, *, network=False):
        options = []
        if network:
            options += self.git_network_options
            if args[0] != "-C":
                options += ["-C", str(self.workspace)]
        command = ["git", *options, *args]
        return sample.run("Git " + (args[0] if args[0] != "-C" else args[2]), command,
                          self.git_env if network else self.local_git_env)

    def diff_args(self, repo):
        return ["-C", str(repo), "diff-tree", "-r", "-M", "-p", "--no-commit-id",
                "--no-ext-diff", "--no-textconv", self.base, self.head, "--", *self.paths]

    def expected_blob(self, sample, path):
        ref = f"{self.head}:{path}"
        command = ["-C", str(self.source)]
        oid = self.git(sample, [*command, "rev-parse", ref])
        data = self.git(sample, [*command, "cat-file", "blob", ref])
        return oid.decode().strip(), data

    def request(self, sample, path, payload=None):
        command = ["curl", "--disable", "--silent", "--fail", "--globoff", "--http1.1",
                   "--proto", f"={self.api_scheme}", "--header", "@-"]
        if self.api_scheme == "http":
            command += ["--noproxy", "*"]
        if payload is not None:
            command += ["--header", "Content-Type: application/json", "--data-binary",
                        json.dumps(payload, separators=(",", ":"))]
        auth = f"Authorization: Bearer {self.token}\n".encode()
        return json.loads(sample.run(f"API {path.split('/')[1]} request",
                                     [*command, self.endpoint + path], self.env, stdin=auth))

    def batch(self, sample, paths, blobs, *, measure_first=False):
        answer = self.request(sample, "/batch-read", {"commit": self.head, "paths": paths})
        total = 0
        for index, (path, blob, file) in enumerate(zip(paths, blobs, answer["files"])):
            if blob is None:
                require(file == {"path": path, "status": "missing"}, "unexpected missing-path result")
                continue
            oid, data = blob
            expected = data[:CAP]
            content = file["content"]
            if file["encoding"] == "base64":
                content = base64.b64decode(content, validate=True)
            else:
                require(file["encoding"] == "utf-8", "unknown batch-read encoding")
                content = content.encode()
            if measure_first and index == 0:
                sample.first_file()
            require((file["path"], file["status"], file["id"], file["size"], file["binary"],
                     file["truncated"], content)
                    == (path, "ok", oid, len(data), b"\0" in expected, len(data) > CAP, expected),
                    f"batch-read content or metadata differs for {path}")
            total += len(content)
        require((answer["commit"], answer["revision"], len(answer["files"]),
                 answer["total_bytes"]) == (self.head, self.revision, len(paths), total),
                "batch-read revision, file count or returned byte count differs")

    def api_workload(self, sample):
        self.batch(sample, self.paths, self.blobs, measure_first=True)
        compare = self.request(sample, self.compare_path)
        require((compare["base_id"], compare["head_id"], compare["truncated"])
                == (self.base, self.head, False), "compare revisions differ or patch is truncated")
        return "".join(file["patch"] for file in compare["files"]
                       if file["old_path"] in self.paths or file["new_path"] in self.paths).encode()

    def cli_workload(self, sample):
        command = [str(self.args.cli), "remote"]
        target = [self.args.server, self.args.repository]
        env = dict(self.env, GITHEARTH_TOKEN=self.token)
        frames = []
        for path, (oid, data) in zip(self.paths, self.blobs):
            header = (f'### "{path}" ok id={oid} size={len(data)} returned={len(data)} '
                      f"binary=false truncated=false revision={self.revision}\n")
            frames.append(header.encode() + data + b"\n")
        output = sample.run("CLI read", [*command, "read", *target, self.head, *self.paths],
                            env, first_bytes=len(frames[0]))
        require(output == b"".join(frames), "CLI file frames differ from the fixture")
        return sample.run("CLI diff", [*command, "diff", *target, self.base, self.head, *self.paths],
                          env)

    def git_workload(self, sample, phase, checkout):
        if phase == "clone":
            self.git(sample, ["clone", "--no-local", "--no-checkout", "--branch", "main",
                              self.args.git_url, str(checkout)], network=True)
        else:
            self.git(sample, ["-C", str(checkout), "fetch", "--no-tags", "origin",
                              "refs/heads/main"], network=True)
        for index, (path, (_, data)) in enumerate(zip(self.paths, self.blobs)):
            command = ["git", "-C", str(checkout), "cat-file", "blob", f"{self.head}:{path}"]
            result = sample.run("Git file read", command, self.local_git_env,
                                first_bytes=len(data) if index == 0 else None)
            require(result == data, f"Git file differs for {path}")
        return self.git(sample, self.diff_args(checkout))

    def prepare(self):
        if "git" in self.methods:
            base_branch = self.fixture["base_branch"]
            with self.pace("git", GIT_DISCOVERY_REQUESTS):
                output = self.git(Sample(self.args.timeout),
                                  ["ls-remote", self.args.git_url, "refs/heads/main",
                                   f"refs/heads/{base_branch}"], network=True)
            refs = {ref: oid for oid, ref in
                    (line.split("\t") for line in output.decode().splitlines())}
            require(refs.get("refs/heads/main") == self.head
                    and refs.get(f"refs/heads/{base_branch}") == self.base,
                    "published main or benchmark-base differs from fixture")
            if "fetch" in self.args.phases:
                with self.pace("git", GIT_TRANSFER_REQUESTS):
                    self.git(Sample(self.args.timeout),
                             ["clone", "--no-local", "--no-checkout", "--single-branch",
                              "--no-tags", "--branch", base_branch,
                              self.args.git_url, str(self.seed)], network=True)
        if "api" in self.methods:
            sample = Sample(self.args.timeout)
            paths = [self.paths[0], self.fixture["binary_path"], self.fixture["large_path"]]
            paths = [path for path in paths if path]
            blobs = [self.expected_blob(sample, path) for path in paths]
            with self.pace("api", 1):
                self.batch(sample, [*paths, MISSING_PATH], [*blobs, None])

    @contextmanager
    def pace(self, method, requests):
        budget = self.git_budget if method == "git" else self.api_budget
        if budget is None:
            yield
        else:
            with budget.reserve(requests):
                yield

    def measure(self, method, phase, *, reset_cache=False):
        checkout = self.workspace / "checkout"
        if method == "git" and phase == "fetch":
            shutil.copytree(self.seed, checkout)
        try:
            if reset_cache:
                try:
                    subprocess.run(["/bin/sh", "-c", self.args.cache_reset_command],
                                   env=self.env, stdin=subprocess.DEVNULL, stdout=sys.stderr,
                                   check=True, timeout=self.args.timeout)
                except subprocess.CalledProcessError as error:
                    raise ValueError(f"cache reset command failed (exit {error.returncode})") from None
                except subprocess.TimeoutExpired:
                    raise ValueError("cache reset command timed out") from None
            before = interface_bytes(self.args.network_interface)
            sample = Sample(self.args.timeout)
            if method == "git":
                patch = self.git_workload(sample, phase, checkout)
            elif method == "api":
                patch = self.api_workload(sample)
            else:
                patch = self.cli_workload(sample)
            elapsed_ms = sample.elapsed_ms()
            after = interface_bytes(self.args.network_interface)
            require(sample.first_file_ms is not None, "no first-file observation")
            require(normalized_patch(patch) == self.patch, f"{method} patch differs from Git")
            network = [end - start for start, end in zip(before, after)] if before else [None, None]
            require(not before or min(network) >= 0, "interface counters reset during sample")
            return {"first_file_ms": sample.first_file_ms, "elapsed_ms": elapsed_ms,
                    "client_cpu_ms": sample.cpu_seconds * 1000,
                    "client_peak_rss_bytes": sample.peak_rss_bytes,
                    "rx_bytes": network[0], "tx_bytes": network[1]}
        finally:
            if checkout.exists():
                shutil.rmtree(checkout)


def summarize(samples):
    elapsed = sorted(row["elapsed_ms"] for row in samples)
    return {
        "samples": len(samples),
        "p50_elapsed_ms": statistics.median(elapsed),
        "p95_elapsed_ms": elapsed[math.ceil(0.95 * len(elapsed)) - 1],
        "median_first_file_ms": statistics.median(row["first_file_ms"] for row in samples),
        "median_client_cpu_ms": statistics.median(row["client_cpu_ms"] for row in samples),
        "max_client_peak_rss_bytes": max(row["client_peak_rss_bytes"] for row in samples),
        **{f"median_{key}": statistics.median(row[key] for row in samples)
           if samples[0][key] is not None else None for key in ("rx_bytes", "tx_bytes")},
    }


def run(args, workspace):
    if args.network_interface:
        require(re.fullmatch(r"[A-Za-z0-9_.:-]+", args.network_interface)
                and args.network_interface not in {".", ".."}, "invalid interface name")
        interface_bytes(args.network_interface)
    bench = Benchmark(args, workspace)
    bench.prepare()
    groups = {(phase, method): [] for phase in args.phases for method in bench.methods}
    for index in range(args.warmups + args.samples):
        # Rotate first position so a given adapter does not always run first.
        order = bench.methods[index % len(bench.methods):] + bench.methods[:index % len(bench.methods)]
        for phase in args.phases:
            for method in order:
                try:
                    requests = GIT_TRANSFER_REQUESTS if method == "git" else API_SAMPLE_REQUESTS
                    with bench.pace(method, requests):
                        result = bench.measure(
                            method, phase,
                            reset_cache=bool(args.cache_reset_command and index >= args.warmups))
                except (OSError, ValueError, KeyError) as error:
                    kind = "warmup" if index < args.warmups else "sample"
                    raise ValueError(f"{phase}/{method} {kind} {index + 1}: {error}") from None
                if index >= args.warmups:
                    groups[phase, method].append(result)
    return {
        "fixture": bench.fixture,
        "warmups_per_cell": args.warmups,
        "server_cache_state": "reset-before-sample" if args.cache_reset_command else "uncontrolled",
        "request_budgets_per_minute": {
            "api": args.api_requests_per_minute if bench.api_budget else None,
            "git": args.git_requests_per_minute if bench.git_budget else None,
        },
        "network_interface": args.network_interface,
        "cells": [{"phase": phase, "method": method, "summary": summarize(rows), "samples": rows}
                  for (phase, method), rows in groups.items()],
    }


def self_test(args, workspace):
    from copy import copy
    from unittest.mock import patch

    fixture = workspace / "fixture"
    generator = Path(__file__).resolve().with_name("generate-remote-read-fixture.py")
    xdg = workspace / "xdg"
    (xdg / "git").mkdir(parents=True)
    generate = [sys.executable, str(generator), "small"]
    env = dict(os.environ, XDG_CONFIG_HOME=str(xdg))
    subprocess.run([*generate, str(fixture)], env=env, check=True)
    (xdg / "git" / "ignore").write_text("*.bin\n")
    (xdg / "git" / "attributes").write_text("*.rs text working-tree-encoding=UTF-16LE\n")
    hostile = workspace / "hostile-fixture"
    subprocess.run([*generate, str(hostile)], env=env, check=True)
    args.fixture = fixture / "fixture.json"
    require(args.fixture.read_bytes() == (hostile / "fixture.json").read_bytes(),
            "global ignore or attributes changed the fixture")
    args.git_url = (fixture / "repo").as_uri()
    args.method, args.samples, args.warmups = "git", 3, 1
    args.phases, args.network_interface = ("clone", "fetch"), None
    args.cache_reset_command = None

    remote = copy(args)
    remote.method, remote.repository = "all", "bench/read-small"
    remote.git_url = remote.server = "https://staging.example"
    credentials = {"BENCHMARK_GIT_USER": "test", "BENCHMARK_GIT_TOKEN": "test",
                   "GITHEARTH_TOKEN": "test"}
    with patch.dict(os.environ, credentials):
        for field in ("git_url", "server"):
            for host, opt_in, allowed in [
                ("staging.example", "0", False), ("staging.example", "1", False),
                ("localhost", "1", False), ("127.0.0.1", "0", False),
                ("127.0.0.1", "1", True), ("[::1]", "1", True),
            ]:
                target = copy(remote)
                setattr(target, field, f"http://{host}:8080")
                with patch.dict(os.environ, {LOOPBACK_OPT_IN: opt_in}):
                    try:
                        Benchmark(target, workspace)
                    except ValueError as error:
                        if allowed or ("HTTPS is required" not in str(error)
                                       and "loopback HTTP requires" not in str(error)):
                            raise
                    else:
                        require(allowed, f"cleartext URL accepted for {field}: {host}")
        simulation = workspace / "simulation"
        simulation.mkdir()
        check_pacing_and_resets(remote, simulation, args.git_url)
    return run(args, workspace)


def check_pacing_and_resets(args, workspace, fixture_url):
    from unittest.mock import patch

    args.samples = args.warmups = 1
    args.api_requests_per_minute, args.git_requests_per_minute = 3, 5
    args.cache_reset_command = "reset-staging"
    now = 0
    events = []
    charges = {"api": [], "git": []}
    git = Benchmark.git

    def clock():
        return now

    def sleep(seconds):
        nonlocal now
        now += seconds

    def charge(kind, count):
        charges[kind].append((now, count))

    def local_git(bench, sample, command, *, network=False):
        if network:
            charge("git", GIT_DISCOVERY_REQUESTS if command[0] == "ls-remote"
                   else GIT_TRANSFER_REQUESTS)
            command = [fixture_url if arg == args.git_url else arg for arg in command]
        return git(bench, sample, command)

    def preflight(bench, sample, paths, blobs):
        charge("api", 1)
        require(paths[-1] == MISSING_PATH and blobs[1][1].startswith(b"\0"),
                "fixture binary or missing-path preflight differs")

    def workload(bench, sample, method):
        events.append(method)
        charge("git" if method == "git" else "api",
               GIT_TRANSFER_REQUESTS if method == "git" else API_SAMPLE_REQUESTS)
        sleep(0.25)
        sample.first_file()
        sleep(0.25)
        return bench.patch

    def reset(command, **kwargs):
        require(command == ["/bin/sh", "-c", args.cache_reset_command],
                "wrong cache reset command")
        events.append("reset")
        sleep(5)

    with patch.object(time, "monotonic", clock), patch.object(time, "perf_counter", clock), \
         patch.object(time, "sleep", sleep), patch.object(Benchmark, "git", local_git), \
         patch.object(Benchmark, "batch", preflight), patch.object(subprocess, "run", reset), \
         patch.object(Benchmark, "api_workload", lambda b, s: workload(b, s, "api")), \
         patch.object(Benchmark, "cli_workload", lambda b, s: workload(b, s, "cli")), \
         patch.object(Benchmark, "git_workload", lambda b, s, p, c: workload(b, s, "git")):
        report = run(args, workspace)
    require(events[:6] == ["git", "api", "cli"] * 2
            and events[6:] == ["reset", "api", "reset", "cli", "reset", "git"] * 2,
            "cache resets must run immediately before each measured workload")
    require(report["server_cache_state"] == "reset-before-sample", "cache reset state missing")
    require(report["request_budgets_per_minute"] == {"api": 3, "git": 5},
            "configured request budgets missing from report")
    for cell in report["cells"]:
        sample, = cell["samples"]
        require((sample["first_file_ms"], sample["elapsed_ms"]) == (250, 500),
                "pacing or cache reset entered sample timing")
    for kind, limit in (("api", 3), ("git", 5)):
        for end, _ in charges[kind]:
            require(sum(count for start, count in charges[kind] if end - 60 < start <= end)
                    <= limit, f"{kind} pacing exceeded the configured request budget")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, help="generated fixture.json beside its source repo")
    parser.add_argument("--method", choices=("all", "git", "api", "cli"), default="all")
    parser.add_argument("--phase", choices=("both", "clone", "fetch"), default="both")
    parser.add_argument("--git-url", help="credential-free Smart HTTP(S) or file:// Git URL")
    parser.add_argument("--server", help="GitHearth HTTP(S) origin")
    parser.add_argument("--repository", help="GitHearth org/repo")
    parser.add_argument("--cli", default="githearth", help="path to the built GitHearth CLI")
    parser.add_argument("--network-interface", help="Linux client interface for RX/TX byte counters")
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--api-requests-per-minute", type=int, default=60,
                        help="shared API and CLI request budget (default: 60)")
    parser.add_argument("--git-requests-per-minute", type=int, default=120,
                        help="Smart HTTP(S) request budget (default: 120)")
    parser.add_argument("--cache-reset-command",
                        help="shell command run before each measured sample, outside timing")
    parser.add_argument("--timeout", type=float, default=120, help="seconds allowed per command")
    parser.add_argument("--self-test", action="store_true", help="run the offline benchmark checks")
    args = parser.parse_args()
    args.phases = ("clone", "fetch") if args.phase == "both" else (args.phase,)
    if not args.self_test and not args.fixture:
        parser.error("--fixture is required outside --self-test")
    if args.samples < 1 or args.warmups < 0 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("use positive --samples and --timeout and nonnegative --warmups")
    try:
        with tempfile.TemporaryDirectory(prefix="githearth-remote-read-") as directory:
            workspace = Path(directory)
            report = self_test(args, workspace) if args.self_test else run(args, workspace)
        print(json.dumps({"self_test": args.self_test, **report}, indent=2))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"remote-read benchmark failed: {error}\n")


if __name__ == "__main__":
    main()
