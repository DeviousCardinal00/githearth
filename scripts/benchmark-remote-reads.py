#!/usr/bin/env python3
"""Compare Git clone/fetch with immutable reads through the API and remote CLI."""
import argparse
import base64
from contextlib import contextmanager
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
    parsed = urlsplit(url)
    require(parsed.scheme in schemes and (parsed.hostname or parsed.scheme == "file")
            and not parsed.username and not parsed.password and not parsed.query
            and not parsed.fragment, "use a server or Git URL without embedded credentials")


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
                    if key not in {"GITHEARTH_TOKEN", "BENCHMARK_GIT_USER", "BENCHMARK_GIT_TOKEN"}
                    and not key.startswith(("GIT_TRACE", "GIT_CONFIG"))}
        self.local_git_env = dict(self.env, GIT_TERMINAL_PROMPT="0",
                                  GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_ASKPASS"):
            self.local_git_env.pop(key, None)
        self.git_env = dict(self.local_git_env)
        self.git_auth = []
        user, secret = os.getenv("BENCHMARK_GIT_USER"), os.getenv("BENCHMARK_GIT_TOKEN")
        if "git" in self.methods:
            require(args.git_url, "--git-url is required for Git measurements")
            valid_url(args.git_url, {"file", "http", "https"})
            require(bool(user) == bool(secret), "set both Git credential variables")
            if user:
                credentials = base64.b64encode(f"{user}:{secret}".encode()).decode()
                self.git_env["BENCHMARK_GIT_HEADER"] = f"Authorization: Basic {credentials}"
                self.git_auth = ["--config-env=http.extraHeader=BENCHMARK_GIT_HEADER"]

        self.token = os.getenv("GITHEARTH_TOKEN")
        if set(self.methods) & {"api", "cli"}:
            require(args.server and args.repository and self.token,
                    "remote measurements require --server, --repository and GITHEARTH_TOKEN")
            valid_url(args.server, {"http", "https"})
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
        command = ["git", *(self.git_auth if network else []), *args]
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
        command = ["curl", "--disable", "--silent", "--fail", "--http1.1", "--header", "@-"]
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
        sample = Sample(self.args.timeout)
        if "git" in self.methods:
            base_branch = self.fixture["base_branch"]
            output = self.git(sample, ["ls-remote", self.args.git_url, "refs/heads/main",
                                       f"refs/heads/{base_branch}"], network=True)
            refs = {ref: oid for oid, ref in
                    (line.split("\t") for line in output.decode().splitlines())}
            require(refs.get("refs/heads/main") == self.head
                    and refs.get(f"refs/heads/{base_branch}") == self.base,
                    "published main or benchmark-base differs from fixture")
            if "fetch" in self.args.phases:
                self.git(sample, ["clone", "--no-local", "--no-checkout", "--single-branch",
                                  "--no-tags", "--branch", base_branch,
                                  self.args.git_url, str(self.seed)], network=True)
        if "api" in self.methods:
            paths = [self.paths[0], self.fixture["binary_path"], self.fixture["large_path"]]
            paths = [path for path in paths if path]
            blobs = [self.expected_blob(sample, path) for path in paths]
            self.batch(sample, [*paths, MISSING_PATH], [*blobs, None])

    def measure(self, method, phase):
        checkout = self.workspace / "checkout"
        if method == "git" and phase == "fetch":
            shutil.copytree(self.seed, checkout)
        try:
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
                    result = bench.measure(method, phase)
                except (OSError, ValueError, KeyError) as error:
                    kind = "warmup" if index < args.warmups else "sample"
                    raise ValueError(f"{phase}/{method} {kind} {index + 1}: {error}") from None
                if index >= args.warmups:
                    groups[phase, method].append(result)
    return {
        "fixture": bench.fixture,
        "warmups_per_cell": args.warmups,
        "network_interface": args.network_interface,
        "cells": [{"phase": phase, "method": method, "summary": summarize(rows), "samples": rows}
                  for (phase, method), rows in groups.items()],
    }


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
    parser.add_argument("--timeout", type=float, default=120, help="seconds allowed per command")
    parser.add_argument("--self-test", action="store_true", help="run Git clone/fetch over file://")
    args = parser.parse_args()
    args.phases = ("clone", "fetch") if args.phase == "both" else (args.phase,)
    if not args.self_test and not args.fixture:
        parser.error("--fixture is required outside --self-test")
    if args.samples < 1 or args.warmups < 0 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("use positive --samples and --timeout and nonnegative --warmups")
    try:
        with tempfile.TemporaryDirectory(prefix="githearth-remote-read-") as directory:
            workspace = Path(directory)
            if args.self_test:
                fixture = workspace / "fixture"
                generator = Path(__file__).with_name("generate-remote-read-fixture.py")
                subprocess.run([sys.executable, str(generator), "small", str(fixture)], check=True)
                args.fixture = fixture / "fixture.json"
                args.git_url = (fixture / "repo").as_uri()
                args.method, args.samples, args.warmups = "git", 3, 1
                args.phases, args.network_interface = ("clone", "fetch"), None
            report = run(args, workspace)
        print(json.dumps({"self_test": args.self_test, **report}, indent=2))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"remote-read benchmark failed: {error}\n")


if __name__ == "__main__":
    main()
