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
import pickle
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
# The documented hook can spend 15 seconds per SSH command. Allow for an
# in-flight command, both recovery commands, and time to report failures.
CACHE_RESET_MIN_GRACE = 50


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
                    process.wait()
            except BaseException:
                if process.returncode is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
                raise
        require(process.returncode == 0, f"{label} failed (exit {process.returncode})")
        return output


def measured_worker(workload, timeout):
    # Inherit the prepared fixture in a single-threaded coordinator. wait4
    # charges this worker and the commands it reaps to the same sample.
    sample = Sample(timeout)
    reader, writer = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(reader)
        os.close(writer)
        raise
    if pid == 0:
        os.close(reader)

        def terminate(signum, frame):
            raise InterruptedError("workload worker terminated")

        try:
            signal.signal(signal.SIGTERM, terminate)
            with os.fdopen(writer, "wb") as output:
                try:
                    patch = workload(sample)
                    result = (sample.first_file_ms, sample.elapsed_ms(), patch)
                    error = None
                except Exception as failure:
                    result, error = None, str(failure)
                pickle.dump((result, error), output)
        finally:
            os._exit(0)

    os.close(writer)
    try:
        with os.fdopen(reader, "rb") as output:
            try:
                result, error = pickle.load(output)
            except EOFError:
                raise ValueError("workload worker exited without a result") from None
    except BaseException:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        raise
    finally:
        _, _, usage = os.wait4(pid, 0)
    require(error is None, error)
    return (*result, (usage.ru_utime + usage.ru_stime) * 1000,
            usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024))


def reset_server_cache(command, timeout, env):
    with subprocess.Popen(["/bin/sh", "-c", command], env=env, stdin=subprocess.DEVNULL,
                          stdout=sys.stderr, stderr=sys.stderr, start_new_session=True) as process:
        try:
            status = process.wait(timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(max(timeout, CACHE_RESET_MIN_GRACE))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise ValueError("cache reset command did not exit after termination") from None
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ValueError("cache reset command timed out") from None
    require(status == 0, f"cache reset command failed (exit {status})")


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
                                   "BENCHMARK_GIT_HEADER", "GIT_SSL_NO_VERIFY"}
                    and not key.startswith(("GIT_TRACE", "GIT_CONFIG"))}
        proxy_bypass = {"no_proxy": "*", "NO_PROXY": "*"}
        self.network_env = dict(self.env, **proxy_bypass)
        self.local_git_env = dict(self.env, GIT_TERMINAL_PROMPT="0",
                                  GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_ASKPASS"):
            self.local_git_env.pop(key, None)
        self.git_env = dict(self.local_git_env,
                            GIT_CEILING_DIRECTORIES=str(workspace.resolve().parent),
                            **proxy_bypass)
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
        if payload is not None:
            command += ["--header", "Content-Type: application/json", "--data-binary",
                        json.dumps(payload, separators=(",", ":"))]
        auth = f"Authorization: Bearer {self.token}\n".encode()
        return json.loads(sample.run(f"API {path.split('/')[1]} request",
                                     [*command, self.endpoint + path], self.network_env, stdin=auth))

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
        env = dict(self.network_env, GITHEARTH_TOKEN=self.token)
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

    def measure_workload(self, method, phase, checkout):
        def workload(sample):
            if method == "git":
                return self.git_workload(sample, phase, checkout)
            if method == "api":
                return self.api_workload(sample)
            return self.cli_workload(sample)

        before = interface_bytes(self.args.network_interface)
        first_file_ms, elapsed_ms, patch, cpu_ms, rss_bytes = measured_worker(
            workload, self.args.timeout)
        after = interface_bytes(self.args.network_interface)
        require(first_file_ms is not None, "no first-file observation")
        require(normalized_patch(patch) == self.patch, f"{method} patch differs from Git")
        network = [end - start for start, end in zip(before, after)] if before else [None, None]
        require(not before or min(network) >= 0, "interface counters reset during sample")
        return {"first_file_ms": first_file_ms, "elapsed_ms": elapsed_ms,
                "client_cpu_ms": cpu_ms, "client_peak_rss_bytes": rss_bytes,
                "rx_bytes": network[0], "tx_bytes": network[1]}

    def measure(self, method, phase, *, reset_cache=False, prime=False):
        checkout = self.workspace / "checkout"
        prime_checkout = self.workspace / "prime-checkout"
        checkouts = (checkout, prime_checkout) if prime else (checkout,)
        try:
            if method == "git" and phase == "fetch":
                for path in checkouts:
                    shutil.copytree(self.seed, path)
            if reset_cache:
                reset_server_cache(self.args.cache_reset_command, self.args.timeout, self.env)
            if prime:
                self.measure_workload(method, phase, prime_checkout)
            return self.measure_workload(method, phase, checkout)
        finally:
            for path in checkouts:
                if path.exists():
                    shutil.rmtree(path)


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
    if args.prime_before_sample:
        for budget, requests, flag in (
            (bench.git_budget, GIT_TRANSFER_REQUESTS, "--git-requests-per-minute"),
            (bench.api_budget, API_SAMPLE_REQUESTS, "--api-requests-per-minute"),
        ):
            require(budget is None or budget.per_minute >= requests * 2,
                    f"{flag} must be at least {requests * 2} with --prime-before-sample")
    bench.prepare()
    groups = {(phase, method): [] for phase in args.phases for method in bench.methods}
    for index in range(args.warmups + args.samples):
        # Rotate first position so a given adapter does not always run first.
        order = bench.methods[index % len(bench.methods):] + bench.methods[:index % len(bench.methods)]
        for phase in args.phases:
            for method in order:
                try:
                    requests = GIT_TRANSFER_REQUESTS if method == "git" else API_SAMPLE_REQUESTS
                    measured = index >= args.warmups
                    prime = args.prime_before_sample and measured
                    with bench.pace(method, requests * (2 if prime else 1)):
                        result = bench.measure(
                            method, phase, prime=prime,
                            reset_cache=bool(args.cache_reset_command and measured))
                except (OSError, ValueError, KeyError) as error:
                    kind = "warmup" if index < args.warmups else "sample"
                    raise ValueError(f"{phase}/{method} {kind} {index + 1}: {error}") from None
                if index >= args.warmups:
                    groups[phase, method].append(result)
    return {
        "fixture": bench.fixture,
        "warmups_per_cell": args.warmups,
        "server_cache_state": ("prime-before-sample" if args.prime_before_sample else
                               "reset-before-sample" if args.cache_reset_command else "uncontrolled"),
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
    args.prime_before_sample = False
    reset_tests = Path(__file__).resolve().with_name("test_remote_read_benchmark.py")
    subprocess.run([sys.executable, "-B", str(reset_tests),
                    "StagingResetTests.test_success_restarts_services_before_readiness",
                    "StagingResetTests.test_readiness_rejects_a_redirect",
                    "StagingResetTests.test_stalled_db_recovery_still_attempts_app_restart"],
                   check=True)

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
        check_untrusted_git_tls(remote, simulation)
        check_worker_accounting(remote, simulation)
        check_pacing_and_resets(remote, simulation, args.git_url)
    return run(args, workspace)


def check_untrusted_git_tls(args, workspace):
    from copy import copy
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import ssl
    from threading import Event, Thread
    from unittest.mock import patch

    tls_rejected = Event()
    http_received = Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            http_received.set()
            self.send_error(404)

        def log_message(self, *args):
            pass

    class Server(HTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            try:
                connection.settimeout(5)
                return context.wrap_socket(connection, server_side=True), address
            except ssl.SSLError:
                tls_rejected.set()
                connection.close()
                raise

    key, cert, config = (workspace / name for name in ("tls.key", "tls.crt", "tls.cnf"))
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n[ext]\n"
                      "subjectAltName=IP:127.0.0.1\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=127.0.0.1", "-config", str(config),
                    "-extensions", "ext", "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with Server(("127.0.0.1", 0), Handler) as server:
        target = copy(args)
        target.method = "git"
        target.git_url = f"https://127.0.0.1:{server.server_port}/fixture.git"
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            with patch.dict(os.environ, GIT_SSL_NO_VERIFY="1", no_proxy="elsewhere.example",
                            NO_PROXY="elsewhere.example", https_proxy="http://127.0.0.1:1",
                            HTTPS_PROXY="http://127.0.0.1:1"):
                bench = Benchmark(target, workspace)
                try:
                    bench.git(Sample(10), ["ls-remote", target.git_url], network=True)
                except ValueError as error:
                    require(str(error).startswith("Git ls-remote failed"),
                            "unexpected Git TLS test failure")
                else:
                    raise ValueError("Git accepted the untrusted HTTPS peer")
        finally:
            server.shutdown()
            thread.join()
    require(tls_rejected.is_set() and not http_received.is_set(),
            "Git did not reject the untrusted TLS handshake before sending HTTP")


def check_worker_accounting(args, workspace):
    from unittest.mock import patch

    coordinator = os.getpid()
    bench = Benchmark(args, workspace)
    spin = "import time; end = time.process_time() + 0.08\nwhile time.process_time() < end: pass"

    def workload(bench, sample, *args):
        require(os.getpid() != coordinator, "workload ran in the coordinator")
        data = bytearray(b"x") * (64 * CAP)
        end = time.process_time() + 0.08
        while time.process_time() < end:
            pass
        sample.first_file()
        sample.run("accounting probe", [sys.executable, "-c", spin], bench.env)
        require(data[-1] == ord("x"), "worker RSS probe did not allocate its buffer")
        return bench.patch

    with patch.object(Benchmark, "git_workload", workload), \
         patch.object(Benchmark, "api_workload", workload), \
         patch.object(Benchmark, "cli_workload", workload):
        for method in bench.methods:
            row = bench.measure(method, "clone")
            require(row["client_cpu_ms"] >= 150 and row["client_peak_rss_bytes"] >= 64 * CAP,
                    f"{method} accounting omitted worker CPU/RSS or subprocess CPU")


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

    def reset(command, timeout, env):
        require(command == args.cache_reset_command, "wrong cache reset command")
        events.append("reset")
        sleep(5)

    def inline_worker(workload, timeout):
        sample = Sample(timeout)
        patch_bytes = workload(sample)
        return sample.first_file_ms, sample.elapsed_ms(), patch_bytes, 0, 0

    with patch.object(time, "monotonic", clock), patch.object(time, "perf_counter", clock), \
         patch.object(time, "sleep", sleep), patch.object(Benchmark, "git", local_git), \
         patch.object(Benchmark, "batch", preflight), \
         patch.dict(globals(), measured_worker=inline_worker, reset_server_cache=reset), \
         patch.object(Benchmark, "api_workload", lambda b, s: workload(b, s, "api")), \
         patch.object(Benchmark, "cli_workload", lambda b, s: workload(b, s, "cli")), \
         patch.object(Benchmark, "git_workload", lambda b, s, p, c: workload(b, s, "git")):
        report = run(args, workspace)
        cold_events, cold_charges = events[:], {kind: rows[:] for kind, rows in charges.items()}
        events.clear()
        for rows in charges.values():
            rows.clear()
        shutil.rmtree(workspace / "seed")
        args.samples, args.warmups = 2, 0
        args.cache_reset_command, args.prime_before_sample = None, True
        args.api_requests_per_minute, args.git_requests_per_minute = 4, 6
        warm_report = run(args, workspace)
    require(cold_events[:6] == ["git", "api", "cli"] * 2
            and cold_events[6:] == ["reset", "api", "reset", "cli", "reset", "git"] * 2,
            "cache resets must run immediately before each measured workload")
    require(events == (["git", "git", "api", "api", "cli", "cli"] * 2
                       + ["api", "api", "cli", "cli", "git", "git"] * 2),
            "each measured workload must follow a matching prime")
    require(report["server_cache_state"] == "reset-before-sample", "cache reset state missing")
    require(warm_report["server_cache_state"] == "prime-before-sample", "primed state missing")
    require(report["request_budgets_per_minute"] == {"api": 3, "git": 5},
            "configured request budgets missing from report")
    for trial, samples in ((report, 1), (warm_report, 2)):
        for cell in trial["cells"]:
            require(len(cell["samples"]) == samples, "unexpected measured sample count")
            for sample in cell["samples"]:
                require((sample["first_file_ms"], sample["elapsed_ms"]) == (250, 500),
                        "pacing, reset or priming entered sample timing")
    for kind, cold_limit, warm_limit, setup in (("api", 3, 4, 1), ("git", 5, 6, 2)):
        for rows, limit in ((cold_charges[kind], cold_limit), (charges[kind], warm_limit)):
            for end, _ in rows:
                require(sum(count for start, count in rows if end - 60 < start <= end)
                        <= limit, f"{kind} pacing exceeded the configured request budget")
        for prime, measured in zip(charges[kind][setup::2], charges[kind][setup + 1::2]):
            require(measured[0] - prime[0] == 0.5, "pacing separated a prime from its sample")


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
    cache = parser.add_mutually_exclusive_group()
    cache.add_argument("--cache-reset-command",
                       help="shell command run before each measured sample, outside timing")
    cache.add_argument("--prime-before-sample", action="store_true",
                       help="prime with the same workload after pacing each measured sample")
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
