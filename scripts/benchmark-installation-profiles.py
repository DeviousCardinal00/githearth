#!/usr/bin/env python3
"""Compare the M4.2 Git baseline, Hybrid, and Scion only on local loopback."""
import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import select
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

BASELINE = "c47fae32ed72d7313922cfa56517c9cdf1976f8e"
SOURCE = "/api/v1/organizations/bench/repositories/workload"
REF = "refs/heads/main"
FILE = "target.bin"
SIZE = 4096
BACKGROUND_FILES = 64
ADMIN_PASSWORD = b"local benchmark administrator"
BACKUP_PASSWORD = b"local benchmark archive password"
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ENV = {name: value for name, value in os.environ.items()
       if not name.startswith(("GITHEARTH_", "GIT_", "PG", "RUST_LOG"))
       and not name.lower().endswith("_proxy")}


def run(*args, env=None, data=None, timeout=120):
    result = subprocess.run(args, env=ENV if env is None else env, input=data,
                            capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} {args[1]} exited {result.returncode}: "
                           f"{(result.stdout + result.stderr).decode(errors='replace')[-3000:]}")
    return result.stdout


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(origin, path, body=None, token=None, operation=None):
    headers = {"Connection": "close"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if operation:
        headers["Idempotency-Key"] = str(operation)
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(origin + path, data=data, headers=headers)
    with HTTP.open(req, timeout=30) as response:
        content = response.read()
        return json.loads(content) if content else None


class Relay(socketserver.ThreadingTCPServer):
    # Bound to loopback. Samples are sequential, but Smart HTTP can use
    # multiple TCP connections or keep one open for several requests.
    def __init__(self, upstream):
        super().__init__(("127.0.0.1", 0), RelayConnection)
        self.upstream = upstream
        self.sent = self.received = 0
        self.lock = threading.Lock()

    def counts(self):
        with self.lock:
            return self.sent, self.received


class RelayConnection(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(("127.0.0.1", self.server.upstream), timeout=30) as upstream:
            client = self.request
            for sock in (client, upstream):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            peers = {client: upstream, upstream: client}
            while peers:
                ready, _, _ = select.select(list(peers), [], [], 30)
                if not ready:
                    raise TimeoutError("benchmark relay timed out")
                for source in ready:
                    target = peers[source]
                    data = source.recv(65536)
                    if not data:
                        del peers[source]
                        try:
                            target.shutdown(socket.SHUT_WR)
                        except OSError:
                            # The peer can close its side before the final FIN.
                            pass
                        continue
                    with self.server.lock:
                        if source is client:
                            self.server.sent += len(data)
                        else:
                            self.server.received += len(data)
                    target.sendall(data)


@contextmanager
def relay(target):
    with Relay(target) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server, f"http://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def postgres(image):
    container = run("docker", "run", "--detach", "--rm", "--publish", "127.0.0.1::5432",
                    "--env", "POSTGRES_PASSWORD=phase123-local", image, timeout=300).decode().strip()
    try:
        address = run("docker", "port", container, "5432/tcp").decode().strip()
        # TCP skips the temporary Unix-socket server used by initdb.
        for _ in range(100):
            try:
                run("docker", "exec", container, "pg_isready", "-h", "127.0.0.1")
                break
            except RuntimeError:
                time.sleep(0.1)
        else:
            raise RuntimeError("PostgreSQL did not become ready")
        yield container, f"postgres://postgres:phase123-local@{address}/"
    finally:
        run("docker", "rm", "--force", "--volumes", container)


def sql(container, database, query):
    return run("docker", "exec", container, "psql", "-XAt", "-v", "ON_ERROR_STOP=1",
               "-U", "postgres", "-d", database, "-c", query).decode().strip()


def cgroup(container, *files):
    return run("docker", "exec", container, "cat",
               *(f"/sys/fs/cgroup/{path}" for path in files)).decode()


def db_cpu(container):
    return int(dict(line.split() for line in cgroup(container, "cpu.stat").splitlines())
               ["usage_usec"]) / 1000


def app_stats(pid):
    rss, cpu = run("ps", "-p", str(pid), "-o", "rss=", "-o", "time=").decode().split()
    millis = 0
    for part in cpu.split(":"):
        millis = millis * 60 + float(part) * 1000
    return int(rss) * 1024, millis


def client_cpu():
    stats = [resource.getrusage(who) for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)]
    return sum(row.ru_utime + row.ru_stime for row in stats) * 1000


def file_bytes(path):
    return sum(file.stat().st_size for file in path.rglob("*") if file.is_file())


def binary_env(root):
    return dict(ENV, TMPDIR=str(root), RUST_LOG="warn",
                # Give every dev binary the same worker count on every host.
                TOKIO_WORKER_THREADS="4")


@contextmanager
def serve(binary, config, target, env):
    with tempfile.TemporaryFile() as log:
        child = subprocess.Popen([binary, "--config", config, "serve"], env=env,
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        origin = f"http://127.0.0.1:{target}"
        try:
            deadline = time.monotonic() + 30
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    request(origin, "/health/ready")
                    break
                except (OSError, urllib.error.URLError):
                    time.sleep(0.05)
            else:
                log.seek(0)
                raise RuntimeError(f"server never reached readiness: {log.read().decode()[-4000:]}")
            yield child.pid, origin
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def payload(name):
    return hashlib.shake_256(name.encode()).digest(SIZE)


def git_env(token=None):
    env = dict(ENV, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
               GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
    if token:
        basic = base64.b64encode(f"admin:{token}".encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                   GIT_CONFIG_VALUE_0=f"Authorization: Basic {basic}")
    return env


class GitClient:
    def __init__(self, origin, token, workspace):
        self.url = f"{origin}/bench/workload.git"
        self.env = git_env(token)
        self.workspace = workspace

    def seed(self, fixture):
        self.repo = self.workspace / "writer"
        run("git", "init", "-q", "-b", "main", self.repo, env=self.env)
        for name, data in fixture.items():
            (self.repo / name).write_bytes(data)
        self.commit("seed")
        return self.prepare_push()()

    def commit(self, message):
        run("git", "-C", self.repo, "add", ".", env=self.env)
        run("git", "-C", self.repo, "-c", "user.name=Benchmark",
            "-c", "user.email=benchmark@example.test", "commit", "-qm", message, env=self.env)

    def prepare_write(self, index, data):
        (self.repo / FILE).write_bytes(data)
        self.commit(f"sample {index}")
        return self.prepare_push()

    def prepare_push(self):
        revision = run("git", "-C", self.repo, "rev-parse", "HEAD", env=self.env).decode().strip()

        def push():
            run("git", "-C", self.repo, "push", "-q", self.url, f"HEAD:{REF}", env=self.env)
            return revision

        return push

    def read(self, revision, directory, paths):
        directory = Path(directory)
        run("git", "clone", "-q", "--branch", "main", "--no-tags", self.url, directory,
            env=self.env)
        actual = run("git", "-C", directory, "rev-parse", "HEAD", env=self.env).decode().strip()
        if actual != revision:
            raise RuntimeError("Git fetched a different revision")
        return {name: (directory / name).read_bytes() for name in paths}


class ScionClient:
    def __init__(self, binary, origin, token, workspace):
        self.command = [binary, "remote"]
        self.target = [origin, "bench/workload"]
        self.env = dict(ENV, GITHEARTH_ALLOW_LOOPBACK_HTTP="1", GITHEARTH_TOKEN=token)
        self.edit_file = workspace / "edit.json"
        self.revision = None

    def seed(self, fixture):
        return self.prepare_edit("seed", "add", fixture)()

    def prepare_write(self, index, data):
        return self.prepare_edit(f"sample {index}", "modify", {FILE: data})

    def prepare_edit(self, message, operation, files):
        body = {"base": self.revision, "expected_target": self.revision, "target_ref": REF,
                "message": message, "edits": [{"op": operation, "path": name,
                                             "content": base64.b64encode(data).decode()}
                                            for name, data in files.items()]}
        self.edit_file.write_text(json.dumps(body, separators=(",", ":")))
        key = str(uuid.uuid4())

        def publish():
            self.revision = run(*self.command, "edit", *self.target, key, self.edit_file,
                                env=self.env).decode().strip()
            if not self.revision.startswith("scion:sha256:"):
                raise RuntimeError("unexpected Scion revision")
            return self.revision
        return publish

    def read(self, revision, _directory, paths):
        output = run(*self.command, "read", *self.target, revision, *paths, env=self.env)
        offset = 0
        result = {}
        for path in paths:
            end = output.index(b"\n", offset)
            header = output[offset:end].decode()
            if (not header.startswith(f'### "{path}" ok ')
                    or f" size={SIZE} returned={SIZE} " not in header
                    or not header.endswith(f" truncated=false revision={revision}")):
                raise RuntimeError("Scion returned different, missing, or truncated content")
            offset = end + 1 + SIZE
            result[path] = output[end + 1:offset]
            if output[offset:offset + 1] != b"\n":
                raise RuntimeError("Scion read frame ended early")
            offset += 1
        if offset != len(output):
            raise RuntimeError("Scion read returned extra frames")
        return result


def provision(origin, scion):
    session = request(origin, "/api/v1/login", {"username": "admin",
                                               "password": ADMIN_PASSWORD.decode()})["token"]
    request(origin, "/api/v1/organizations", {"slug": "bench", "name": "Benchmark"}, session)
    repositories = SOURCE.rsplit("/", 1)[0]
    operation = uuid.uuid4()
    repo = request(origin, repositories, {"name": "workload"}, session, operation)
    if request(origin, repositories, {"name": "workload"}, session, operation) != repo:
        raise RuntimeError("repository creation replay did not return the same repository")
    token = request(origin, "/api/v1/user/tokens", {
        "name": "isolated benchmark", "scopes": ["repo:write"],
        "resource_set": [{"type": "repository", "id": repo["id"]}],
        "audience": ["api" if scion else "git"], "expires_in_seconds": 3600,
    }, session)["token"]
    return token


def measure(wire, operation):
    sent, received = wire.counts()
    before_cpu = client_cpu()
    start = time.perf_counter()
    value = operation()
    elapsed = (time.perf_counter() - start) * 1000
    cpu = client_cpu() - before_cpu
    after_sent, after_received = wire.counts()
    return value, {"ms": elapsed, "client_cpu_ms": cpu, "sent_bytes": after_sent - sent,
                   "received_bytes": after_received - received}


def summary(rows):
    durations = sorted(row["ms"] for row in rows)
    return {"p95_ms": durations[math.ceil(0.95 * len(rows)) - 1],
            **{f"total_{key}": sum(row[key] for row in rows)
               for key in ("client_cpu_ms", "sent_bytes", "received_bytes")}, "samples": rows}


def verify_read(client, revision, directory, expected):
    if client.read(revision, directory, expected) != expected:
        raise RuntimeError("client read did not reproduce the workload bytes")


def benchmark(profile, binary, args, container, db_url, root):
    samples, warmups = args.samples, args.warmups
    root.mkdir(mode=0o700)
    baseline, scion = profile == "git_baseline", profile == "scion_only"
    database = profile
    env = binary_env(root)
    setup_env = dict(env, GITHEARTH_DATABASE_URL=db_url + database)
    target = port()
    sql(container, "postgres", f"CREATE DATABASE {database}")
    config = root / "etc" / "config.toml"
    storage = root / "data"
    options = [] if baseline else ["--installation-mode", profile]
    run(binary, "setup", "--config", config, "--storage-root", storage,
        "--http-port", str(target), "--no-ssh", *options, env=setup_env, data=ADMIN_PASSWORD)
    doctor = run(binary, "--config", config, "doctor", env=env).decode().splitlines()
    # Apply the same local loopback request budgets to keep samples free of pacing.
    with config.open("a") as file:
        for kind in ("api", "git"):
            for scope in ("account", "organization"):
                file.write(f"\n{kind}_requests_per_{scope} = 10000\n")

    digest = hashlib.sha256()
    with binary.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    report = {"profile": profile, "doctor": doctor, "binary_sha256": digest.hexdigest()}
    fixture = {f"fixture-{index:02d}.bin": payload(f"fixture {index}")
               for index in range(BACKGROUND_FILES)}
    fixture[FILE] = payload("seed")
    with serve(binary, config, target, env) as (pid, origin), relay(target) as (wire, proxy):
        if not baseline:
            report["capabilities"] = request(origin, "/api/v1/capabilities")
            if report["capabilities"]["installation_mode"] != profile:
                raise RuntimeError("capability profile does not match setup")
        token = provision(origin, scion)
        client = ScionClient(args.cli_bin, proxy, token, root) if scion else GitClient(proxy, token, root)
        client.seed(fixture)
        # Let the server settle after seeding. Take one idle snapshot before warmups.
        time.sleep(2)
        report["idle"] = {
            "app_rss_bytes": app_stats(pid)[0],
            "postgres_cgroup_memory_bytes": int(cgroup(container, "memory.current")),
            "database_bytes": int(sql(container, database, "SELECT pg_database_size(current_database())")),
            "storage_regular_file_bytes": file_bytes(storage),
        }
        read_rows, write_rows = [], []
        for index in range(-warmups, samples):
            if index == 0:
                app_before, db_before = app_stats(pid)[1], db_cpu(container)
                workload_start = time.perf_counter()
            data = payload(f"sample {index}")
            write = client.prepare_write(index, data)
            revision, write_row = measure(wire, write)
            expected = {FILE: data}
            # The directory is empty, and cache state on the server is uncontrolled.
            with tempfile.TemporaryDirectory(dir=root) as directory:
                _, read_row = measure(wire, lambda: verify_read(client, revision, directory, expected))
            if index >= 0:
                write_rows.append(write_row)
                read_rows.append(read_row)
        report.update(read=summary(read_rows), write=summary(write_rows),
                      workload_elapsed_ms=(time.perf_counter() - workload_start) * 1000,
                      workload_app_cpu_ms=app_stats(pid)[1] - app_before,
                      workload_postgres_cpu_ms=db_cpu(container) - db_before)
        fixture[FILE] = expected[FILE]
        git_repositories = storage / "repositories"
        if scion and git_repositories.exists() and any(git_repositories.iterdir()):
            raise RuntimeError("Scion provisioned a Git repository")

    archive = root / "backup.ghbackup"
    run(binary, "--config", config, "backup", "--output", archive, "--key-stdin",
        env=dict(env, GITHEARTH_BACKUP_SNAPSHOT_MODE="fence"), data=BACKUP_PASSWORD)
    restored = root / "restored"
    restored.mkdir(mode=0o700)
    restored_config = restored / "etc" / "config.toml"
    # Off-host key custody is represented by already available keys in the
    # source configuration directory. The archive carries no key files.
    start = time.perf_counter()
    run(binary, "--config", restored_config, "restore", "--archive", archive, "--key-stdin",
        "--storage-root", restored / "data", env=dict(env, GITHEARTH_DATABASE_URL=db_url + database + "_restored"),
        data=BACKUP_PASSWORD)
    report["restore_command_ms"] = (time.perf_counter() - start) * 1000
    report["archive_bytes"] = archive.stat().st_size

    def verify_restore(server):
        with serve(server, restored_config, target, env) as (_, origin):
            reader = ScionClient(args.cli_bin, origin, token, restored) if scion else GitClient(origin, token, restored)
            if scion:
                refs = request(origin, SOURCE + "/refs", token=token)
                if {"name": "main", "target": revision} not in refs["branches"]:
                    raise RuntimeError("Scion restore did not recover the published branch tip")
            with tempfile.TemporaryDirectory(dir=restored) as directory:
                verify_read(reader, revision, directory, fixture)

    verify_restore(binary)
    report["restore_verified_ms"] = (time.perf_counter() - start) * 1000
    if baseline:
        run(args.server_bin, "--config", restored_config, "migrate", env=env)
        upgrade = run(args.server_bin, "--config", restored_config, "doctor", env=env).decode()
        if "profile: Hybrid (hybrid)" not in upgrade:
            raise RuntimeError("legacy Git baseline did not migrate as Hybrid")
        verify_restore(args.server_bin)
        report["legacy_upgrade_verified"] = True
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-bin", type=lambda path: Path(path).resolve(), required=True,
                        help=f"githearth-server compiled from {BASELINE}")
    parser.add_argument("--server-bin", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--cli-bin", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--work-dir", type=Path, default=Path("/tmp"),
                        help="short scratch parent for Git Unix socket paths")
    parser.add_argument("--postgres-image", default="postgres:17")
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--warmups", type=int, default=2)
    args = parser.parse_args()
    if not 1 <= args.samples <= 1000 or not 0 <= args.warmups <= 100:
        parser.error("use 1–1000 samples and 0–100 warmups")

    started = datetime.now(timezone.utc).isoformat()
    environment = {"platform": platform.platform(), "cpu_count": os.cpu_count(),
                   "git": run("git", "--version").decode().strip(),
                   "python": platform.python_version(),
                   "pg_dump": run("pg_dump", "--version").decode().strip()}
    profiles = [("git_baseline", args.baseline_bin, "git"),
                ("hybrid", args.server_bin, "hybrid"),
                ("scion_only", args.server_bin, "scion")]
    results = []
    with tempfile.TemporaryDirectory(prefix="ghp-", dir=args.work_dir) as temp:
        root = Path(temp).resolve()
        for profile, binary, label in profiles:
            with postgres(args.postgres_image) as (container, db):
                environment.update(
                    postgres=sql(container, "postgres", "SHOW server_version"),
                    postgres_image=run("docker", "inspect", "--format", "{{.Image}}",
                                       container).decode().strip(),
                )
                results.append(benchmark(profile, binary, args, container, db, root / label))
    print(json.dumps({"environment": environment, "started_utc": started, "baseline_source": BASELINE,
                      "fixture": {"background_files": BACKGROUND_FILES, "bytes_per_file": SIZE},
                      "samples_per_profile": args.samples, "warmups_per_profile": args.warmups,
                      "profiles": results}, indent=2))


if __name__ == "__main__":
    main()
