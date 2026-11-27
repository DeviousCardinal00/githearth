#!/usr/bin/env python3
"""Measure tenant API, Git and durable job p95 against a disposable running GitHearth."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import secrets
import socketserver
import subprocess
import threading
import time
from urllib.parse import parse_qsl, unquote, urlsplit
import uuid

spec = importlib.util.spec_from_file_location("verify_m2", Path(__file__).with_name("verify-m2.py"))
m2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m2)


class MailSink(socketserver.StreamRequestHandler):
    """Loopback-only SMTP fixture with a repeatable delivery acknowledgment time."""
    def handle(self):
        self.connection.settimeout(10)
        self.wfile.write(b"220 localhost\r\n")
        for line in self.rfile:
            command = line.split(maxsplit=1)[0].upper()
            if command == b"DATA":
                self.wfile.write(b"354 continue\r\n")
                for body in self.rfile:
                    if body == b".\r\n":
                        break
                time.sleep(0.050)
            elif command == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            self.wfile.write(b"250 OK\r\n")


class Harness(m2.Harness):
    def __init__(self, binary, smtp_port, api_span, external_database, git_ceiling=4,
                 org_rate=300, account_rate=60):
        self.supplied_binary = binary
        self.smtp_port = smtp_port
        self.api_span = api_span
        self.external_database = external_database
        self.git_ceiling = git_ceiling
        self.org_rate = org_rate
        self.account_rate = account_rate
        self.job_share = 2
        super().__init__(None)

    def build(self):
        return str(self.supplied_binary) if self.supplied_binary else super().build()

    def start_db(self):
        if not self.external_database:
            return super().start_db()
        if self.sql(m2.MAIN_DB, "SELECT count(*) FROM pg_tables WHERE schemaname='public'") != "0":
            raise ValueError("--empty-test-database requires a fresh database")

    def db_url(self, db):
        return self.external_database or super().db_url(db)

    def sql(self, db, query):
        if not self.external_database:
            return super().sql(db, query)
        url = urlsplit(self.external_database)
        env = dict(os.environ, PGHOST=url.hostname, PGUSER=unquote(url.username),
                   PGDATABASE=unquote(url.path[1:]), PGPORT=str(url.port or 5432))
        if url.password:
            env["PGPASSWORD"] = unquote(url.password)
        for key, value in parse_qsl(url.query):
            env["PG" + key.upper()] = value
        return subprocess.run(["psql", "-XqAt", "-v", "ON_ERROR_STOP=1"], check=True,
                              text=True, input=query, stdout=subprocess.PIPE, env=env).stdout.strip()

    def cleanup(self):
        if not self.external_database:
            return super().cleanup()
        self.stop_server()
        self.log_file.close()
        self.folder.cleanup()

    def server_env(self, db, storage):
        env = super().server_env(db, storage)
        env.update({
            "GITHEARTH_API_REQUESTS_PER_ORGANIZATION": str(self.org_rate),
            "GITHEARTH_API_REQUESTS_PER_ACCOUNT": str(self.account_rate),
            "GITHEARTH_JOB_CONCURRENCY": "4",
            "GITHEARTH_JOB_ORGANIZATION_SHARE": str(self.job_share),
            "GITHEARTH_JOB_POLL_INTERVAL_MS": "50",
            "GITHEARTH_GIT_CONCURRENCY": str(self.git_ceiling * 2),
            "GITHEARTH_GIT_ORGANIZATION_CEILING": str(self.git_ceiling),
            "GITHEARTH_GIT_ORGANIZATION_FLOOR": "1",
            "GITHEARTH_OUTBOUND_ALLOW_PRIVATE": "true",
            "GITHEARTH_SMTP_HOST": "127.0.0.1",
            "GITHEARTH_SMTP_PORT": str(self.smtp_port),
            "GITHEARTH_SMTP_TLS": "none",
            "GITHEARTH_SMTP_FROM": "forge@example.invalid",
            "GITHEARTH_HOUSEKEEPING_ENABLED": "false",
        })
        return env

    def prepare(self):
        self.start_db()
        self.s1_fresh_install()
        status, session = self.api_json("POST", "/api/v1/login", {
            "username": self.stranger_username, "password": self.admin_password,
        })
        if status != 200:
            raise m2.HarnessError(f"peer login returned {status}")
        self.peer_token = session["token"]
        status, peer = self.api_json("POST", "/api/v1/organizations",
                                     {"slug": "peer", "name": "Peer"}, token=self.peer_token)
        if status != 201:
            raise m2.HarnessError(f"peer organization creation returned {status}")
        self.peer_id = peer["id"]
        status, repo = self.api_json("POST", "/api/v1/organizations/peer/repositories",
                                     {"name": "widget"}, token=self.peer_token)
        if status != 201:
            raise m2.HarnessError(f"peer repository creation returned {status}")
        self.peer_repo = repo["id"]
        # Serve the same commit from both repositories. Only setup uses local
        # Git commands. Timed reads go through the server's Smart HTTP route.
        self.main_work.mkdir()
        self.wgit("init", "-b", "main")
        (self.main_work / "payload").write_bytes(os.urandom(64 * 1024))
        self.wgit("add", "payload")
        self.wgit("-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                  "commit", "-m", "load fixture")
        self.head = self.wgit("rev-parse", "HEAD").stdout.strip()
        self.credentials = []
        for repo_id, remote, user, session in [
                (self.repo_id, "/m2-org/m2-repo.git", self.admin_username, self.admin_token),
                (self.peer_repo, "/peer/widget.git", self.stranger_username, self.peer_token)]:
            self.git("push", self.http_base + remote, "main", cwd=self.main_work,
                     user=user, password=self.admin_password)
            status, issued = self.api_json("POST", "/api/v1/user/tokens", {
                "name": "benchmark", "scopes": ["repo:read"], "audience": ["git"],
                "resource_set": [{"type": "repository", "id": repo_id}],
                "expires_in_seconds": 3600,
            }, token=session)
            if status != 201:
                raise m2.HarnessError(f"Git token issuance returned {status}")
            basic = base64.b64encode((user + ":" + issued["token"]).encode()).decode()
            self.credentials.append((remote, "Basic " + basic))
        self.sql(m2.MAIN_DB, """
            UPDATE accounts SET email=username || '@example.invalid', email_verified_at=now();
            INSERT INTO pull_requests (id, repository_id, source_repository_id, number,
                title, author_id, source_branch, target_branch)
            SELECT gen_random_uuid(), id, id, 1, 'Review fixture', created_by, 'side', 'main'
            FROM repositories;
        """)
        self.api_tokens = []
        for prefix, org, repo, owner_token in [
                ("protected", self.org_id, self.repo_id, self.admin_token),
                ("noisy", self.peer_id, self.peer_repo, self.peer_token)]:
            tokens = [owner_token]
            commands = ["BEGIN;"]
            # Give the organization more aggregate account capacity than its
            # budget, so the organization counter is the one that rejects.
            for i in range(self.org_rate // self.account_rate):
                account = uuid.uuid4()
                token = secrets.token_hex(32)
                digest = hashlib.sha256(token.encode()).hexdigest()
                commands.append(f"""
                    INSERT INTO accounts (id,username,password_hash)
                      VALUES ('{account}','{prefix}-{i}','unused');
                    INSERT INTO memberships (organization_id,account_id,role)
                      VALUES ('{org}','{account}','member');
                    INSERT INTO grants (id,role,subject_kind,subject_id,scope_kind,scope_id,
                                        repository_id,granted_by)
                      SELECT gen_random_uuid(),'read','account','{account}','repository',organization_id,
                             id,created_by
                      FROM repositories WHERE id='{repo}';
                    INSERT INTO sessions (token_hash,account_id,expires_at)
                      VALUES (decode('{digest}','hex'),'{account}',now()+interval '1 hour');
                """)
                tokens.append(token)
            self.sql(m2.MAIN_DB, "\n".join(commands + ["COMMIT;"]))
            self.api_tokens.append(tokens)

    def restart(self, phase):
        self.stop_server()
        self.start_server(m2.MAIN_DB, self.storage_root, phase)

    def api_measure(self, shared):
        self.restart("measured HTTP reads")
        protected = "/api/v1/organizations/m2-org/repositories/m2-repo/issues"
        noisy = "/api/v1/organizations/peer/repositories/widget/issues"
        start = time.monotonic() + 0.2

        def request(index, path, token, interval):
            delay = start + index * interval - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            then = time.monotonic()
            status, _, _ = self.api("GET", path, token=token)
            return status, (time.monotonic() - then) * 1000

        with ThreadPoolExecutor(8) as measured, ThreadPoolExecutor(16) as peer:
            measured_tokens, noisy_tokens = self.api_tokens
            count = self.org_rate
            a = [measured.submit(request, i, protected, measured_tokens[i % len(measured_tokens)],
                                 self.api_span / count) for i in range(count)]
            b = ([peer.submit(request, i, noisy, noisy_tokens[i % len(noisy_tokens)],
                              self.api_span / (4 * count)) for i in range(4 * count)]
                 if shared else [])
            samples = [f.result() for f in a]
            statuses = [f.result()[0] for f in b]
        if any(status != 200 for status, _ in samples):
            raise m2.HarnessError("the protected tenant lost requests within its budget")
        if shared and (statuses.count(200), statuses.count(429)) != (count, 3 * count):
            raise m2.HarnessError(f"peer returned {statuses.count(200)} successes and "
                                  f"{statuses.count(429)} quota refusals")
        ordered = sorted(ms for _, ms in samples)
        return ordered[math.ceil(len(ordered) * 0.95) - 1]

    def job_measure(self, shared):
        self.restart("measured notification delivery")
        groups = [(self.org_id, self.repo_id, 32, 0)]
        if shared:
            groups.append((self.peer_id, self.peer_repo, 192, -1))
        # All jobs become due together. The neighbour entered the queue first.
        # Each job delivers a distinct review through the production handler.
        batch = uuid.uuid4().hex
        commands = ["BEGIN; CREATE TEMP TABLE ready AS SELECT now() + interval '1 s' AS due;"]
        for org, repo, count, offset in groups:
            commands.append(f"""
                WITH reviews AS (
                  INSERT INTO pull_request_reviews(id,pull_request_id,reviewer_id,verdict,commit_id)
                  SELECT gen_random_uuid(), pr.id, reviewer.id, 'commented', repeat('a',40)
                  FROM pull_requests pr CROSS JOIN accounts reviewer CROSS JOIN generate_series(1,{count})
                  WHERE pr.repository_id='{repo}' AND reviewer.id<>pr.author_id
                    AND reviewer.id IN (SELECT created_by FROM repositories) RETURNING id
                )
                INSERT INTO jobs(id,organization_id,kind,payload,dedupe_key,not_before)
                SELECT gen_random_uuid(),'{org}','notification.outbox',
                  jsonb_build_object('event_id',gen_random_uuid(),'event_kind','pull_request.reviewed',
                                     'event', jsonb_build_object('review_id',reviews.id)),
                  '{batch}/'||reviews.id,ready.due + interval '{offset} ms'
                FROM reviews, ready;
            """)
        self.sql(m2.MAIN_DB, "\n".join(commands + ["COMMIT;"]))
        total = sum(n for _, _, n, _ in groups)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            done = self.sql(m2.MAIN_DB, f"""
              SELECT count(*) FROM jobs WHERE dedupe_key LIKE '{batch}/%' AND state = 'done'
            """)
            if int(done) == total:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(f"only {done} of {total} jobs completed")
        sent = self.sql(m2.MAIN_DB, f"""
          SELECT count(*) FROM jobs j JOIN notifications n
            ON n.event_id=(j.payload->'event'->>'review_id')::uuid
            JOIN email_intents i ON i.notification_id=n.id
          WHERE j.dedupe_key LIKE '{batch}/%' AND i.sent_at IS NOT NULL AND j.attempt=1
        """)
        if int(sent) != total:
            raise m2.HarnessError(f"{sent} of {total} emails delivered on the first attempt")
        return float(self.sql(m2.MAIN_DB, f"""
            SELECT percentile_disc(.95) WITHIN GROUP
              (ORDER BY extract(epoch FROM updated_at - not_before) * 1000)
            FROM jobs WHERE organization_id='{self.org_id}' AND dedupe_key LIKE '{batch}/%'
        """))

    def git_measure(self, shared):
        self.restart("measured Git upload-pack")
        want = f"want {self.head}\n".encode()
        request = f"{len(want)+4:04x}".encode() + want + b"00000009done\n"
        peer_started = threading.Event()

        def fetch(credentials):
            path, auth = credentials
            then = time.monotonic()
            if credentials == self.credentials[1]:
                peer_started.set()
            status, _, body = self.api("POST", path + "/git-upload-pack", body=request, headers={
                "Authorization": auth, "Content-Type": "application/x-git-upload-pack-request"})
            elapsed = (time.monotonic() - then) * 1000
            offset = body.find(b"PACK", 0, 32)
            if status != 200 or offset < 0 or len(body) < 64 * 1024:
                raise m2.HarnessError(f"upload-pack status {status}, response bytes {len(body)}")
            if hashlib.sha1(body[offset:-20]).digest() != body[-20:]:
                raise m2.HarnessError("Git pack checksum mismatch")
            return elapsed

        # A warm read opens the database pool and populates the page cache in
        # both legs. Each tenant offers concurrent fetches at its configured ceiling.
        for credentials in self.credentials:
            fetch(credentials)
        peer_started.clear()
        with ThreadPoolExecutor(self.git_ceiling) as measured, ThreadPoolExecutor(self.git_ceiling) as peer:
            noisy = ([peer.submit(fetch, self.credentials[1]) for _ in range(96)] if shared else [])
            if shared and not peer_started.wait(timeout=5):
                raise m2.HarnessError("peer load did not start")
            protected = list(measured.map(fetch, [self.credentials[0]] * 48))
            for future in noisy:
                future.result()
        return sorted(protected)[math.ceil(len(protected) * .95) - 1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="use an already-built githearth-server")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--legs", choices=["api", "git", "job"], nargs="+", default=["api", "git", "job"])
    parser.add_argument("--api-org-rate", type=int, default=300)
    parser.add_argument("--api-account-rate", type=int, default=60)
    parser.add_argument("--git-ceiling", type=int, default=4,
                        help="concurrent fetches per tenant; total Git slots are twice this ceiling")
    parser.add_argument("--burst", action="store_true", help="spend the one-minute API budget in six seconds")
    parser.add_argument("--empty-test-database", action="store_true",
                        help="use and populate an empty GITHEARTH_TEST_DATABASE_URL instead of starting Docker")
    args = parser.parse_args()
    if args.rounds < 1 or not 1 <= args.git_ceiling <= 128:
        parser.error("--rounds must be positive and --git-ceiling must be between 1 and 128")
    if not 1 <= args.api_org_rate <= 300 or not 1 <= args.api_account_rate <= 600:
        parser.error("the fixture supports organization rates 1–300 and account rates 1–600")
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), MailSink) as sink:
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        external = os.environ["GITHEARTH_TEST_DATABASE_URL"] if args.empty_test_database else None
        span = 6 if args.burst else 60
        h = Harness(args.binary.resolve() if args.binary else None, sink.server_address[1],
                    span, external, args.git_ceiling, args.api_org_rate, args.api_account_rate)
        passed = True
        try:
            h.prepare()
            for i in range(args.rounds):
                report = {"round": i + 1, "api_offer_span_seconds": span, "git_ceiling": args.git_ceiling,
                          "api_org_rate": args.api_org_rate, "api_account_rate": args.api_account_rate}
                for label, measure in [("api", h.api_measure), ("git", h.git_measure),
                                       ("job", h.job_measure)]:
                    if label not in args.legs:
                        continue
                    h.job_share = 2
                    # Alternate order to expose drift between baseline and contention.
                    values = {shared: measure(shared) for shared in ([True, False] if i % 2 else [False, True])}
                    ratio = values[True] / values[False]
                    report[label] = {"baseline_p95_ms": values[False], "shared_p95_ms": values[True],
                                     "ratio": ratio}
                    passed &= ratio <= 2
                if "job" in args.legs:
                    h.job_share = 4
                    control = h.job_measure(True) / report["job"]["baseline_p95_ms"]
                    report["job"]["no_cap_control_ratio"] = control
                    passed &= control > 2
                print(json.dumps(report), flush=True)
        finally:
            h.cleanup()
            sink.shutdown()
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
