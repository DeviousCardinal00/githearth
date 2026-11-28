#!/usr/bin/env python3
"""Record and compare an offline identity for a private staging candidate."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


MIGRATIONS = "crates/githearth-server/migrations"
SCHEMA = "githearth-staging-candidate-v1"


class IdentityError(Exception):
    pass


class Repository:
    def __init__(self, path):
        self.command = ["git", "--no-replace-objects", "-C", str(path)]
        # Environment from a Git hook or another checkout must not redirect this repository.
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        # The empty allowlist also blocks promisor fetches on Git versions without GIT_NO_LAZY_FETCH.
        self.env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
        object_format = self.git("rev-parse", "--show-object-format", subject="repository").strip()
        self.oid_length = {b"sha1": 40, b"sha256": 64}.get(object_format)
        if self.oid_length is None:
            raise IdentityError("unsupported Git object format")

    def git(self, *args, subject):
        result = subprocess.run(self.command + list(args), env=self.env, capture_output=True)
        if result.returncode:
            raise IdentityError(f"could not read {subject} from Git")
        return result.stdout

    def commit(self, selector, label, *, allow_oid=False):
        if selector.startswith("refs/"):
            oid = self.git("show-ref", "--verify", "--hash", "--", selector, subject=label)
            oid = oid.strip().decode("ascii")
        elif allow_oid and len(selector) == self.oid_length and re.fullmatch("[0-9a-f]+", selector):
            oid = selector
        else:
            expected = "an exact ref (refs/…) or a full commit ID" if allow_oid else "an exact ref (refs/…)"
            raise IdentityError(f"{label} needs {expected}")
        if self.git("cat-file", "-t", oid, subject=label).strip() != b"commit":
            raise IdentityError(f"{label} must point directly to a commit")
        return oid

    def tips(self, args):
        return {
            "candidate": self.commit(args.candidate, "candidate", allow_oid=True),
            "target": self.commit(args.target_ref, "target"),
            "source": self.commit(args.source_ref, "source"),
        }

    def check_tips(self, args, tips):
        refs = {}
        for selector, role in ((args.candidate, "candidate"), (args.target_ref, "target"), (args.source_ref, "source")):
            if selector.startswith("refs/"):
                expected = refs.setdefault(selector, tips[role])
                if expected != tips[role]:
                    raise IdentityError("the same ref resolved to different tips during the identity check")
        transaction = [b"start\0"]
        for ref, oid in refs.items():
            transaction.extend((b"verify " + os.fsencode(ref) + b"\0", oid.encode("ascii") + b"\0"))
        transaction.append(b"prepare\0abort\0")
        # Prepare checks and locks the refs together. Abort releases the locks without updating refs.
        result = subprocess.run(
            self.command + ["-c", "core.hooksPath=/dev/null", "update-ref", "--stdin", "-z"],
            env=self.env, input=b"".join(transaction), capture_output=True,
        )
        if result.returncode:
            raise IdentityError("candidate, target or source moved or could not be locked during the identity check")

    def parents(self, oid):
        commit = self.git("cat-file", "commit", oid, subject="candidate commit")
        headers = commit.split(b"\n\n", 1)[0].splitlines()
        return [line.removeprefix(b"parent ").decode("ascii")
                for line in headers if line.startswith(b"parent ")]

    def migrations(self, oid):
        tree = self.git("ls-tree", "--full-tree", "-z", oid, "--", MIGRATIONS,
                        subject="candidate migration tree")
        header, _, filename = tree.partition(b"\t")
        match = re.fullmatch(rb"040000 tree ([a-f0-9]+)", header)
        if match is None or filename != MIGRATIONS.encode() + b"\0":
            raise IdentityError("candidate has no bundled migration tree")
        tree_oid = match[1].decode("ascii")
        files = self.git("ls-tree", "--full-tree", "-z", tree_oid,
                         subject="bundled migrations").split(b"\0")
        versions = set()
        for entry in files:
            info, _, name = entry.partition(b"\t")
            if not name.endswith(b".sql"):
                continue
            migration = re.fullmatch(rb"(\d+)_.+\.sql", name)
            if migration is None or not info.startswith((b"100644 blob ", b"100755 blob ")):
                raise IdentityError("invalid bundled SQL migration entry")
            version = int(migration[1])
            if version in versions:
                raise IdentityError("duplicate bundled SQL migration version")
            versions.add(version)
        if not versions:
            raise IdentityError("candidate has no bundled SQL migrations")
        return {"tree": tree_oid, "latest_version": str(max(versions))}


def file_revision(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def file_digest(path, label):
    # A special file, including a FIFO, can never serve as a stable artifact or snapshot.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise IdentityError(f"{label} must be a regular file")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        revision = file_revision(before)
        if revision != file_revision(os.fstat(stream.fileno())) or revision != file_revision(path.stat()):
            raise IdentityError(f"{label} changed while it was being read")
    return digest.hexdigest(), revision


def identity(args):
    repo = Repository(args.repo)
    tips = repo.tips(args)
    parents = repo.parents(tips["candidate"])
    if parents != [tips["target"], tips["source"]]:
        raise IdentityError("candidate must have the current target first and current source second as its only parents")
    migrations = repo.migrations(tips["candidate"])
    if args.migration_version != migrations["latest_version"]:
        raise IdentityError("reported staging schema version differs from the latest bundled migration")
    artifact_digest, artifact_revision = file_digest(args.artifact, "artifact")
    config_digest, config_revision = file_digest(args.config_snapshot, "configuration snapshot")
    record = {
        "schema": SCHEMA,
        "candidate": {"selector": args.candidate, "commit": tips["candidate"], "parents": parents},
        "target": {"ref": args.target_ref, "commit": tips["target"]},
        "source": {"ref": args.source_ref, "commit": tips["source"]},
        "artifact_sha256": artifact_digest,
        "configuration": {
            "version": args.config_version,
            "sanitized_snapshot_sha256": config_digest,
        },
        "bundled_migrations": migrations,
        "reported_staging": {
            "postgresql_server_version_num": args.postgres_version,
            "schema_version": args.migration_version,
        },
    }

    def check_current(evidence_revision=None):
        repo.check_tips(args, tips)
        files = [
            (args.artifact, artifact_revision, "artifact"),
            (args.config_snapshot, config_revision, "configuration snapshot"),
        ]
        if evidence_revision is not None:
            files.append((args.evidence, evidence_revision, "evidence"))
        for path, revision, label in files:
            try:
                current = file_revision(path.stat())
            except FileNotFoundError:
                current = None
            if current != revision:
                raise IdentityError(f"{label} changed during the identity check")

    return record, check_current


def write_evidence(path, record, check_current):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent) as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        try:
            os.fsync(stream.fileno())
        except OSError as error:
            raise IdentityError(f"could not sync evidence contents before publication: {error}") from error
        check_current()
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            # Publish a complete record without replacing evidence from an earlier run.
            try:
                os.link(stream.name, path.name, dst_dir_fd=directory)
            except FileExistsError as error:
                raise IdentityError("evidence already exists") from error
            try:
                os.fsync(directory)
            except OSError as error:
                raise IdentityError(f"evidence was published but its directory could not be synced: {error}") from error
        finally:
            os.close(directory)


def read_evidence(path):
    def unique_keys(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise IdentityError("evidence contains duplicate fields")
        return result

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise IdentityError("evidence must be a regular file")
            record = json.load(stream, object_pairs_hook=unique_keys)
            revision = file_revision(before)
            if revision != file_revision(os.fstat(stream.fileno())):
                raise IdentityError("evidence changed while it was being read")
            return record, revision
    except (UnicodeError, ValueError) as error:
        raise IdentityError("evidence is not valid JSON") from error


def version_num(value):
    if re.fullmatch(r"[1-9][0-9]*", value):
        return value
    raise argparse.ArgumentTypeError("expected a positive decimal version without leading zeroes")


def config_version(value):
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", value):
        return value
    raise argparse.ArgumentTypeError("expected a configuration revision label")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("record", "verify"))
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="repository to inspect (default: current directory)")
    parser.add_argument("--candidate", required=True, help="full prospective merge ID or fully qualified ref")
    parser.add_argument("--target-ref", required=True, help="fully qualified ref of the current target")
    parser.add_argument("--source-ref", required=True, help="fully qualified ref of the current source")
    parser.add_argument("--artifact", type=Path, required=True, help="copy of the ARM server executable")
    parser.add_argument("--config-snapshot", type=Path, required=True, help="sanitized effective staging configuration")
    parser.add_argument("--config-version", type=config_version, required=True, help="configuration revision label")
    parser.add_argument("--postgres-version", type=version_num, required=True, help="observed PostgreSQL server_version_num")
    parser.add_argument("--migration-version", type=version_num, required=True, help="observed staging schema version")
    parser.add_argument("--evidence", type=Path, required=True, help="identity JSON to create or compare")
    args = parser.parse_args()
    try:
        current, check_current = identity(args)
        if args.action == "record":
            write_evidence(args.evidence, current, check_current)
            print("Recorded staging candidate identity.")
        else:
            recorded, evidence_revision = read_evidence(args.evidence)
            if not isinstance(recorded, dict) or recorded.keys() != current.keys():
                raise IdentityError("evidence has an unexpected structure")
            changed = [key for key in current if current[key] != recorded[key]]
            if changed:
                raise IdentityError(f"candidate identity differs in {', '.join(changed)}")
            check_current(evidence_revision)
            print("Staging candidate identity matches.")
    except (IdentityError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
