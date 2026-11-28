#!/usr/bin/env python3
"""Exercise the offline candidate identity check with disposable files and refs."""

from contextlib import redirect_stderr, redirect_stdout
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("verify-staging-candidate.py").resolve()
TARGET = "refs/heads/target"
SOURCE = "refs/heads/source"
CANDIDATE = "refs/heads/prospective"


class CandidateIdentityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "--object-format=sha1")
        self.git("config", "user.name", "Staging Fixture")
        self.git("config", "user.email", "staging-fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", str(self.root / "hooks"))
        migrations = self.repo / "crates/githearth-server/migrations"
        migrations.mkdir(parents=True)
        self.migration = migrations / "0010_latest.sql"
        (migrations / "0002_first.sql").write_text("SELECT 2;\n", encoding="utf-8")
        self.migration.write_text("SELECT 10;\n", encoding="utf-8")
        self.git("add", ".")
        self.tree = self.git("write-tree")
        self.target = self.commit("target")
        self.source = self.commit("source", self.target)
        self.candidate = self.commit("candidate", self.target, self.source)
        self.git("update-ref", TARGET, self.target)
        self.git("update-ref", SOURCE, self.source)
        self.git("update-ref", CANDIDATE, self.candidate)

        self.artifact = self.root / "server artifact"
        self.artifact.write_bytes(b"ARM fixture\x00\xff")
        self.config = self.root / "sanitized config"
        self.config.write_text("effective setting = stage-only\n", encoding="utf-8")
        self.evidence = self.root / "record.json"

    def git(self, *args):
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        # Fixture setup relies on Git's default templates and files ref storage.
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        result = subprocess.run(["git", *args], cwd=self.repo, env=env, check=True,
                                capture_output=True, text=True, timeout=10)
        return result.stdout.strip()

    def commit(self, message, *parents):
        parent_args = [arg for parent in parents for arg in ("-p", parent)]
        return self.git("commit-tree", self.tree, *parent_args, "-m", message)

    def arguments(self, **overrides):
        options = {
            "repo": self.repo, "candidate": CANDIDATE, "target-ref": TARGET, "source-ref": SOURCE,
            "artifact": self.artifact, "config-snapshot": self.config, "config-version": "staging-r3",
            "postgres-version": "170012", "migration-version": "10", "evidence": self.evidence,
        }
        options.update(overrides)
        return [arg for key, value in options.items() for arg in ("--" + key, str(value))]

    def check(self, action, *, failure=None, env=None, **overrides):
        result = subprocess.run([sys.executable, str(SCRIPT), action, *self.arguments(**overrides)],
                                capture_output=True, text=True, timeout=10, env=env)
        if failure is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(failure, result.stderr)
            self.assertEqual(result.stdout, "")

    def record(self):
        return json.loads(self.evidence.read_text(encoding="utf-8"))

    def verifier(self):
        spec = importlib.util.spec_from_file_location("candidate_verifier", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def invoke(self, verifier, action):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", [str(SCRIPT), action, *self.arguments()]):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                result = verifier.main()
        return result, stdout.getvalue(), stderr.getvalue()

    def test_records_exact_inputs_and_does_not_overwrite_previous_evidence(self):
        # A dirty checkout must not replace the committed migration inventory.
        (self.migration.parent / "0011_uncommitted.sql").touch()
        corrupted_env = dict(os.environ, GIT_DIR=str(self.root / "unrelated"))
        self.check("record", env=corrupted_env)
        record = self.record()
        self.assertEqual(record["candidate"], {
            "selector": CANDIDATE, "commit": self.candidate, "parents": [self.target, self.source],
        })
        self.assertEqual(record["target"], {"ref": TARGET, "commit": self.target})
        self.assertEqual(record["source"], {"ref": SOURCE, "commit": self.source})
        self.assertEqual(record["artifact_sha256"], hashlib.sha256(self.artifact.read_bytes()).hexdigest())
        self.assertEqual(record["configuration"], {
            "version": "staging-r3", "sanitized_snapshot_sha256": hashlib.sha256(self.config.read_bytes()).hexdigest(),
        })
        self.assertEqual(record["bundled_migrations"], {
            "latest_version": "10", "tree": self.git("rev-parse", f"{self.candidate}:crates/githearth-server/migrations"),
        })
        self.assertEqual(record["reported_staging"], {"postgresql_server_version_num": "170012", "schema_version": "10"})
        evidence_text = self.evidence.read_text(encoding="utf-8")
        self.assertNotIn(str(self.root), evidence_text)
        self.assertNotIn("stage-only", evidence_text)
        self.assertNotIn("disposition", evidence_text)
        self.check("verify")
        self.check("record", failure="evidence already exists")
        self.assertEqual(record, self.record())

    def test_fixture_git_leaves_the_callers_temporary_index_and_refs_unchanged(self):
        (self.repo / "caller-staged").write_text("caller data\n", encoding="utf-8")
        self.git("add", "caller-staged")
        before = (self.repo / ".git/index").read_bytes()
        refs = self.git("show-ref")
        index = self.root / "caller index"
        index.write_bytes(before)
        for variables in ({"GIT_INDEX_FILE": str(index)}, {"GIT_DIR": str(self.repo / ".git")}):
            with self.subTest(variables=variables):
                nested = subprocess.run([
                    sys.executable, str(Path(__file__).resolve()),
                    "CandidateIdentityTests.test_records_exact_inputs_and_does_not_overwrite_previous_evidence",
                ], env=dict(os.environ, **variables), capture_output=True, text=True, timeout=10)
                self.assertEqual(nested.returncode, 0, nested.stderr)
                self.assertEqual(index.read_bytes(), before)
                self.assertEqual((self.repo / ".git/index").read_bytes(), before)
                self.assertEqual(self.git("show-ref"), refs)

    def test_recreated_merge_and_replacement_artifact_need_new_evidence(self):
        self.check("record")
        first = self.record()
        replacement = self.commit("recreated merge with same tree and parents", self.target, self.source)
        self.git("update-ref", CANDIDATE, replacement)
        self.check("verify", failure="differs in candidate")
        self.artifact.write_bytes(b"replacement build")
        self.evidence = self.root / "replacement.json"
        self.check("record")
        self.check("verify")
        second = self.record()
        self.assertEqual(second["candidate"]["commit"], replacement)
        self.assertNotEqual(second["artifact_sha256"], first["artifact_sha256"])
        self.assertEqual(second["artifact_sha256"], hashlib.sha256(self.artifact.read_bytes()).hexdigest())

    def test_current_target_and_source_refs_cannot_be_replaced_with_pinned_tips(self):
        self.check("record", candidate=self.candidate)
        for ref, tip in ((TARGET, self.target), (SOURCE, self.source)):
            with self.subTest(ref=ref):
                self.git("update-ref", ref, self.commit("advanced tip", tip))
                self.check("verify", candidate=self.candidate, failure="only parents")
                self.git("update-ref", ref, tip)
        self.check("verify", candidate=self.candidate, failure="target needs", **{"target-ref": self.target})
        self.git("update-ref", "-d", SOURCE)
        self.check("verify", candidate=self.candidate, failure="could not read source")

    def test_recorded_candidate_ref_cannot_be_bypassed_with_its_pinned_id(self):
        self.check("record")
        self.check("verify", candidate=self.candidate, failure="differs in candidate")
        replacement = self.commit("new candidate", self.target, self.source)
        self.git("update-ref", CANDIDATE, replacement)
        self.check("verify", candidate=self.candidate, failure="differs in candidate")

    def test_supplied_files_and_reported_versions_are_rechecked(self):
        self.check("record")
        artifact = self.artifact.read_bytes()
        self.artifact.write_bytes(b"new bytes at the same path")
        self.check("verify", failure="artifact_sha256")
        self.artifact.write_bytes(artifact)
        self.check("verify", failure="configuration", **{"config-version": "staging-r4"})
        self.check("verify", failure="reported_staging", **{"postgres-version": "170013"})
        self.check("verify", failure="latest bundled migration", **{"migration-version": "2"})
        self.config.write_text("effective setting = drifted\n", encoding="utf-8")
        self.check("verify", failure="configuration")

    def test_inputs_must_stay_the_same_until_record_and_verify_finish(self):
        verifier = self.verifier()
        digest = verifier.file_digest
        read_evidence = verifier.read_evidence
        replacement = self.root / "replacement artifact"
        replacement.write_bytes(self.artifact.read_bytes())

        def replace_artifact_after_config(path, label):
            result = digest(path, label)
            if path == self.config:
                replacement.replace(self.artifact)
            return result

        def change_config_after_evidence(path):
            result = read_evidence(path)
            self.config.write_text("changed after JSON read\n", encoding="utf-8")
            return result

        for action, name, hook, label in (
            ("record", "file_digest", replace_artifact_after_config, "artifact"),
            ("verify", "read_evidence", change_config_after_evidence, "configuration snapshot"),
        ):
            with self.subTest(action=action):
                if action == "verify":
                    self.check("record")
                with patch.object(verifier, name, hook):
                    result, stdout, stderr = self.invoke(verifier, action)
                self.assertEqual(result, 1)
                self.assertIn(f"{label} changed during the identity check", stderr)
                self.assertEqual(stdout, "")
                self.assertEqual(self.evidence.exists(), action == "verify")

    def test_final_ref_transaction_detects_drift_and_does_not_change_other_refs(self):
        self.check("record")
        verifier = self.verifier()
        run = subprocess.run
        replacement = self.commit("moved before final comparison", self.target, self.source)
        transactions = []

        def advance_candidate(args, **kwargs):
            if args[-3:] == ["update-ref", "--stdin", "-z"]:
                transactions.append(kwargs["input"])
                self.git("update-ref", CANDIDATE, replacement)
            return run(args, **kwargs)

        with patch.object(verifier.subprocess, "run", advance_candidate):
            result, stdout, stderr = self.invoke(verifier, "verify")
        self.assertEqual(result, 1)
        self.assertEqual(stdout, "")
        self.assertIn("moved or could not be locked", stderr)
        self.assertEqual(transactions, [(
            f"start\0verify {CANDIDATE}\0{self.candidate}\0verify {TARGET}\0{self.target}\0"
            f"verify {SOURCE}\0{self.source}\0prepare\0abort\0"
        ).encode("ascii")])
        self.assertEqual(self.git("rev-parse", TARGET, SOURCE, CANDIDATE).splitlines(),
                         [self.target, self.source, replacement])

    def test_final_transaction_accepts_repeated_ref_and_fails_when_a_lock_is_unavailable(self):
        verifier = self.verifier()
        repo = verifier.Repository(self.repo)
        args = SimpleNamespace(candidate=TARGET, target_ref=TARGET, source_ref=SOURCE)
        tips = {"candidate": self.target, "target": self.target, "source": self.source}
        refs = self.git("show-ref")
        repo.check_tips(args, tips)
        self.assertEqual(self.git("show-ref"), refs)
        with self.assertRaisesRegex(verifier.IdentityError, "same ref resolved to different tips"):
            repo.check_tips(args, dict(tips, candidate=self.candidate))

        self.check("record")
        lock = self.repo / f".git/{SOURCE}.lock"
        lock.touch()
        self.check("verify", failure="moved or could not be locked")
        self.assertTrue(lock.is_file())
        self.assertEqual(self.git("show-ref"), refs)

    def test_verify_rejects_evidence_replacement_or_removal_after_reading(self):
        verifier = self.verifier()
        read_evidence = verifier.read_evidence
        for replace in (True, False):
            with self.subTest(replace=replace):
                self.check("record")

                def change_evidence(path):
                    result = read_evidence(path)
                    if replace:
                        other = path.with_suffix(".new")
                        other.write_bytes(path.read_bytes())
                        other.replace(path)
                    else:
                        path.unlink()
                    return result

                with patch.object(verifier, "read_evidence", change_evidence):
                    result, stdout, stderr = self.invoke(verifier, "verify")
                self.assertEqual(result, 1)
                self.assertEqual(stdout, "")
                self.assertIn("evidence changed during the identity check", stderr)
                self.evidence.unlink(missing_ok=True)

    def test_missing_promisor_object_fails_without_invoking_transport(self):
        helper = self.repo / "fixture-transport"
        marker = self.repo / "fixture-invoked"
        helper.write_text('printf invoked > "$1"\n', encoding="utf-8")
        self.git("config", "core.repositoryformatversion", "1")
        self.git("config", "extensions.partialClone", "fixture")
        self.git("config", "remote.fixture.promisor", "true")
        self.git("config", "remote.fixture.url", "ext::/bin/sh ./fixture-transport ./fixture-invoked")
        self.git("config", "protocol.ext.allow", "always")
        (self.repo / ".git/objects" / self.tree[:2] / self.tree[2:]).unlink()

        # Confirm that an ordinary Git object read would invoke the local stand-in for a remote.
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("cat-file", "-t", self.tree)
        self.assertTrue(marker.is_file())
        marker.unlink()

        env = dict(os.environ, GIT_ALLOW_PROTOCOL="ext", GIT_NO_LAZY_FETCH="0", GIT_TERMINAL_PROMPT="1")
        self.check("record", failure="candidate migration tree", env=env)
        self.assertFalse(marker.exists())
        self.assertFalse(self.evidence.exists())

        # The transport allowlist must still deny the fetch when Git ignores the lazy-fetch setting.
        verifier = self.verifier()
        repo = verifier.Repository(self.repo)
        del repo.env["GIT_NO_LAZY_FETCH"]
        with self.assertRaisesRegex(verifier.IdentityError, "could not read fixture tree"):
            repo.git("cat-file", "-t", self.tree, subject="fixture tree")
        self.assertFalse(marker.exists())

    def test_evidence_sync_precedes_publication_and_success(self):
        verifier = self.verifier()
        fsync = os.fsync
        stages = []
        for failure in ("file", "directory", None):
            with self.subTest(failure=failure):
                stages.clear()

                def sync(fd):
                    stage = "directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
                    stages.append(stage)
                    self.assertEqual(self.evidence.exists(), stage == "directory")
                    if stage == failure:
                        raise OSError(errno.EIO, "fixture sync failure")
                    fsync(fd)

                with patch.object(verifier.os, "fsync", sync):
                    result, stdout, stderr = self.invoke(verifier, "record")
                self.assertEqual(stages, ["file"] if failure == "file" else ["file", "directory"])
                self.assertEqual(self.evidence.exists(), failure != "file")
                if failure is None:
                    self.assertEqual(result, 0)
                    self.assertIn("Recorded staging candidate identity.", stdout)
                else:
                    self.assertEqual(result, 1)
                    self.assertEqual(stdout, "")
                    message = ("could not sync evidence contents" if failure == "file"
                               else "evidence was published but its directory could not be synced")
                    self.assertIn(message, stderr)
                self.evidence.unlink(missing_ok=True)

    def test_rejects_wrong_parentage_revision_expressions_and_non_commit_objects(self):
        wrong = self.commit("wrong parent order", self.source, self.target)
        self.git("replace", wrong, self.candidate)
        self.check("record", candidate=wrong, failure="only parents")
        self.check("record", candidate=self.source, failure="only parents")
        self.check("record", candidate=self.candidate[:12], failure="full commit ID")
        self.check("record", candidate=CANDIDATE + "^", failure="could not read candidate")
        self.check("record", candidate=self.tree, failure="must point directly to a commit")
        self.assertFalse(self.evidence.exists())

    def test_rejects_special_files_and_ambiguous_or_malformed_evidence(self):
        fifo = self.root / "not an artifact"
        os.mkfifo(fifo)
        self.check("record", artifact=fifo, failure="regular file")
        self.check("verify", evidence=fifo, failure="evidence must be a regular file")
        self.evidence.write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
        self.check("verify", failure="duplicate fields")
        self.evidence.write_text("partial JSON", encoding="utf-8")
        self.check("verify", failure="valid JSON")


if __name__ == "__main__":
    unittest.main()
