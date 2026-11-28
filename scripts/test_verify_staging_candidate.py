#!/usr/bin/env python3
"""Exercise the offline candidate identity check with disposable files and refs."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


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
        result = subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, text=True)
        return result.stdout.strip()

    def commit(self, message, *parents):
        parent_args = [arg for parent in parents for arg in ("-p", parent)]
        return self.git("commit-tree", self.tree, *parent_args, "-m", message)

    def check(self, action, *, failure=None, env=None, **overrides):
        options = {
            "repo": self.repo, "candidate": CANDIDATE, "target-ref": TARGET, "source-ref": SOURCE,
            "artifact": self.artifact, "config-snapshot": self.config, "config-version": "staging-r3",
            "postgres-version": "170012", "migration-version": "10", "evidence": self.evidence,
        }
        options.update(overrides)
        args = [arg for key, value in options.items() for arg in ("--" + key, str(value))]
        result = subprocess.run([sys.executable, str(SCRIPT), action, *args],
                                capture_output=True, text=True, timeout=10, env=env)
        if failure is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(failure, result.stderr)
            self.assertEqual(result.stdout, "")

    def record(self):
        return json.loads(self.evidence.read_text(encoding="utf-8"))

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
        self.evidence.write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
        self.check("verify", failure="duplicate fields")
        self.evidence.write_text("partial JSON", encoding="utf-8")
        self.check("verify", failure="valid JSON")


if __name__ == "__main__":
    unittest.main()
