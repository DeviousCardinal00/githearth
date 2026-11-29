import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "remote_read_benchmark", ROOT / "scripts/benchmark-remote-reads.py")
BENCHMARK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BENCHMARK)


class StagingResetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name)
        doc = (ROOT / "docs/verification/remote-read-benchmark.md").read_text()
        reset = doc.split("```sh\n#!/bin/sh\n", 1)[1].split("\n```", 1)[0]
        self.hook = self.executable("reset-staging.sh", reset)
        self.log = self.workspace / "commands"
        self.env = dict(os.environ, PATH=f"{self.workspace}:{os.defpath}",
                        RESET_TEST_LOG=str(self.log))
        self.executable("ssh", r"""
printf '%s %s\n' "$5" "$6" >> "$RESET_TEST_LOG"
case "$6" in
  'sudo -n systemctl stop postgresql')
    case "$RESET_TEST_FAILURE" in
      disconnect) exit 255 ;;
      timeout) exec sleep 30 ;;
    esac ;;
  'sudo -n systemctl start postgresql')
    [ "$RESET_TEST_FAILURE" != disconnect ] || exit 255 ;;
esac
""")
        self.executable("curl", 'echo ready >> "$RESET_TEST_LOG"\n')
        self.stop = ["bench-app sudo -n systemctl stop githearth-server",
                     "bench-db sudo -n systemctl stop postgresql"]
        self.start = ["bench-db sudo -n systemctl start postgresql",
                      "bench-app sudo -n systemctl start githearth-server"]

    def executable(self, name, body):
        path = self.workspace / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o700)
        return path

    def test_success_restarts_services_before_readiness(self):
        result = subprocess.run([self.hook], env=dict(self.env, RESET_TEST_FAILURE=""),
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        drops = [f"{host} sudo -n sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'"
                 for host in ("bench-app", "bench-db")]
        self.assertEqual(self.log.read_text().splitlines(), self.stop + drops + self.start + ["ready"])

    def test_db_ssh_failure_restores_app_and_reports_db_failure(self):
        result = subprocess.run([self.hook], env=dict(self.env, RESET_TEST_FAILURE="disconnect"),
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 255)
        self.assertIn("Failed to restore PostgreSQL", result.stderr)
        self.assertEqual(self.log.read_text().splitlines(), self.stop + self.start)

    def test_benchmark_timeout_allows_cleanup(self):
        with self.assertRaisesRegex(ValueError, "cache reset command timed out"):
            BENCHMARK.reset_server_cache(f"exec {shlex.quote(str(self.hook))}", 1,
                                         dict(self.env, RESET_TEST_FAILURE="timeout"))
        self.assertEqual(self.log.read_text().splitlines(), self.stop + self.start)


if __name__ == "__main__":
    unittest.main()
