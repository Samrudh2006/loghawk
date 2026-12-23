"""The action's numbers come from the run, and its floor actually fails."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "action_counts.py")


def run(*args):
    return subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True)


class ActionCountTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.run_json = os.path.join(self.dir.name, "run.json")
        with open(self.run_json, "w", encoding="utf-8") as handle:
            json.dump({"stats": {"events": 300},
                       "alerts": [{"id": "a"}, {"id": "b"}],
                       "incidents": [{"incident_id": "INC-0001", "priority": "P2"},
                                     {"incident_id": "INC-0002", "priority": "P3"}]}, handle)

    def tearDown(self):
        self.dir.cleanup()

    def test_counts_come_from_the_run_file(self):
        result = run(self.run_json)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["300", "2", "2"])

    def test_a_floor_fails_when_an_incident_meets_it(self):
        result = run(self.run_json, "--fail-on", "P2")
        self.assertEqual(result.returncode, 1)
        self.assertIn("1 incident(s) at P2 or above", result.stdout)

    def test_a_floor_above_everything_passes(self):
        self.assertEqual(run(self.run_json, "--fail-on", "P1").returncode, 0)

    def test_an_invalid_floor_is_an_error_not_a_pass(self):
        # Silently passing on a typo is how a gate stops gating.
        result = run(self.run_json, "--fail-on", "P9")
        self.assertEqual(result.returncode, 2)
        self.assertIn("must be one of", result.stderr)


if __name__ == "__main__":
    unittest.main()
