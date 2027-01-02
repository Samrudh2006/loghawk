"""A suite that fits in one command is a unit of work; a stale one is not published.

The whole measurement takes longer than a lane's command may run on this machine, so
run_eval.py writes one file per suite and --suite assemble builds results.json from
them. The failure that would matter is assembling a suite measured with a different
rule set: it would sit beside the others in one results.json and read as one run.
"""
import importlib.util
import json
import os
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_eval():
    import sys
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    from eval import run_eval as module
    return module


class AssembleTests(unittest.TestCase):
    def setUp(self):
        self.module = run_eval()
        self.out = temp_dir()
        # The fingerprint and the rule count come from the tree; pin them so the test
        # is about the assembly rule and not about the current rule set.
        self.module._rules_fingerprint = lambda paths: {"rules_sha256": "abc"}
        self.module.load_rules = lambda paths: [None] * 72

    def write(self, slug, loaded=72, digest="abc"):
        payload = {"slug": slug, "suite": {"name": slug}, "rules_loaded": loaded,
                   "rules_sha256": digest}
        with open(self.module._suite_path(self.out, slug), "w", encoding="utf-8") as handle:
            json.dump(payload, handle)

    def test_a_missing_suite_is_named_rather_than_skipped(self):
        self.write("csic")
        with self.assertRaises(SystemExit) as caught:
            self.module._load_suites(self.out, ["rules"])
        self.assertIn("suite-hdfs.json is missing", str(caught.exception))

    def test_a_suite_measured_with_other_rules_is_refused(self):
        for slug in self.module.SUITE_SLUGS:
            self.write(slug)
        self.write("hdfs", digest="different")
        with self.assertRaises(SystemExit) as caught:
            self.module._load_suites(self.out, ["rules"])
        self.assertIn("different rules", str(caught.exception))

    def test_a_complete_matching_set_assembles_in_order(self):
        for slug in self.module.SUITE_SLUGS:
            self.write(slug)
        loaded = self.module._load_suites(self.out, ["rules"])
        self.assertEqual([s["name"] for s in loaded], self.module.SUITE_SLUGS)
