"""The comparison counts rule files, and refuses to count what is not there."""
import glob
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import compare_coverage as cmp  # noqa: E402


class CompareCoverageTests(unittest.TestCase):
    def test_loghawk_rules_are_read_from_their_own_shape(self):
        found = cmp.loghawk_techniques()
        self.assertIn("T1110.001", found)
        self.assertTrue(all(isinstance(v, set) for v in found.values()))

    def test_sigma_tags_are_read_with_and_without_a_subtechnique(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "rules", "x")
            os.makedirs(path)
            with open(os.path.join(path, "a.yml"), "w", encoding="utf-8") as handle:
                handle.write("tags:\n  - attack.t1110\n  - attack.t1110.001\n")
            found, files = cmp.sigma_techniques(tmp)
            self.assertEqual(files, 1)
            self.assertIn("T1110", found)
            self.assertIn("T1110.001", found)

    def test_splunk_ids_are_read_only_from_the_block(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "detections", "endpoint")
            os.makedirs(path)
            with open(os.path.join(path, "a.yml"), "w", encoding="utf-8") as handle:
                handle.write("name: x\nmitre_attack_id:\n    - T1003.001\ncategory: endpoint\n"
                             "other:\n    - T9999\n")
            found, files = cmp.splunk_techniques(tmp)
            self.assertEqual(files, 1)
            self.assertIn("T1003.001", found)
            self.assertNotIn("T9999", found)

    def test_a_missing_tree_is_an_error_not_a_zero(self):
        import subprocess
        run = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "compare_coverage.py"),
                              "--sigma", "/nonexistent", "--splunk", "/nonexistent",
                              "--zeek", "/nonexistent"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("is not a directory", run.stderr)

    def test_the_page_matches_this_tree_without_the_upstream_clones(self):
        """A rule change must not need 400 MB of clones to keep the page honest.

        The workflow reddened on every rules/ change because the only check compared
        the whole page against three freshly cloned repositories. The upstream side
        is now committed as docs/data/upstream-techniques.json, so the page can be
        rebuilt and verified here, with no network.
        """
        result = subprocess.run(
            [sys.executable, os.path.join(cmp.ROOT, "scripts", "compare_coverage.py"), "--check-local"],
            capture_output=True, text=True, cwd=cmp.ROOT,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_page_counts_rules_not_rule_technique_pairs(self):
        with open(cmp.OUT, encoding="utf-8") as handle:
            page = handle.read()
        row = [line for line in page.splitlines() if line.startswith("| Samrudh2006/loghawk")][0]
        stated = int(re.search(r"\|\s*(\d+) rule\(s\)", row).group(1))
        # Counted here from the rule files themselves, not through the script's own
        # counter, so a counting bug cannot agree with itself.
        total = 0
        for path in glob.glob(os.path.join(ROOT, "rules", "*.json")):
            with open(path, encoding="utf-8") as handle:
                payload = json.load(handle)
            if isinstance(payload, list):
                total += len(payload)
        self.assertEqual(stated, total,
                         "the page states %d rules and the tree holds %d" % (stated, total))

    def test_the_page_states_what_it_did_not_measure(self):
        with open(cmp.OUT, encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("publishes no ATT&CK mapping", page)
        self.assertIn("counts written rules, not working ones", page)


if __name__ == "__main__":
    unittest.main()
