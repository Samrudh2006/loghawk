"""An invalid workflow fails with no jobs and no readable reason, so it is parsed here.

publish.yml carried a duplicated `uses:` key in one step. GitHub rejected the file, created a run for
each push with zero jobs, and finished it in the same second: the check-run said failure and every
channel this lane can read was silent about why.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_workflows_parse as guard


class DuplicateKeys(unittest.TestCase):
    def _parse(self, text):
        import yaml
        return yaml.load(text, Loader=guard._loader())

    def test_a_duplicate_key_is_refused(self):
        with self.assertRaises(ValueError) as raised:
            self._parse("jobs:\n  a:\n    uses: x\n    uses: y\n")
        self.assertIn("duplicate key 'uses'", str(raised.exception))

    def test_a_valid_workflow_parses(self):
        document = self._parse("jobs:\n  a:\n    uses: x\n    with:\n      name: n\n")
        self.assertIn("a", document["jobs"])

    def test_the_real_workflows_all_parse(self):
        self.assertEqual(0, guard.main(), "a workflow file in this repository would not run")
