"""Every DOI on every surface is the one CITATION.cff declares.

The README linked another project's DOI for as long as anyone had looked: both numbers are
real Zenodo records, they differ in four digits, and a reader who clicks the badge lands on
somebody else's archive. A typo a reader cannot spot is exactly what a guard is for.
"""
import os
import shutil
import subprocess
import sys
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_doi.py")

OURS = "10.5281/zenodo.25574350"
THEIRS = "10.5281/zenodo.25574281"


class Doi(unittest.TestCase):
    def setUp(self):
        self.root = temp_dir()
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "scripts"))
        os.makedirs(os.path.join(self.root, "docs"))
        shutil.copyfile(SCRIPT, os.path.join(self.root, "scripts", "check_doi.py"))
        self.write("CITATION.cff", "identifiers:\n  - type: doi\n    value: %s\n" % OURS)

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def run_guard(self, *args):
        return subprocess.run([sys.executable,
                               os.path.join(self.root, "scripts", "check_doi.py")] + list(args),
                              capture_output=True, text=True)

    def test_a_matching_badge_passes(self):
        self.write("README.md", "badge https://doi.org/%s\n" % OURS)
        result = self.run_guard()
        self.assertEqual(0, result.returncode, result.stderr)

    def test_another_projects_doi_fails(self):
        self.write("README.md", "badge https://doi.org/%s\n" % THEIRS)
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn(THEIRS, result.stderr)
        self.assertIn(OURS, result.stderr)

    def test_a_doi_in_a_docs_page_is_checked_too(self):
        self.write("README.md", "badge https://doi.org/%s\n" % OURS)
        self.write("docs/CITING.md", "cite %s\n" % THEIRS)
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("docs/CITING.md", result.stderr)

    def test_no_declared_doi_fails_rather_than_passing(self):
        self.write("CITATION.cff", "title: no identifier here\n")
        self.write("README.md", "badge https://doi.org/%s\n" % OURS)
        result = self.run_guard()
        self.assertEqual(1, result.returncode)
        self.assertIn("declares no DOI", result.stderr)

    def test_the_registry_check_declares_an_unreachable_registry(self):
        """The DataCite lookup is the check that would have caught it without a human.

        When the registry cannot be read the guard must say so rather than pass: an
        unverified owner is not a verified one.
        """
        self.write("README.md", "badge https://doi.org/%s\n" % OURS)
        module = __import__("importlib.util").util
        spec = module.spec_from_file_location("check_doi", SCRIPT)
        loaded = module.module_from_spec(spec)
        spec.loader.exec_module(loaded)
        loaded.datacite_owner = lambda doi: (None, "the registry did not answer")
        loaded.ROOT = self.root
        self.assertEqual(3, loaded.main(["--datacite"]))


if __name__ == "__main__":
    unittest.main()
