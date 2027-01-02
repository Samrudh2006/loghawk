"""A guard in no list is checked by nothing, and an exclusion outliving its guard lies.

The sweep enumerates scripts/ and bench/, so a guard inside them is run the moment it
exists. Two holes remain, and both are silent: a guard file placed outside those
directories, which the enumeration cannot see and which still looks like coverage
because the file is there; and an entry in the exclusion register naming a file that
was deleted, renamed or fixed, which reads as a decision when it is a leftover.
"""
import importlib.util
import json
import os
import shutil
import unittest
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def check_all_module():
    path = os.path.join(ROOT, "scripts", "check_all.py")
    spec = importlib.util.spec_from_file_location("check_all_register", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Register(unittest.TestCase):
    def setUp(self):
        self.root = temp_dir()
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "scripts"))
        self.write("scripts/check_assets.py", 'print("12 pages")\n')
        self.write("scripts/check_all.py", 'print("runner")\n')
        self.module = check_all_module()
        self.module.ROOT = self.root
        self.module.GUARD_DIRS = ["scripts"]
        self.module.CONFIG = os.path.join(self.root, "scripts", "check_all.json")

    def write(self, relative, text):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def exclusions(self, mapping):
        with open(self.module.CONFIG, "w", encoding="utf-8") as handle:
            json.dump({"exclusions": mapping}, handle)

    def audit(self):
        return self.module._audit_register()

    def test_a_complete_register_passes(self):
        self.exclusions({"scripts/check_all.py": {"reason": "it is the runner", "runs_at": "ci.yml"}})
        self.assertEqual(0, self.audit())

    def test_a_guard_outside_the_enumerated_directories_fails(self):
        self.exclusions({"scripts/check_all.py": {"reason": "it is the runner", "runs_at": "ci.yml"}})
        self.write("tools/check_orphan.py", 'print("x")\n')
        self.assertGreater(self.audit(), 0, "a guard nothing runs passed the register")

    def test_an_exclusion_naming_a_guard_that_no_longer_exists_fails(self):
        self.exclusions({"scripts/check_all.py": {"reason": "it is the runner", "runs_at": "ci.yml"},
                         "scripts/check_ghost.py": {"reason": "gone", "runs_at": "nowhere"}})
        self.assertGreater(self.audit(), 0, "a permission for a deleted guard passed")

    def test_an_exclusion_with_no_reason_fails(self):
        self.exclusions({"scripts/check_all.py": {"reason": "it is the runner", "runs_at": "ci.yml"},
                         "scripts/check_assets.py": {"reason": " ", "runs_at": "ci.yml"}})
        self.assertGreater(self.audit(), 0, "an exclusion without a reason passed")

    def test_a_register_that_examined_nothing_fails(self):
        self.exclusions({})
        for name in ("check_assets.py", "check_all.py"):
            os.unlink(os.path.join(self.root, "scripts", name))
        self.assertGreater(self.audit(), 0, "zero guards passed as a register")

    def test_a_javascript_guard_no_workflow_names_fails(self):
        # The register enumerates Python; a tools/*.js guard runs only because a step names it, so
        # dropping the step leaves it unrun and invisible.
        self.exclusions({"scripts/check_all.py": {"reason": "it is the runner", "runs_at": "ci.yml"}})
        self.write("tools/check_page.js", 'console.log("x")\n')
        self.assertGreater(self.audit(), 0, "a JavaScript guard no step names passed the register")

    def test_a_javascript_guard_a_workflow_names_passes(self):
        self.exclusions({"scripts/check_all.py": {"reason": "it is the runner", "runs_at": "ci.yml"}})
        self.write("tools/check_page.js", 'console.log("x")\n')
        self.write(".github/workflows/ci.yml", "      - run: node tools/check_page.js\n")
        self.assertEqual(0, self.audit())



if __name__ == "__main__":
    unittest.main()
