"""One root per run, one numbered directory per case, and no going back to mkdtemp.

Sixty-one calls to tempfile.mkdtemp() left sixty-one directories in /tmp after every run. Nothing
failed; the machine just ran out of room. The fleet sweep found the same shape in every repository of
this family, so the case that matters is the one that stops the next mkdtemp being added.
"""
import os
import re
import unittest

import temp_root

HERE = os.path.dirname(os.path.abspath(__file__))


class TempRoot(unittest.TestCase):
    def test_each_case_gets_its_own_numbered_directory(self):
        first = temp_root.directory("alpha-")
        second = temp_root.directory("beta-")
        self.assertNotEqual(first, second)
        self.assertTrue(os.path.isdir(first) and os.path.isdir(second))
        self.assertTrue(os.path.basename(first).endswith("-alpha"), os.path.basename(first))
        self.assertTrue(os.path.basename(second).endswith("-beta"), os.path.basename(second))

    def test_every_directory_is_under_one_root(self):
        one = temp_root.directory("x-")
        two = temp_root.directory("y-")
        self.assertEqual(os.path.dirname(one), os.path.dirname(two))
        self.assertEqual(temp_root.root(), os.path.dirname(one))

    def test_no_test_module_calls_mkdtemp_directly(self):
        offenders = []
        for name in sorted(os.listdir(HERE)):
            if not name.endswith(".py") or name in ("temp_root.py", "test_temp_root.py"):
                continue
            body = open(os.path.join(HERE, name), encoding="utf-8").read()
            for match in re.finditer(r"tempfile\.mkdtemp\(", body):
                offenders.append("%s:%d" % (name, body[:match.start()].count("\n") + 1))
        self.assertEqual([], offenders,
                         "these call tempfile.mkdtemp directly and leave a directory behind; use "
                         "temp_root.directory(prefix) instead")


if __name__ == "__main__":
    unittest.main()
