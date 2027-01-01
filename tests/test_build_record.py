"""The build record names its commit and its time, and the page renders them.

A stamp that renders undefined is worse than no stamp, because it looks like a stamp. The
reader check (tools/build_reader_check.js, run in CI) proves the rendering; these cases pin the
record's fields and the page's line, so a writer that drops a key fails here rather than on a
served page.
"""
import ast
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BuildRecord(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "build.json"), encoding="utf-8") as handle:
            self.record = json.load(handle)
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as handle:
            self.page = handle.read()

    def test_the_record_names_a_full_commit(self):
        self.assertRegex(self.record.get("commit", ""), r"^[0-9a-f]{40}$")

    def test_the_record_names_when_it_was_written_in_utc(self):
        self.assertRegex(self.record.get("generated", ""), r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_the_record_maps_every_served_file_to_a_hash(self):
        self.assertGreater(len(self.record.get("files") or {}), 0)

    def test_the_page_carries_the_build_line_element(self):
        self.assertIn('id="build-line"', self.page)

    def test_the_page_renders_the_standard_shape(self):
        for fragment in ("build ", "generated ", "hashed"):
            self.assertIn(fragment, self.page)

    def test_the_reader_check_is_in_the_tree(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, "tools", "build_reader_check.js")))

    def test_every_digest_in_the_record_is_the_blob_at_the_commit_it_names(self):
        # The label has to be true: a record that names one commit while hashing another's
        # bytes passes every comparison with the working tree and lies to a reader.
        named = self.record.get("commit") or ""
        if not named:
            self.skipTest("the record names no commit; the label cannot be checked against one")
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import stamp_build
        for path, hashed in self.record["files"].items():
            self.assertEqual(hashed, stamp_build.blob_digest(named, path),
                             "%s is hashed %s and commit %s holds different bytes"
                             % (path, hashed, named[:7]))


class QuietGit(unittest.TestCase):
    """git's background repack is off for every command the landing starts, children included."""

    def test_the_environment_carries_both_overrides(self):
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import quiet_git
        env = quiet_git.env()
        keys = [env["GIT_CONFIG_KEY_%d" % i] for i in range(int(env["GIT_CONFIG_COUNT"]))]
        values = [env["GIT_CONFIG_VALUE_%d" % i] for i in range(int(env["GIT_CONFIG_COUNT"]))]
        self.assertIn("gc.auto", keys)
        self.assertIn("maintenance.auto", keys)
        self.assertIn("0", values)
        self.assertIn("false", values)

    def test_every_git_call_in_the_landing_passes_that_environment(self):
        # An override passed to the three commands someone thought about does not reach the
        # ones they did not, so the check is that no call site can be missed.
        for name in ("land.py", "land_gate.py", "land_selftest.py"):
            path = os.path.join(ROOT, "scripts", name)
            tree = ast.parse(open(path, encoding="utf-8").read())
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if not (isinstance(func, ast.Attribute) and func.attr == "run"):
                    continue
                first = node.args[0] if node.args else None
                literal = ast.dump(first) if first is not None else ""
                if "git" not in literal:
                    continue
                keywords = {k.arg for k in node.keywords}
                self.assertIn("env", keywords,
                              "%s line %d starts git without quiet_git's environment"
                              % (name, node.lineno))
