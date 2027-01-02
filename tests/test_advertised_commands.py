"""The commands the documents advertise are ones the CLI accepts, and the scan says how many it read.

The landing page led with `loghawk detect ./logs --rules rules/ --errors --ticket`, and none of it
existed. A scan that reads nothing would have called that green, so the floor matters as much as the
parse.
"""
import importlib.util
import io
import os
import sys
import unittest
from contextlib import redirect_stderr

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def guard():
    path = os.path.join(ROOT, "scripts", "check_advertised_commands.py")
    spec = importlib.util.spec_from_file_location("check_advertised_commands", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Advertised(unittest.TestCase):
    def test_the_documents_advertise_commands_the_cli_accepts(self):
        self.assertEqual(0, guard().main())

    def test_a_command_shown_in_a_fence_is_read(self):
        module = guard()
        text = "Some prose.\n\n```\n$ loghawk detect auth.log\n```\n"
        shown = module.shown_as_commands("README.md", text)
        self.assertIn("$ loghawk detect auth.log", [line for _number, line in shown])

    def test_prose_that_mentions_a_command_is_not_one(self):
        module = guard()
        text = "The tool reads logs. loghawk should be able to handle this case.\n"
        self.assertEqual([], module.shown_as_commands("README.md", text))

    def test_markup_between_the_prompt_and_the_command_does_not_hide_it(self):
        module = guard()
        text = '<p class="prompt"><b>$</b> loghawk detect ./logs --ticket</p>\n'
        shown = [line for _number, line in module.shown_as_commands("index.html", text)]
        self.assertTrue(any("loghawk detect" in line for line in shown),
                        "the hero command is written after a <b>$</b> and a line-start match misses "
                        "it: %r" % shown)

    def test_the_floor_fails_when_the_scan_finds_less_than_it_expects(self):
        module = guard()
        module.FLOOR = 999
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(1, module.main())
        self.assertIn("the floor is 999", stderr.getvalue())
