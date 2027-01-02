"""The unnamed-guard runner must notice when its nightly route disappears.

The step exists because ci.yml named 8 of 39 guards. A runner that quietly passes
when nothing runs it in full is the same fault one level up, so the route is
checked on every run rather than assumed: the scheduled workflow has to be there,
and it has to ask for --require-no-skips.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts import check_unnamed_guards as runner  # noqa: E402
from temp_root import directory as temp_dir  # noqa: E402

SCHEDULED = """name: nightly
on:
  schedule:
    - cron: "23 19 * * *"
jobs:
  full:
    steps:
      - run: python scripts/check_unnamed_guards.py --require-no-skips
"""

PUSH_ONLY = """name: ci
on:
  push:
jobs:
  unit:
    steps:
      - run: python scripts/check_unnamed_guards.py
"""


class Routes(unittest.TestCase):
    def workflows(self, body, name="ci.yml"):
        directory = temp_dir()
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, True))
        with open(os.path.join(directory, name), "w", encoding="utf-8") as handle:
            handle.write(body)
        return directory

    def test_the_repository_has_a_scheduled_full_gate(self):
        self.assertIsNotNone(runner.scheduled_full_gate(), "no workflow runs the full gate nightly")

    def test_a_workflow_that_does_not_ask_for_no_skips_is_not_the_route(self):
        self.assertIsNone(runner.scheduled_full_gate(self.workflows(PUSH_ONLY)))

    def test_a_scheduled_workflow_that_asks_for_no_skips_is_the_route(self):
        self.assertEqual("ci.yml", runner.scheduled_full_gate(self.workflows(SCHEDULED)))

    def test_a_timed_out_guard_is_named_rather_than_crashing_the_reporter(self):
        """The reporter printed "exit %d" and code is "timeout" for a guard that ran long.

        The line that should have named the failing guard died with TypeError, so the only
        visible symptom was a red step with no subject.
        """
        import subprocess as real
        original = real.run

        def fake(argv, **kwargs):
            raise real.TimeoutExpired(argv, 1)

        real.run = fake
        try:
            import io
            from contextlib import redirect_stderr, redirect_stdout
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = runner.main(["--only", "check_build_stamp"])
        finally:
            real.run = original
        self.assertEqual(1, code)
        self.assertIn("check_build_stamp.py", err.getvalue() + out.getvalue())
        self.assertIn("timeout", err.getvalue() + out.getvalue())

    def test_the_named_set_is_read_from_the_workflows(self):
        named = runner.named_in_workflows(self.workflows(
            "steps:\n  - run: python scripts/check_build_stamp.py --check\n"))
        self.assertEqual({"check_build_stamp.py"}, named)


if __name__ == "__main__":
    unittest.main()
