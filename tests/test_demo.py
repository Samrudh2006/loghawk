"""`loghawk demo` must work with nothing supplied, from an installed wheel."""
import json
import os
import tempfile
import unittest

from loghawk import cli


class DemoTests(unittest.TestCase):
    def test_the_sample_ships_inside_the_package(self):
        path = cli.demo_sample()
        self.assertTrue(os.path.exists(path), path)
        self.assertTrue(path.endswith("openssh-sample.txt"))
        # It has to be inside the package, not beside it: a wheel install has no
        # repository around it, and a demo that only works in a checkout is not a
        # demo for the person who just ran pip install.
        self.assertIn(os.sep + "loghawk" + os.sep, path)

    def test_demo_runs_the_pipeline_and_writes_the_tickets(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                code = cli.main(["demo"])
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 0)
            out = os.path.join(tmp, "loghawk-demo")
            run = json.load(open(os.path.join(out, "run.json"), encoding="utf-8"))
            self.assertEqual(run["stats"]["events"], 300)
            self.assertEqual(len(run["incidents"]), 2)
            tickets = os.listdir(os.path.join(out, "tickets"))
            self.assertTrue(any(name.endswith(".html") for name in tickets), tickets)

    def test_demo_says_where_the_files_went(self):
        import io
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            buffer = io.StringIO()
            try:
                with redirect_stdout(buffer):
                    cli.main(["demo", "--out", "demo-out"])
            finally:
                os.chdir(cwd)
            text = buffer.getvalue()
            self.assertIn("demo-out/tickets/", text)
            self.assertIn("loghawk explain --input", text)


if __name__ == "__main__":
    unittest.main()
