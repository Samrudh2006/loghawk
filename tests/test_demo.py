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

    def test_the_demo_output_is_ignored_by_git(self):
        """Run inside a checkout, demo must not leave a committable directory."""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if not os.path.isdir(os.path.join(root, ".git")):
            self.skipTest("not a checkout")
        import subprocess
        result = subprocess.run(["git", "check-ignore", "-q", "loghawk-demo/run.json"],
                                cwd=root)
        self.assertEqual(result.returncode, 0,
                         "loghawk-demo/ is run output and must not be committable")


if __name__ == "__main__":
    unittest.main()


class ZeroParseTests(unittest.TestCase):
    def test_a_file_that_parses_to_nothing_is_an_error_not_a_clean_run(self):
        # Measured on LogHub's OpenStack sample: 2,000 non-empty lines, the auto
        # detector matched a shape, and the run said "events: 0" with exit 0. A zero
        # alert count over a non-empty log reads like clean traffic.
        import io
        from contextlib import redirect_stderr
        from unittest import mock
        from loghawk import engine as engine_mod

        class Empty:
            alerts = []
            incidents = []

            def stats(self):
                return {"events": 0}

        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "nova.log")
            with open(log, "w", encoding="utf-8") as handle:
                for i in range(50):
                    handle.write("nova-api %d INFO nova.osapi_compute.wsgi.server GET /v2/x\n" % i)
            errors = io.StringIO()
            with mock.patch.object(engine_mod, "triage_files", return_value=Empty()):
                with redirect_stderr(errors):
                    code = cli.main(["triage", "--input", log, "--out", os.path.join(tmp, "out")])
            self.assertEqual(code, 2, errors.getvalue())
            self.assertIn("0 events parsed", errors.getvalue())
            self.assertFalse(os.path.exists(os.path.join(tmp, "out", "run.json")),
                             "a run that parsed nothing must not be written")

    def test_an_empty_file_is_not_the_same_failure(self):
        # Nothing to parse is a different thing from failing to parse something, and
        # the empty case must not claim 0 events parsed over non-empty input.
        import io
        from contextlib import redirect_stderr
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "empty.log")
            open(log, "w").close()
            errors = io.StringIO()
            with redirect_stderr(errors):
                cli.main(["triage", "--input", log, "--out", os.path.join(tmp, "out")])
            self.assertNotIn("0 events parsed", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
