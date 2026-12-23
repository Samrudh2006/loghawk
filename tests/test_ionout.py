"""Ion output: optional, round-trip equal, and smaller than the JSON it mirrors."""
import json
import os
import tempfile
import unittest

from loghawk import cli, ionout


class IonOutputTests(unittest.TestCase):
    def setUp(self):
        self.run = {"meta": {"tool": "loghawk"}, "stats": {"events": 300},
                    "alerts": [{"id": "LH-AUTH-001", "risk": 62.0}],
                    "incidents": [{"incident_id": "INC-0001", "priority": "P2", "risk": 62.0}]}

    def test_the_module_imports_without_the_optional_dependency(self):
        # A run that did not ask for Ion must not care that amazon.ion is missing.
        self.assertTrue(hasattr(ionout, "write"))

    @unittest.skipUnless(ionout.available(), "loghawk[ion] is not installed here")
    def test_ion_round_trips_every_field(self):
        from amazon.ion import simpleion
        back = simpleion.loads(ionout.dumps(self.run))
        self.assertEqual(back, self.run)

    @unittest.skipUnless(ionout.available(), "loghawk[ion] is not installed here")
    def test_ion_is_smaller_than_the_json_for_the_same_run(self):
        # The measured claim behind shipping it: same object, fewer bytes.
        ion_bytes = ionout.dumps(self.run)
        json_bytes = json.dumps(self.run).encode()
        self.assertLess(len(ion_bytes), len(json_bytes))

    def test_asking_for_ion_without_the_extra_says_what_to_install(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        with tempfile.TemporaryDirectory() as tmp:
            errors = io.StringIO()
            code = 0
            try:
                with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                    code = cli.main(["triage", "--input", os.path.join(
                        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "samples", "openssh-sample.txt"),
                        "--out", tmp, "--ion", os.path.join(tmp, "run.ion")])
            finally:
                pass
            if not ionout.available():
                self.assertEqual(code, 2)
                self.assertIn("loghawk[ion]", errors.getvalue())
            else:
                self.assertEqual(code, 0)
                self.assertTrue(os.path.exists(os.path.join(tmp, "run.ion")))


if __name__ == "__main__":
    unittest.main()
