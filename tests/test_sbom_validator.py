"""A missing validator is undecided, and CI is not allowed to read that as acceptable.

`build_sbom.py --check` exited 1 when the CycloneDX validator could not run at all, which says
"the SBOM is invalid" about a file nothing examined. The fleet rule is 3 for a missing instrument,
and CI asserts the instrument before the check so a dependency pin cannot turn every leg green
while the SBOM stops being checked.
"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_sbom


class SbomValidatorOutcomes(unittest.TestCase):
    def test_a_validator_that_cannot_run_is_undecided_not_wrong(self):
        with mock.patch.object(build_sbom, "validate",
                               side_effect=build_sbom.CannotValidate("no validator here")):
            self.assertEqual(build_sbom.main(["--check"]), 3,
                             "a missing instrument is not an invalid SBOM")

    def test_a_missing_validator_is_a_red_leg_when_ci_requires_it(self):
        with mock.patch.object(build_sbom, "validate",
                               side_effect=build_sbom.CannotValidate("no validator here")):
            self.assertEqual(build_sbom.main(["--require-validator"]), 1,
                             "CI has to be red when the validator is missing, or 3 becomes a "
                             "licence to stop looking")

    def test_the_required_validator_reports_the_state_it_actually_finds(self):
        code = build_sbom.main(["--require-validator"])
        try:
            build_sbom.validate("{}")
        except build_sbom.CannotValidate:
            self.assertEqual(code, 1, "the validator cannot run here, so the CI assertion is red")
        else:
            self.assertEqual(code, 0, "the validator runs here, so the CI assertion passes")

    def test_a_file_the_validator_rejects_is_still_wrong(self):
        with mock.patch.object(build_sbom, "validate", return_value=["bad element"]):
            with self.assertRaises(SystemExit) as raised:
                build_sbom.main(["--check"])
        self.assertIn("bad element", str(raised.exception.code))
