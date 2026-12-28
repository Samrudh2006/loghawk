"""Evidence masks secret-shaped values, says so, and changes no detection."""

import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loghawk import cli
from loghawk.engine import triage_files
from loghawk.redact import redact
from loghawk.rules import load_rules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The request that alerts also carries a password, so the alert's own evidence is
# the thing being checked: a detection whose quote leaks a credential.
# The request that alerts also carries a password, so the alert's own evidence is
# the thing being checked: a detection whose quote leaks a credential.
CAPTURE = (
    "GET http://localhost:8080/tienda1/publico/anadir.jsp?id=2&nombre=Jam%F3n+Ib%E9rico"
    "&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos"
    "&password=hunter2 HTTP/1.1\n"
    "Host: localhost\n\n"
)


class Redaction(unittest.TestCase):
    def test_a_password_parameter_is_masked_with_its_length(self):
        text, count = redact("GET /login?user=admin&password=hunter2 HTTP/1.1")
        self.assertEqual(count, 1)
        self.assertIn("password=[redacted:7 chars]", text)
        self.assertNotIn("hunter2", text)
        self.assertIn("user=admin", text)

    def test_a_command_line_flag_is_masked(self):
        text, count = redact("net.exe use \\\\host\\share -Password Hunter2! /user:svc")
        self.assertEqual(count, 1)
        self.assertIn("-Password [redacted:8 chars]", text)
        self.assertNotIn("Hunter2", text)

    def test_a_json_field_and_a_header_are_masked(self):
        text, count = redact('{"api_key":"AKIA1234567890"}')
        self.assertEqual(count, 1)
        self.assertIn("[redacted:14 chars]", text)
        text, count = redact("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9")
        self.assertEqual(count, 1)
        self.assertIn("Authorization: [redacted:27 chars]", text)

    def test_ordinary_parameters_are_left_alone(self):
        for text in ("GET /p?q=password+reset HTTP/1.1",
                     "GET /p?id=9f8e7d6c5b4a HTTP/1.1",
                     '{"username":"admin"}'):
            out, count = redact(text)
            self.assertEqual((out, count), (text, 0))

    def test_the_marker_cannot_be_mistaken_for_the_capture(self):
        text, _ = redact("GET /p?token=abc123 HTTP/1.1")
        self.assertIn("[redacted:6 chars]", text)
        self.assertNotIn("[redacted]", text)

    def test_redaction_does_not_move_a_single_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "capture.log")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(CAPTURE)
            rules = load_rules([os.path.join(ROOT, "rules")])
            on = triage_files([path], rules, fmt="httpraw", redact=True)
            off = triage_files([path], rules, fmt="httpraw", redact=False)
            self.assertEqual(
                [(a.rule_id, a.risk, a.count) for a in on.alerts],
                [(a.rule_id, a.risk, a.count) for a in off.alerts],
            )
            self.assertEqual(on.stats()["rule_hits"], off.stats()["rule_hits"])
            self.assertGreater(on.redacted_values, 0)
            self.assertEqual(off.redacted_values, 0)
            self.assertIn("[redacted:", "".join(
                item["raw"] + item["message"] for item in on.alerts[0].evidence))
            self.assertIn("hunter2", "".join(
                item["raw"] + item["message"] for item in off.alerts[0].evidence))

    def test_a_run_that_masked_nothing_does_not_claim_it_masked_evidence(self):
        """The mode being on is not the same sentence as a value having been masked."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clean.log")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("Dec 10 08:24:32 host sshd[1]: Failed password for invalid"
                             " user bob from 198.51.100.7 port 22 ssh2\n")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                cli.main(["triage", "--input", path, "--out", os.path.join(tmp, "out")])
            text = err.getvalue()
            self.assertNotIn("evidence redacted, 0", text,
                             "a run that masked nothing must not say it redacted evidence")
            self.assertIn("nothing needed masking", text)

    def test_a_run_that_masked_a_value_says_how_many(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "leak.log")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(CAPTURE)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                cli.main(["triage", "--input", path, "--out", os.path.join(tmp, "out")])
            text = err.getvalue()
            self.assertRegex(text, r"evidence redacted, [1-9]\d* value\(s\) masked",
                             "a run that masked values must say how many")


if __name__ == "__main__":
    unittest.main()


class RedactionMode(unittest.TestCase):
    """The run has to record the mode it used, not the default."""

    def test_no_redact_records_the_mode_off(self):
        import os
        from loghawk.engine import triage_files
        from loghawk.rules import load_rules
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sample = os.path.join(root, "samples", "syslog-sample.txt")
        rules = load_rules([os.path.join(root, "rules")])
        off = triage_files([sample], rules, redact=False).stats()
        on = triage_files([sample], rules, redact=True).stats()
        self.assertEqual(off["redaction"], "off")
        self.assertEqual(on["redaction"], "on")
        self.assertEqual(off["redacted_values"], 0)
        self.assertGreater(on["redacted_values"], 0, "the syslog sample carries secret-shaped values")
