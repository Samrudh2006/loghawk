"""What the capture held is what the ticket shows, and it cannot edit the ticket."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loghawk import quote, tickets
from loghawk.engine import triage_files, write_run
from loghawk.report import build as build_report
from loghawk.rules import load_rules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HOSTILE = ("http://localhost:8080/x.jsp?cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos"
           "&x=<script>alert(1)</script>&y=a|b|c&z=```%0A%23+pwned")


def run_capture(url, tmp):
    path = os.path.join(tmp, "capture.log")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("GET %s HTTP/1.1\nHost: localhost\n\n" % url)
    return triage_files([path], load_rules([os.path.join(ROOT, "rules")]), fmt="httpraw")


class Fence(unittest.TestCase):
    def test_the_delimiter_is_longer_than_any_run_in_the_payload(self):
        block = quote.fence("a ``` b")
        self.assertTrue(block.startswith("````\n"))
        self.assertTrue(block.rstrip("\n").endswith("````"))

    def test_a_payload_without_a_trailing_newline_is_still_closed(self):
        block = quote.fence("no newline here")
        lines = block.split("\n")
        self.assertEqual(lines[0], "```")
        self.assertEqual(lines[2], "```")

    def test_bytes_are_literal_inside_the_fence(self):
        block = quote.fence("<script>alert(1)</script> & <b>")
        self.assertIn("<script>alert(1)</script> & <b>", block)
        self.assertNotIn("&lt;", block)


class TicketShowsTheCapture(unittest.TestCase):
    def test_a_hostile_payload_cannot_break_the_document(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_capture(HOSTILE, tmp)
            self.assertTrue(result.alerts, "the capture should fire a rule")
            markdown = tickets.render_markdown(result.incidents[0])
            raw = result.alerts[0].evidence[0]["raw"]
            self.assertIn(raw, markdown)
            self.assertIn("````", markdown)
            timeline = markdown.split("## Timeline")[1].split("## Evidence")[0]
            import re
            for row in timeline.splitlines():
                if row.startswith("|") and "GET http" in row:
                    # Escaped pipes belong to the payload; only the leading pipe
                    # and the four cell separators may be unescaped.
                    self.assertEqual(len(re.findall(r"(?<!\\)\|", row)), 5, row)

    def test_a_cut_line_is_marked_as_cut(self):
        long_url = ("http://localhost:8080/x.jsp?cantidad=%27%3B+DROP+TABLE+usuarios%3B"
                    "&pad=" + "A" * 1200)
        with tempfile.TemporaryDirectory() as tmp:
            result = run_capture(long_url, tmp)
            evidence = result.alerts[0].evidence[0]
            self.assertEqual(len(evidence["raw"]), 600)
            self.assertGreater(evidence["raw_chars"], 600)
            markdown = tickets.render_markdown(result.incidents[0])
            self.assertIn("not the whole line", markdown)
            self.assertIn("loghawk:cut", markdown)
            self.assertNotIn("[truncated:", markdown)

    def test_the_html_report_still_escapes_the_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_capture(HOSTILE, tmp)
            write_run(result, tmp)
            page = build_report(tmp)
            self.assertIn("&lt;script&gt;", page)
            self.assertNotIn("<script>alert(1)</script>", page)


class ControlCharacters(unittest.TestCase):
    """A ticket gets opened in a terminal, so it must not execute what it quotes."""

    ESCAPE = "\x1b[2J\x1b]52;c;SGVsbG8=\x07"

    def test_the_ticket_carries_no_live_control_bytes(self):
        url = ("http://localhost:8080/x.jsp?cantidad=%27%3B+DROP+TABLE+usuarios%3B"
               "+SELECT+*+FROM+datos&q=" + self.ESCAPE)
        with tempfile.TemporaryDirectory() as tmp:
            result = run_capture(url, tmp)
            write_run(result, tmp)
            path = os.path.join(tmp, "tickets", "%s.md" % result.incidents[0].incident_id)
            data = open(path, "rb").read()
            self.assertEqual(data.count(b"\x1b"), 0, "an ESC byte survived into the ticket")
            self.assertEqual(data.count(b"\x07"), 0, "a BEL byte survived into the ticket")
            self.assertIn(b"\\x1b[2J", data)
            self.assertIn(b"safe to open in a terminal", data)

    def test_the_html_report_carries_no_live_control_bytes(self):
        url = ("http://localhost:8080/x.jsp?cantidad=%27%3B+DROP+TABLE+usuarios%3B"
               "+SELECT+*+FROM+datos&q=" + self.ESCAPE)
        with tempfile.TemporaryDirectory() as tmp:
            result = run_capture(url, tmp)
            write_run(result, tmp)
            page = build_report(tmp)
            self.assertNotIn("\x1b", page)
            self.assertIn("\\x1b[2J", page)

    def test_run_json_is_inert_because_json_escapes_it(self):
        url = ("http://localhost:8080/x.jsp?cantidad=%27%3B+DROP+TABLE+usuarios%3B"
               "+SELECT+*+FROM+datos&q=" + self.ESCAPE)
        with tempfile.TemporaryDirectory() as tmp:
            result = run_capture(url, tmp)
            write_run(result, tmp)
            data = open(os.path.join(tmp, "run.json"), "rb").read()
            self.assertEqual(data.count(b"\x1b"), 0)


if __name__ == "__main__":
    unittest.main()
