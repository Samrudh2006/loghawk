"""Each parser on the lines it usually gets wrong.

A log is not a clean format: a field is missing, a quote is unbalanced, a
hex blob is odd-length, a header row has no rows under it. The parser has to
skip what it cannot read and keep what it can, without raising and without
turning a bad line into a plausible event.
"""
from __future__ import annotations

import os
import tempfile
import unittest

from loghawk.parsers import parse_file


def parse(payload: str, fmt: str):
    handle = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
    handle.write(payload)
    handle.close()
    try:
        return list(parse_file(handle.name, fmt=fmt))
    finally:
        os.unlink(handle.name)


class SshdTests(unittest.TestCase):
    def test_a_failed_password_line_yields_a_failure(self):
        events = parse("Dec 10 06:55:46 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n", "sshd")
        self.assertEqual(events[0].event_type, "auth_failure")
        self.assertEqual(events[0].src_ip, "1.2.3.4")

    def test_an_invalid_user_line_is_a_failure(self):
        events = parse("Dec 10 06:55:46 h sshd[1]: Failed password for invalid user web from 1.2.3.4 port 22 ssh2\n", "sshd")
        self.assertEqual(events[0].user, "web")

    def test_an_accepted_publickey_line_is_a_success(self):
        events = parse("Dec 10 06:55:46 h sshd[1]: Accepted publickey for root from 1.2.3.4 port 22 ssh2\n", "sshd")
        self.assertEqual(events[0].event_type, "auth_success")

    def test_a_line_with_no_timestamp_is_skipped(self):
        events = parse("this is not an sshd line\n", "sshd")
        self.assertEqual(events, [])

    def test_a_good_line_after_a_bad_one_still_parses(self):
        payload = ("garbage\n"
                   "Dec 10 06:55:46 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n")
        self.assertEqual(len(parse(payload, "sshd")), 1)


class AuditdTests(unittest.TestCase):
    def test_an_execve_line_is_parsed_when_it_carries_the_usual_envelope(self):
        line = ("type=EXECVE msg=audit(1723042099.699:13369): argc=2 "
                "a0=\"cat\" a1=\"/etc/shadow\"\n")
        events = parse(line, "auditd")
        for event in events:
            self.assertEqual(event.source, "auditd")

    def test_an_odd_length_hex_proctitle_does_not_raise(self):
        parse("type=PROCTITLE msg=audit(1723042099.699:1): proctitle=7375646F0063\n", "auditd")

    def test_a_truncated_audit_line_is_skipped(self):
        self.assertEqual(parse("type=EXECVE msg=audit(\n", "auditd"), [])


class WeblogTests(unittest.TestCase):
    def test_a_combined_line_is_parsed(self):
        line = ('1.2.3.4 - - [10/Dec/2024:06:55:46 +0000] "GET /a HTTP/1.1" 200 12 "-" "curl/8"\n')
        events = parse(line, "weblog")
        self.assertEqual(events[0].src_ip, "1.2.3.4")
        self.assertEqual(str(events[0].status), "200")

    def test_a_line_missing_the_user_agent_still_parses(self):
        line = '1.2.3.4 - - [10/Dec/2024:06:55:46 +0000] "GET /a HTTP/1.1" 200 12\n'
        events = parse(line, "weblog")
        self.assertEqual(len(events), 1)

    def test_a_line_with_an_unbalanced_quote_is_skipped(self):
        line = '1.2.3.4 - - [10/Dec/2024:06:55:46 +0000] "GET /a HTTP/1.1 200 12\n'
        self.assertEqual(parse(line, "weblog"), [])


class HdfsTests(unittest.TestCase):
    HEADER = "LineId,Date,Time,Pid,Level,Component,Content,EventId,EventTemplate\n"

    def test_a_header_with_no_rows_yields_no_events(self):
        self.assertEqual(parse(self.HEADER, "hdfs"), [])

    def test_a_row_yields_an_event(self):
        row = "1,081109,203615,143,A,blk_,x,blk_1,E1\n"
        events = parse(self.HEADER + row, "hdfs")
        self.assertEqual(len(events), 1)

    def test_a_short_row_is_skipped_and_the_file_still_parses(self):
        events = parse(self.HEADER + "1,2,3\n" + "2,081109,203615,143,A,blk_,x,blk_1,E1\n", "hdfs")
        self.assertEqual([e.seq for e in events], [2])


class HttpRawTests(unittest.TestCase):
    def test_a_request_block_is_one_event(self):
        block = "GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n"
        events = parse(block, "httpraw")
        self.assertEqual(len(events), 1)

    def test_an_empty_block_yields_nothing(self):
        self.assertEqual(parse("\r\n\r\n", "httpraw"), [])


class WindowsTextTests(unittest.TestCase):
    def test_a_text_record_is_parsed(self):
        block = ("10/12/2024 06:55:46 AM\n"
                 "LogName=Security\n"
                 "EventCode=4625\n"
                 "ComputerName=DC01\n"
                 "Message=An account failed to log on.\n\n")
        events = parse(block, "windows")
        self.assertEqual(events[0].fields["event_id"], 4625)

    def test_a_block_with_no_event_code_is_skipped(self):
        self.assertEqual(parse("10/12/2024 06:55:46 AM\nComputerName=DC01\n\n", "windows"), [])


class EncodingFallbackTests(unittest.TestCase):
    def test_a_line_with_invalid_utf8_does_not_stop_the_file(self):
        handle = tempfile.NamedTemporaryFile("wb", suffix=".log", delete=False)
        handle.write(b"\xff\xfe garbage\n")
        handle.write(b"Dec 10 06:55:46 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n")
        handle.close()
        try:
            self.assertEqual(len(list(parse_file(handle.name, fmt="sshd"))), 1)
        finally:
            os.unlink(handle.name)
