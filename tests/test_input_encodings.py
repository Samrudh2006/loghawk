"""What a real file looks like before anyone cleans it.

Logs arrive with a byte-order mark from a Windows editor, with CRLF line
endings from a copy through a Windows box, with a stray latin-1 name in an
otherwise UTF-8 file, and with one enormous line from a tool that never
line-wrapped its JSON. Each of those has to parse to the same events as the
clean version, because the analyst cannot rewrite the evidence.
"""
import os
import tempfile
import unittest

from loghawk.parsers import parse_file, sniff

SSHD = "Dec 10 06:55:46 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"


def write(payload: bytes, suffix: str = ".log") -> str:
    handle = tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False)
    handle.write(payload)
    handle.close()
    return handle.name


class EncodingTests(unittest.TestCase):
    def _events(self, payload: bytes):
        path = write(payload)
        self.addCleanup(os.unlink, path)
        return list(parse_file(path))

    def test_utf8_bom_does_not_hide_the_first_line(self):
        events = self._events(b"\xef\xbb\xbf" + SSHD.encode() + b"\n")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "auth_failure")

    def test_crlf_line_endings_parse_the_same(self):
        events = self._events(SSHD.encode() + b"\r\n")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].src_ip, "1.2.3.4")

    def test_a_latin1_name_does_not_lose_the_line(self):
        events = self._events(
            b"Dec 10 06:55:46 h sshd[1]: Failed password for Jos\xe9 from 5.6.7.8 port 22 ssh2\n"
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].src_ip, "5.6.7.8")

    def test_a_mixed_encoding_file_keeps_every_line(self):
        payload = (
            SSHD.encode()
            + b"\n"
            + b"Dec 10 06:55:47 h sshd[1]: Failed password for Jos\xe9 from 9.9.9.9 port 22 ssh2\n"
            + SSHD.replace("root", "admin").encode()
            + b"\n"
        )
        events = self._events(payload)
        self.assertEqual(len(events), 3)
        self.assertEqual([e.src_ip for e in events], ["1.2.3.4", "9.9.9.9", "1.2.3.4"])

    def test_a_one_megabyte_line_still_parses(self):
        long_user = "u" * 1_000_000
        events = self._events(
            ("Dec 10 06:55:46 h sshd[1]: Failed password for %s from 1.2.3.4 port 22 ssh2\n" % long_user).encode()
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].src_ip, "1.2.3.4")

    def test_a_bom_does_not_stop_format_detection(self):
        path = write(b"\xef\xbb\xbf" + SSHD.encode() + b"\n")
        self.addCleanup(os.unlink, path)
        self.assertEqual(sniff(path), "sshd")

    def test_a_crlf_file_is_detected_as_sshd(self):
        path = write(SSHD.encode() + b"\r\n")
        self.addCleanup(os.unlink, path)
        self.assertEqual(sniff(path), "sshd")

    def test_nul_bytes_inside_a_line_do_not_drop_the_line(self):
        events = self._events(SSHD.replace("root", "ro\x00ot").encode() + b"\n")
        self.assertEqual(len(events), 1)
