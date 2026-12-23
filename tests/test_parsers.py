"""Parser tests. The fixtures are real lines taken from the public datasets."""
import json
import os
import tempfile
import unittest

from loghawk.parsers import parse_file, sniff
from loghawk.parsers.sshd import parse_line as sshd_line
from loghawk.parsers.windows import _event_from_text, _event_from_xml, _parse_time
from loghawk.parsers.weblog import COMBINED_RE

SSHD_LINES = [
    "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2",
    "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186",
    "Dec 10 07:02:11 LabSZ sshd[24210]: Accepted password for root from 10.0.0.9 port 51234 ssh2",
    "Dec 10 07:03:01 LabSZ sshd[24211]: reverse mapping checking getaddrinfo for host.example [1.2.3.4] failed - POSSIBLE BREAK-IN ATTEMPT!",
]

WINDOWS_XML = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='Microsoft-Windows-Eventlog'/><EventID>1102</EventID>"
    "<TimeCreated SystemTime='2024-07-22T16:25:54.942380300Z'/><Channel>Security</Channel>"
    "<Computer>ar-win-dc.attackrange.local</Computer></System><UserData><LogFileCleared>"
    "<SubjectUserName>Administrator</SubjectUserName></LogFileCleared></UserData></Event>"
)

WINDOWS_TEXT = """04/19/2021 02:06:10 PM
LogName=Security
SourceName=Microsoft Windows security auditing.
EventCode=4688
ComputerName=win-dc-209.attackrange.local
Message=A new process has been created.

Process Information:
\tNew Process Name:\tC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe
\tProcess Command Line:\tpowershell -enc SQBFAFgA
"""

COMBINED = (
    '10.0.0.5 - - [10/Dec/2024:06:55:46 +0000] "GET /product?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" '
    '200 512 "-" "sqlmap/1.7"'
)


class SshdParserTests(unittest.TestCase):
    def test_failed_password(self):
        event = sshd_line(SSHD_LINES[0], 1, "test")
        self.assertEqual(event.event_type, "auth_failure")
        self.assertEqual(event.user, "webmaster")
        self.assertEqual(event.src_ip, "173.234.31.186")
        self.assertTrue(event.fields["invalid_user"])

    def test_accepted_login_sets_root_flag(self):
        event = sshd_line(SSHD_LINES[2], 1, "test")
        self.assertEqual(event.event_type, "auth_success")
        self.assertTrue(event.fields["root_login"])

    def test_reverse_dns_failure(self):
        event = sshd_line(SSHD_LINES[3], 1, "test")
        self.assertEqual(event.event_type, "reverse_dns_failure")
        self.assertEqual(event.src_ip, "1.2.3.4")

    def test_year_is_applied(self):
        event = sshd_line(SSHD_LINES[0], 1, "test", assume_year=2016)
        self.assertEqual(event.ts.year, 2016)


class WindowsParserTests(unittest.TestCase):
    def test_xml_record(self):
        event = _event_from_xml(WINDOWS_XML, 1, "test")
        self.assertEqual(event.event_type, "log_cleared")
        self.assertEqual(event.fields["event_id"], 1102)
        self.assertEqual(event.user, "Administrator")
        self.assertEqual(event.ts.year, 2024)

    def test_nanosecond_fraction_is_accepted(self):
        self.assertIsNotNone(_parse_time("2024-07-22T16:25:54.942380300Z"))

    def test_text_record(self):
        event = _event_from_text(WINDOWS_TEXT, 1, "test")
        self.assertEqual(event.fields["event_id"], 4688)
        self.assertEqual(event.event_type, "process_create")
        self.assertIn("powershell", event.fields["command_line"])
        self.assertEqual(event.ts.year, 2021)


class WebParserTests(unittest.TestCase):
    def test_combined_line_matches(self):
        match = COMBINED_RE.match(COMBINED)
        self.assertIsNotNone(match)
        self.assertEqual(match.group("status"), "200")
        self.assertEqual(match.group("ua"), "sqlmap/1.7")

    def test_raw_http_blocks(self):
        payload = (
            "GET http://localhost:8080/tienda1/publico/anadir.jsp?id=2&cantidad=1 HTTP/1.1\n"
            "User-Agent: Konqueror/3.5\n"
            "Host: localhost:8080\n\n"
            "POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1\n"
            "User-Agent: Konqueror/3.5\n"
            "Host: localhost:8080\n\n"
            "id=2&nombre=%27%3B+DROP+TABLE+usuarios\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write(payload)
            path = handle.name
        try:
            events = list(parse_file(path, fmt="httpraw"))
        finally:
            os.unlink(path)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].fields["http_method"], "GET")
        self.assertIn("DROP TABLE", events[1].fields["body_decoded"])

    def test_double_encoding_is_visible(self):
        payload = (
            "GET http://localhost/x?p=%252e%252e%252fetc%252fpasswd HTTP/1.1\n"
            "Host: localhost\n\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write(payload)
            path = handle.name
        try:
            event = list(parse_file(path, fmt="httpraw"))[0]
        finally:
            os.unlink(path)
        self.assertIn("../etc/passwd", event.fields["url_decoded_twice"])


class SniffTests(unittest.TestCase):
    def test_detects_windows_text_capture(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write(WINDOWS_TEXT)
            path = handle.name
        try:
            self.assertEqual(sniff(path), "windows")
        finally:
            os.unlink(path)

    def test_detects_sshd(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write("\n".join(SSHD_LINES) + "\n")
            path = handle.name
        try:
            self.assertEqual(sniff(path), "sshd")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()


class AuditdParserTests(unittest.TestCase):
    def test_hex_proctitle_is_decoded(self):
        line = "type=PROCTITLE msg=audit(1723042099.699:13369): proctitle=7375646F00636174002F6574632F736861646F77"
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write(line + "\n")
            path = handle.name
        try:
            event = list(parse_file(path, fmt="auditd"))[0]
        finally:
            os.unlink(path)
        self.assertEqual(event.event_type, "process_create")
        self.assertEqual(event.fields["command"], "sudo cat /etc/shadow")


class EvtxJsonParserTests(unittest.TestCase):
    """The native Windows EVTX-JSON shape must parse, not quietly yield nothing."""

    def _write(self, payload, suffix=".json"):
        handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
        handle.write(payload if isinstance(payload, str) else json.dumps(payload))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def _event(self):
        return {
            "Event": {
                "System": {
                    "Provider": {"@Name": "Microsoft-Windows-Sysmon"},
                    "EventID": {"#text": "1"},
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "WS01",
                    "TimeCreated": {"@SystemTime": "2026-12-23T01:02:03.4567890Z"},
                },
                "EventData": {
                    "Data": [
                        {"@Name": "Image", "#text": "C:\\Windows\\System32\\cmd.exe"},
                        {"@Name": "CommandLine", "#text": "cmd /c whoami"},
                        {"@Name": "ParentImage", "#text": "C:\\Windows\\explorer.exe"},
                        {"@Name": "User", "#text": "WS01\\sam"},
                    ]
                },
            }
        }

    def test_wrapper_shape_parses_its_fields(self):
        path = self._write(self._event())
        events = list(parse_file(path))
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.source, "windows")
        self.assertEqual(event.fields["event_id"], 1)
        self.assertEqual(event.fields["command_line"], "cmd /c whoami")
        self.assertEqual(event.fields["process_name"], "C:\\Windows\\System32\\cmd.exe")
        self.assertEqual(event.fields["parent_process"], "C:\\Windows\\explorer.exe")
        self.assertEqual(event.host, "WS01")
        self.assertEqual(event.user, "WS01\\sam")
        self.assertEqual(event.fields["provider"], "Microsoft-Windows-Sysmon")
        self.assertEqual(event.service, "microsoft-windows-sysmon/operational")
        self.assertIsNotNone(event.ts)
        self.assertEqual(event.ts.year, 2026)

    def test_plain_event_id_and_flat_event_data(self):
        payload = {"Event": {"System": {"EventID": 4624, "Channel": "Security", "Computer": "DC01"},
                             "EventData": {"TargetUserName": "sam", "LogonType": "3"}}}
        path = self._write(payload)
        event = list(parse_file(path))[0]
        self.assertEqual(event.fields["event_id"], 4624)
        self.assertEqual(event.fields["target_user"], "sam")
        self.assertEqual(event.fields["logon_type"], "3")

    def test_a_json_file_of_events_sniffs_as_windows(self):
        path = self._write(json.dumps(self._event()) + "\n" + json.dumps(self._event()) + "\n")
        self.assertEqual(sniff(path), "windows")
        self.assertEqual(len(list(parse_file(path))), 2)

    def test_winlogbeat_shape_still_parses(self):
        payload = {"@timestamp": "2026-12-23T01:02:03Z",
                   "event": {"code": 1},
                   "winlog": {"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational",
                              "event_data": {"Image": "C:\\Windows\\cmd.exe", "CommandLine": "cmd /c whoami"}},
                   "host": {"name": "WS01"}}
        path = self._write(payload)
        event = list(parse_file(path))[0]
        self.assertEqual(event.fields["event_id"], 1)
        self.assertEqual(event.fields["command_line"], "cmd /c whoami")
        self.assertEqual(event.host, "WS01")

    def test_a_json_object_that_is_not_an_event_is_not_windows(self):
        path = self._write({"hello": "world"})
        self.assertIsNone(sniff(path))
