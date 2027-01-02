"""Suricata eve.json: read it, and say what was skipped.

loghawk refused every eve.json file until now - sniff() returned no format, which
is the right failure but leaves the most widely deployed IDS output unreadable.
These tests pin the three things that matter: the shapes that map produce the
fields the rules read, an unmapped event type or a broken line is counted rather
than dropped in silence, and the refusal path still refuses a format this
repository cannot read.
"""
import json
import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.engine import triage_files  # noqa: E402
from loghawk.parsers import parse_file, sniff  # noqa: E402
from loghawk.rules import load_rules  # noqa: E402
from temp_root import directory as temp_dir  # noqa: E402

# A real record shape from splunk/attack_data T1190/jetbrains: the TeamCity
# authentication-bypass request as Suricata logged it.
TEAMCITY = {
    "timestamp": "2024-03-05T02:26:08.550593+0000",
    "flow_id": 1863472041498435,
    "event_type": "fileinfo",
    "src_ip": "10.0.7.2",
    "src_port": 80,
    "dest_ip": "1.0.1.6",
    "dest_port": 61616,
    "proto": "TCP",
    "http": {
        "hostname": "example.com",
        "url": "/hax?jsp=/app/rest/server;.jsp",
        "http_user_agent": "Mozilla/5.0",
        "http_method": "POST",
        "protocol": "HTTP/1.1",
        "status": 200,
        "length": 178,
    },
    "app_proto": "http",
}

ALERT = {
    "timestamp": "2024-03-05T02:26:09.000000+0000",
    "flow_id": 1,
    "event_type": "alert",
    "src_ip": "10.0.7.2",
    "dest_ip": "1.0.1.6",
    "proto": "TCP",
    "alert": {"signature": "ET WEB_SPECIFIC_APPS TeamCity Auth Bypass",
              "category": "Attempted Administrator Privilege Gain",
              "severity": 1, "action": "allowed"},
}

FLOW = {
    "timestamp": "2024-03-05T02:26:10.000000+0000",
    "flow_id": 2,
    "event_type": "flow",
    "src_ip": "10.0.7.2",
    "dest_ip": "198.51.100.9",
    "proto": "TCP",
    "flow": {"bytes_toserver": 10, "bytes_toclient": 4096, "pkts_toserver": 3, "pkts_toclient": 6},
}

STATS = {"timestamp": "2024-03-05T02:26:11.000000+0000", "event_type": "stats", "stats": {"uptime": 3}}


class SuricataParserTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir)

    def write(self, name, lines):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("".join(line + "\n" for line in lines))
        return path

    def events(self, path):
        return list(parse_file(path, fmt="suricata"))

    def test_it_sniffs_eve_json(self):
        path = self.write("eve.json", [json.dumps(TEAMCITY)])
        self.assertEqual("suricata", sniff(path))

    def test_an_http_request_carries_the_fields_the_web_rules_read(self):
        path = self.write("eve.json", [json.dumps(TEAMCITY)])
        events = self.events(path)
        self.assertEqual(1, len(events))
        flat = events[0].flat()
        self.assertEqual("http_request", flat["event_type"])
        self.assertEqual("POST", flat["http_method"])
        self.assertEqual("/hax?jsp=/app/rest/server;.jsp", flat["url"])
        self.assertEqual("10.0.7.2", flat["src_ip"])
        self.assertEqual("example.com", flat["http_host"])
        self.assertEqual("200", flat["status"])
        self.assertEqual(2024, events[0].ts.year)

    def test_an_ids_alert_keeps_the_signature_and_severity(self):
        path = self.write("eve.json", [json.dumps(ALERT)])
        flat = self.events(path)[0].flat()
        self.assertEqual("ids_alert", flat["event_type"])
        self.assertIn("TeamCity", flat["signature"])
        self.assertEqual(1, flat["severity"])

    def test_a_flow_carries_its_byte_counts(self):
        path = self.write("eve.json", [json.dumps(FLOW)])
        flat = self.events(path)[0].flat()
        self.assertEqual("network_flow", flat["event_type"])
        self.assertEqual(4096, flat["bytes_toclient"])

    def test_an_unmapped_event_type_is_counted_as_a_dropped_line(self):
        path = self.write("eve.json", [json.dumps(STATS)] * 30 + [json.dumps(TEAMCITY)])
        result = triage_files([path], load_rules([os.path.join(ROOT, "rules")]))
        gaps = result.stats()["parse_gaps"]
        self.assertEqual(1, len(gaps), gaps)
        self.assertEqual(30, gaps[0]["dropped"])
        self.assertEqual("suricata", gaps[0]["format"])

    def test_a_truncated_line_is_counted_not_read_as_clean(self):
        path = self.write("eve.json", [json.dumps(TEAMCITY)] + ["{\"timestamp\": \"2024-03-05T0"] * 30)
        result = triage_files([path], load_rules([os.path.join(ROOT, "rules")]))
        self.assertEqual(30, result.stats()["parse_gaps"][0]["dropped"])

    def test_a_clean_file_reports_no_gap(self):
        path = self.write("eve.json", [json.dumps(TEAMCITY)] * 40)
        result = triage_files([path], load_rules([os.path.join(ROOT, "rules")]))
        self.assertEqual([], result.stats()["parse_gaps"])

    def test_a_format_this_repository_cannot_read_is_still_refused(self):
        # A JSON array of objects is not eve.json (one object per line) and no
        # other parser claims it, so sniff returns None and the CLI refuses the
        # file instead of reporting a clean run over it.
        path = self.write("bundle.json", ['[{"event_type": "http"}, {"event_type": "http"}]'])
        self.assertIsNone(sniff(path))


if __name__ == "__main__":
    unittest.main()
