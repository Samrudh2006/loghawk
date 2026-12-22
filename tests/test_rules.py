"""Rule model and matcher tests."""
import json
import os
import tempfile
import unittest

from loghawk.rules import Rule, load_rule, load_rules, matches

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class MatcherTests(unittest.TestCase):
    def setUp(self):
        self.flat = {
            "event_type": "http_request",
            "url_decoded": "http://x/a?id=1 UNION SELECT password FROM users",
            "status_code": 200,
            "user_agent": "sqlmap/1.7",
        }

    def test_regex_operator(self):
        self.assertTrue(matches(self.flat, {"url_decoded:regex": "union\\s+select"}))

    def test_contains_is_case_insensitive(self):
        self.assertTrue(matches(self.flat, {"user_agent:contains": "SQLMAP"}))

    def test_in_operator_with_ints(self):
        self.assertTrue(matches({"event_id": 4625}, {"event_id:in": [4624, 4625]}))
        self.assertFalse(matches({"event_id": 4624}, {"event_id:in": [4625]}))

    def test_gte(self):
        self.assertTrue(matches(self.flat, {"status_code:gte": 200}))
        self.assertFalse(matches(self.flat, {"status_code:gte": 400}))

    def test_any_of_and_none_of(self):
        spec = {"any_of": [{"user_agent:contains": "nikto"}, {"user_agent:contains": "sqlmap"}]}
        self.assertTrue(matches(self.flat, spec))
        self.assertTrue(matches(self.flat, {"none_of": [{"user_agent:contains": "nikto"}]}))
        self.assertFalse(matches(self.flat, {"none_of": [{"user_agent:contains": "sqlmap"}]}))

    def test_missing_field_does_not_match(self):
        self.assertFalse(matches({}, {"user:eq": "root"}))


class RuleLoadingTests(unittest.TestCase):
    def test_repository_rules_are_valid(self):
        rules = load_rules([os.path.join(ROOT, "rules")])
        self.assertGreaterEqual(len(rules), 35)
        for rule in rules:
            self.assertTrue(rule.mitre, "%s has no ATT&CK mapping" % rule.id)
            self.assertIn(rule.severity, ("critical", "high", "medium", "low", "info"))
            self.assertTrue(0.0 <= rule.confidence <= 1.0)
            self.assertTrue(rule.description, "%s has no description" % rule.id)
            self.assertTrue(rule.response, "%s has no response steps" % rule.id)
            for entry in rule.mitre:
                self.assertRegex(entry["id"], r"^T\d{4}(\.\d{3})?$")

    def test_duplicate_ids_are_rejected(self):
        payload = {
            "id": "LH-TEST-001",
            "title": "test",
            "source": ["sshd"],
            "match": {"event_type": "auth_failure"},
            "mitre": [{"id": "T1110", "tactic": "Credential Access", "name": "Brute Force"}],
            "severity": "low",
            "confidence": 0.5,
        }
        with tempfile.TemporaryDirectory() as directory:
            for name in ("a.json", "b.json"):
                with open(os.path.join(directory, name), "w", encoding="utf-8") as handle:
                    json.dump(payload, handle)
            with self.assertRaises(ValueError):
                load_rules([directory])

    def test_invalid_severity_is_rejected(self):
        with self.assertRaises(ValueError):
            load_rule({"id": "X", "title": "y", "severity": "spicy"})

    def test_threshold_rule_defaults(self):
        rule = load_rule({"id": "X", "title": "y", "threshold": 5, "group_by": "src_ip"})
        self.assertEqual(rule.threshold, 5)
        self.assertEqual(rule.group_by, ["src_ip"])


if __name__ == "__main__":
    unittest.main()
