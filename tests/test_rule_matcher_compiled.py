"""The compiled matcher must decide exactly what the uncompiled one decides.

rules.matches used to walk the JSON spec on every call: split each key on ":",
lowercase each expected string, hand each pattern to re.search as a string. It
now compiles the spec once into a tree and runs the tree. That is a rewrite of
the one function every detection in the product goes through, so the old
implementation is kept beside it as matches_reference and this file runs both
over every event of every sample capture and every shipped rule, plus a battery
of the awkward specs that are easy to get subtly wrong, and fails on a single
disagreement.
"""
import os
import unittest

from loghawk.parsers import parse_file
from loghawk.rules import (compile_spec, load_rules, matches, matches_compiled,
                           matches_reference, _REGEX)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")


def sample_paths():
    paths = []
    for directory, _, names in os.walk(SAMPLES):
        for name in sorted(names):
            if name.endswith((".txt", ".log", ".json")) and "evtx" not in directory:
                paths.append(os.path.join(directory, name))
    return sorted(paths)


AWKWARD = [
    {},
    {"user": "root"},
    {"user": "ROOT"},
    {"user:eq": "root"},
    {"user:eq": 5},
    {"user:eq": [5, "root"]},
    {"event_id:in": [4624, 4625]},
    {"event_id:in": "4624"},
    {"event_id:eq": "4624"},
    {"event_id": 4624},
    {"user:ne": "root"},
    {"user:ne": 5},
    {"user:contains": "ROO"},
    {"user:startswith": "ro"},
    {"user:endswith": "OT"},
    {"user:regex": "^ro+t$"},
    {"status:gte": 400},
    {"status:gte": "400"},
    {"status:gte": "not a number"},
    {"status:lte": 400.5},
    {"status:gte": None},
    {"message:regex": "\\bunion\\b"},
    {"no_such_field": "x"},
    {"no_such_field:ne": "x"},
    {"no_such_field:regex": "x"},
    {"weird:unknownop": "x"},
    {"any_of": [{"user": "root"}, {"user": "admin"}]},
    {"any_of": [{"user": "root"}, {"any_of": [{"host": "web1"}, {"host": "WEB1"}]}]},
    {"none_of": [{"user:contains": "svc"}]},
    {"user": "root", "any_of": [{"host": "web1"}, {"host": "db1"}]},
    {"user": "root", "none_of": [{"host:contains": "web"}]},
    {"event_type": "http_request", "any_of": [{"url:regex": "(?i)union"}, {"body:contains": "select"}]},
]

FLATS = [
    {},
    {"user": None},
    {"user": "root", "host": "web1", "event_id": 4624, "status": 200, "event_type": "http_request"},
    {"user": "ROOT", "host": "WEB1", "event_id": "4625", "status": "401"},
    {"user": "svc_backup", "host": "db1", "url": "x UNION SELECT y", "body": "select"},
    {"user": 5, "host": None, "status": None, "message": "union select"},
    {"user": "admin", "host": "db1", "event_type": "auth_failure"},
]


def decide(function, flat, spec):
    """The answer, or the exception that stands in for it.

    A pattern that does not compile raises from both matchers - re.search raises
    on the reference path too - so an exception is an outcome to compare, not a
    reason to skip the pair.
    """
    try:
        return function(flat, spec)
    except Exception as error:
        return type(error).__name__


class CompiledMatcherTests(unittest.TestCase):
    def test_a_regex_condition_is_compiled_not_recompiled_per_event(self):
        node = compile_spec({"user:regex": "root"})
        self.assertEqual(node[0][0][1], _REGEX)
        self.assertTrue(hasattr(node[0][0][2], "search"), "the pattern was not compiled")

    def test_a_pattern_that_does_not_compile_fails_when_the_rule_loads(self):
        import json, tempfile
        from loghawk.rules import load_rule
        payload = {"id": "LH-TEST-BADRE", "title": "broken pattern", "match": {"url:regex": "("}}
        with self.assertRaises(ValueError) as raised:
            load_rule(payload, "test.json")
        self.assertIn("LH-TEST-BADRE", str(raised.exception))

    def test_a_rule_built_by_hand_still_holds_its_compiled_tree(self):
        # The engine reads rule.compiled_match, not the JSON, so a Rule built
        # anywhere - a test, the lab, a stream runner - has to carry the tree too.
        # Without it the engine would evaluate an empty condition list and match
        # every event, which is the quietest way to lose a detection set.
        from loghawk.rules import Rule
        rule = Rule(id="LH-TEST-001", title="hand built", match={"user": "root"})
        self.assertTrue(matches_compiled({"user": "root"}, rule.compiled_match))
        self.assertFalse(matches_compiled({"user": "admin"}, rule.compiled_match))
        self.assertIsNone(rule.compiled_follows)
        followed = Rule(id="LH-TEST-002", title="hand built", match={"user": "root"},
                        follows={"match": {"host": "web1"}})
        self.assertTrue(matches_compiled({"host": "web1"}, followed.compiled_follows))

    def test_the_pattern_memo_answers_the_same_cold_and_warm(self):
        # The memo is what makes the weblog path fast; it must not be what makes
        # it wrong. Cold and warm runs have to agree with the uncompiled matcher
        # on the same value, and a value it has never seen has to be computed.
        import loghawk.rules as rules_module
        rules_module._REGEX_MEMO.clear()
        spec = {"url_decoded:regex": r"(\bunion\b[^&]{0,20}\bselect\b|\.\./)"}
        for value in ["x UNION SELECT y", "plain/path", "a/../b", "UNION select"]:
            flat = {"url_decoded": value}
            cold = matches(flat, spec)
            warm = matches(flat, spec)
            self.assertEqual(cold, warm, value)
            self.assertEqual(cold, matches_reference(flat, spec), value)

    def test_a_pattern_against_a_field_that_is_not_a_string(self):
        for value, expected in [(5, True), (55, False), ("5", True), ([5], False)]:
            spec = {"event_id:regex": "^5$"}
            self.assertEqual(matches({"event_id": value}, spec), expected, value)
            self.assertEqual(matches({"event_id": value}, spec),
                             matches_reference({"event_id": value}, spec), value)

    def test_the_pattern_memo_is_bounded(self):
        import loghawk.rules as rules_module
        saved = rules_module._REGEX_MEMO_CAP
        rules_module._REGEX_MEMO_CAP = 10
        try:
            rules_module._REGEX_MEMO.clear()
            for i in range(50):
                matches({"url_decoded": "value-%d" % i}, {"url_decoded:regex": "^value"})
            self.assertLessEqual(len(rules_module._REGEX_MEMO), 10)
        finally:
            rules_module._REGEX_MEMO_CAP = saved
            rules_module._REGEX_MEMO.clear()

    def test_the_awkward_specs_decide_the_same(self):
        for spec in AWKWARD:
            for flat in FLATS:
                self.assertEqual(
                    decide(matches, flat, spec), decide(matches_reference, flat, spec),
                    "compiled and reference disagree on %r against %r" % (spec, flat),
                )

    def test_every_sample_event_against_every_rule_decides_the_same(self):
        rules = load_rules([os.path.join(ROOT, "rules")])
        self.assertGreaterEqual(len(rules), 35)
        events = 0
        for path in sample_paths():
            try:
                parsed = list(parse_file(path))
            except Exception:  # a capture the sniffer does not claim
                continue
            for event in parsed:
                flat = event.flat()
                events += 1
                for rule in rules:
                    if rule.kind != "match":
                        continue
                    self.assertEqual(
                        decide(matches, flat, rule.match),
                        decide(matches_reference, flat, rule.match),
                        "%s disagrees on an event from %s" % (rule.id, os.path.basename(path)),
                    )
        self.assertGreater(events, 1000, "the corpora stopped parsing; %d events" % events)


if __name__ == "__main__":
    unittest.main()
