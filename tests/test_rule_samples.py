"""Detection regression tests.

Every rule in rules/ must have a real sample it fires on: a single real log line
(tests/fixtures/rule_samples.json) or a sequence of real lines for the rules that
aggregate (tests/fixtures/rule_sequences.json). Both files are generated from the
public captures by scripts/build_rule_fixtures.py, so a rule that stops firing on
the traffic it was written for fails CI.

The second half is the other direction: a real benign capture must produce no
alerts at all.
"""
import json
import os
import tempfile
import unittest

from loghawk.engine import Engine
from loghawk.parsers import parse_file
from loghawk.profile import load_beside
from loghawk.rules import load_rules, matches

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "rule_samples.json")
SEQUENCES = os.path.join(ROOT, "tests", "fixtures", "rule_sequences.json")
BENIGN = os.path.join(ROOT, "samples", "benign", "http-normal-sample.txt")


def load(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def parse_lines(lines, fmt):
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
        path = handle.name
    try:
        return list(parse_file(path, fmt=fmt))
    finally:
        os.unlink(path)


class RuleSampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = {rule.id: rule for rule in load_rules([os.path.join(ROOT, "rules")])}
        # Rules that read the request profile match on fields the profile fills,
        # so the fixture has to be annotated the way the engine annotates it.
        cls.profile = load_beside(cls.rules.values())
        cls.fixtures = load(FIXTURES)
        cls.sequences = load(SEQUENCES)

    def test_every_rule_has_a_sample(self):
        with open(os.path.join(ROOT, "tests", "fixtures", "coverage_exceptions.json"), encoding="utf-8") as handle:
            exceptions = set(json.load(handle)["rules"])
        missing = sorted(set(self.rules) - set(self.fixtures) - set(self.sequences))
        self.assertEqual(
            missing, sorted(exceptions),
            "rules without a real sample changed: %s" % ", ".join(missing),
        )

    def test_single_event_samples_fire(self):
        for rule_id, fixture in sorted(self.fixtures.items()):
            rule = self.rules[rule_id]
            events = parse_lines([fixture["line"]], fixture["format"])
            self.assertTrue(events, "%s: fixture did not parse (%s)" % (rule_id, fixture["dataset"]))
            if self.profile is not None:
                for event in events:
                    self.profile.annotate_event(event)
            fired = any(matches(event.flat(), rule.match) for event in events)
            self.assertTrue(fired, "%s no longer fires on its sample from %s" % (rule_id, fixture["dataset"]))

    def test_sequences_fire(self):
        for rule_id, sequence in sorted(self.sequences.items()):
            rule = self.rules[rule_id]
            engine = Engine([rule])
            for event in parse_lines(sequence["lines"], sequence["format"]):
                engine.process(event)
            result = engine.run([])
            self.assertTrue(
                any(alert.rule_id == rule_id for alert in result.alerts),
                "%s no longer fires on its %d-line sequence from %s"
                % (rule_id, len(sequence["lines"]), sequence["dataset"]),
            )


class BenignCorpusTests(unittest.TestCase):
    def test_benign_web_capture_raises_nothing(self):
        rules = [r for r in load_rules([os.path.join(ROOT, "rules")]) if "weblog" in r.sources]
        # With the profile loaded, because the three rules that read one are off
        # without it and a benign capture that never runs them proves less.
        engine = Engine(rules, profile=load_beside(rules))
        for event in parse_file(BENIGN, fmt="httpraw"):
            engine.process(event)
        result = engine.run([])
        self.assertEqual(
            [alert.rule_id for alert in result.alerts], [],
            "benign web traffic raised alerts",
        )
        self.assertGreater(result.events, 100)


if __name__ == "__main__":
    unittest.main()
