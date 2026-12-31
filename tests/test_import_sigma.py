"""The Sigma converter has to map what it says it maps, and refuse the rest.

A converter that quietly drops half of a rule produces a rule that fires on the
wrong events, and a coverage number nobody can trust. Each case here is a small
Sigma rule written out in the test: what maps, what is refused and why, and that
a converted rule actually fires on an event it should.
"""
import importlib.util
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from loghawk.rules import Rule, matches_compiled
from loghawk.testing import run_main  # noqa: E402

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "scripts", "import_sigma.py")
spec = importlib.util.spec_from_file_location("import_sigma", PATH)
import_sigma = importlib.util.module_from_spec(spec)
spec.loader.exec_module(import_sigma)


def rule(detection, category="process_creation", product="windows"):
    return {"title": "a test rule", "level": "high",
            "logsource": {"product": product, "category": category},
            "detection": detection}


class FixtureTests(unittest.TestCase):
    """The converter's decisions are pinned on ten real Sigma rules in the tree."""

    def test_the_fixture_matches_the_recorded_decisions(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "scripts", "verify_sigma_import.py")
        spec = importlib.util.spec_from_file_location("verify_sigma_import", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        code, out, err = run_main(module, ["--check"])
        self.assertEqual(0, code, out + err)

    def test_the_fixture_covers_each_kind_of_decision(self):
        import json
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "results", "sigma-import-fixture.json")
        with open(path, encoding="utf-8") as handle:
            recorded = json.load(handle)
        self.assertGreaterEqual(recorded["expressible"], 1)
        self.assertGreaterEqual(len(recorded["refused"]), 8,
                                "the fixture stopped covering the refusal reasons")


class SameNameFieldTests(unittest.TestCase):
    """A Sigma field mapped to itself has to be a field the parser emits."""

    def setUp(self):
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "scripts", "import_sigma.py")
        spec = importlib.util.spec_from_file_location("import_sigma", path)
        self.sigma = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.sigma)
        fields = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "results", "sigma-fields.json")
        with open(fields, encoding="utf-8") as handle:
            self.recorded = json.load(handle)

    def test_every_same_name_mapping_is_a_field_the_parser_emits(self):
        empty = sorted(name for name in self.sigma.SAME_NAME_FIELDS
                       if not self.recorded["fields"].get(name))
        self.assertEqual([], empty,
                         "these Sigma fields map to themselves but no parsed event "
                         "carries them; run scripts/measure_sigma_fields.py --write "
                         "and drop the names that stay empty")

    def test_the_measurement_covers_more_than_the_samples(self):
        self.assertGreater(self.recorded["events"], self.recorded["samples"]["events"])


class DependencyTests(unittest.TestCase):
    def test_the_dev_extra_declares_pyyaml(self):
        # CI installs -e ".[dev]" and nothing else, so a test that reads Sigma YAML
        # needs the library declared there. The run that found this was red on a
        # ModuleNotFoundError while every local run was green, because this box has
        # PyYAML installed by hand.
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "pyproject.toml")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        dev = text.split("dev = [", 1)
        self.assertEqual(len(dev), 2, "pyproject.toml has no dev extra")
        # Split on a closing bracket at the start of a line: an entry such as
        # cyclonedx-python-lib[json-validation] carries a bracket of its own.
        block = dev[1].split("\n]", 1)[0]
        self.assertIn("pyyaml", block.lower())


class TagTests(unittest.TestCase):
    def test_attack_tags_become_mitre_ids(self):
        tags = ["attack.credential_access", "attack.t1003.001", "attack.T1059", "cve.2020.1"]
        self.assertEqual(import_sigma.mitre_from_tags(tags),
                         [{"id": "T1003.001", "tactic": "", "name": ""},
                          {"id": "T1059", "tactic": "", "name": ""}])

    def test_a_rule_with_no_tags_has_no_mitre(self):
        self.assertEqual(import_sigma.mitre_from_tags(None), [])
        self.assertEqual(import_sigma.mitre_from_tags(["attack.persistence"]), [])

    def test_a_converted_rule_carries_its_technique(self):
        converted = import_sigma.convert({
            "title": "a tagged rule", "level": "high",
            "logsource": {"product": "windows", "category": "process_creation"},
            "detection": {"selection": {"CommandLine|contains": "x"}, "condition": "selection"},
            "tags": ["attack.t1059.001"],
        })
        self.assertEqual(converted["mitre"], [{"id": "T1059.001", "tactic": "", "name": ""}])


class ConverterTests(unittest.TestCase):
    def test_a_single_selection_becomes_one_alternative(self):
        converted = import_sigma.convert(rule({"selection": {"Image|endswith": "\\7z.exe"},
                                               "condition": "selection"}))
        self.assertEqual(converted["source"], ["windows"])
        self.assertEqual(converted["match"], {"process_name:endswith": "\\7z.exe"})

    def test_a_list_of_values_is_an_or(self):
        converted = import_sigma.convert(rule({
            "selection": {"Image|endswith": ["\\a.exe", "\\b.exe"]},
            "condition": "selection"}))
        self.assertEqual(converted["match"]["any_of"],
                         [{"process_name:endswith": "\\a.exe"},
                          {"process_name:endswith": "\\b.exe"}])

    def test_a_list_of_maps_is_an_or(self):
        converted = import_sigma.convert(rule({
            "selection": [{"EventID": 4688}, {"EventID": 4689}],
            "condition": "selection"}))
        self.assertEqual(converted["match"]["any_of"], [{"event_id": 4688}, {"event_id": 4689}])

    def test_a_filter_becomes_none_of(self):
        converted = import_sigma.convert(rule({
            "selection": {"EventID": 4688},
            "filter": {"User|endswith": "$"},
            "condition": "selection and not filter"}))
        self.assertEqual(converted["match"]["event_id"], 4688)
        self.assertEqual(converted["match"]["none_of"], [{"user:endswith": "$"}])

    def test_the_converted_rule_fires_on_an_event_it_should(self):
        converted = import_sigma.convert(rule({
            "selection": {"CommandLine|contains": "sekurlsa"},
            "filter": {"User|endswith": "$"},
            "condition": "selection and not filter"}))
        built = Rule(id="SIGMA-TEST-001", title=converted["title"],
                     match=converted["match"], sources=converted["source"])
        self.assertTrue(matches_compiled(
            {"command_line": "x sekurlsa::logonpasswords", "user": "bob"},
            built.compiled_match))
        self.assertFalse(matches_compiled(
            {"command_line": "x sekurlsa::logonpasswords", "user": "svc$"},
            built.compiled_match))
        self.assertFalse(matches_compiled({"command_line": "notepad", "user": "bob"},
                                          built.compiled_match))

    def test_an_aggregation_is_refused(self):
        with self.assertRaises(import_sigma.Refused):
            import_sigma.convert(rule({"selection": {"EventID": 4688},
                                       "condition": "selection | count() > 5"}))

    def test_a_log_source_this_engine_does_not_read_is_refused(self):
        with self.assertRaises(import_sigma.Refused) as raised:
            import_sigma.convert(rule({"selection": {"TargetObject|contains": "Run"},
                                       "condition": "selection"}, category="registry_set"))
        self.assertIn("log source", raised.exception.reason)

    def test_a_field_the_parser_does_not_fill_is_refused(self):
        with self.assertRaises(import_sigma.Refused) as raised:
            import_sigma.convert(rule({"selection": {"ServiceFileName|contains": "x"},
                                       "condition": "selection"}))
        self.assertIn("not one this parser fills", raised.exception.reason)

    def test_a_modifier_with_no_operator_here_is_refused(self):
        with self.assertRaises(import_sigma.Refused) as raised:
            import_sigma.convert(rule({"selection": {"CommandLine|windash|contains": "-x"},
                                       "condition": "selection"}))
        self.assertIn("windash", raised.exception.reason)

    def test_a_conjunction_of_two_alternative_groups_becomes_all_of(self):
        """`all of selection_*` is two OR-groups that must both hold."""
        converted = import_sigma.convert(rule({
            "selection_img": [{"Image": "a.exe"}, {"Image": "b.exe"}],
            "selection_cmd": [{"CommandLine|contains": "x"},
                              {"CommandLine|contains": "y"}],
            "condition": "all of selection_*"}))
        self.assertEqual(["all_of"], [key for key in converted["match"] if key != "none_of"])
        self.assertEqual(2, len(converted["match"]["all_of"]))
        for group in converted["match"]["all_of"]:
            self.assertEqual(2, len(group["any_of"]))

    def test_a_conjunction_of_two_named_selections_becomes_all_of(self):
        converted = import_sigma.convert(rule({
            "selection_img": {"Image|endswith": "a.exe"},
            "selection_cmd": {"CommandLine|contains": "x"},
            "condition": "selection_img and selection_cmd"}))
        self.assertEqual(2, len(converted["match"]["all_of"]))
        self.assertEqual({"process_name:endswith": "a.exe"}, converted["match"]["all_of"][0])

    def test_a_condition_joined_with_or_is_refused(self):
        with self.assertRaises(import_sigma.Refused) as raised:
            import_sigma.convert(rule({
                "selection_a": {"Image": "a.exe"},
                "selection_b": {"Image": "b.exe"},
                "condition": "selection_a or selection_b"}))
        self.assertIn("or", raised.exception.reason)

    def test_all_over_several_values_becomes_a_list_valued_condition(self):
        converted = import_sigma.convert(rule({
            "selection": {"CommandLine|contains|all": ["a", "b", "c"]},
            "condition": "selection"}))
        self.assertEqual({"command_line:contains_all": ["a", "b", "c"]},
                         converted["match"])

    def test_all_on_plain_equality_is_still_refused(self):
        with self.assertRaises(import_sigma.Refused) as raised:
            import_sigma.convert(rule({
                "selection": {"Image|all": ["a.exe", "b.exe"]},
                "condition": "selection"}))
        self.assertIn("equality", raised.exception.reason)


if __name__ == "__main__":
    unittest.main()
