"""The "N formats through M parsers" sentence is counted, not typed.

It said "five source families through six parsers" with seven formats registered,
and nothing was watching that sentence. These tests keep it derived: the numbers
come from the parser registry, every parser module has to be described, and a page
that states a different sentence fails.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

SCRIPT = os.path.join(ROOT, "scripts", "check_parser_count.py")

from loghawk.rules import load_rules  # noqa: E402


def ORDER_MODULES(module):
    return module.ORDER


def load_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("parser_count", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ParserCountTests(unittest.TestCase):
    def test_the_counts_come_from_the_registry(self):
        module = load_module()
        formats, modules = module.counts()
        self.assertEqual(formats, __import__("loghawk.parsers", fromlist=["available"]).available())
        self.assertEqual(len(modules), len(set(modules)))

    def test_every_parser_module_has_a_description(self):
        # A new parser module fails here until it is described, which is what stops
        # the published sentence from being left behind by adding code.
        module = load_module()
        _formats, modules = module.counts()
        self.assertEqual(sorted(set(modules) - set(module.DESCRIPTIONS)), [])

    def test_the_sentence_states_the_registry_counts(self):
        module = load_module()
        formats, modules = module.counts()
        text = module.sentence()
        self.assertIn("%d formats through %d parsers" % (len(formats), len(modules)), text)
        for description in module.DESCRIPTIONS.values():
            self.assertIn(description, text)

    def test_the_pages_state_it(self):
        result = subprocess.run([sys.executable, SCRIPT, "--check"], capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_the_tagline_states_the_registry_counts(self):
        # The tagline is the sentence every page carries and the one a search
        # result shows. It said "six parsers" after the nginx and Suricata parsers
        # landed, and console.html said 64 rules, with nothing reading either.
        module = load_module()
        formats, modules = module.counts()
        text = module.tagline()
        self.assertIn("%d log formats through %d parsers" % (len(formats), len(modules)), text)
        self.assertIn("%d detection rules" % len(load_rules([os.path.join(ROOT, "rules")])), text)

    def test_every_tagline_page_carries_the_derived_tagline(self):
        module = load_module()
        wanted = module.tagline()
        for name in module.TAGLINE_PAGES:
            with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
                text = handle.read()
            found = module.TAGLINE.findall(text)
            self.assertTrue(found, "%s carries no tagline" % name)
            self.assertEqual([wanted] * len(found), found, "%s tagline is stale" % name)

    def test_a_page_with_a_stale_tagline_fails(self):
        module = load_module()
        stale = ("Offline log triage engine: parses sshd, runs 64 detection rules across 6 parsers, "
                 "maps alerts to MITRE ATT&CK, correlates them into incidents and writes an "
                 "incident ticket.")
        self.assertIsNotNone(module.TAGLINE.search(stale))
        self.assertNotEqual(module.tagline(), module.TAGLINE.search(stale).group(0))

    def test_a_page_with_a_stale_sentence_fails(self):
        module = load_module()
        handle = tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8")
        handle.write("<li>Reads log files offline. Five source families through six parsers: sshd.</li>")
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        with open(handle.name, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(module.sentence(), text)
        # The pattern the guard uses still matches the stale sentence, so the check
        # can name it rather than silently finding nothing.
        self.assertIsNotNone(module.SENTENCE.search(text))

    def test_a_spelled_out_parser_count_is_read_as_a_number(self):
        # "Six parsers" sat in the README while the registry held eight, and a
        # digit-shaped guard reads a word as no count at all. The pattern has to
        # match the word and the check has to fail on it.
        module = load_module()
        stale = "1. **Parse.** Six parsers, tolerant of the real formats: syslog."
        match = module.PARSE_STEP.search(stale)
        self.assertIsNotNone(match)
        self.assertEqual(6, module._as_number(match.group(1)))
        self.assertNotEqual(module._as_number(match.group(1)), len(module.counts()[1]))

    def test_the_readme_lists_every_parser_module(self):
        module = load_module()
        _formats, modules = module.counts()
        with open(os.path.join(ROOT, module.README), encoding="utf-8") as handle:
            text = handle.read()
        listing = module.PARSERS_DIR.search(text)
        self.assertIsNotNone(listing, "the README has no parsers/ listing")
        self.assertEqual(sorted(modules), sorted(n.strip() for n in listing.group(1).split(",")))
        step = module.PARSE_STEP.search(text)
        self.assertIsNotNone(step, "the README has no '**Parse.** N parsers' step")
        self.assertEqual(len(modules), module._as_number(step.group(1)))

    def test_the_cli_help_names_every_format(self):
        # The help named seven of the ten formats, so an analyst holding an eve.json
        # read it and concluded the tool could not read their file.
        module = load_module()
        from loghawk import cli

        wanted = " | ".join(module.available() + ["auto"])
        built = cli.build_parser()
        seen = []
        for action in built._subparsers._group_actions:
            for _name, sub in getattr(action, "choices", {}).items():
                for opt in sub._actions:
                    if opt.dest == "sensor_format" or (
                            opt.dest == "format" and opt.default == "auto"):
                        seen.append(opt.help or "")
        self.assertTrue(seen, "no --format option was found")
        for text in seen:
            self.assertIn(wanted, text)

    def test_a_hand_typed_stale_format_list_fails_the_check(self):
        module = load_module()
        stale = "sshd | syslog | weblog | httpraw | windows | auditd | hdfs | auto"
        wanted = " | ".join(module.available() + ["auto"])
        self.assertNotEqual(wanted, stale)
        self.assertNotIn(wanted, stale)

    def test_the_landing_page_names_every_parser_family(self):
        # The front page listed six of the eight families, so a visitor with an
        # eve.json or an NGINX key=value log was told the tool does not read it.
        module = load_module()
        wanted = module.reads_sentence()
        _formats, modules = module.counts()
        self.assertEqual(sorted(ORDER_MODULES(module)), sorted(modules))
        for module_name in modules:
            self.assertIn(module.SHORT_NAMES[module_name], wanted)
        with open(os.path.join(ROOT, module.LANDING), encoding="utf-8") as handle:
            text = handle.read()
        match = module.READS.search(text)
        self.assertIsNotNone(match, "the landing page has no reads sentence")
        # The sentence can carry markup: the page links a tool it names, because a
        # reader who meets a name should be able to reach the tool. Compare words.
        plain = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", match.group(0)).replace("&mdash;", "-"))
        self.assertEqual(wanted, plain)

    def test_a_landing_sentence_that_drops_a_format_fails(self):
        module = load_module()
        stale = ("LogHawk reads a directory of real logs - sshd, syslog, web access, "
                 "Windows Security XML, auditd, HDFS - and returns ATT&CK-mapped alerts, "
                 "correlated incidents and a ticket an analyst can work.")
        match = module.READS.search(stale)
        self.assertIsNotNone(match)
        self.assertNotEqual(module.reads_sentence(), match.group(0))


if __name__ == "__main__":
    unittest.main()
