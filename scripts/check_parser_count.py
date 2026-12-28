"""The sentences that state how many formats, parsers and rules there are.

Two sentences are covered. The long one ("Reads log files offline. N formats
through M parsers: ...") is hand-typed in facts.html and llms.txt, and it went
stale the first time a parser was added: it said "five source families through six
parsers" with seven formats registered. The short one is the tagline every page
carries ("Offline log triage engine: ... runs N detection rules across M
parsers"), and it went stale twice without anything noticing: it still said six
parsers after the nginx and Suricata parsers landed, and console.html still said
64 rules while the repository held 70, because console.html was not on the
rule-count guard's file list either.

A reader checking either sentence against the code finds the page wrong, which is
the same failure the rule-count and page-number guards exist for, in the one place
nothing was watching.

Both numbers are counted from ``loghawk.parsers``: a format is a name the registry
answers to, and a parser is the module that registers it. A new parser module
fails this check until it is given a description here, so the sentence cannot be
left behind by adding code.

    python3 scripts/check_parser_count.py            # check
    python3 scripts/check_parser_count.py --write    # rewrite the sentences
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.parsers import available, get  # noqa: E402
from loghawk.rules import load_rules  # noqa: E402

PAGES = ("facts.html", "llms.txt")
# Every page that carries the one-line tagline. console.html is on this list
# because it is served, and it said 64 rules and six parsers long after both
# numbers had moved.
TAGLINE_PAGES = ("facts.html", "llms.txt", "console.html")
# How each parser is described to a reader. A module with no entry here fails the
# check rather than being silently left out of the sentence.
DESCRIPTIONS = {
    "auditd": "Linux auditd",
    "hdfs": "HDFS block logs",
    "nginxkv": "nginx key=value access logs",
    "sshd": "sshd",
    "suricata": "Suricata eve.json",
    "syslog": "syslog",
    "weblog": "web access logs (combined and raw HTTP)",
    "windows": "Windows Security/Sysmon (EVTX and text)",
}

# The sentence names formats, and a format name can carry a period ("eve.json"),
# so the match ends at the first period that is followed by whitespace or markup
# rather than at the first period of any kind.
SENTENCE = re.compile(
    r"Reads log files offline\.[^\n]*?\.(?=\s|<|$)"
)

# The tagline is one sentence on one line, from its opening words to the period
# after "incident ticket", so a rewrite replaces exactly that span and leaves the
# markup around it (a <p>, a meta attribute, a "> " prefix) untouched.
TAGLINE = re.compile(
    r"Offline log triage engine:[^\n]*?incident ticket\."
)


def counts():
    formats = available()
    modules = {}
    for name in formats:
        module = get(name).__module__.rsplit(".", 1)[-1]
        modules.setdefault(module, []).append(name)
    return formats, modules


def sentence() -> str:
    formats, modules = counts()
    missing = sorted(set(modules) - set(DESCRIPTIONS))
    if missing:
        raise SystemExit(
            "parser module(s) with no description: %s - add them to DESCRIPTIONS in %s"
            % (", ".join(missing), os.path.relpath(__file__, ROOT))
        )
    parts = [DESCRIPTIONS[module] for module in sorted(modules)]
    return "Reads log files offline. %d formats through %d parsers: %s." % (
        len(formats),
        len(modules),
        ", ".join(parts),
    )


def tagline() -> str:
    """The one-line description every page carries, counted rather than typed."""
    formats, modules = counts()
    rules = load_rules([os.path.join(ROOT, "rules")])
    return (
        "Offline log triage engine: reads %d log formats through %d parsers, runs %d "
        "detection rules, maps every alert to a MITRE technique, correlates them into "
        "incidents and writes an incident ticket."
        % (len(formats), len(modules), len(rules))
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if not (args.write or args.check):
        args.check = True  # check_all runs every scripts/check_*.py with no arguments

    wanted = sentence()
    problems = 0
    for name in PAGES:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            print("FAIL %s is missing, so its parser sentence cannot be checked" % name,
                  file=sys.stderr)
            problems += 1
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        match = SENTENCE.search(text)
        if not match:
            print("FAIL %s has no 'Reads log files offline ...' sentence" % name, file=sys.stderr)
            problems += 1
            continue
        if match.group(0) == wanted:
            continue
        if args.write:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text.replace(match.group(0), wanted, 1))
            print("%s: parser sentence rewritten" % name)
        else:
            print("FAIL %s says %r" % (name, match.group(0)), file=sys.stderr)
            print("     the registry says %r" % wanted, file=sys.stderr)
            problems += 1

    wanted_tagline = tagline()
    for name in TAGLINE_PAGES:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            print("FAIL %s is missing, so its tagline cannot be checked" % name, file=sys.stderr)
            problems += 1
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        found = TAGLINE.findall(text)
        if not found:
            print("FAIL %s carries no 'Offline log triage engine ...' tagline" % name,
                  file=sys.stderr)
            problems += 1
            continue
        wrong = [one for one in found if one != wanted_tagline]
        if not wrong:
            continue
        if args.write:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(TAGLINE.sub(wanted_tagline, text))
            print("%s: tagline rewritten (%d occurrence(s))" % (name, len(wrong)))
        else:
            for one in wrong:
                print("FAIL %s says %r" % (name, one), file=sys.stderr)
            print("     the registry says %r" % wanted_tagline, file=sys.stderr)
            problems += 1

    if problems:
        print("FAIL %d page(s) disagree with the parser registry; run "
              "scripts/check_parser_count.py --write" % problems, file=sys.stderr)
        return 1
    if not args.write:
        print("ok   the parser sentences match the registry: %d formats through %d parsers, "
              "tagline on %d page(s)"
              % (len(available()), len(counts()[1]), len(TAGLINE_PAGES)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
