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

A third list is covered, and it is not a sentence: the ``--format`` list in the
command line help and the ``source`` line in docs/ARCHITECTURE.md. Both were
hand-typed and both were wrong. The help named seven of the ten formats, so an
analyst holding an eve.json or an NGINX Plus access log read it, found no format
for their file and concluded the tool could not read it; ARCHITECTURE.md named six.
The help is now derived from the registry, and this check fails if it ever stops
being derived or if the architecture line drifts from the registry in either
direction.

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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic, write_text  # noqa: E402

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


# The architecture page lists the formats a parsed event can carry, on the line
# that documents the Event schema. It is prose a reader checks against the code,
# so it is held to the registry the same way the sentences are.
ARCHITECTURE = "docs/ARCHITECTURE.md"
SOURCE_LINE = re.compile(r"^(\s*source,?\s*#\s*)(.+)$", re.M)


def architecture_formats() -> list:
    """The format names on the architecture page's ``source`` line, or []."""
    path = os.path.join(ROOT, ARCHITECTURE)
    if not os.path.exists(path):
        return []
    match = SOURCE_LINE.search(open(path, encoding="utf-8").read())
    if not match:
        return []
    return [name.strip() for name in match.group(2).split("|") if name.strip()]


def format_lists(write: bool) -> int:
    """The command line's --format help and the architecture page against the registry."""
    from loghawk import cli

    problems = 0
    formats = available()
    wanted = " | ".join(formats + ["auto"])

    built = cli.build_parser()
    helps = {}
    for action in built._subparsers._group_actions:
        for name, sub in getattr(action, "choices", {}).items():
            for opt in sub._actions:
                # `export --format` chooses an interchange format (sigma, stix,
                # navigator), not a log format; only the options that default to
                # "auto" and the sensor override name log formats.
                if opt.dest == "sensor_format" or (
                        opt.dest == "format" and opt.default == "auto"):
                    helps["%s %s" % (name, opt.dest)] = opt.help or ""
    if not helps:
        print("FAIL no --format option was found on any subcommand, so the help cannot "
              "be checked", file=sys.stderr)
        return 1
    for where, text in sorted(helps.items()):
        if wanted in text:
            continue
        print("FAIL `loghawk %s` help does not carry the registry's list" % where,
              file=sys.stderr)
        print("     it says %r; the registry says %r" % (text, wanted), file=sys.stderr)
        print("     the help is derived with cli._format_help(); do not hand-type it",
              file=sys.stderr)
        problems += 1

    listed = architecture_formats()
    if not listed:
        print("FAIL %s carries no 'source,  # <formats>' line, so its list cannot be "
              "checked" % ARCHITECTURE, file=sys.stderr)
        problems += 1
    elif sorted(listed) != sorted(formats):
        missing = sorted(set(formats) - set(listed))
        extra = sorted(set(listed) - set(formats))
        if write:
            path = os.path.join(ROOT, ARCHITECTURE)
            text = open(path, encoding="utf-8").read()
            write_text(path, SOURCE_LINE.sub(lambda m: m.group(1) + " | ".join(formats), text, count=1))
            print("%s: format list rewritten" % ARCHITECTURE)
        else:
            print("FAIL %s lists %d format(s); the registry has %d"
                  % (ARCHITECTURE, len(listed), len(formats)), file=sys.stderr)
            if missing:
                print("     missing: %s" % ", ".join(missing), file=sys.stderr)
            if extra:
                print("     not a registered format: %s" % ", ".join(extra), file=sys.stderr)
            problems += 1

    if not problems:
        print("ok   every --format help and the architecture page name all %d formats"
              % len(formats))
    return problems


# The README's architecture section carries the same two facts in prose: how many
# parsers the Parse step has, and which modules live in parsers/. Both were
# hand-typed and both were stale - it said six parsers with eight registered, and
# its parsers/ listing named httpraw, which is not a module, while omitting
# nginxkv. A reader comparing the README with the tree finds the tree unexplained.
README = "README.md"
# The count may be spelled out. It was: "Six parsers" sat in the README while the
# registry held eight, and a digit-shaped guard reads a word as no count at all.
PARSE_STEP = re.compile(r"\*\*Parse\.\*\* ([A-Za-z0-9-]+) parsers")
NUMBER_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12,
}
PARSERS_DIR = re.compile(r"parsers/ \(([^)]*)\)")


def _as_number(token: str):
    """The count a token states, whether it is written as a digit or as a word."""
    if token.isdigit():
        return int(token)
    return NUMBER_WORDS.get(token.lower())


def readme_lists(write: bool) -> int:
    """The README's parser count and parsers/ listing against the registry."""
    path = os.path.join(ROOT, README)
    if not os.path.exists(path):
        print("FAIL %s is missing, so its parser count cannot be checked" % README,
              file=sys.stderr)
        return 1
    formats, modules = counts()
    text = open(path, encoding="utf-8").read()
    original = text
    wanted_modules = ", ".join(sorted(modules))
    problems = 0

    step = PARSE_STEP.search(text)
    if not step:
        print("FAIL %s has no '**Parse.** N parsers' step, so its count cannot be "
              "checked" % README, file=sys.stderr)
        problems += 1
    elif _as_number(step.group(1)) != len(modules):
        if write:
            text = text[: step.start(1)] + str(len(modules)) + text[step.end(1):]
            print("%s: parser count rewritten to %d" % (README, len(modules)))
        else:
            print("FAIL %s says %s parsers; the registry has %d"
                  % (README, step.group(1), len(modules)), file=sys.stderr)
            problems += 1

    listing = PARSERS_DIR.search(text)
    if not listing:
        print("FAIL %s has no 'parsers/ (...)' listing, so its modules cannot be "
              "checked" % README, file=sys.stderr)
        problems += 1
    elif listing.group(1) != wanted_modules:
        if write:
            text = (text[: listing.start(1)] + wanted_modules + text[listing.end(1):])
            print("%s: parsers/ listing rewritten" % README)
        else:
            print("FAIL %s lists %r; the registry registers %r"
                  % (README, listing.group(1), wanted_modules), file=sys.stderr)
            problems += 1

    if write and text != original:
        write_text(path, text)

    if not problems:
        print("ok   the README names all %d parsers and lists their modules" % len(modules))
    return problems


# The landing page's own sentence about what it reads. It named six of the eight
# parser families - sshd, syslog, web access, Windows Security XML, auditd, HDFS -
# so a visitor holding an eve.json or an NGINX key=value log was told by the front
# page that the tool does not read their file. It is the first sentence a reader
# sees and nothing was checking it.
LANDING = "index.html"
# A format name can carry a period ("Suricata eve.json"), so the sentence ends at
# the first period followed by whitespace rather than at the first period.
READS = re.compile(r"LogHawk reads a directory of real logs[^\n]*?\.(?=\s|$)")
# Presentation order for that sentence: a reader meets the common sources first.
# A module missing here fails the check rather than being quietly dropped from the
# sentence, the same way DESCRIPTIONS works.
ORDER = ("sshd", "syslog", "weblog", "windows", "auditd", "hdfs", "nginxkv", "suricata")
SHORT_NAMES = {
    "auditd": "auditd",
    "hdfs": "HDFS",
    "nginxkv": "nginx key=value",
    "sshd": "sshd",
    "suricata": "Suricata eve.json",
    "syslog": "syslog",
    "weblog": "web access logs",
    "windows": "Windows Security and Sysmon",
}


def reads_sentence() -> str:
    """The landing page's "reads a directory of real logs" sentence, counted."""
    _formats, modules = counts()
    missing = sorted(set(modules) - set(ORDER))
    unlisted = sorted(set(ORDER) - set(modules))
    if missing or unlisted:
        raise SystemExit(
            "ORDER in %s does not match the parser registry: missing %s, not a parser %s"
            % (os.path.relpath(__file__, ROOT), ", ".join(missing) or "none",
               ", ".join(unlisted) or "none"))
    names = [SHORT_NAMES[module] for module in ORDER]
    return ("LogHawk reads a directory of real logs - %s - and returns ATT&CK-mapped "
            "alerts, correlated incidents and a ticket an analyst can work."
            % ", ".join(names))


def landing_sentence(write: bool) -> int:
    path = os.path.join(ROOT, LANDING)
    if not os.path.exists(path):
        print("FAIL %s is missing, so its format sentence cannot be checked" % LANDING,
              file=sys.stderr)
        return 1
    wanted = reads_sentence()
    text = open(path, encoding="utf-8").read()
    match = READS.search(text)
    if not match:
        print("FAIL %s has no 'LogHawk reads a directory of real logs' sentence" % LANDING,
              file=sys.stderr)
        return 1
    # The page carries the sentence with markup in it (an em dash entity, a line
    # break, and a link on a named tool, because a reader who meets a tool's name
    # should be able to reach it), so the comparison is on the words, not the bytes.
    plain = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", match.group(0)).replace("&mdash;", "-"))
    if plain == wanted:
        print("ok   the landing page names all %d parser families" % len(ORDER))
        return 0
    if write:
        # The page sets the two dashes as entities; the comparison is on words, but
        # a rewrite should not downgrade the typography of the hero line.
        page = wanted.replace(" - ", " &mdash; ")
        write_text(path, text.replace(match.group(0), page, 1))
        print("%s: format sentence rewritten" % LANDING)
        return 0
    print("FAIL %s says %r" % (LANDING, plain), file=sys.stderr)
    print("     the registry says %r" % wanted, file=sys.stderr)
    return 1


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
            with open_atomic(path, "w", encoding="utf-8") as handle:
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
            with open_atomic(path, "w", encoding="utf-8") as handle:
                handle.write(TAGLINE.sub(wanted_tagline, text))
            print("%s: tagline rewritten (%d occurrence(s))" % (name, len(wrong)))
        else:
            for one in wrong:
                print("FAIL %s says %r" % (name, one), file=sys.stderr)
            print("     the registry says %r" % wanted_tagline, file=sys.stderr)
            problems += 1

    problems += format_lists(args.write)
    problems += readme_lists(args.write)
    problems += landing_sentence(args.write)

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
