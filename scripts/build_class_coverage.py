"""Write the attack-class coverage matrix: what is covered, what is not, and how we know.

The technique matrix (docs/ATTACK-MATRIX.md) answers "which ATT&CK ids does a
rule carry". An interviewer asks a different question: "can it see a brute force,
a credential dump, an SSRF" - classes, not ids. This script answers that one, and
it refuses to flatter the rule set:

* A class is **covered** only when a rule targets it *and* that rule has a real
  sample it fires on in ``tests/fixtures/rule_samples.json`` or
  ``rule_sequences.json`` - the fixtures ``tests/test_rule_samples.py`` replays.
  A rule with no sample is not evidence that the class is detected.
* A class whose rules have no real sample is **covered, untested**.
* A class with no rule is **not covered**, and says so.

Everything is derived from ``rules/*.json`` and the fixtures, so a rule cannot
land or disappear without this file changing. ``--check`` fails in CI when the
committed file and the tree disagree.

    python scripts/build_class_coverage.py --write
    python scripts/build_class_coverage.py --check
"""
from __future__ import annotations

import argparse
import glob
import json
import os

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules", "*.json")
SAMPLES = os.path.join(ROOT, "tests", "fixtures", "rule_samples.json")
SEQUENCES = os.path.join(ROOT, "tests", "fixtures", "rule_sequences.json")
OUT = os.path.join(ROOT, "docs", "CLASS-COVERAGE.md")
INDEX = os.path.join(ROOT, "index.html")

NUMWORD = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six",
           7: "seven", 8: "eight", 9: "nine", 10: "ten"}

# One paragraph per class that no tested rule covers, saying what would close it.
# A class that is not covered and has no entry here fails the build: an open class
# the page does not account for is exactly the drift this file exists to stop.
OPEN_NOTES = {
    "Web: LDAP / XPath injection": (
        "* **LDAP / XPath injection** (`LH-WEB-009` exists but has never fired on a real\n"
        "  sample). Grepped for `*)(`, `)(|`, `(uid=`, `(cn=`, `%29%28` on 2026-12-28 in\n"
        "  every capture this repository carries that a rule can read: the CSIC 2010 attack\n"
        "  and normal sets, `datasets/raw/external/acunetix-scans.log`, and the benign HTTP\n"
        "  sample. Zero occurrences. It needs a public capture of an application that takes\n"
        "  LDAP or XPath input, or the rule stays untested."),
    "Web: insecure deserialization": (
        "* **Insecure deserialization**. Searched case-sensitively for `rO0AB` (Java stream\n"
        "  header), `O:8:` (PHP object), `__type=` (.NET), `gASV` and `__reduce__` (Python\n"
        "  pickle), `AAEAAAD` (.NET ObjectStateFormatter), `ysoserial` and\n"
        "  `java.io.ObjectInputStream`, on 2 Jan 2027, in every corpus this repository\n"
        "  carries that a parser can read: the CSIC 2010 attack set and both normal sets, the\n"
        "  Acunetix scan log, the benign HTTP sample, and NASA July 1995 (1,891,714 requests,\n"
        "  decompressed and searched). Zero occurrences in the attack sets and zero in the\n"
        "  benign sets. A short base64 prefix is the trap here: searched without case it finds\n"
        "  matches inside unrelated words, which is why the line below is case-sensitive and\n"
        "  says where the loose hits land.\n"
        "* The four public captures in `splunk/attack_data` that are named deserialization or\n"
        "  serialized session - `T1190/java`, `T1190/tomcat`, `T1190/text4shell`,\n"
        "  `T1190/log4shell-nginx`, `T1190/splunk/splunk_enterprise_windows_deserialization...`\n"
        "  and `T1190/splunk/splunk_rce_via_serialized_session_payload...` - were downloaded and\n"
        "  searched the same way: zero. They are OGNL template injection (`${(#a=@org.apache...}`)\n"
        "  and a file-path probe, not serialized objects. A capture's name is not its content.\n"
        "* A GitHub code search for `rO0AB` in public `.log` files returns 56 files. Six that are\n"
        "  HTTP logs were opened: four are synthetic test fixtures (documentation-range IPs, one\n"
        "  annotating itself `DESERIALIZATION_JAVA_OBJECT`), one is a rule engine's sample set,\n"
        "  and one is a real production capture - an IIS log carrying a URLDNS HashMap in a JSF\n"
        "  `javax.faces.ViewState` parameter with an interactsh collaborator host in the payload.\n"
        "  That capture is **not** in this corpus, deliberately: its repository carries no licence,\n"
        "  and the file is real visitor traffic for a public benefits site, which is not this\n"
        "  project's data to copy into a public history. The search is recorded here so the next\n"
        "  person does not repeat it and reach for the same file.\n"
        "* It needs a licensed public capture of a serialized-object payload on the wire, in a\n"
        "  format one of the parsers reads, with a benign counterpart to measure false positives\n"
        "  on. Until then the class is not measured on real data, and a rule written from the\n"
        "  shape alone would be a guess with a rule file around it."),
    "Web: authentication bypass": (
        "* **Authentication bypass**. No rule targets it. Labelled public captures of a\n"
        "  bypass do exist and were searched for on 2026-12-28: `splunk/attack_data` T1190\n"
        "  holds Confluence CVE-2023-22515 (`.../T1190/confluence/confluence_cve-2023-22515.log`)\n"
        "  and TeamCity CVE-2024-27198 (`.../T1190/jetbrains/teamcity_cve_2024_27198.log`).\n"
        "  They are not in the corpus because of their shape, not their content: the\n"
        "  Confluence capture is nginx `key=\"value\"` pairs and the TeamCity ones are\n"
        "  Suricata `event_type: fileinfo` JSON. The Suricata format is read now\n"
        "  (`loghawk/parsers/suricata.py`, tested in `tests/test_suricata_parser.py`: the\n"
        "  TeamCity capture parses to 5 http_request events, and an unmapped event type is\n"
        "  counted as a dropped line rather than dropped in silence). The nginx key=value\n"
        "  format still has no parser, so `sniff()` returns no format for the Confluence\n"
        "  capture and the tool refuses it instead of reading zero events. What keeps this\n"
        "  class open is the benign corpus: a rule for the bypass needs a false-positive\n"
        "  count measured on benign eve.json, and this repository carries none, so the rule\n"
        "  is not shipped."),
}

LNX_SHAPE = (
    "One gap is a shape rather than a class: `LH-LNX-006` (a download piped into an\n"
    "interpreter) reads the command line of a process-creation record, which is what the\n"
    "Sysmon captures carry. A `sudo curl ... | sh` line in an `auth.log` arrives as a\n"
    "`sudo_command` event with the command in a different field, and auditd puts it in\n"
    "`command`; neither shape has a public capture in this repository, so the rule does\n"
    "not claim them. A stated limit, not a silent one.")

# The taxonomy this file is measured against, written down rather than implied.
# Non-web classes are anchored on ATT&CK ids; the web classes are anchored on the
# rules that exist for them, because one id (T1190) covers eight different
# exploits and counting it once would hide seven of them.
CLASSES = [
    ("Brute force", ["T1110", "T1110.001", "T1110.003", "T1110.004"], []),
    ("Valid-account abuse", ["T1078", "T1078.001", "T1078.002", "T1078.003", "T1078.004"], []),
    ("Credential dumping", ["T1003", "T1003.001", "T1003.002", "T1003.003", "T1003.004",
                            "T1003.005", "T1003.006", "T1003.007", "T1003.008"], []),
    ("Persistence", ["T1053.003", "T1053.005", "T1136.001", "T1543.002", "T1543.003",
                     "T1546.003", "T1547.001", "T1098", "T1197"], []),
    ("Privilege escalation", ["T1548.002", "T1548.003", "T1068"], []),
    ("Lateral movement", ["T1021.001", "T1021.002", "T1550.002"], []),
    ("Exfiltration", ["T1041", "T1048", "T1048.003", "T1567"], []),
    ("Discovery and reconnaissance", ["T1083", "T1595", "T1595.002", "T1589.001"], []),
    ("Defense evasion", ["T1070.001", "T1036.005", "T1218.004", "T1218.005", "T1218.010",
                         "T1218.011", "T1553.004", "T1564.003", "T1564.004", "T1490", "T1055"], []),
    ("Web: SQL injection", [], ["LH-WEB-001"]),
    ("Web: cross-site scripting", [], ["LH-WEB-002"]),
    ("Web: path traversal", [], ["LH-WEB-003"]),
    ("Web: OS command injection", [], ["LH-WEB-004"]),
    ("Web: CRLF injection", [], ["LH-WEB-008"]),
    ("Web: LDAP / XPath injection", [], ["LH-WEB-009"]),
    ("Web: server-side include injection", [], ["LH-WEB-011"]),
    ("Web: parameter tampering (hidden field, value domain, method)", [],
     ["LH-WEB-013", "LH-WEB-014", "LH-WEB-016", "LH-WEB-019"]),
    ("Web: forced browsing / file discovery", [], ["LH-WEB-006", "LH-WEB-015", "LH-WEB-018"]),
    ("Web: SSRF", [], ["LH-WEB-021"]),
    ("Web: insecure deserialization", [], []),
    ("Web: authentication bypass", [], ["LH-WEB-023"]),
    ("Web: open redirect", [], ["LH-WEB-022"]),
]

HEADER = """# LogHawk: attack-class coverage

Generated by `scripts/build_class_coverage.py` from `rules/*.json` and the
real-sample fixtures in `tests/fixtures/`. Do not edit by hand: `--check` fails
in CI when this file and the tree disagree.

## How to read this

A class is **covered** only when a rule targets it **and** that rule has a real
sample it fires on - a line or sequence captured from a public dataset, in
`tests/fixtures/rule_samples.json` or `rule_sequences.json`, which is what
`tests/test_rule_samples.py` replays. A rule that has never fired on a real
sample is listed as **covered, untested**: the code exists, the evidence does
not. A class with no rule is **not covered**, and that is the column to read
first.

The web classes are anchored on rules rather than on ATT&CK ids on purpose: one
id, T1190, covers SQL injection, XSS, command injection, CRLF, LDAP injection
and more, and counting it once would report eight exploits as one.
"""


def load(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError:
        return {}


def rules_by_technique():
    by_tech, by_id = {}, {}
    for path in sorted(glob.glob(RULES)):
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        for rule in payload if isinstance(payload, list) else [payload]:
            if not isinstance(rule, dict) or "id" not in rule:
                continue
            by_id[rule["id"]] = rule
            for mitre in rule.get("mitre", []):
                by_tech.setdefault(mitre["id"], []).append(rule["id"])
    return by_tech, by_id


def tested_ids() -> set:
    return set(load(SAMPLES)) | set(load(SEQUENCES))


def classify(rule_ids, tested) -> str:
    """One class's status. Covered needs a rule that fires on a real sample.

    Pulled out of the loop so the rule can be tested on a synthetic case: the
    previous test asserted on whichever rule happened to be unpinned at the time,
    and went green without testing anything once that rule got a sample.
    """
    if not rule_ids:
        return "not covered"
    if any(rid in tested for rid in rule_ids):
        return "covered"
    return "covered, untested"



# The two open classes get a measured line beside their prose, computed when the
# page is generated rather than typed into it: a count in a paragraph is a claim,
# a count computed here is a claim a reader can re-run.
DESERIALIZATION_PATTERNS = ["rO0AB", "O:8:", "__type=", "AAEAAAD", "java.io.ObjectInputStream",
                            "ysoserial", "__reduce__", "gASV"]
DESERIALIZATION_CORPORA = [
    ("the three CSIC captures", "datasets/raw/csic"),
    # datasets/external, not datasets/raw/external: the fetch writes it here, and
    # a path that does not exist counts zero and reads as a clean corpus.
    ("the Acunetix scan log", "datasets/external"),
    ("the benign HTTP sample", "samples/benign"),
]
EXFIL_TECHNIQUES = ("T1041", "T1048", "T1567")


def _count(pattern: str, root: str, case_sensitive: bool) -> int:
    total = 0
    for base, _, names in os.walk(os.path.join(ROOT, root)):
        for name in names:
            path = os.path.join(base, name)
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            total += text.count(pattern) if case_sensitive else text.lower().count(pattern.lower())
    return total


SEARCHES = os.path.join(ROOT, "results", "class-coverage-searches.json")


def compute_searches() -> dict:
    """Run the searches. Only possible where the corpora are, so it is stored."""
    measured = {}
    if os.path.isdir(os.path.join(ROOT, "datasets", "raw", "csic")):
        measured["deserialization"] = {
            pattern: sum(_count(pattern, root, True) for _, root in DESERIALIZATION_CORPORA)
            for pattern in DESERIALIZATION_PATTERNS}
        measured["deserialization_case_insensitive_gasv"] = sum(
            _count("gASV", root, False) for _, root in DESERIALIZATION_CORPORA)
    attack = os.path.join(ROOT, "datasets", "attack")
    if os.path.isdir(attack):
        scenarios = sorted(os.path.basename(path).split("-")[0]
                           for path in glob.glob(os.path.join(attack, "T*")))
        measured["attack_scenarios"] = scenarios
        measured["attack_scenarios_naming_exfil"] = [
            tech for tech in scenarios if any(tech.startswith(t) for t in EXFIL_TECHNIQUES)]
    return measured


def measured_open_notes() -> dict:
    """The measured line for each open class, rendered from the committed searches.

    The searches need the corpora; the page does not. So they are stored in
    results/class-coverage-searches.json when they can be run, and the page renders
    from that file - otherwise a checkout without datasets would generate a
    different page from the committed one, and a page that changes with the machine
    it is built on is not a page anyone can check.
    """
    notes = {}
    try:
        measured = json.load(open(SEARCHES, encoding="utf-8"))
    except (OSError, ValueError):
        return notes
    found = measured.get("deserialization") or {}
    if found:
        notes["Web: insecure deserialization"] = (
            "  Measured, case-sensitively: %s across the CSIC captures, the Acunetix scan\n"
            "  log and the benign HTTP sample. The same search for gASV ignoring case finds\n"
            "  %d, all of them inside the benign email domain drogasvirtuales - which is why a\n"
            "  four-character base64 prefix has to be searched case-sensitively and anchored,\n"
            "  and why the hits are opened before they are counted."
            % (", ".join("%s %d" % (pattern, hits) for pattern, hits in found.items()),
               measured.get("deserialization_case_insensitive_gasv", 0)))
    scenarios = measured.get("attack_scenarios") or []
    if scenarios:
        named = measured.get("attack_scenarios_naming_exfil") or []
        notes["Exfiltration"] = (
            "  Measured: %d ATT&CK scenarios are in the corpus and %d of them name T1041,\n"
            "  T1048 or T1567 (%s)." % (len(scenarios), len(named), ", ".join(named) or "none"))
    return notes


def build():
    by_tech, by_id = rules_by_technique()
    tested = tested_ids()
    rows, counts = [], {"covered": 0, "untested": 0, "uncovered": 0}
    for name, techniques, web_rules in CLASSES:
        ids = sorted({rid for tech in techniques for rid in by_tech.get(tech, [])} | set(web_rules))
        ids = [rid for rid in ids if rid in by_id]
        with_sample = [rid for rid in ids if rid in tested]
        status = classify(ids, tested)
        if status == "not covered":
            counts["uncovered"] += 1
        elif status == "covered":
            counts["covered"] += 1
        else:
            counts["untested"] += 1
        rows.append({"class": name, "techniques": techniques, "rules": ids,
                     "tested": with_sample, "status": status})
    return rows, counts


def render(rows, counts) -> str:
    out = [HEADER, ""]
    out.append("| | |")
    out.append("| --- | --- |")
    out.append("| Classes in this matrix | %d |" % len(rows))
    out.append("| Covered, with a real sample | **%d** |" % counts["covered"])
    out.append("| Covered, no real sample (counted as uncovered) | **%d** |" % counts["untested"])
    out.append("| Not covered | **%d** |" % counts["uncovered"])
    out.append("")
    out.append("## The matrix")
    out.append("")
    out.append("| Attack class | ATT&CK | Rule | Fires on a real sample | Status |")
    out.append("| --- | --- | --- | --- | --- |")
    for row in rows:
        tech = ", ".join("[%s](https://attack.mitre.org/techniques/%s/)" % (t, t.replace(".", "/"))
                         for t in row["techniques"]) or "-"
        if not row["rules"]:
            rules, proof = "**none**", "-"
        else:
            rules = ", ".join(row["rules"])
            proof = ", ".join(row["tested"]) if row["tested"] else "**no real sample**"
        out.append("| %s | %s | %s | %s | %s |" % (row["class"], tech, rules, proof, row["status"]))
    out.append("")
    out.append("## What this does not claim")
    out.append("")
    out.append("A covered class means one rule fires on one real sample of it. It is not a")
    out.append("statement that every variant is caught: `docs/REQUEST-PROFILE.md` counts the")
    out.append("requests this rule set still misses on CSIC and says why. A class marked *not")
    out.append("covered* is a boundary, not a bug report: the parser reads the format and the")
    out.append("rule has not been written yet.")
    out.append("")
    open_rows = [row for row in rows if row["status"] != "covered"]
    unexplained = [row["class"] for row in open_rows if row["class"] not in OPEN_NOTES]
    if unexplained:
        raise SystemExit("open class with no explanation: %s" % ", ".join(unexplained))
    out.append("## Why %s classes are still open, and what would close them"
               % NUMWORD.get(len(open_rows), str(len(open_rows))))
    out.append("")
    out.append("Each was looked for in the corpora this repository already carries and not")
    out.append("found, which is why no rule was written for it: a rule with no real sample is a")
    out.append("guess with a rule file around it.")
    out.append("")
    for row in open_rows:
        out.append(OPEN_NOTES[row["class"]])
        measured = measured_open_notes().get(row["class"])
        if measured:
            out.append(measured)
    out.append("")
    out.append(LNX_SHAPE)
    out.append("")
    return "\n".join(out)


def open_class_names(rows):
    """The classes no tested rule covers, as the page should name them."""
    names = []
    for row in rows:
        if row["status"] == "covered":
            continue
        name = row["class"][len("Web: "):] if row["class"].startswith("Web: ") else row["class"]
        first = name.split(" ")[0]
        # An acronym keeps its case: "LDAP / XPath injection", not "lDAP".
        if first.isupper() or any(ch.isupper() for ch in first[1:]):
            names.append(name)
        else:
            names.append(name[0].lower() + name[1:])
    return names


def index_sentence(rows) -> str:
    """The limits sentence on index.html, built from the matrix rather than typed."""
    names = open_class_names(rows)
    word = NUMWORD.get(len(names), str(len(names)))
    ruleless = sum(1 for row in rows if row["status"] == "not covered")
    untested = sum(1 for row in rows if row["status"] == "covered, untested")
    if not names:
        head = "Every attack class in the matrix is covered by a rule that fires on a real sample."
        tail = ""
    elif len(names) == 1:
        head = "One attack class is not covered by a rule that has fired on a real sample: %s." % names[0]
        tail = ""
    else:
        head = "%s attack classes are not covered by a rule that has fired on a real sample: %s and %s." % (
            word.capitalize(), ", ".join(names[:-1]), names[-1])
        tail = ""
    if names and ruleless and untested:
        tail = (" %s have no rule at all, and %s has a rule that has never fired on a real "
                "sample, so a capture that exercises any of them proves nothing. "
                % (NUMWORD.get(ruleless, str(ruleless)).capitalize(),
                   NUMWORD.get(untested, str(untested))))
    elif names and ruleless and not untested:
        tail = (" No rule targets any of them, so a capture that exercises one comes back with "
                "nothing for that class. ")
    elif names and untested and not ruleless:
        tail = (" The rule for %s has never fired on a real sample, so it proves nothing yet. "
                % ("them" if untested > 1 else "it"))
    return ("<li>%s%s"
            '<a href="./docs/CLASS-COVERAGE.md">The class matrix</a> lists every class, the rule '
            "that covers it, and whether that rule fires on a real sample - and a rule with no "
            "real sample is counted as uncovered there, not as coverage.</li>" % (head, tail))


def sync_index(rows, write: bool) -> str | None:
    """Keep the limits sentence on index.html in step with the matrix."""
    with open(INDEX, "r", encoding="utf-8") as handle:
        page = handle.read()
    # The sentence is the one limits item that links to the class matrix, so the
    # link finds it whatever the wording around it says.
    at = page.find("./docs/CLASS-COVERAGE.md")
    if at == -1:
        return "index.html has no attack-class limits sentence to keep in step"
    start = page.rfind("<li>", 0, at)
    end = page.find("</li>", at)
    if start == -1 or end == -1:
        return "index.html: could not isolate the attack-class limits sentence"
    end += len("</li>")
    want = index_sentence(rows)
    if page[start:end] == want:
        return None
    if not write:
        return "index.html names the wrong open classes; run --write"
    with open_atomic(INDEX, "w", encoding="utf-8") as handle:
        handle.write(page[:start] + want + page[end:])
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--out", default=None,
                    help="the artefact to compare against (default: the committed one)")
    args = ap.parse_args()
    target = args.out or OUT
    if not (args.write or args.check):
        ap.error("pass --write or --check")
    rows, counts = build()
    text = render(rows, counts)
    if args.write:
        # The searches need the corpora; store them so the page renders the same
        # anywhere. Written before the page so the page renders from the new file.
        searches = compute_searches()
        if searches:
            with open_atomic(SEARCHES, "w", encoding="utf-8") as handle:
                json.dump(searches, handle, indent=2, sort_keys=True)
                handle.write("\n")
            text = render(rows, counts)
        with open_atomic(args.out or OUT, "w", encoding="utf-8") as handle:
            handle.write(text)
        print("wrote %s: %d covered, %d covered-untested, %d not covered"
              % (OUT, counts["covered"], counts["untested"], counts["uncovered"]))
        problem = sync_index(rows, write=True)
        if problem:
            print(problem)
            return 1
        print("index.html names the open classes from the matrix: %d of %d"
              % (counts["untested"] + counts["uncovered"], len(rows)))
        return 0
    try:
        with open(target, "r", encoding="utf-8") as handle:
            current = handle.read()
    except OSError:
        print("docs/CLASS-COVERAGE.md is missing; run --write")
        return 1
    if current != text:
        print("docs/CLASS-COVERAGE.md does not match the rules; run --write")
        return 1
    problem = sync_index(rows, write=False)
    if problem:
        print(problem)
        return 1
    print("class coverage matches the tree: %d covered, %d covered-untested, %d not covered,"
          " and index.html names the open ones" % (counts["covered"], counts["untested"],
                                                   counts["uncovered"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
