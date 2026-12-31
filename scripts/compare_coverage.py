"""Compare detection coverage against SigmaHQ, Splunk Security Content and Zeek.

Every number here is counted from the rule files, not from what the projects say about
themselves. Each set is read with the shape it actually ships:

  SigmaHQ      one YAML per rule, technique ids as `attack.tNNNN[.NNN]` tags
  Splunk       one YAML per analytic, technique ids as `mitre_attack_id` entries
  Zeek         scripts, with no ATT&CK mapping at all - counted, and said so
  LogHawk      rules/*.json, technique ids on each rule

The three upstream repositories are not vendored here: they are cloned at the pinned
commits in docs/upstream-pins.json and passed as paths. The page records the commit each
count came from, because a comparison without the version of the other side is a claim
about "Sigma" rather than about a rule set.

    python scripts/compare_coverage.py --sigma /tmp/cmp/sigma --splunk /tmp/cmp/sc \\
        --zeek /tmp/cmp/zeek                 # write docs/COMPARISON-COVERAGE.md
    python scripts/compare_coverage.py ... --check    # fail when the page is stale
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "docs", "COMPARISON-COVERAGE.md")
PINS = os.path.join(ROOT, "docs", "upstream-pins.json")
ARTIFACT = os.path.join(ROOT, "docs", "data", "upstream-techniques.json")
RULES = os.path.join(ROOT, "rules")

TECHNIQUE = re.compile(r"\b[Tt](\d{4})(?:\.(\d{3}))?\b")
SIGMA_TAG = re.compile(r"^\s*-\s*attack\.t(\d{4})(?:\.(\d{3}))?\s*$", re.IGNORECASE)
SPLUNK_ID = re.compile(r"^\s*-\s*(T\d{4}(?:\.\d{3})?)\s*$")


def commit_of(path: str) -> str:
    try:
        # The full sha, not the short one: CI fetches these commits by ref, and git
        # cannot fetch a short sha from a remote - "couldn't find remote ref 7e5653f".
        run = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=15)
        return run.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def loghawk_techniques() -> dict:
    found = {}
    for path in sorted(glob.glob(os.path.join(RULES, "*.json"))):
        with open(path, encoding="utf-8") as handle:
            rules = json.load(handle)
        entries = rules if isinstance(rules, list) else rules.get("rules", [])
        for rule in entries:
            # LogHawk stores techniques as objects under "mitre", with the id inside.
            for item in rule.get("mitre") or rule.get("techniques") or []:
                technique = item.get("id") if isinstance(item, dict) else item
                if technique:
                    found.setdefault(str(technique).upper(), set()).add(
                        rule.get("id", os.path.basename(path)))
    return found


def sigma_techniques(root: str) -> tuple:
    found, files = {}, 0
    for path in glob.glob(os.path.join(root, "rules", "**", "*.yml"), recursive=True):
        files += 1
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = SIGMA_TAG.match(line)
                if match:
                    found.setdefault("T%s%s" % (match.group(1), "." + match.group(2) if match.group(2) else ""),
                                     set()).add(os.path.basename(path))
    return found, files


def splunk_techniques(root: str) -> tuple:
    found, files = {}, 0
    in_block = False
    for path in glob.glob(os.path.join(root, "detections", "**", "*.yml"), recursive=True):
        files += 1
        in_block = False
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("mitre_attack_id:"):
                    in_block = True
                    continue
                if in_block:
                    match = SPLUNK_ID.match(line)
                    if match:
                        found.setdefault(match.group(1), set()).add(os.path.basename(path))
                    elif line.strip() and not line.startswith(" "):
                        in_block = False
    return found, files


def zeek_scripts(root: str) -> tuple:
    scripts = glob.glob(os.path.join(root, "scripts", "**", "*.zeek"), recursive=True)
    mapped = 0
    for path in scripts:
        with open(path, encoding="utf-8", errors="replace") as handle:
            head = handle.read(4000)
        if "mitre" in head.lower() and TECHNIQUE.search(head):
            mapped += 1
    return len(scripts), mapped


def sources_from_trees(args) -> dict:
    """Count the three upstream trees, for the CI check and for a refresh."""
    sigma, sigma_files = sigma_techniques(args.sigma)
    splunk, splunk_files = splunk_techniques(args.splunk)
    zeek_scripts_count, zeek_mapped = zeek_scripts(args.zeek)
    return {
        "sigma": sigma,
        "sigma_files": sigma_files,
        "splunk": splunk,
        "splunk_files": splunk_files,
        "zeek_scripts": zeek_scripts_count,
        "zeek_mapped": zeek_mapped,
        "commits": {
            "sigma": commit_of(args.sigma)[:7],
            "splunk": commit_of(args.splunk)[:7],
            "zeek": commit_of(args.zeek)[:7],
        },
    }


def sources_from_artifact() -> dict:
    """The upstream side as last verified against the pins, with no clones needed."""
    with open(ARTIFACT, encoding="utf-8") as handle:
        data = json.load(handle)
    return {
        "sigma": data["sigma"],
        "sigma_files": data["sigma_files"],
        "splunk": data["splunk"],
        "splunk_files": data["splunk_files"],
        "zeek_scripts": data["zeek_scripts"],
        "zeek_mapped": data["zeek_mapped"],
        "commits": data["commits"],
    }


def _count(container, technique) -> int:
    """A technique's count, whether the container holds sets (trees) or ints (artifact)."""
    value = container.get(technique)
    return len(value) if isinstance(value, (set, list, tuple)) else int(value or 0)


def build(upstream) -> str:
    mine = loghawk_techniques()
    sigma, sigma_files = upstream["sigma"], upstream["sigma_files"]
    splunk, splunk_files = upstream["splunk"], upstream["splunk_files"]
    zeek_scripts_count, zeek_mapped = upstream["zeek_scripts"], upstream["zeek_mapped"]

    universe = set(mine) | set(sigma) | set(splunk)
    only_mine = sorted(set(mine) - set(sigma) - set(splunk))
    sigma_not_mine = sorted(set(sigma) - set(mine))
    both = sorted(set(mine) & set(sigma))

    lines = []
    add = lines.append
    add("# Detection coverage compared with SigmaHQ, Splunk and Zeek")
    add("")
    add("Generated by `scripts/compare_coverage.py`. Every count is read from the rule")
    add("files at the commits below, not from what the projects say about themselves.")
    add("Do not edit by hand: `--check` fails when this page and those trees disagree.")
    add("")
    add("| Source | Commit | Shape counted |")
    add("| --- | --- | --- |")
    add("| SigmaHQ/sigma | `%s` | %d rule file(s) with `attack.tNNNN` tags |"
        % (upstream["commits"]["sigma"], sigma_files))
    add("| splunk/security_content | `%s` | %d analytic(s) with `mitre_attack_id` |"
        % (upstream["commits"]["splunk"], splunk_files))
    add("| zeek/zeek | `%s` | %d `.zeek` script(s), %d carrying an ATT&CK id |"
        % (upstream["commits"]["zeek"], zeek_scripts_count, zeek_mapped))
    # Distinct rules, not (rule, technique) pairs: a rule mapped to two techniques
    # was counted twice, so the row said 64 rules for a 60-rule set.
    add("| Samrudh2006/loghawk | this tree | %d rule(s) across %d technique(s) |"
        % (len({rule for rules in mine.values() for rule in rules}), len(mine)))
    add("")
    add("## What the numbers are, and what they are not")
    add("")
    add("A technique counts as covered by a project when a rule in that project carries its")
    add("id. That is a count of written detections, not of detections that work: a Sigma")
    add("rule covers a technique only where a backend can run it, and a Splunk analytic only")
    add("with the data model it names. LogHawk's own column is its rule set; what those rules")
    add("measured is in `eval/results.json`, not here.")
    add("")
    add("**Zeek is the important row.** It publishes no ATT&CK mapping, so it cannot be")
    add("compared by technique at all, and this page does not pretend otherwise. Zeek is a")
    add("data source and a protocol parser; comparing it to a detection rule set by technique")
    add("count would be comparing two different things.")
    add("")
    add("## Coverage by technique")
    add("")
    add("| Technique | LogHawk | SigmaHQ | Splunk |")
    add("| --- | --- | --- | --- |")
    for technique in sorted(universe):
        add("| %s | %s | %s | %s |"
            % (technique,
               "%d rule(s)" % len(mine[technique]) if technique in mine else "-",
               "%d rule(s)" % _count(sigma, technique) if technique in sigma else "-",
               "%d analytic(s)" % _count(splunk, technique) if technique in splunk else "-"))
    add("")
    add("## The gaps, both ways")
    add("")
    add("**%d technique(s) LogHawk covers that neither SigmaHQ nor Splunk Security Content "
        "carries:**" % len(only_mine))
    add("")
    if only_mine:
        add(", ".join("`%s`" % technique for technique in only_mine))
    else:
        add("None.")
    add("")
    add("**%d technique(s) SigmaHQ carries that LogHawk does not.** The table above is the "
        "full list: every technique in any of the three sets, with which project carries "
        "it, so this section does not repeat it as a wall of ids." % len(sigma_not_mine))
    add("")
    add("**%d technique(s) both carry:**" % len(both))
    add("")
    if both:
        add(", ".join("`%s`" % technique for technique in both))
    add("")
    add("The gap lists are the useful part. A technique only LogHawk carries is one where")
    add("the public rule sets are silent and this repository wrote something; a technique")
    add("only Sigma carries is one where an analyst running LogHawk is blind. Both are")
    add("reasons to read the rule, not to trust the count.")
    add("")
    add("Two facts about the numbers above, so they are not read as a scoreboard:")
    add("")
    add("- SigmaHQ is a translation target for many backends: %d technique(s) carry a Sigma"
        % len(sigma_not_mine))
    add("  rule and no LogHawk rule. How many of those are impossible for a log-file tool and")
    add("  how many are simply unwritten is not measured here - `docs/ATTACK-MATRIX.md` lists")
    add("  the 12 this repository holds out deliberately, and the rest are unclassified.")
    add("- The comparison counts written rules, not working ones. A Sigma rule is a")
    add("  technique only on a backend that can run it; a Splunk analytic only with the data")
    add("  model it names; a LogHawk rule only on the log source it matches.")
    add("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="compare detection coverage with the pinned upstream rule sets")
    parser.add_argument("--sigma", default="")
    parser.add_argument("--splunk", default="")
    parser.add_argument("--zeek", default="")
    parser.add_argument("--check", action="store_true",
                        help="fail when the page does not match the trees given")
    parser.add_argument("--check-local", action="store_true",
                        help="fail when the page does not match the artifact and rules/, no network")
    parser.add_argument("--write-artifact", action="store_true",
                        help="also rewrite docs/data/upstream-techniques.json from the trees")
    parser.add_argument("--out", default=None,
                        help="the artefact to compare against (default: the committed one)")
    args = parser.parse_args()
    target = args.out or OUT

    if args.sigma or args.splunk or args.zeek:
        for path in (args.sigma, args.splunk, args.zeek):
            if not os.path.isdir(path):
                print("cannot count: %r is not a directory" % path, file=sys.stderr)
                return 2
        upstream = sources_from_trees(args)
        if args.write_artifact:
            with open_atomic(ARTIFACT, "w", encoding="utf-8") as handle:
                json.dump({
                    "note": (
                        "The upstream side of docs/COMPARISON-COVERAGE.md, counted from the "
                        "commits below. scripts/compare_coverage.py rebuilds the page from this "
                        "file and rules/ with no network; regenerate both together when the pins "
                        "move."
                    ),
                    "verified_at": __import__("datetime").date.today().isoformat(),
                    "commits": upstream["commits"],
                    "zeek_scripts": upstream["zeek_scripts"],
                    "zeek_mapped": upstream["zeek_mapped"],
                    "sigma_files": upstream["sigma_files"],
                    "splunk_files": upstream["splunk_files"],
                    "sigma": upstream["sigma"],
                    "splunk": upstream["splunk"],
                    "loghawk_when_read": {},
                }, handle, indent=1, sort_keys=True)
                handle.write("\n")
            print("wrote %s" % ARTIFACT)
    else:
        if not os.path.exists(ARTIFACT):
            print("no upstream artifact at %s and no trees given; pass --sigma --splunk --zeek"
                  % ARTIFACT, file=sys.stderr)
            return 2
        upstream = sources_from_artifact()

    page = build(upstream)
    if args.check or args.check_local:
        try:
            with open(target, encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            print("docs/COMPARISON-COVERAGE.md is missing; run scripts/compare_coverage.py",
                  file=sys.stderr)
            return 1
        if current != page:
            print("docs/COMPARISON-COVERAGE.md is stale; run scripts/compare_coverage.py",
                  file=sys.stderr)
            return 1
        print("COMPARISON-COVERAGE.md matches %s" % (
            "the three upstream trees" if args.check else "the pinned artifact and rules/"))
        return 0

    with open_atomic(OUT, "w", encoding="utf-8") as handle:
        handle.write(page)
    print("wrote docs/COMPARISON-COVERAGE.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
