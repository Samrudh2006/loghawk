#!/usr/bin/env python3
"""Prove the guards can fail: plant one fault per guard, require it to refuse.

A guard that cannot fail is a script that prints OK. check_checks_can_fail.py proves the
generators' --check reject a broken artefact; this proves the check_*.py guards themselves
refuse a tree that disagrees with its record. It is the same shape as the other
repositories' fault harness: one case per guard, the fault planted in a scratch copy of
the tree, a non-zero exit required, and a crash rejected - a guard that dies on the fault
has not shown it rejects one.

The census is every guard in scripts/check_*.py, in one of three states, and the total is
printed so a guard added tomorrow shows up as a number rather than as silence:

* planted here - the fault is in CASES below and the guard refused it;
* proved by a unit test - the test plants the fault and asserts the guard's own non-zero
  exit (TEST_PROVED names the test and its line, and the line is re-read on every run);
* declared - a runner or a harness whose failure path is the other two lists, with the
  reason written down. Nothing is declared for want of a browser, a network or a capture:
  a case may start a local server over the scratch tree (check_served_files) or drive a
  real Chrome (check_cta_states, check_design_items), and those cases skip with a reason
  on a box without the instrument rather than turning the census into an exemption.

A test that runs the guard on a healthy tree and asserts 0 is the pass half of the claim,
not the refusal half, so it puts the guard in CASES rather than in TEST_PROVED.

    python3 scripts/check_guards_fail.py
    python3 scripts/check_guards_fail.py --list
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from loghawk.atomic_io import write_text  # noqa: E402  - the tree's writers go through it

PY = sys.executable


class MutationNotFound(Exception):
    pass


def replace_once(old: str, new: str):
    def mutate(text: str):
        if old not in text:
            raise MutationNotFound(old[:60])
        return text.replace(old, new, 1), "%s -> %s" % (old[:40], new[:40])
    return mutate


def replace_digest_with_zeros(text: str):
    """The record's own digest, replaced with zeros. The value is read, never typed."""
    import re
    match = re.search(r'"digest": "([0-9a-f]{16})"', text)
    if not match:
        raise MutationNotFound('a build record with a 16-hex digest')
    return (text.replace(match.group(1), "0" * 16, 1),
            "digest %s -> %s" % (match.group(1), "0" * 16))


def new_file(text: str):
    """A fault that is a file that was not there: a test only pytest can collect."""
    return ("def test_planted_pytest_only():\n    assert True\n",
            "a module-level test function unittest cannot see")


new_file.creates = True


def delete_file(note: str):
    """A fault that is a file the server cannot hand over: the path the page fetches is gone."""
    def mutate(text: str):
        return "", note
    mutate.deletes = True
    return mutate


def served_locally(mutate):
    """A case whose command names {base}: the guard fetches a local server over the scratch tree.

    check_served_files exists because a tree check cannot see a hosting rule, so it fetches. The
    fault that proves it is a path the page asks for that the server answers 404 for - which needs
    a server, not the deployed site. The base is filled in per run, and the case is skipped with a
    reason if no browser is needed but a socket cannot be bound.
    """
    mutate.serves = True
    return mutate


def needs_browser(mutate):
    """A case whose guard drives a real Chrome: it can only be decided where one is installed."""
    mutate.browser = True
    return mutate


def new_file_with(text: str, note: str):
    """A fault planted as a new script: the guard has to see a file that is not here today."""
    def mutate(_text: str):
        return text, note
    mutate.creates = True
    return mutate


def with_files(mutate, files):
    """A fault that is more than one file: the edit, plus fixtures the guard needs to see it.

    check_parser_patterns only examines a parser when a capture is present, and the captures are
    fetched rather than committed. The fault is a pattern that can never match, which is only
    visible once a line that matches it exists - so the case plants a one-line capture too.
    """
    mutate.files = files
    return mutate


def symlink_in_index(target: str, note: str):
    """A fault that is a tracked symlink: the index has to carry mode 120000."""
    def mutate(_text: str):
        return "", note
    mutate.symlink = target
    return mutate


def append_text(extra: str):
    def mutate(text: str):
        return text + extra, "appended %r" % extra[:40]
    return mutate


# The name is composed rather than spelled: this file is a scripts/check_*.py, so a name written
# out here is a file the guard sees named with --check and counts as the caller that runs it.
def stale_number(pattern: str, replacement: str):
    """A fault that changes a number the file states, without naming the number here.

    The test count moves every time a test is added, so a mutation written as "**869 tests**"
    would stop applying and read as a broken case. The pattern finds whatever the file says now.
    """
    def mutate(text: str):
        match = re.search(pattern, text)
        if not match:
            raise MutationNotFound(pattern)
        old = match.group(1)
        return (text[:match.start(1)] + replacement + text[match.end(1):],
                "%s -> %s" % (old, replacement))
    return mutate


PLANTED_CHECK_HOST = os.path.join("scripts", "bench_" + "planted.py")

CASES = [
    ("check_display_conflicts: a selector that is grid in one rule and block in another",
     "index.html",
     replace_once(".stats{display:grid;", ".stats{display:grid}.stats{display:block;"),
     [PY, "scripts/check_display_conflicts.py"]),
    ("check_theme_tokens: a dark-theme token missing",
     "index.html",
     replace_once("--bg:#0c1412;", ""),
     [PY, "scripts/check_theme_tokens.py"]),
    ("check_header_svg: a drawn number the figure does not state",
     "docs/img/loghawk-header.svg",
     replace_once(">74</text>", ">75</text>"),
     [PY, "scripts/check_header_svg.py"]),
    ("check_jsonld_labels: a JSON-LD number the figure does not state",
     "facts.html",
     replace_once('"value": "61,065"', '"value": "61,066"'),
     [PY, "scripts/check_jsonld_labels.py"]),
    ("check_facts_attack_row: an ATT&CK row number the result file does not carry",
     "facts.html",
     replace_once("20 scenarios, 19 evaluable", "21 scenarios, 19 evaluable"),
     [PY, "scripts/check_facts_attack_row.py"]),
    ("check_rule_samples: a rule-sample count the tree does not produce",
     "results/rule-samples.json",
     replace_once('"pinned": 71', '"pinned": 72'),
     [PY, "scripts/check_rule_samples.py"]),
    ("check_scale: a number in the scale page its record does not carry",
     "docs/SCALE.md",
     replace_once("| Lines | 1,000,000 |", "| Lines | 1,000,001 |"),
     [PY, "scripts/check_scale.py"]),
    ("check_ci_parity: a workflow running a check the local runner never runs",
     ".github/workflows/ci.yml",
     append_text("\n      - name: planted\n        run: python3 scripts/check_planted_missing.py\n"),
     [PY, "scripts/check_ci_parity.py"]),
    ("check_shared_guards: an svg number no claim accounts for",
     "docs/img/loghawk-header.svg",
     replace_once(">74</text>", ">999</text>"),
     [PY, "scripts/check_shared_guards.py"]),
    ("check_generated_artifacts: a facts page citing a commit that is not the result's",
     "facts.html",
     replace_once("committed at <code>d712c0e</code>", "committed at <code>0000000</code>"),
     [PY, "scripts/check_generated_artifacts.py"]),
    # A test pytest collects and unittest cannot see: a module-level test function is
    # invisible to unittest discover, which is the divergence this guard exists for.
    ("check_test_runner_parity: a test pytest collects and unittest cannot see",
     "tests/test_planted_parity.py",
     new_file,
     [PY, "scripts/check_test_runner_parity.py"]),
    # The guards a test names but only ever runs on a healthy tree: the test asserts the
    # guard exits 0, which is the pass half of the claim and not the refusal half.
    ("check_assets: a page asking for a file the repository does not carry",
     "index.html",
     replace_once('src="./docs/screen-console.png"',
                  'src="./docs/screen-console-planted.png"'),
     [PY, "scripts/check_assets.py"]),
    ("check_cited_sources: a page citing a result file git does not track",
     "README.md",
     append_text("\nThe sweep writes `eval/results/planted.json`.\n"),
     [PY, "scripts/check_cited_sources.py"]),
    # The digest is a value the page rotates every time it changes, so the plant reads it from the
    # record rather than naming it: a hard-coded one stops finding what to break the first time the
    # page is edited, and the harness reports that as the guard failing.
    ("check_build_stamp: a build record whose digest is not the page's",
     "build.json",
     replace_digest_with_zeros,
     [PY, "scripts/check_build_stamp.py"]),
    ("check_advertised_commands: a command the page shows that the CLI refuses",
     "index.html",
     replace_once("loghawk detect ./logs --rules rules/ --ticket",
                  "loghawk detect ./logs --rules rules/ --errors --ticket"),
     [PY, "scripts/check_advertised_commands.py"]),
    ("check_page_completeness: a served page that lost its closing tag",
     "index.html",
     replace_once("</html>\n", ""),
     [PY, "scripts/check_page_completeness.py"]),
    ("check_rule_count: a published count the rule set does not hold",
     "README.md",
     replace_once("74 rules ship in `rules/`", "75 rules ship in `rules/`"),
     [PY, "scripts/check_rule_count.py"]),
    ("check_parser_count: a parser sentence the registry does not match",
     "facts.html",
     replace_once("10 formats through 8 parsers", "11 formats through 8 parsers"),
     [PY, "scripts/check_parser_count.py"]),
    ("check_rate_denominators: a denominator the record does not carry",
     "eval/unseen.json",
     replace_once('"events": 249597', '"events": 249598'),
     [PY, "scripts/check_rate_denominators.py"]),
    ("check_sigma_pair: the Sigma pair stated in a shape the summary does not produce",
     "index.html",
     replace_once("Sigma &middot; 74/74", "Sigma &middot; 74/73"),
     [PY, "scripts/check_sigma_pair.py", "--check"]),
    ("check_sigma_interop: a Sigma pair the committed measurement does not carry",
     "index.html",
     replace_once("Sigma &middot; 74/74", "Sigma &middot; 73/74"),
     [PY, "scripts/check_sigma_interop.py"]),
    ("check_workflows_parse: a workflow with a duplicate key",
     ".github/workflows/ci.yml",
     append_text("\njobs2: {}\njobs2: {}\n"),
     [PY, "scripts/check_workflows_parse.py"]),
    ("check_exit_codes: an exit-2 site with no argparse parser and no register entry",
     "scripts/check_scale.py",
     append_text("\n\ndef _planted():\n    sys.exit(2)\n"),
     [PY, "scripts/check_exit_codes.py"]),
    ("check_test_literals: a test asserting a number a figure also publishes",
     "tests/test_cited_sources.py",
     append_text("\n\n    def test_planted_literal(self):\n        self.assertEqual(74, 74)\n"),
     [PY, "scripts/check_test_literals.py"]),
    ("check_chart_coverage: a chart that is not what its builder draws",
     "docs/charts/comparison.svg",
     replace_once("</svg>", "<!-- planted --></svg>"),
     [PY, "scripts/check_chart_coverage.py"]),
    ("check_published_analyses: a published result its writer no longer produces",
     "results/rule-samples.json",
     replace_once('"pinned": 71', '"pinned": 72'),
     [PY, "scripts/check_published_analyses.py"]),
    ("check_checks_are_invoked: a script with a --check nothing runs",
     PLANTED_CHECK_HOST,
     new_file_with('import argparse\n\nparser = argparse.ArgumentParser()\n'
                   'parser.add_argument("--check", action="store_true")\n',
                   "a --check no guard, test or runner reaches"),
     [PY, "scripts/check_checks_are_invoked.py"]),
    ("check_write_has_check: a committed writer with no --check",
     "scripts/planted_writer.py",
     # open_atomic, not a write-mode open: a write-mode open in this file is itself a fault that
     # check_atomic_writes refuses, and the census in this file would then be the only red guard.
     new_file_with('import os\n\nfrom loghawk.atomic_io import open_atomic\n\n'
                   'ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))\n'
                   'OUT = os.path.join(ROOT, "results", "planted.json")\n\n\n'
                   'def main():\n    with open_atomic(OUT, "w") as handle:\n'
                   '        handle.write("{}\\n")\n    return 0\n',
                   "a script writing a committed artefact and offering no --check"),
     [PY, "scripts/check_write_has_check.py"]),
    # The declared list, split: these need a fixture rather than an exemption.
    ("check_unnamed_guards: a guard no workflow names that fails", "scripts/check_planted_bad.py",
     new_file_with('import sys\n\nprint("FAIL planted")\nsys.exit(1)\n',
                   "a guard that exits 1 and no workflow names"),
     [PY, "scripts/check_unnamed_guards.py", "--only", "check_planted_bad"]),
    ("check_served_files: a path the page fetches that the server answers 404 for",
     "samples/windows-security-sample.txt",
     served_locally(delete_file("a runtime-fetched file the server no longer serves")),
     [PY, "scripts/check_served_files.py", "--base", "{base}"]),
    ("check_cta_states: a call-to-action rule that is not on the page", "index.html",
     needs_browser(replace_once(".btn:hover{", ".btn-planted:hover{")),
     [PY, "scripts/check_cta_states.py"]),
    ("check_design_items: a grid that is not the twelve tracks the page states", "index.html",
     needs_browser(replace_once("grid-template-columns:repeat(12,minmax(0,1fr));",
                                "grid-template-columns:1fr;")),
     [PY, "scripts/check_design_items.py"]),
    ("check_csic_engine: a capture that is not the one the recorded recall came from",
     "datasets/raw/csic/anomalousTrafficTest.txt",
     with_files(new_file_with("GET /index.html HTTP/1.0\nUser-Agent: planted\n"
                              "Host: example.invalid\n\n",
                              "a capture the committed CSIC recall was not measured on"),
                [("datasets/raw/csic/normalTrafficTest.txt",
                  "GET /index.html HTTP/1.0\nUser-Agent: planted\nHost: example.invalid\n\n")]),
     [PY, "scripts/check_csic_engine.py"]),
    ("check_many_files: a benchmark page that is not its measurement", "docs/MANY-FILES.md",
     replace_once("1995", "1996"),
     [PY, "scripts/check_many_files.py"]),
    ("check_readme_render: a pipe row that is not in a table", "README.md",
     append_text("\n| a | b |\n"),
     [PY, "scripts/check_readme_render.py", "--offline"]),
    ("check_phone_charts: a phone drawing that is not a fresh draw", "docs/charts/comparison-390.svg",
     replace_once("</svg>", "<!-- planted --></svg>"),
     [PY, "scripts/check_phone_charts.py"]),
    ("check_auth_syslog: a capture that is not the one the number came from",
     "datasets/raw/elastic/auth.log",
     new_file_with("Jan  1 00:00:00 host sshd[1]: Failed password for root from 10.0.0.9 "
                   "port 22 ssh2\n", "a capture the committed measurement was not taken from"),
     [PY, "scripts/check_auth_syslog.py"]),
    ("check_parser_patterns: a pattern that can never match after the prefix is stripped",
     "loghawk/parsers/syslog.py",
     with_files(append_text('\nPLANTED_RE = re.compile(r"CRON\\[\\d+\\]: planted")\n\n\n'
                            'def _planted_check(message):\n    return PLANTED_RE.search(message)\n'),
                [("datasets/raw/syslog/Linux_2k.log",
                  "Jan  1 00:00:00 host CRON[2623]: planted job\n")]),
     [PY, "scripts/check_parser_patterns.py"]),
    ("check_test_count: a test count the suite does not collect",
     "README.md",
     stale_number(r"\*\*(\d[\d,]*) tests\*\*", "1 test"),
     [PY, "scripts/check_test_count.py"]),
    ("check_tracked_symlinks: a link under datasets/ in the index",
     "datasets/planted-link",
     symlink_in_index("/tmp", "a symlink to this machine's corpus, staged like git add -A stages it"),
     [PY, "scripts/check_tracked_symlinks.py"]),
]

DECLARED = {
    "check_guards_fail": "this harness: its failure path is every case below, and a case that "
                         "stops refusing is what it reports",
    "check_all": "the runner itself: every case in this file is its failure path - a guard it runs "
                 "that refuses makes it exit non-zero",
    "check_checks_can_fail": "the generators' own fault harness: its failure path is a generator "
                             "whose --check passes on a broken artefact, which is its case list",
}


# Guards whose failure path a unit test already proves: the test plants the fault and asserts the
# guard's own non-zero exit. A test that only runs the guard on a healthy tree and asserts 0 is the
# pass half of the claim, so it is not here - those guards are in CASES above or DECLARED below.
# Each line is checked when this harness runs: the test file must still carry a failure assertion
# at that line, so a census entry cannot outlive the assertion it names.
TEST_PROVED = {
    "check_atomic_writes": ("tests/test_atomic_writes.py", 117,
                            "test_the_guard_rejects_a_tree_that_writes_in_place"),
    "check_checkout_bytes": ("tests/test_checkout_bytes.py", 47, "test_a_conversion_policy_fails"),
    "check_commit_identity": ("tests/test_commit_script.py", 58,
                              "test_a_wrong_identity_is_refused_with_the_value_named"),
    "check_doi": ("tests/test_doi.py", 47, "test_another_projects_doi_fails"),
    "check_page": ("tests/test_page_numbers.py", 117,
                   "test_the_guard_fails_when_the_alert_rate_moves"),
    "check_quantity_phrases": ("tests/test_quantity_phrases.py", 57,
                               "test_a_stale_rule_count_fails_by_name"),
    "check_staged": ("tests/test_staged_untracked.py", 39,
                     "test_an_untracked_file_is_named_and_fails"),
    "check_test_count_delta": ("tests/test_test_count_delta.py", 59,
                               "test_a_movement_the_commit_does_not_name_fails"),
    "check_unseen_numbers": ("tests/test_unseen_numbers.py", 39,
                             "test_the_guard_fails_on_a_number_the_run_does_not_produce"),
    "check_worktree_matches_index": ("tests/test_worktree_guard.py", 59,
                                     "test_a_changed_file_fails_and_is_named"),
}

FAILURE_ASSERT = re.compile(r"assertEqual\(\s*1\s*,|assertNotEqual\(\s*0\s*,|"
                            r"assertEqual\([^)]*returncode\s*,\s*1\b|"
                            r"assertNotEqual\([^)]*returncode\s*,\s*0\b")


def census(root: str) -> list:
    """Problems with the census itself: a guard in none of the three states, or a stale line."""
    problems = []
    all_guards = {os.path.basename(path)[:-3]
                  for path in glob.glob(os.path.join(root, "scripts", "check_*.py"))}
    named = {label.split(":")[0] for label, _r, _m, _c in CASES}
    named |= set(TEST_PROVED) | set(DECLARED)
    for guard in sorted(all_guards - named):
        problems.append("%s is a scripts/check_*.py in no state: not planted here, not proved by "
                        "a test, not declared" % guard)
    for guard in sorted(named - all_guards):
        problems.append("%s is named in the census and is not a scripts/check_*.py" % guard)
    for guard, (relative, line, name) in sorted(TEST_PROVED.items()):
        path = os.path.join(root, relative)
        if not os.path.exists(path):
            problems.append("%s: %s names %s, which is not in the tree" % (guard, relative, name))
            continue
        lines = open(path, encoding="utf-8").read().splitlines()
        if line > len(lines):
            problems.append("%s: %s has no line %d" % (guard, relative, line))
            continue
        if not FAILURE_ASSERT.search(lines[line - 1]):
            problems.append("%s: %s:%d no longer asserts a non-zero exit (%s)"
                            % (guard, relative, line, lines[line - 1].strip()[:60]))
        if name not in "\n".join(lines):
            problems.append("%s: %s does not carry the test %s" % (guard, relative, name))
    return problems


def _run(guard_cmd: list, cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run(guard_cmd, cwd=cwd, capture_output=True, text=True, timeout=300)


def _chrome() -> str:
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return ""


class _LocalServer:
    """A server over the scratch tree, so check_served_files can be given a base to fetch."""

    def __init__(self, directory: str):
        import functools
        import http.server
        import threading
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_args):
                """A fetched path is the guard's output, not this harness's: keep it quiet."""

        self.handler = functools.partial(Quiet, directory=directory)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return "http://127.0.0.1:%d/" % self.server.server_address[1]

    def __exit__(self, *_exc):
        self.server.shutdown()
        return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)
    if args.list:
        for label, rel, _m, cmd in CASES:
            print("%-70s %-30s %s" % (label[:70], rel, " ".join(cmd[1:])))
        for guard, (relative, line, name) in sorted(TEST_PROVED.items()):
            print("%-70s %-30s proved by %s:%d %s" % (guard, "a unit test", relative, line, name))
        for guard, reason in sorted(DECLARED.items()):
            print("%-70s %-30s declared: %s" % (guard, "no fault here", reason[:70]))
        return 0

    scratch = tempfile.mkdtemp(prefix="guards-fail-")
    checked, failures, undecided = 0, [], []
    try:
        tree = os.path.join(scratch, "repo")
        # .git comes too: check_generated_artifacts runs stamp_facts.py --check, which reads the
        # commit that last touched the result files.
        shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for label, rel, mutate, cmd in CASES:
            path = os.path.join(tree, rel)
            if not os.path.exists(path) and not getattr(mutate, "creates", False) \
                    and not getattr(mutate, "symlink", None):
                undecided.append("%s: %s is not in the tree" % (label, rel))
                print("skip %s  (%s is not here)" % (label, rel))
                continue
            if getattr(mutate, "symlink", None):
                # A tracked symlink is not a file whose text changes: the index has to carry
                # mode 120000. This used to create the link with os.symlink and stage it with
                # git add, which plants nothing on a runner that cannot create symlinks - git
                # records a regular file, the guard correctly says the tree is clean, and the
                # case reports "PASSED on a planted fault" for a fault that was never planted.
                # So the entry goes into the index directly, and if it does not land the case
                # is cannot-decide rather than a pass.
                _broken, note = mutate("")
                blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=tree,
                                      input="planted link\n", capture_output=True, text=True)
                sha = (blob.stdout or "").strip()
                staged = subprocess.run(
                    ["git", "update-index", "--add", "--cacheinfo",
                     "120000,%s,%s" % (sha, rel)], cwd=tree, capture_output=True, text=True)
                planted = subprocess.run(["git", "ls-files", "-s", "--", rel], cwd=tree,
                                         capture_output=True, text=True)
                try:
                    if staged.returncode != 0 or not planted.stdout.startswith("120000 "):
                        undecided.append(
                            "%s: could not plant a mode-120000 index entry (%s)"
                            % (label, (staged.stderr or planted.stdout or "no output").strip()[:120]))
                        print("CANNOT DECIDE %s  the index entry did not land" % label,
                              file=sys.stderr)
                        continue
                    result = _run(cmd, tree)
                finally:
                    subprocess.run(["git", "update-index", "--force-remove", "--", rel],
                                   cwd=tree, capture_output=True)
                out = (result.stdout or "") + (result.stderr or "")
                if result.returncode == 0:
                    failures.append("%s: the guard passed on a planted fault (%s)" % (label, note))
                    print("FAIL %s  PASSED on a planted fault (%s)" % (label, note), file=sys.stderr)
                    continue
                if result.returncode == 3:
                    undecided.append("%s: exited 3 on a planted fault (%s)" % (label, note))
                    print("CANNOT DECIDE %s  exited 3 (%s)" % (label, note), file=sys.stderr)
                    continue
                checked += 1
                print("ok   %s  (%s)" % (label, note))
                continue
            if not os.path.exists(path):
                # a fault that is a NEW file (a test only pytest collects)
                original = None
            else:
                with open(path, encoding="utf-8") as fh:
                    original = fh.read()
            try:
                broken, note = mutate(original or "")
            except MutationNotFound as exc:
                failures.append("%s: could not find what to break (%s)" % (label, exc))
                print("FAIL %s  could not find what to break (%s)" % (label, exc), file=sys.stderr)
                continue
            if getattr(mutate, "browser", False) and not _chrome():
                undecided.append("%s: no browser here (%s)" % (label, rel))
                print("skip %s  (no browser here)" % label)
                continue
            extra = [(os.path.join(tree, rel_extra), text) for rel_extra, text in
                     getattr(mutate, "files", [])]
            for extra_path, extra_text in extra:
                os.makedirs(os.path.dirname(extra_path), exist_ok=True)
                write_text(extra_path, extra_text)
            deleted = None
            if getattr(mutate, "deletes", False):
                # A fault that is an absence: the file the page fetches is not on the server.
                # Kept as a copy beside the tree and put back with shutil.copyfile, because a
                # write-mode open here is itself a fault check_atomic_writes refuses - the same
                # lesson as the planted writer above.
                deleted = path + ".planted-away"
                shutil.copyfile(path, deleted)
                os.unlink(path)
            else:
                write_text(path, broken)
            served = _LocalServer(tree) if getattr(mutate, "serves", False) else None
            try:
                if served is not None:
                    with served as base:
                        command = [part.replace("{base}", base) for part in cmd]
                        result = _run(command, tree)
                else:
                    result = _run(cmd, tree)
            finally:
                if deleted is not None:
                    shutil.copyfile(deleted, path)
                    os.unlink(deleted)
                elif original is None:
                    os.unlink(path)
                else:
                    write_text(path, original)
                for extra_path, _text in extra:
                    os.unlink(extra_path)
            out = (result.stdout or "") + (result.stderr or "")
            if "Traceback (most recent call last)" in out:
                failures.append("%s: the guard crashed instead of refusing (%s)" % (label, note))
                print("FAIL %s  crashed instead of refusing (%s)" % (label, note), file=sys.stderr)
                continue
            if result.returncode == 0:
                failures.append("%s: the guard passed on a planted fault (%s)" % (label, note))
                print("FAIL %s  PASSED on a planted fault (%s)" % (label, note), file=sys.stderr)
                continue
            if result.returncode == 3:
                undecided.append("%s: exited 3 on a planted fault (%s)" % (label, note))
                print("CANNOT DECIDE %s  exited 3 (%s)" % (label, note), file=sys.stderr)
                continue
            checked += 1
            print("ok   %s  (%s)" % (label, note))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    for problem in census(ROOT):
        failures.append("census: " + problem)
        print("FAIL census: " + problem, file=sys.stderr)
    if failures:
        print("\n%d guard(s) did not refuse a planted fault, or the census names a test that no "
              "longer does" % len(failures), file=sys.stderr)
        return 1
    if undecided:
        print("\n%d case(s) could not decide - not a pass" % len(undecided), file=sys.stderr)
        return 3
    print("every guard refused its planted fault: %d planted here, %d proved by a unit test that "
          "asserts the refusal, %d declared with a reason"
          % (checked, len(TEST_PROVED), len(DECLARED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
