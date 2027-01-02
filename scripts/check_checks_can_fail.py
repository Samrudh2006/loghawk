#!/usr/bin/env python3
"""Every generator's --check must reject an artefact that disagrees with it.

A --check that only asserts its output exists and parses passes whatever the file
says. Two of them did: bench_scale validated presence, and build_wazuh validated
the file it had just built in memory rather than the one committed, so a
hand-edited XML passed both. That is the same shape as a test that asserts a
payload is absent everywhere: it cannot fail, so it cannot guard.

This breaks each artefact in turn - one number changed - and requires the
generator's --check to notice. The file is restored either way, and the restore is
verified by hash: a meta-guard that leaves a repository modified when it fails
would one day be the reason a commit carries a broken number.

    python3 scripts/check_checks_can_fail.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import re
import subprocess
from typing import List
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic, write_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PAIRS = [
    ("scripts/build_attack_matrix.py", "docs/ATTACK-MATRIX.md"),
    ("scripts/build_comparison_json.py", "docs/data/comparison.json"),
    ("scripts/build_class_coverage.py", "docs/CLASS-COVERAGE.md"),
    ("scripts/build_rule_fps.py", "docs/RULE-FALSE-POSITIVES.md"),
    ("scripts/build_unseen_page.py", "docs/UNSEEN.md"),
    ("scripts/build_streaming_page.py", "docs/STREAMING.md"),
    ("scripts/compare_coverage.py", "docs/COMPARISON-COVERAGE.md"),
    ("scripts/build_wazuh.py", "interop/wazuh/loghawk_rules.xml"),
    ("scripts/build_sbom.py", "sbom.cdx.json"),
    ("scripts/render_report_page.py", "docs/report.html"),
    ("scripts/render_measurements.py", "MEASUREMENTS.md"),
    ("scripts/bench_scale.py", "docs/SCALE.md"),
    ("scripts/bench_many_files.py", "docs/MANY-FILES.md"),
]

NUMBER = re.compile(r"(?<![\w.])(\d{1,6})(?![\w])")

# Generators whose --check can be pointed at a file. For these the audit breaks a COPY, so
# no instant exists in which a tracked file holds the mutation - the finished property. The
# rest are broken in place and restored, which leaves the window the killed-run test measures;
# each one moves here when its --check learns to take a path.
CHECK_ACCEPTS_PATH = {
    "scripts/render_figures.py": "--out",
    # The artefact a killed audit left changed in CI: moving it to the copy case closes the
    # window that actually fired, not a hypothetical one.
    "scripts/build_wazuh.py": "--out",
    "scripts/build_attack_matrix.py": "--out",
    "scripts/build_comparison_json.py": "--out",
    "scripts/build_class_coverage.py": "--out",
    "scripts/build_rule_fps.py": "--out",
    "scripts/build_unseen_page.py": "--out",
    "scripts/build_streaming_page.py": "--out",
    "scripts/compare_coverage.py": "--out",
    "scripts/build_sbom.py": "--out",
    "scripts/render_report_page.py": "--out",
    "scripts/render_measurements.py": "--out",
    "scripts/bench_scale.py": "--out",
    "scripts/bench_many_files.py": "--out",
    "scripts/stamp_build.py": "--out",
    "scripts/check_rule_samples.py": "--out",
}

# The audit alters a real artefact, runs the guard that watches it, and restores it in
# a finally. A finally does not run when the process is killed, so a SIGKILL mid-audit
# leaves a published file holding the number the audit wrote on purpose: llms.txt
# advertising the wrong check count to anyone reading the repo. Keep a copy outside
# the tree (so a kill never leaves an untracked file in the repo) and restore it at
# the start of the next run.
BACKUP_DIR = os.path.join(tempfile.gettempdir(), "loghawk-audit-backup")
MANIFEST = os.path.join(BACKUP_DIR, "manifest.json")
# A marker that exists only while an artefact is mutated. A kill leaves it behind,
# which is a positive statement that the last audit died mid-mutation - more reliable
# than inferring it from a file's contents, and it lets the next run say what happened
# instead of guessing.
MARKER_NAME = "in-progress"


def marker() -> str:
    """The marker's path, derived from BACKUP_DIR so a test that moves the backup
    directory moves the marker with it."""
    return os.path.join(BACKUP_DIR, MARKER_NAME)


def backup(artefact: str, original: bytes) -> None:
    """Keep the artefact's BYTES, not its text.

    A text-mode backup is not a backup of this file: on Windows a text read has already
    turned CRLF into LF, so writing it back turns every LF into CRLF and the artefact the
    audit meant to restore is now a file the commit never held. With `* -text` in
    .gitattributes the bytes are the bytes, so the restore has to be byte-exact.
    """
    os.makedirs(BACKUP_DIR, exist_ok=True)
    entries = {}
    if os.path.exists(MANIFEST):
        entries = json.load(open(MANIFEST, encoding="utf-8"))
    name = hashlib.sha256(artefact.encode()).hexdigest()[:16]
    with open_atomic(os.path.join(BACKUP_DIR, name), "wb") as handle:
        handle.write(original)
    entries[artefact] = name
    with open_atomic(MANIFEST, "w", encoding="utf-8") as handle:
        json.dump(entries, handle, indent=1, sort_keys=True)
    with open(marker(), "a", encoding="utf-8") as handle:
        handle.write(artefact + "\n")


def drop_backup(artefact: str) -> None:
    if not os.path.exists(MANIFEST):
        return
    entries = json.load(open(MANIFEST, encoding="utf-8"))
    name = entries.pop(artefact, None)
    if name:
        os.remove(os.path.join(BACKUP_DIR, name)) if os.path.exists(
            os.path.join(BACKUP_DIR, name)) else None
    if entries:
        with open_atomic(MANIFEST, "w", encoding="utf-8") as handle:
            json.dump(entries, handle, indent=1, sort_keys=True)
        if os.path.exists(marker()):
            keep = [line for line in open(marker(), encoding="utf-8").read().splitlines()
                    if line and line != artefact]
            with open_atomic(marker(), "w", encoding="utf-8") as handle:
                handle.write("".join(line + "\n" for line in keep))
    else:
        shutil.rmtree(BACKUP_DIR, ignore_errors=True)


def restore_before_anything():
    """The first thing a full gate run does: report a killed audit and undo it.

    A killed run can leave a tracked artefact holding a number the audit wrote on
    purpose, and the tree then carries it into the next commit. Restoring only when
    this guard happens to run again is too late, so the gate calls this before any
    other guard starts and the report says the previous audit died rather than
    leaving the next reader to work out why a file looks wrong.
    """
    if not os.path.exists(BACKUP_DIR):
        return {"killed": False, "restored": []}
    killed = os.path.exists(marker())
    restored = restore_leftovers()
    return {"killed": killed, "restored": restored}


def committed_content(artefact: str):
    """The artefact as HEAD has it, or None when ROOT is not a git checkout.

    A backup outlives the run that made it, so it can be older than a commit that
    landed since. Restoring it then reverts committed content: llms.txt came back
    holding a three-decimal F1 that no committed number matches, because the backup
    predated the commit that fixed it. HEAD is the authority on what the file holds.
    """
    run = subprocess.run(["git", "-C", ROOT, "show", "HEAD:%s" % artefact],
                         capture_output=True, text=True)
    if run.returncode != 0:
        return None
    return run.stdout


def restore_leftovers() -> list:
    """Put back anything a killed audit left altered. Returns what it restored.

    An artefact is restored only when its backup is the version HEAD carries. A backup
    that disagrees with HEAD is stale, and writing it would revert a commit.
    """
    if not os.path.exists(MANIFEST):
        return []
    entries = json.load(open(MANIFEST, encoding="utf-8"))
    restored, stale = [], []
    for artefact, name in sorted(entries.items()):
        path = os.path.join(ROOT, artefact)
        copy = os.path.join(BACKUP_DIR, name)
        if not os.path.exists(copy):
            continue
        original = open(copy, "rb").read()
        if os.path.exists(path) and open(path, "rb").read() == original:
            continue
        committed = committed_content(artefact)
        if committed is not None and committed.encode("utf-8") != original:
            # The backup predates a commit. Repair to what HEAD carries rather than
            # revert to the older bytes the backup holds.
            stale.append(artefact)
            if open(path, "rb").read() != committed.encode("utf-8"):
                with open_atomic(path, "wb") as handle:
                    handle.write(committed.encode("utf-8"))
                restored.append(artefact)
            continue
        with open_atomic(path, "wb") as handle:
            handle.write(original)
        restored.append(artefact)
    if stale:
        print("backup predates HEAD: %s (repaired to the committed version, not the backup)"
              % ", ".join(stale))
    shutil.rmtree(BACKUP_DIR, ignore_errors=True)
    return restored


def derived_tagline_rule_count(path: str) -> bool:
    module = load_guard("check_parser_count.py")
    wanted = module.tagline()
    broken = re.sub(r"(\d+)( detection rules)", lambda m: "%d%s" % (int(m.group(1)) + 1, m.group(2)),
                    wanted, count=1)
    return replace_once(path, wanted, broken)


def derived_tagline_parser_count(path: str) -> bool:
    module = load_guard("check_parser_count.py")
    wanted = module.tagline()
    broken = re.sub(r"(through )(\d+)( parsers)",
                    lambda m: "%s%d%s" % (m.group(1), int(m.group(2)) + 1, m.group(3)),
                    wanted, count=1)
    return replace_once(path, wanted, broken)


def rule_count_sentence(path: str) -> bool:
    from loghawk.rules import load_rules

    total = len(load_rules([os.path.join(ROOT, "rules")]))
    text = open(path, encoding="utf-8").read()
    match = re.search(r"\b%d detection rules\b" % total, text)
    if not match:
        return False
    write_text(path, text[:match.start()] + "%d detection rules" % (total + 1) + text[match.end():])
    return True


def load_guard(name: str):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name.replace(".py", ""),
                                                  os.path.join(ROOT, "scripts", name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def replace_once(path: str, wanted: str, broken: str) -> bool:
    text = open(path, encoding="utf-8").read()
    if wanted not in text or wanted == broken:
        return False
    write_text(path, text.replace(wanted, broken, 1))
    return True


def architecture_format_list(path: str) -> bool:
    """Drop one format from the architecture page's source line."""
    text = open(path, encoding="utf-8").read()
    match = re.search(r"(source,\s*#\s*)(.+)$", text, re.M)
    if not match:
        return False
    names = [name.strip() for name in match.group(2).split("|") if name.strip()]
    if len(names) < 2:
        return False
    broken = " | ".join(names[:-1])
    write_text(path, text[: match.start(2)] + broken + text[match.end(2):])
    return True


def cli_format_help_hand_typed(path: str) -> bool:
    """Put a hand-typed, stale --format list back into the command line help.

    The help is derived from the registry now; the guard has to notice a
    regression to typing it, which is how it went stale the first time.
    """
    text = open(path, encoding="utf-8").read()
    wanted = 'help=_format_help()'
    if wanted not in text:
        return False
    write_text(path, text.replace(wanted, 'help="sshd | syslog | weblog | httpraw | windows | auditd | hdfs | auto"', 1))
    return True


def landing_format_sentence(path: str) -> bool:
    """Put the six-format version of the landing sentence back on the page."""
    text = open(path, encoding="utf-8").read()
    match = re.search(r"LogHawk reads a directory of real logs[^\n]*?\.(?=\s|$)", text)
    if not match:
        return False
    stale = ("LogHawk reads a directory of real logs &mdash; sshd, syslog, web access, "
             "Windows Security XML, auditd, HDFS &mdash; and returns ATT&amp;CK-mapped "
             "alerts, correlated incidents and a ticket an analyst can work.")
    if match.group(0) == stale:
        return False
    write_text(path, text.replace(match.group(0), stale, 1))
    return True


# (guard script, page, breaker). The guard must reject the page after the break.
def readme_attack_bullet_rate(path: str) -> bool:
    """Put a stale rate back into the README's ATT&CK prose bullet.

    The bullet sat at "1.7 alerts per 1,000" beside a correct "1.8" row and check_page
    passed 831 checks, because only the row was stamped. This proves the guard that
    now owns the bullet still bites.
    """
    text = open(path, encoding="utf-8").read()
    match = re.search(r"\((\d+\.\d) alerts per 1,000 events\)", text)
    if not match:
        return False
    stale = "%.1f" % (float(match.group(1)) - 0.1)
    write_text(path, text[:match.start(1)] + stale + text[match.end(1):])
    return True


TARGETED = [
    ("scripts/check_parser_count.py", "facts.html", derived_tagline_rule_count),
    ("scripts/check_parser_count.py", "llms.txt", derived_tagline_parser_count),
    ("scripts/check_rule_count.py", "console.html", rule_count_sentence),
    ("scripts/check_parser_count.py", "docs/ARCHITECTURE.md", architecture_format_list),
    ("scripts/check_parser_count.py", "loghawk/cli.py", cli_format_help_hand_typed),
    ("scripts/check_parser_count.py", "index.html", landing_format_sentence),
]


OUT_DECLARATION = re.compile(r'^OUT\s*=\s*os\.path\.join\(\s*ROOT\s*,(.*?)\)\s*$', re.M)

# Generators that answer --check and own an artefact, but cannot be audited here. Each
# says why. The audit derives its list from the OUT declaration instead of keeping one,
# because a hand-kept list is exactly what went stale: fourteen generators answered
# --check and nothing proved any of them could reject a broken artefact.
NOT_AUDITED = {}


def declared_pairs() -> "List[tuple]":
    """(script, artefact) for every generator that declares OUT and answers --check.

    Ownership is read from the declaration - OUT = os.path.join(ROOT, ...) - because a
    script that writes a published file is the one that has to be able to reject it.
    """
    found = []
    for folder in ("scripts", "eval", "docs", os.path.join("scripts", "shared")):
        directory = os.path.join(ROOT, folder)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".py"):
                continue
            path = os.path.join(directory, name)
            text = open(path, encoding="utf-8").read()
            if '"--check"' not in text and "'--check'" not in text:
                continue
            match = OUT_DECLARATION.search(text)
            if not match:
                continue
            parts = re.findall(r'"([^"]+)"|\'([^\']+)\'', match.group(1))
            if not parts:
                continue
            artefact = os.path.join(*[a or b for a, b in parts])
            found.append((os.path.join(folder, name).replace(os.sep, "/"), artefact))
    return found


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def dirty_paths(paths) -> List[str]:
    """The artefacts git reports as changed, so a caller can say which and why.

    A caller that only asks "is the tree clean" cannot tell an uncommitted edit
    from a broken artefact: git status sees both as a change. Returning the
    paths lets the caller say "this check cannot run here" instead of reporting
    a failure that is not one.
    """
    try:
        run = subprocess.run(["git", "status", "--porcelain", "--"] + list(paths),
                             cwd=ROOT, capture_output=True, text=True)
    except OSError:
        return []
    if run.returncode != 0:
        return []
    return [line[3:].strip() for line in run.stdout.splitlines() if line.strip()]


def tree_is_clean(paths) -> bool:
    """True when git reports no change to the artefacts this script touches."""
    return not dirty_paths(paths)


# A mutation case has three forms, in rising order of how long it stays true:
#   - a fixture value asserted absent from the source: true until the source grows;
#   - a sentinel grepped and printed as absent: true until someone plants it;
#   - a value the comparison CANNOT accept by construction: true for as long as the code is
#     the code. "Decisive by construction" beats "decisive because I checked today", and it
#     is the form to reach for when the comparison derives its expected value rather than
#     looking the number up - a phrase built from a results block cannot be satisfied by the
#     same digits appearing somewhere else in the file.
#
# The first version of this audit added one to the number instead, and +1 is a weak
# mutation: it can land on a value the file already holds elsewhere (a row that said 9 and
# now says 8 passes a guard that reads a file containing 8 - measured in
# check_readme_row_numbers.py, where 9 -> 8 was accepted and correctly so).
#
# A sentinel is not safe because it looks impossible: 999999 was this audit's first choice
# and the tree carries it. So the sentinel is verified absent before any case runs, and the
# answer is printed whether it is absent or not - "carried by the tree? no" is the evidence
# that the mutation wrote a value nothing could legitimately hold.
SENTINEL = "424242"


def baseline_passes(script: str) -> "tuple":
    """(bool, str): does the generator's --check pass on the artefact as committed?

    A mutation case is vacuous when the guard is already red before the mutation: it would
    have "rejected" a broken file by being broken itself. This is the audit's version of
    "the source resolved" - without it, a red on the mutated file cannot be attributed to
    the mutation.
    """
    run = subprocess.run([sys.executable, script, "--check"], cwd=ROOT,
                         capture_output=True, text=True)
    if run.returncode == 0:
        return True, "", False
    if run.returncode == 3:
        # A guard that exits 3 could not decide: its instrument is missing. That is not the
        # same outcome as a guard with nothing to look at, and it is printed with its own word
        # so a reader scanning for green does not read "skipped" as one.
        reason = ""
        for line in (run.stdout or "").splitlines():
            for prefix in ("undecided ", "skip "):
                if line.startswith(prefix):
                    reason = line[len(prefix):].strip()
            if reason:
                break
        return False, reason or "it exited 3 without saying what is missing", True
    tail = (run.stdout + run.stderr).strip().splitlines()[-1:] or [""]
    return False, "its --check already fails on the intact artefact: %s" % tail[0][:120], False


def number_sites(text: str) -> "List[tuple]":
    """(start, end, inside_a_json_string) for every standalone number in a document.

    A number inside a JSON string is prose: eval/unseen.json opens with
    "NASA Kennedy Space Center HTTP access logs, July 1995", and that 1995 is the first
    standalone number in the file. Altering it proved nothing, because the guard reads the
    measurement and never the description - the audit reported a guard that passed with its
    evidence altered when the evidence it altered was a sentence.
    """
    try:
        json.loads(text)
        structured = True
    except (ValueError, TypeError):
        structured = False
    sites = []
    in_string = False
    escaped = False
    position = 0
    for match in NUMBER.finditer(text):
        if structured:
            for character in text[position:match.start()]:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == '"':
                    in_string = not in_string
            position = match.start()
        sites.append((match.start(), match.end(), in_string))
    return sites


def break_at(path: str, site: "tuple") -> bool:
    """Write the sentinel over one number. False when that number is already the sentinel."""
    text = open(path, encoding="utf-8").read()
    start, end, _inside = site
    if text[start:end] == SENTINEL:
        return False
    write_text(path, text[:start] + SENTINEL + text[end:])
    return True


def break_one(path: str) -> bool:
    """Write a value the artefact cannot hold over a number the guard is likely to read.

    A number that is a JSON value comes first, because that is the measurement; prose comes
    last, and is only used when the artefact states nothing else. False when the file has no
    number to break, which the caller reports as a skip rather than a pass: a guard cannot
    be proved on an artefact that states nothing.
    """
    text = open(path, encoding="utf-8").read()
    sites = number_sites(text)
    ordered = [site for site in sites if not site[2]] + [site for site in sites if site[2]]
    for site in ordered:
        if break_at(path, site):
            return True
    return False


def rejects_every_site(path: str, run, limit: int = 4) -> "tuple":
    """('rejected'|'passed'|'cannot', detail, sites_tried) for one artefact.

    A guard that passes on the first alteration has not been shown to read that number, so a
    pass moves to the next site: values before prose, and up to `limit` of them. Only a guard
    that passes on every site it can reach is reported as one that cannot fail, and the count
    comes back with the verdict because a case proved on the fourth site is weaker than one
    proved on the first.

    The file is restored byte-exactly after every attempt, so an interrupted run leaves no
    site holding the sentinel.
    """
    raw = open(path, "rb").read()
    original = raw.decode("utf-8")
    before = hashlib.sha256(raw).hexdigest()
    sites = number_sites(original)
    ordered = [site for site in sites if not site[2]] + [site for site in sites if site[2]]
    tried = 0
    try:
        for site in ordered[:limit]:
            if not break_at(path, site):
                continue
            tried += 1
            run_result = run()
            with open_atomic(path, "wb") as handle:
                handle.write(raw)
            if hashlib.sha256(open(path, "rb").read()).hexdigest() != before:
                raise SystemExit("FAIL restore of %s did not reproduce the file" % path)
            if run_result.returncode == 3:
                reason = ""
                for line in (run_result.stdout or "").splitlines():
                    for prefix in ("undecided ", "skip "):
                        if line.startswith(prefix):
                            reason = line[len(prefix):].strip()
                    if reason:
                        break
                return "cannot", reason or "exited 3 without saying what is missing", tried
            if run_result.returncode != 0:
                return "rejected", "", tried
    finally:
        with open_atomic(path, "wb") as handle:
            handle.write(raw)
    return "passed", "", tried


def _terminate(signum, frame):
    # Turn a kill into an exception so the finally that restores the artefact runs.
    raise SystemExit(128 + signum)


def undecided_verdict(undecided: list, required: bool) -> "tuple":
    """(exit code, message) for the cases that came back undecided.

    A guard that cannot look returns 3, and on a developer's box that is the honest answer: an
    instrument may legitimately be absent there. CI is built to have every instrument, so a case
    that comes back undecided there means one is missing from the place that was supposed to have
    it - a red, not a footnote. --require-instruments is that difference, and it is a flag rather
    than a step order because the next reordering would otherwise break it again.
    """
    if not undecided:
        return 0, ""
    if not required:
        return 0, ""
    return 1, ("FAIL %d case(s) came back undecided in an environment built to have every "
               "instrument, so the guard was never proved to fail: %s"
               % (len(undecided), "; ".join(undecided)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Prove every generator check can fail.")
    parser.add_argument("--require-instruments", action="store_true",
                        help="treat every undecided case as a failure naming what was missing")
    args = parser.parse_args(argv)
    for signal_number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signal_number, _terminate)
    for artefact in restore_leftovers():
        print("restored %s left altered by a killed audit" % artefact)
    # Snapshot before the audit, not after: this repository is routinely worked on with
    # changes staged and uncommitted, and `git status` cannot tell that from an artefact
    # the audit failed to put back. It reported exactly that as a failure here, without
    # naming a file, which is the worst of both - a red that is not one and a message
    # that does not say what is wrong.
    artefacts = [artefact for _, artefact in PAIRS] + [artefact for _, artefact, _ in TARGETED]
    pre_digests = {}
    for artefact in artefacts:
        path = os.path.join(ROOT, artefact)
        if os.path.exists(path):
            pre_digests[artefact] = hashlib.sha256(open(path, "rb").read()).hexdigest()
    pre_dirty = set(dirty_paths(artefacts))
    weak, checked, skipped, undecided = [], 0, [], []
    on_copy = 0
    # A sentinel must be absent from what the guard COMPARES AGAINST - the artefact each case
    # mutates - not from the whole tree. A tree-wide refusal would reject a sentinel that is
    # only a CSS length somewhere else, and a value carried by an unrelated file says nothing
    # about whether this artefact could legitimately hold it. The tree answer is printed as a
    # note; the per-artefact answer is checked and printed for every case.
    carried = subprocess.run(["git", "grep", "-l", "--fixed-strings", SENTINEL, "--", ".",
                              ":(exclude)scripts/check_checks_can_fail.py"],
                             cwd=ROOT, capture_output=True, text=True)
    if carried.returncode not in (0, 1):
        print("FAIL could not ask git whether the tree carries %s: %s"
              % (SENTINEL, (carried.stderr or "").strip()[:160]), file=sys.stderr)
        return 1
    tree_carriers = [line for line in carried.stdout.splitlines() if line.strip()]
    print("sentinel %s in the tree? %s (irrelevant unless it is an artefact below)"
          % (SENTINEL, ", ".join(tree_carriers[:5]) if tree_carriers else "no"))
    for script, artefact in PAIRS:
        path = os.path.join(ROOT, artefact)
        if not os.path.exists(path):
            skipped.append("%s (%s missing)" % (script, artefact))
            continue
        raw = open(path, "rb").read()
        original = raw.decode("utf-8")
        before = hashlib.sha256(raw).hexdigest()
        if SENTINEL in original:
            # The sentinel is already in this artefact, so a rejection after the break could be
            # about that rather than about the number this case changed.
            skipped.append("%s (%s already carries %s)" % (script, artefact, SENTINEL))
            continue
        baseline_ok, why, could_not_decide = baseline_passes(script)
        if not baseline_ok:
            if could_not_decide:
                undecided.append("%s (%s)" % (script, why))
            else:
                skipped.append("%s (%s)" % (script, why))
            continue
        flag = CHECK_ACCEPTS_PATH.get(script)
        if flag:
            # A copy, outside the tree: the tracked artefact is never mutated, so a kill
            # anywhere in this case leaves the repository untouched rather than holding a
            # broken number until the next run restores it.
            workdir = tempfile.mkdtemp(prefix="audit-copy-")
            copy = os.path.join(workdir, os.path.basename(artefact))
            try:
                shutil.copyfile(path, copy)
                if not break_one(copy):
                    skipped.append("%s (%s has no number to break)" % (script, artefact))
                    continue
                run = subprocess.run([sys.executable, script, "--check", flag, copy],
                                     cwd=ROOT, capture_output=True, text=True)
                checked += 1
                on_copy += 1
                if run.returncode == 0:
                    weak.append("%s --check passed with a copy of %s altered"
                                % (script, artefact))
            finally:
                shutil.rmtree(workdir, ignore_errors=True)
            continue
        backup(artefact, raw)
        try:
            if not break_one(path):
                skipped.append("%s (%s has no number to break)" % (script, artefact))
                continue
            run = subprocess.run([sys.executable, script, "--check"], cwd=ROOT,
                                 capture_output=True, text=True)
            checked += 1
            if run.returncode == 0:
                weak.append("%s --check passed with %s altered" % (script, artefact))
        finally:
            # Bytes back, and verified as bytes: a text write would restore the content
            # and change the line endings, which is the fault this restore exists to avoid.
            with open_atomic(path, "wb") as handle:
                handle.write(raw)
            if hashlib.sha256(open(path, "rb").read()).hexdigest() != before:
                # Loud, not a note: a file left altered is worse than a check that
                # missed a drift, because the next commit would carry it.
                raise SystemExit("FAIL restore of %s did not reproduce the file" % artefact)
            drop_backup(artefact)
    for script, artefact, breaker in TARGETED:
        path = os.path.join(ROOT, artefact)
        if not os.path.exists(path):
            skipped.append("%s (%s missing)" % (script, artefact))
            continue
        raw = open(path, "rb").read()
        original = raw.decode("utf-8")
        before = hashlib.sha256(raw).hexdigest()
        backup(artefact, raw)
        try:
            if not breaker(path):
                skipped.append("%s (%s has nothing of the shape it guards)" % (script, artefact))
                continue
            run = subprocess.run([sys.executable, script, "--check"], cwd=ROOT,
                                 capture_output=True, text=True)
            checked += 1
            if run.returncode == 0:
                weak.append("%s --check passed with %s altered" % (script, artefact))
        finally:
            # Bytes back, and verified as bytes: a text write would restore the content
            # and change the line endings, which is the fault this restore exists to avoid.
            with open_atomic(path, "wb") as handle:
                handle.write(raw)
            if hashlib.sha256(open(path, "rb").read()).hexdigest() != before:
                raise SystemExit("FAIL restore of %s did not reproduce the file" % artefact)
            drop_backup(artefact)

    for script, artefact in declared_pairs():
        if script in {s for s, _ in PAIRS} or script in {s for s, _, _ in TARGETED}:
            continue
        if script in NOT_AUDITED:
            skipped.append("%s (%s)" % (script, NOT_AUDITED[script]))
            continue
        path = os.path.join(ROOT, artefact)
        if not os.path.exists(path):
            skipped.append("%s (%s is not in the tree)" % (script, artefact))
            continue
        raw = open(path, "rb").read()
        original = raw.decode("utf-8")
        before = hashlib.sha256(raw).hexdigest()
        pre_digests.setdefault(artefact, before)
        flag = CHECK_ACCEPTS_PATH.get(script)
        if flag:
            # Same copy case as the listed pairs: the tracked artefact is never mutated.
            workdir = tempfile.mkdtemp(prefix="audit-copy-")
            copy = os.path.join(workdir, os.path.basename(artefact))
            try:
                shutil.copyfile(path, copy)
                verdict, detail, tried = rejects_every_site(
                    copy, lambda: subprocess.run([sys.executable, script, "--check", flag, copy],
                                                 cwd=ROOT, capture_output=True, text=True))
                if verdict == "cannot":
                    undecided.append("%s (%s)" % (script, detail) if detail
                                     else "%s --check exited 3 without saying what is missing"
                                     % script)
                    continue
                checked += 1
                on_copy += 1
                if tried > 1 and verdict == "rejected":
                    print("note %s rejects a copy of %s altered, but only at site %d of %d: "
                          "the first number in that file is one the guard does not read"
                          % (script, artefact, tried, tried))
                if verdict == "passed":
                    weak.append("%s --check passed with a copy of %s altered at %d different "
                                "site(s), so it reads none of them" % (script, artefact, tried))
            finally:
                shutil.rmtree(workdir, ignore_errors=True)
            continue
        backup(artefact, raw)
        try:
            verdict, detail, tried = rejects_every_site(
                path, lambda: subprocess.run([sys.executable, script, "--check"], cwd=ROOT,
                                             capture_output=True, text=True))
            if verdict == "cannot":
                # a guard that could not examine anything is not a guard that refused a
                # broken artefact; counting it as one is the silent pass this audit exists
                # to catch
                if not detail:
                    weak.append("%s --check exited 3 without saying what is missing, so a "
                                "skip cannot be told from a guard that stopped working" % script)
                else:
                    undecided.append("%s (%s)" % (script, detail))
                continue
            checked += 1
            if tried > 1 and verdict == "rejected":
                print("note %s rejects %s altered, but only at site %d of %d: the first "
                      "number in that file is one the guard does not read"
                      % (script, artefact, tried, tried))
            if verdict == "passed":
                weak.append("%s --check passed with %s altered at %d different site(s), so it "
                            "reads none of them" % (script, artefact, tried))
        finally:
            # Bytes back, and verified as bytes: a text write would restore the content
            # and change the line endings, which is the fault this restore exists to avoid.
            with open_atomic(path, "wb") as handle:
                handle.write(raw)
            if hashlib.sha256(open(path, "rb").read()).hexdigest() != before:
                raise SystemExit("FAIL restore of %s did not reproduce the file" % artefact)
            drop_backup(artefact)

    changed = []
    for artefact, before_digest in pre_digests.items():
        path = os.path.join(ROOT, artefact)
        if not os.path.exists(path):
            changed.append("%s (gone)" % artefact)
            continue
        if hashlib.sha256(open(path, "rb").read()).hexdigest() != before_digest:
            changed.append(artefact)
    if changed:
        print("FAIL the audit changed %d artefact(s) and did not put them back: %s"
              % (len(changed), ", ".join(changed)), file=sys.stderr)
        return 1
    became_dirty = sorted(set(dirty_paths(artefacts)) - pre_dirty)
    if became_dirty:
        print("FAIL %d artefact(s) git reports dirty after the audit and clean before it: %s"
              % (len(became_dirty), ", ".join(became_dirty)), file=sys.stderr)
        return 1
    if pre_dirty:
        print("note %d artefact(s) were already uncommitted before the audit and are "
              "byte-identical after it: %s" % (len(pre_dirty), ", ".join(sorted(pre_dirty))))
    for item in undecided:
        print("note: undecided " + item)
    code, message = undecided_verdict(undecided, args.require_instruments)
    if code:
        print(message, file=sys.stderr)
        return code
    for item in skipped:
        print("note: skipped " + item)
    if weak:
        for item in weak:
            print("FAIL " + item)
        return 1
    # The denominator is the number attempted, not a list length: the list stopped being
    # the whole story the moment the pairs were derived from each generator's OUT.
    print("ok   every generator check rejects a broken artefact: %d of %d attempted, "
          "%d on a copy and %d broken in place, %d skipped for a corpus or a missing artefact, "
          "%d undecided for a missing instrument"
          % (checked, checked + len(weak), on_copy, checked - on_copy, len(skipped),
             len(undecided)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
