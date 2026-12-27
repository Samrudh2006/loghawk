#!/usr/bin/env python3
"""Every generator's --check must reject an artefact that disagrees with it.

A --check that only asserts its output exists and parses passes whatever the file
says. Two of them did: bench_scale validated presence, and build_wazuh validated
the file it had just built in memory rather than the one committed, so a
hand-edited XML passed both. That is the same shape as a test that asserts a
payload is absent everywhere: it cannot fail, so it cannot guard.

This breaks each artefact in turn - one number changed - and requires the
generator's --check to notice. The file is restored either way.

    python3 scripts/check_checks_can_fail.py
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PAIRS = [
    ("scripts/build_attack_matrix.py", "docs/ATTACK-MATRIX.md"),
    ("scripts/build_class_coverage.py", "docs/CLASS-COVERAGE.md"),
    ("scripts/build_rule_fps.py", "docs/RULE-FALSE-POSITIVES.md"),
    ("scripts/build_unseen_page.py", "docs/UNSEEN.md"),
    ("scripts/build_streaming_page.py", "docs/STREAMING.md"),
    ("scripts/compare_coverage.py", "docs/COMPARISON-COVERAGE.md"),
    ("scripts/build_wazuh.py", "interop/wazuh/loghawk_rules.xml"),
    ("scripts/build_sbom.py", "sbom.cdx.json"),
]

NUMBER = re.compile(r"(?<![\w.])(\d{1,6})(?![\w])")


def break_one(path: str) -> bool:
    """Change the first standalone number in the artefact. False if it has none."""
    text = open(path, encoding="utf-8").read()
    match = NUMBER.search(text)
    if not match:
        return False
    changed = text[: match.start()] + str(int(match.group(1)) + 1) + text[match.end():]
    open(path, "w", encoding="utf-8").write(changed)
    return True


def main() -> int:
    weak, checked, skipped = [], 0, []
    for script, artefact in PAIRS:
        path = os.path.join(ROOT, artefact)
        if not os.path.exists(path):
            skipped.append("%s (%s missing)" % (script, artefact))
            continue
        original = open(path, encoding="utf-8").read()
        with tempfile.NamedTemporaryFile("w", delete=False) as backup:
            backup.write(original)
            saved = backup.name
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
            open(path, "w", encoding="utf-8").write(original)
            os.unlink(saved)
    for item in skipped:
        print("note: skipped " + item)
    if weak:
        for item in weak:
            print("FAIL " + item)
        return 1
    print("ok   every generator check rejects a broken artefact: %d of %d checked"
          % (checked, len(PAIRS)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
