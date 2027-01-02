"""No parser may look for text it has already stripped off the line.

The syslog parser strips the process prefix ("CRON[2623]: ", "sudo:   ", "useradd[750]: ")
and then searched for patterns that include that prefix. On a real auth.log those
patterns matched nothing, 186 sudo commands and 10 account creations were parsed as
ordinary messages, and two rules could never fire on them. The same shape cost the
sshd reader a pam-wrapped authentication failure earlier the same night.

A pattern that can never match is invisible: the parser finds nothing, the rule stays
quiet, and the exception reason says the data has no such line. This checks the
opposite: for every pattern a parser searches for after it strips, a real line that
matches the pattern before the strip must still match it after.

Patterns applied before the strip (the timestamp and the process prefix themselves)
are named per parser, because those are the ones that are supposed to see the whole
line.

    python3 scripts/check_parser_patterns.py
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.parsers import sshd as sshd_module  # noqa: E402
from loghawk.parsers import syslog as syslog_module  # noqa: E402

# (module, the step that strips, patterns that are meant to run before it, corpora)
PARSERS = [
    (syslog_module, "process prefix", {"TS_RE", "PID_RE"},
     ["datasets/raw/syslog/Linux_2k.log", "datasets/raw/elastic/auth.log"]),
    (sshd_module, "process prefix", {"TS_RE", "PID_RE"},
     ["datasets/raw/openssh/OpenSSH_2k.log", "datasets/raw/elastic/auth.log"]),
]

# Parsers with no strip step: they read the whole line and nothing is removed before
# their patterns run, so the failure this guard looks for cannot happen there. Listed
# so that adding a strip step to one of them is a visible edit to this file.
NO_STRIP = ("auditd", "hdfs", "httpraw", "nginxkv", "suricata", "weblog", "windows", "evtx")


def stripped(module, line: str) -> str:
    """The text the parser's patterns see, after the prefix is removed."""
    head = module.TS_RE.match(line)
    rest = head.group("rest") if head else line
    match = module.PID_RE.match(rest)
    return match.group("msg") if match else rest


def patterns(module):
    return {name: value for name, value in vars(module).items()
            if name.endswith("_RE") and hasattr(value, "search")}


def search_targets(module):
    """Which variable each pattern is applied to, read from the module's own source.

    The guard must not assume what the parser does with the line: the question is
    where the pattern is pointed. A pattern pointed at ``message`` sees the line
    after the prefix is stripped; one pointed at ``rest`` or ``line`` sees it whole.
    """
    source = open(module.__file__.replace(".pyc", ".py"), encoding="utf-8").read()
    targets = {}
    for name, where in re.findall(r"([A-Z_0-9]+_RE)\.(?:search|match|finditer)\(([\w.]+)", source):
        targets.setdefault(name, set()).add(where)
    return targets


def main() -> int:
    problems = []
    checked = 0
    for module, what, pre_strip, corpora in PARSERS:
        name = module.__name__.rsplit(".", 1)[-1]
        pats = patterns(module)
        available = [path for path in corpora if os.path.exists(os.path.join(ROOT, path))]
        if not available:
            print("note: no capture present for %s, its patterns are unclaimed" % name)
            continue
        targets = search_targets(module)
        after = {key: value for key, value in pats.items()
                 if key not in pre_strip and "message" in targets.get(key, set())}
        hit_before = {key: 0 for key in after}
        missed = {}
        for path in available:
            with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.rstrip("\n")
                    if not line.strip():
                        continue
                    tail = stripped(module, line)
                    for key, pattern in after.items():
                        if pattern.search(line):
                            hit_before[key] += 1
                            if not pattern.search(tail):
                                missed.setdefault(key, (path, line[:120]))
        for key in sorted(after):
            checked += 1
            if key in missed:
                path, example = missed[key]
                problems.append("%s: %s matches %d line(s) before the %s is stripped and "
                                "none after it (e.g. %s: %s)"
                                % (name, key, hit_before[key], what, path, example))
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    if checked == 0:
        # A guard that checked nothing must not read as a pass. The captures are
        # fetched separately, so this is the state of a fresh clone and of CI: the
        # rule is unclaimed here, and saying so is the whole point.
        # A guard that checked nothing must not read as a pass: cannot-decide, with the
        # command that would claim the rule.
        print("cannot decide: no capture is present, so no pattern was checked and the strip "
              "rule is unclaimed in this checkout (run datasets/fetch.py to claim it)",
              file=sys.stderr)
        return 3
    print("ok   every pattern pointed at the stripped text can still match: %d pattern(s) "
          "over %d parser(s); no strip step in %s"
          % (checked, len(PARSERS), ", ".join(NO_STRIP)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
