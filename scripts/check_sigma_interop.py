"""Check that every rule leaves as a Sigma rule the reference parser accepts.

A rule that exports as YAML is not the same as a rule another tool can load. The
reference implementation of Sigma is pySigma, and it is the thing Splunk,
Elastic and the rest actually parse. So this exports every rule, parses each
document with pySigma, and converts it to a Splunk query: a rule that parses but
cannot convert is not usable by the tool it claims to target.

pySigma is an optional dependency, so the check refuses to pass when it is not
installed rather than reporting a green result it did not measure:

    pip install pysigma pysigma-backend-splunk
    python scripts/check_sigma_interop.py --require
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.export import export_rules
from loghawk.rules import load_rules

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from loghawk.atomic_io import open_atomic  # noqa: E402
from loghawk.stamp import measurement_stamp  # noqa: E402

ARTIFACT = os.path.join(ROOT, "interop", "sigma", "sigma-summary.json")
INDEX = os.path.join(ROOT, "index.html")
# The landing page states the Sigma numbers in three places. Each one is checked
# against the committed measurement, because the count it was written with (64)
# stopped being the rule count (69) and nothing noticed: pySigma is optional, so
# the check that measures it skips in CI and the page kept its old claim.
PAGE_CLAIMS = (
    (re.compile(r"Sigma &middot; (\d+)/(\d+)"), ("converted", "rules")),
    (re.compile(r"check_sigma_interop\.py &middot; (\d+) rules"), ("rules",)),
    (re.compile(r"<b>(\d+)/(\d+)</b><span>rules parse as Sigma and convert</span>"),
     ("converted", "rules")),
    (re.compile(r"prints (\d+) rules, (\d+) documents, (\d+) parsed, (\d+) converted"),
     ("rules", "documents", "parsed", "converted")),
)


def read_artifact():
    if not os.path.exists(ARTIFACT):
        return None
    with open(ARTIFACT, encoding="utf-8") as handle:
        return json.load(handle)


def check_page(measured, problems):
    if not os.path.exists(INDEX):
        problems.append("index.html is missing, so the Sigma claim on it cannot be checked")
        return
    with open(INDEX, encoding="utf-8") as handle:
        page = handle.read()
    seen = 0
    for pattern, fields in PAGE_CLAIMS:
        for match in pattern.finditer(page):
            seen += 1
            stated = [int(value) for value in match.groups()]
            expected = [int(measured[field]) for field in fields]
            if stated != expected:
                line = page[:match.start()].count("\n") + 1
                problems.append(
                    "index.html:%d says %r, the committed Sigma measurement says %r"
                    % (line, match.group(0), dict(zip(fields, expected))))
    if not seen:
        problems.append("index.html states no Sigma figure; the check would pass on nothing")


def _version(package: str) -> str:
    try:
        from importlib.metadata import version
        return version(package)
    except Exception:  # noqa: BLE001 - a version string is not worth failing over
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", default=os.path.join(ROOT, "rules"))
    parser.add_argument("--require", action="store_true",
                        help="fail when pySigma is not installed instead of skipping")
    parser.add_argument("--write", action="store_true",
                        help="record the measurement in interop/sigma/sigma-summary.json")
    args = parser.parse_args()

    try:
        from sigma.collection import SigmaCollection
        from sigma.backends.splunk import SplunkBackend
    except ImportError as exc:
        measured = read_artifact()
        if measured is None:
            # Nothing was measured here, so the answer is cannot-decide, not a pass. A 0 that
            # means "nothing to report" and a 0 that means "everything fine" are the same byte,
            # and only the second one is a check.
            if args.require:
                # --require is the flag for the job that installs pySigma itself: there, an
                # import that fails is that job's install failing, which is a defect it can
                # name rather than an environment this guard cannot read.
                print("pySigma was required here and is not installed, so nothing was measured: %s"
                      % exc, file=sys.stderr)
                return 1
            print("cannot decide: pySigma is not installed and no measurement is committed, so "
                  "the Sigma interop check did not run (%s)" % exc, file=sys.stderr)
            return 3
        # pySigma is optional, so the numbers on the page have to come from the
        # committed measurement rather than from a run that cannot happen here.
        problems = []
        rules_now = len(load_rules([args.rules]))
        if int(measured.get("rules", -1)) != rules_now:
            problems.append(
                "the committed Sigma measurement covers %s rules and the repository holds %d; "
                "re-run with pySigma installed: pip install pysigma pysigma-backend-splunk && "
                "python scripts/check_sigma_interop.py --require --write"
                % (measured.get("rules"), rules_now))
        check_page(measured, problems)
        print("pySigma is not installed; checked the page against the measurement of %s "
              "(%s rules, %s converted)"
              % (measured.get("measured_at", "an unknown date"), measured.get("rules"),
                 measured.get("converted")))
        for problem in problems:
            print("  FAIL " + problem, file=sys.stderr)
        return 1 if problems else 0

    rules = load_rules([args.rules])
    text = export_rules(rules, "sigma")
    documents = [doc for doc in re.split(r"(?m)^---\s*$", text) if doc.strip()]

    parsed = converted = 0
    failures = []
    for document in documents:
        title = re.search(r"(?m)^title:\s*'?([^'\n]+)'?", document)
        name = title.group(1) if title else "unnamed"
        try:
            collection = SigmaCollection.from_yaml(document)
        except Exception as exc:  # noqa: BLE001 - the parser's own exception types
            failures.append("%s: pySigma could not parse it: %s" % (name, str(exc).splitlines()[0]))
            continue
        parsed += 1
        try:
            queries = SplunkBackend().convert(collection)
        except Exception as exc:  # noqa: BLE001
            failures.append("%s: parsed but would not convert: %s" % (name, str(exc).splitlines()[0]))
            continue
        if not queries or not all(str(q).strip() for q in queries):
            failures.append("%s: converted to an empty query" % name)
            continue
        converted += 1

    measured = {
        "measured_at": measurement_stamp(["rules"], fmt="%Y-%m-%d"),
        "pysigma": _version("pysigma"),
        "backend": "pysigma-backend-splunk",
        "rules": len(rules),
        "documents": len(documents),
        "parsed": parsed,
        "converted": converted,
    }
    print("rules: %d, sigma documents: %d, parsed by pySigma: %d, converted to Splunk: %d"
          % (len(rules), len(documents), parsed, converted))
    if args.write:
        os.makedirs(os.path.dirname(ARTIFACT), exist_ok=True)
        with open_atomic(ARTIFACT, "w", encoding="utf-8") as handle:
            json.dump(measured, handle, indent=2)
            handle.write("\n")
        print("measurement written to %s" % ARTIFACT)
    if len(documents) != len(rules):
        failures.append("only %d of %d rules produced a document" % (len(documents), len(rules)))
    for failure in failures:
        print("  - " + failure)
    if not failures:
        problems = []
        check_page(measured, problems)
        for problem in problems:
            print("  FAIL " + problem, file=sys.stderr)
        failures += problems
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
