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
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.export import export_rules
from loghawk.rules import load_rules


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", default=os.path.join(ROOT, "rules"))
    parser.add_argument("--require", action="store_true",
                        help="fail when pySigma is not installed instead of skipping")
    args = parser.parse_args()

    try:
        from sigma.collection import SigmaCollection
        from sigma.backends.splunk import SplunkBackend
    except ImportError as exc:
        if args.require:
            print("pySigma is not installed, so nothing was measured: %s" % exc)
            return 2
        print("pySigma is not installed; the Sigma interop check did not run")
        return 0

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

    print("rules: %d, sigma documents: %d, parsed by pySigma: %d, converted to Splunk: %d"
          % (len(rules), len(documents), parsed, converted))
    if len(documents) != len(rules):
        failures.append("only %d of %d rules produced a document" % (len(documents), len(rules)))
    for failure in failures:
        print("  - " + failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
