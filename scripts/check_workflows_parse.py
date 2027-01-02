#!/usr/bin/env python3
"""Every workflow file parses, with no duplicate key, and has a job.

An invalid workflow does not fail like a red job. GitHub creates a run for the push, gives it **no
jobs at all**, and finishes it in the same second - so the check-run says "failure", the job list is
empty, and every readable channel this lane has is silent about why. `publish.yml` sat in that state
on every push to main for hours: a duplicated `uses:` key in one step, which YAML allows a reader to
see and GitHub rejects outright.

So this parses the files the way the runner does, and refuses the two shapes that produce that
silence:

* a duplicate key anywhere in the document - the runner rejects the file, and the message is nowhere;
* a workflow with no `jobs:` mapping - a file that runs nothing and fails nothing.

Exit 0 every workflow parses, 1 one does not (named with its line), 3 PyYAML is not installed here,
so the files were not parsed (cannot decide - the runner's parser is not something to guess at).

    python3 scripts/check_workflows_parse.py
"""
from __future__ import annotations

import glob
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")


def _loader():
    """A SafeLoader that refuses a duplicate key instead of keeping the last one."""
    import yaml

    class Strict(yaml.SafeLoader):
        pass

    def construct(loader, node, deep=False):
        seen = set()
        for key_node, _value in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in seen:
                raise ValueError("duplicate key %r at line %d" % (key, key_node.start_mark.line + 1))
            seen.add(key)
        return yaml.SafeLoader.construct_mapping(loader, node, deep)

    Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct)
    return Strict


def main() -> int:
    try:
        loader = _loader()
    except ImportError:
        print("skip PyYAML is not installed here, so the workflow files were not parsed; "
              "pip install '.[dev]' to make this a real run")
        return 3
    paths = sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml")))
    if not paths:
        print("FAIL there is no workflow file under .github/workflows, so this examined nothing",
              file=sys.stderr)
        return 1
    import yaml

    problems = []
    for path in paths:
        name = os.path.relpath(path, ROOT)
        try:
            document = yaml.load(open(path, encoding="utf-8").read(), Loader=loader)
        except Exception as exc:  # noqa: BLE001 - any parse failure is the finding
            problems.append("%s does not parse: %s" % (name, exc))
            continue
        if not isinstance(document, dict):
            problems.append("%s is not a mapping at the top level" % name)
            continue
        jobs = document.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            problems.append("%s declares no job, so a run of it would fail with nothing to read"
                            % name)
    print("workflows: %d file(s) parsed, duplicate keys refused" % len(paths))
    if problems:
        print("FAIL %d workflow file(s) would not run" % len(problems), file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   every workflow file parses and declares a job")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
