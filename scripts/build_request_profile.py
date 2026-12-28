"""Write the request profile that ships beside the web rules.

The profile is learned from benign traffic only - the benign training capture of
the CSIC 2010 dataset, which is a labelled-benign corpus. No attack request is
read here, which is what keeps the rules that use the profile measurable on a
held-out split.

    python scripts/build_request_profile.py            # write rules/request-profile.json
    python scripts/build_request_profile.py --check    # fail when the committed file is stale
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from loghawk.parsers import parse_file  # noqa: E402
from loghawk.profile import PROFILE_NAME, RequestProfile, fingerprint  # noqa: E402
TRAIN = os.path.join("raw", "csic", "normalTrafficTraining.txt")
CORPUS = {
    "name": "CSIC 2010 HTTP dataset, benign training capture (normalTrafficTraining.txt)",
    "url": (
        "https://raw.githubusercontent.com/march0/CSIC-2010-HTTP-dataset-classificatin-with-Tfidf"
        "/master/data/normalTrafficTraining.txt"
    ),
    "labelled": "benign only",
}


def build(data_dir: str) -> RequestProfile:
    path = os.path.join(data_dir, TRAIN)
    with open(path, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    events = list(parse_file(path, fmt="httpraw"))
    source = dict(CORPUS)
    source["sha256"] = digest
    source["requests"] = len(events)
    source["generated_by"] = "python scripts/build_request_profile.py"
    return RequestProfile.train(events, source=source)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="learn the request profile from benign traffic")
    parser.add_argument("--data", default=os.path.join(ROOT, "datasets"))
    parser.add_argument("--out", default=os.path.join(ROOT, "rules", PROFILE_NAME))
    parser.add_argument("--check", action="store_true", help="compare with the committed file instead of writing")
    args = parser.parse_args(argv)

    if not os.path.exists(os.path.join(args.data, TRAIN)):
        print("no benign training capture at %s; run datasets/fetch.py first" % os.path.join(args.data, TRAIN),
              file=sys.stderr)
        return 2

    profile = build(args.data)
    print("trained on %d benign requests: %d parameter names, %d paths, %d directories, fingerprint %s"
          % (profile.source["requests"], len(profile.names), len(profile.paths),
             len(profile.directories), fingerprint(profile)))

    if args.check:
        if not os.path.exists(args.out):
            print("FAIL: %s is missing" % args.out, file=sys.stderr)
            return 1
        committed = RequestProfile.load(args.out)
        if committed.to_dict() != profile.to_dict():
            print("FAIL: %s does not match a fresh train from the benign capture" % args.out, file=sys.stderr)
            print("committed fingerprint %s, fresh %s" % (fingerprint(committed), fingerprint(profile)),
                  file=sys.stderr)
            return 1
        print("committed profile matches a fresh train")
        return 0

    profile.save(args.out)
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
