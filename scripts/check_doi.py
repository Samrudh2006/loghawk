#!/usr/bin/env python3
"""Every DOI on every surface is the one CITATION.cff declares.

A wrong DOI is not a typo a reader can spot: 10.5281/zenodo.25574281 and ...25574350 look
equally plausible, and a badge that links one lands the reader on another project's
archived record. This repository's README linked BeaconHunter's DOI for exactly that
reason - both numbers are real, one of them belongs to somebody else.

CITATION.cff is the authority: it is the file a citation manager reads, and it is reviewed
when a release is made. Every other surface must agree with it.

    python3 scripts/check_doi.py             # local consistency
    python3 scripts/check_doi.py --datacite  # and ask the registry who owns the record
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CITATION = "CITATION.cff"

# Files a reader reaches: the pages, the readme, the package metadata, and the cff itself.
SURFACES = ("README.md", "index.html", "facts.html", "llms.txt", "pyproject.toml",
            "CITATION.cff")
SURFACE_DIRS = ("docs",)

DOI = re.compile(r"10\.5281/zenodo\.\d+")


def surfaces() -> list:
    found = [name for name in SURFACES if os.path.exists(os.path.join(ROOT, name))]
    for folder in SURFACE_DIRS:
        directory = os.path.join(ROOT, folder)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.endswith((".md", ".html", ".txt")):
                found.append(os.path.join(folder, name))
    return found


def declared() -> "str | None":
    """The DOI CITATION.cff declares, or None when the file states none."""
    path = os.path.join(ROOT, CITATION)
    if not os.path.exists(path):
        return None
    found = DOI.findall(open(path, encoding="utf-8").read())
    return found[0] if found else None


def local_problems(own: str) -> list:
    problems = []
    for name in surfaces():
        text = open(os.path.join(ROOT, name), encoding="utf-8").read()
        for doi in sorted(set(DOI.findall(text))):
            if doi != own:
                problems.append("%s cites %s, and %s declares %s" % (name, doi, CITATION, own))
    return problems


def datacite_owner(doi: str):
    """(repository url or None, reason). Never raises: an unreachable registry is a fact."""
    url = "https://api.datacite.org/dois/" + doi
    try:
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.load(response)
    except Exception as exc:  # noqa: BLE001 - the reason is what matters, not the class
        return None, "%s did not answer: %s" % (url, exc)
    attributes = (payload.get("data") or {}).get("attributes") or {}
    related = attributes.get("relatedIdentifiers") or []
    for entry in related:
        if (entry.get("relationType") or "").lower() in ("ispartof", "isidenticalto", "issupplementto"):
            if entry.get("relatedIdentifierType", "").upper() == "URL":
                return entry.get("relatedIdentifier"), ""
    return (attributes.get("url") or None), ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--datacite", action="store_true",
                        help="also ask DataCite which repository the record points at")
    args = parser.parse_args(argv)
    own = declared()
    if own is None:
        print("FAIL %s declares no DOI, so nothing on the page can be checked against it"
              % CITATION, file=sys.stderr)
        return 1
    files = surfaces()
    problems = local_problems(own)
    print("doi: %s declared by %s, %d surface(s) examined" % (own, CITATION, len(files)))
    for problem in problems:
        print("FAIL " + problem, file=sys.stderr)
    if not args.datacite:
        return 1 if problems else 0
    owner, reason = datacite_owner(own)
    if owner is None:
        print("skip DataCite could not be read for %s (%s), so the record's owner is "
              "unverified" % (own, reason))
        return 3 if not problems else 1
    print("datacite: %s points at %s" % (own, owner))
    if "loghawk" not in owner.lower():
        print("FAIL %s is registered against %s, which is not this repository" % (own, owner),
              file=sys.stderr)
        return 1
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
