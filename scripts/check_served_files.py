#!/usr/bin/env python3
"""Every file the page fetches at runtime is actually served, checked over HTTP.

A check that reads the repository cannot see a hosting rule. gumpu's Use now fetched
data/index/_techniques.json - committed, present, hashed in its build record - and GitHub Pages
answered 404 for the whole time the control was thought to be done, because Jekyll excludes every
path beginning with an underscore. The build record proved the file was in the tree and the reader
check proved the page rendered; neither could prove the server hands the file over.

So this fetches. It reads the paths the page asks for at load, GETs each from the deployed site
with a cache-buster, and requires a 200 with a body. A path with a segment starting with `_` is
called out on its own, because that is the shape a hosting rule eats and the shape a tree check
cannot see.

It reads seven sources, and prints every one of them with its count on the first line. Found in
ioctrace on 2027-01-01: a page named two case files in `data-case` attributes and fetched them from
a click handler, and a guard that only read `fetch(` calls could not see either. Both answered 200,
so nothing was broken, but a 404 on either would have been a green run. A source this guard does
not read is not a pass, it is silence. Printing the counts makes a source that goes to zero visible,
so an eighth source added later shows up as a missing line rather than as quiet agreement.

A fetch whose path is built at runtime is not skipped: it is named, once per expression, with what
covers it. `fetch("./rules/" + f)` is covered by the `RULES_FILES` array in the same page, so the
guard reads that array and fetches all five files by name; `fetch("./" + sample.path)` is covered by
the `path:` literals it reads the value from. An expression nothing covers is printed as uncovered
and the run fails, because a computed path nobody checks is the same silence one level down.

`EXTRA_PATHS` is the escape hatch, and it is empty on purpose. A path whose name is computed at
runtime and is in no array - built from a query, a config or a server response - cannot be read out
of the source, and that is where it goes, with the reason. Everything a reader can click to is
reachable by the guard, so none of it belongs here.

Exit 0 every path served, 1 a path not served or a computed fetch nothing covers, 3 the site could
not be reached (cannot decide - a network failure is not a pass and is not a defect in the tree).

    python3 scripts/check_served_files.py
    python3 scripts/check_served_files.py --base http://127.0.0.1:8000/
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://samrudh2006.github.io/loghawk/"
PAGES = ("index.html", "console.html")

FETCH = re.compile(r"""fetch\(\s*['"]([^'"]+)['"]""")
LITERAL = re.compile(r"""path:\s*['"]([^'"]+)['"]""")
# Every attribute in the document, whatever it is called: the sources below sort them by name,
# so an attribute this guard has not been taught about is visible in the count instead of dropped.
ATTRIBUTE = re.compile(r'''\b([a-zA-Z][\w:-]*)="([^"]*)"''')
# A value that names a file a reader can load. A data- attribute holding "dark" is a setting; a
# data- attribute holding "case-1.json" is a file the page will fetch, and a 404 on it is invisible
# to every check that reads the tree.
FILE_LIKE = re.compile(r"""^(?!https?://|//|#|mailto:|data:)[^"\s]+\.(?:json|csv|txt|log|ndjson"""
                       r"""|gz|png|jpe?g|svg|js|css)(?:\?[^"\s]*)?$""")
# What a handler reads off the element it was clicked on. `dataset.caseFile` is the attribute
# `data-case-file`; getAttribute and closest name theirs directly.
DATASET_READ = re.compile(r"""dataset\.([A-Za-z][A-Za-z0-9_]*)""")
GETATTR_READ = re.compile(r"""getAttribute\(\s*['"]([^'"]+)['"]\s*\)""")
CLOSEST_READ = re.compile(r"""closest\(\s*['"][^'"]*\[([\w-]+)""")
SCRIPT_SRC = re.compile(r'''<script[^>]+src="([^"]+\.js)"''')
# A fetch whose name is built at runtime: a literal prefix, then a variable.
DYN_FETCH = re.compile(r"""fetch\(\s*['"]\./([^'"]*)['"]\s*\+\s*([\w$.]+)\s*[,)]""")
# The array a loop walks, and the array's own literal: together they turn `"./rules/" + f` into the
# five files it can name.
LOOP = re.compile(r"""for\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s+([\w$.]+)\s*\)""")
ARRAY_LITERAL = re.compile(r"""\b([A-Z][A-Z0-9_]*)\s*=\s*\[([^\]]*)\]""")
QUOTED = re.compile(r"""['"]([^'"]+)['"]""")
# A path whose name is computed at runtime and is in no array. Empty, and it says why.
EXTRA_PATHS = ()


def _kebab(name: str) -> str:
    """dataset.caseFile -> data-case-file."""
    return "data-" + re.sub(r"([A-Z])", lambda match: "-" + match.group(1).lower(), name)


def handler_attributes(text: str) -> set:
    """The attribute names a script reads off an element, which is what a click handler acts on."""
    names = {_kebab(match.group(1)) for match in DATASET_READ.finditer(text)}
    names |= {match.group(1).lower() for match in GETATTR_READ.finditer(text)}
    names |= {match.group(1).lower() for match in CLOSEST_READ.finditer(text)}
    return names


def runtime_fetches(text: str, literals: list) -> list:
    """(expression, count, what covers it, the files reading that coverage adds) per expression.

    A computed path is the one shape a source-by-source read would drop on the floor, so each one is
    named. `what covers it` is None when nothing does, and the caller fails the run on that.
    """
    arrays = {match.group(1): QUOTED.findall(match.group(2))
              for match in ARRAY_LITERAL.finditer(text)}
    # A loop with its position: a page can walk two arrays with the same variable name - this
    # console walks ENGINE_FILES and RULES_FILES both as `f` - so the array a fetch reads is the
    # nearest loop before it, not whichever loop happened to be written last.
    loops = [(match.start(), match.group(1), match.group(2)) for match in LOOP.finditer(text)]

    found, order = {}, []
    for match in DYN_FETCH.finditer(text):
        prefix, expression = match.group(1), match.group(2)
        shown = '"' + "./" + prefix + '" + ' + expression
        if shown not in found:
            found[shown] = [0, None, []]
            order.append(shown)
        found[shown][0] += 1
        walked = [array for start, var, array in loops if var == expression and start < match.start()]
        if walked and walked[-1] in arrays:
            array = walked[-1]
            added = [prefix + name for name in arrays[array]]
            found[shown][1] = ("the %s array in the page (%d file(s) fetched by name)"
                               % (array, len(added)))
            found[shown][2] = added
        elif expression.endswith(".path") and literals:
            found[shown][1] = "the `path:` literals above (every literal is fetched by name)"
        else:
            found[shown][1] = None
    return [(shown, found[shown][0], found[shown][1], found[shown][2]) for shown in order]


def page_paths(text: str, handler_names: set) -> tuple:
    """(paths this document asks for, count per source, runtime fetches and their coverage).

    Counted per source rather than in total, so a source that stops contributing is a line that
    reads 0 and not a total that still looks healthy.
    """
    paths, counts = set(), []

    fetched = []
    for match in FETCH.finditer(text):
        url = match.group(1)
        rest = text[match.end():match.end() + 3].lstrip()
        # A fetch built at runtime is not a file to check here: "./rules/" + f names a directory,
        # and a directory answers 404 for a reason that has nothing to do with the deploy. Every
        # one of them is named and accounted for below, never dropped.
        if "+" in url or "${" in url or rest.startswith("+") or url.endswith("/"):
            continue
        fetched.append(url)
    counts.append(("fetch calls", len(fetched)))
    paths.update(fetched)

    # The console's sample list: each entry is a path it fetches by literal. A literal that is
    # only the first half of a concatenation - path: "rules/" + f - is a directory, not a file,
    # and fetching it answers 404 for a reason that has nothing to do with the deploy.
    literals = []
    for match in LITERAL.finditer(text):
        rest = text[match.end():match.end() + 3].lstrip()
        if rest.startswith("+") or match.group(1).endswith("/"):
            continue
        literals.append("./" + match.group(1))
    counts.append(("`path:` literals", len(literals)))
    paths.update(literals)

    attributes = [(match.group(1).lower(), match.group(2)) for match in ATTRIBUTE.finditer(text)]
    data_files = [value for name, value in attributes
                  if name.startswith("data-") and FILE_LIKE.match(value)]
    counts.append(("data- attributes", len(data_files)))
    paths.update(data_files)

    handler_files = [value for name, value in attributes
                     if name in handler_names and not name.startswith("data-")
                     and name not in ("src", "href") and FILE_LIKE.match(value)]
    counts.append(("handler-read attributes", len(handler_files)))
    paths.update(handler_files)

    # What the document itself loads: the script that renders it, its stylesheet, a link to a
    # report. A deploy that serves every fetched file and not the script is still broken.
    document_files = [value for name, value in attributes
                      if name in ("src", "href") and FILE_LIKE.match(value)]
    counts.append(("document references", len(document_files)))
    paths.update(document_files)

    runtime = runtime_fetches(text, literals)
    array_files = [path for _shown, _count, _covers, added in runtime for path in added]
    counts.append(("runtime arrays", len(array_files)))
    paths.update(array_files)
    return paths, counts, runtime


def _clean(paths) -> list:
    clean = set()
    for path in paths:
        path = path.split("?")[0]
        path = path[2:] if path.startswith("./") else path
        if path and not path.startswith(("http://", "https://", "#", "mailto:", "data:")):
            clean.add(path)
    return sorted(clean)


def scanned() -> tuple:
    """(paths, how many fetches are built at runtime, count per source, coverage per expression)."""
    documents, scripts = [], []
    for page in PAGES:
        full = os.path.join(ROOT, page)
        if not os.path.exists(full):
            continue
        text = open(full, encoding="utf-8").read()
        documents.append(text)
        for match in SCRIPT_SRC.finditer(text):
            script = os.path.join(ROOT, match.group(1))
            if os.path.exists(script):
                scripts.append(open(script, encoding="utf-8").read())

    # A handler can live in the page or in the script the page loads, so both are read for what
    # they read off an element.
    handler_names = handler_attributes("\n".join(documents + scripts))
    paths, totals, runtime, dynamic = set(), {}, {}, 0
    for text in documents:
        found, counts, computed = page_paths(text, handler_names)
        paths.update(found)
        for label, count in counts:
            totals[label] = totals.get(label, 0) + count
        for shown, count, covers, added in computed:
            dynamic += count
            entry = runtime.setdefault(shown, [0, covers, added])
            entry[0] += count
            if covers is not None:
                entry[1] = covers
    # Counted after cleaning, so an escape hatch that holds something this guard will not fetch -
    # a remote URL, a fragment - reads as the zero it is instead of as a path that was checked.
    totals["EXTRA_PATHS"] = len(_clean(EXTRA_PATHS))
    paths.update(EXTRA_PATHS)
    named = [(shown, count, covers, added) for shown, (count, covers, added) in runtime.items()]
    return _clean(paths), dynamic, totals, named


def fetched_paths() -> tuple:
    """(static paths the pages fetch, count of fetches that are built at runtime)."""
    paths, dynamic, _counts, _runtime = scanned()
    return paths, dynamic


def summary_line(paths, dynamic: int, counts: dict) -> str:
    """The first line: every source this guard reads, with the count it contributed.

    A source that stops contributing has to be visible, so each one is printed even when it found
    nothing. A guard that silently stopped reading a source is the failure this line exists for.
    """
    return ("served files: %d runtime path(s) - %s, %d fetch(es) built at runtime"
            % (len(paths), ", ".join("%d from %s" % (count, label)
                                     for label, count in counts.items()), dynamic))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=BASE, help="the deployed site root to fetch from")
    args = parser.parse_args()
    base = args.base if args.base.endswith("/") else args.base + "/"

    paths, dynamic, counts, runtime = scanned()
    print(summary_line(paths, dynamic, counts))
    uncovered = []
    for shown, count, covers, _added in runtime:
        label = shown if count == 1 else "%s x%d" % (shown, count)
        if covers is None:
            uncovered.append(label)
            print("  %-38s NOT COVERED: no array or literal in the page names these files"
                  % label)
        else:
            print("  %-38s covered by %s" % (label, covers))
    if not paths:
        print("FAIL no runtime fetch was found in %s, so this check examined nothing"
              % ", ".join(PAGES), file=sys.stderr)
        return 1
    if uncovered:
        print("FAIL %d fetch(es) are built at runtime and nothing here covers them, so a 404 on "
              "any of them would be a green run: %s" % (len(uncovered), "; ".join(uncovered)),
              file=sys.stderr)
        return 1

    nojekyll = os.path.exists(os.path.join(ROOT, ".nojekyll"))
    underscore = [path for path in paths if any(part.startswith("_") for part in path.split("/"))]
    problems, unreachable = [], 0
    for path in paths:
        url = base + path + "?cb=%d" % os.getpid()
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                body = response.read()
                status = response.status
        except urllib.error.HTTPError as error:
            problems.append("%s answers %d at %s" % (path, error.code, base))
            continue
        except (urllib.error.URLError, OSError) as error:
            unreachable += 1
            print("  cannot fetch %s (%s)" % (url, error))
            continue
        if status != 200 or not body:
            problems.append("%s answers %d with %d bytes" % (path, status, len(body)))
            continue
        print("  200  %-46s %d bytes" % (path, len(body)))

    if underscore and not nojekyll:
        problems.append("%s begins with an underscore and this repository has no .nojekyll, so "
                        "GitHub Pages will not serve it" % ", ".join(underscore))
    if underscore:
        print("note %d fetched path(s) carry an underscore segment; .nojekyll is %s"
              % (len(underscore), "present" if nojekyll else "MISSING"))
    if unreachable == len(paths):
        print("skip %s could not be reached, so nothing was proved either way" % base)
        return 3
    if problems:
        print("FAIL the deployed site does not serve what the page fetches", file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   every one of %d runtime-fetched path(s) is served by %s" % (len(paths), base))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
