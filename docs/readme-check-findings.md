# What soc-suite's README numbers report found here

First run of `scripts/shared/check_readme_numbers.py --repo .` against this
repository, recorded because the tool's own docstring says it is a report rather
than a guard until its resolver settles.

## The first run

    loghawk   10 row(s) with a named source, 36 number(s) checked,
              26 problem(s), 0 note(s)  RIGHT=2 STALE=24

## What was a real defect

The source cell of a row named a single key - `suites[0].precision`, `.recall`,
`.f1`, `.split` - while the row states numbers that live on the suite node:
61,065 labelled requests, 25,065 attacks, 13,144 held out. The resolver reads the
node the pointer names, so every number outside `precision` was reported STALE
against a file that carries it. Verified directly: `suites[0]` holds 61065 and
25065, and `walk()` finds them; only the pointer was too narrow. Those rows now
point at the suite node, which is the node that owns the numbers the row states.

One stale figure was hiding behind the noise: the corpus cell of the regression
suite row said "66 rules" where the suite has 70.

## What is still noise, and why it is not reworded

Numbers that are descriptions rather than measurements - "11 techniques frozen 23
Dec 2026", "the first set of 15", "682 evtx files", "34 alerts", "11 of 35 rules
fired" - are true and are in the row because a reader needs them. They are not all
carried by the suite node, so the report calls them STALE. The honest fix is either
the claims file the tool describes (`docs/readme-claims.json`, `not_detection_figures`
with a reason per row) or a resolver that reads a row's numbers against the whole
suite, not only the pointed key. Until then this runs as a report and does not fail
the build: a guard that reports noise is one people switch off.

## What this repository already guards, and where

`scripts/check_page.py` reads every number on the built pages against the committed
result files; `scripts/render_figures.py --check` reads `results/figures.json`
against the files it names; `scripts/check_header_svg.py` reads the header SVG's
drawn numbers against the figures and the README alt text. This report covers the
gap between them: markdown rows in the README that name a source.
