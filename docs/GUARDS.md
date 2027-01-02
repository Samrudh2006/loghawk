# Guards

> Fleet-wide rules - the ones that are about how a guard, a landing or an edit goes wrong in any repository - live in the canonical set at https://github.com/Samrudh2006/soc-suite/blob/main/docs/FLEET-NOTES.md. This file carries only the rules specific to this project.

Where this repository's gates are described, and where the fleet's rule for them lives.

`docs/CHECKS.md` is the record of what each guard caught and why it exists. This file is the shorter
thing: the pointer to the one canonical document that says what a gate costs, what a green is worth,
and what the three outcomes mean, so no copy of it drifts here.

FLEET-GATE-REFERENCE: docs/check-all-timings.md - the fleet reference for what a gate costs, what a green is worth, and the three outcomes (red, cannot-decide, green). Canonical copy: https://github.com/Samrudh2006/soc-suite/blob/main/docs/check-all-timings.md. This repository carries a pointer, not a copy.

## What this repository takes from that document

- **A guard that cannot look returns 3, not 1.** A missing instrument is cannot-decide: this
  repository reached that rule the same way, through a CycloneDX validator that was simply absent
  (see `docs/CHECKS.md`, "A missing instrument is undecided"). `build_sbom.py --check` returns 3
  when the validator cannot run, and CI's `--require-validator` step is what stops that from becoming
  a silence.
- **An unattributed failure is also 3.** A guard that fails without saying why has not said what is
  wrong, so it has not decided. Only a guard that looked and found the fault is red.
- **A landing may be pushed at rc=3**, with the undecided guards named in the report. The word
  "green" never appears for a run that returned 3: the matrix at the pushed sha is the verdict.
- **In CI, undecided is a failure.** The 3 is honest where an instrument may legitimately be absent
  - a developer's box. CI is built to have every instrument, so a case that comes back undecided
  there means one is missing from the place that was supposed to have it.
  `scripts/check_checks_can_fail.py --require-instruments` turns every undecided case into a
  failure naming what was missing, and the full-gate job runs it. It is a flag rather than a step
  order because the SBOM proved the point: validated in CI for weeks, and undecided in the audit
  that was supposed to prove it could fail, because the validator was installed after the audit ran.

The gate here is `python3 scripts/check_all.py`, and its cost is measured in the canonical document
rather than claimed here.

## Classify at the site, and say what a wider read assumes

Three guards in this repository decided what a *thing* was by reading the scope around it, and each
one misread everything in that scope the moment something else in the scope changed:

- **The tree, for a served file.** A committed file was present and hashed in the build record, and
  GitHub Pages answered 404 for it. The tree said yes and the server said no; the served-file guard
  now asks the server, per path.
- **The enclosing function, for an exit site.** One `parser.error` call three statements above four
  hand-written `return 2`s made `check_exit_codes.py` count the whole function as argparse, so the
  register covering those returns went stale without anything about them changing.
- **The whole suite, for a count.** A test count read from the suite rather than from the committed
  file it is published in, which is why a clone without pytest failed the check outright.

The rule: **decide a property of a site by reading that site.** If a guard must read a wider scope -
a function, a file, a tree - it says what it is assuming about the scope in the same place, so the
next change to the scope can be checked against the assumption rather than discovered by a red.

## A page names only files the deploy already has

A document that references a file the deploy does not have yet is a **404 in the window between the
push and the deploy**, and the served-file guard reads every document reference, so the red lands on
the push that added the reference rather than on the file.

Measured here on 2027-01-02: `hero-field.js` answered **404 for 50 seconds** after its own push, then
200. So the order is **asset first, reference second** - two pushes, and the reference follows the
deploy. The same class as a served page read through a cache: both are about *when* a fact is true
rather than *whether* it is, and both are answered by measuring the served bytes rather than assuming
the push was the deploy.
