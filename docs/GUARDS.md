# Guards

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
