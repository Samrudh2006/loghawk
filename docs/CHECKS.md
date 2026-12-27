# Checks that can fail

A generated file and the number inside it drift apart the moment one moves without
the other, and a `--check` is the only thing that notices. The failure mode this
page exists for is a `--check` that cannot notice: it asserts its artefact exists,
or it rebuilds the artefact in memory and validates *that* instead of the file on
disk, so a hand-edited or stale file passes. Both happened here. `bench_scale.py`
only checked that `bench/scale.json` parsed, while `docs/SCALE.md` said 69 rules
and the JSON said 68. `build_wazuh.py` validated the XML it had just built and
never read `interop/wazuh/loghawk_rules.xml`, so a hand-edited export passed.
A check that builds in memory cannot catch a hand-edited file, because the file is
the one thing it does not look at.

So every generator that owns an artefact is audited the same way, by breaking it:
`scripts/check_checks_can_fail.py` changes one number in each artefact, runs the
owning `--check`, and requires a non-zero exit. It restores the file either way,
verifies the restore by sha256, and fails loudly if the working tree is left dirty
- a meta-guard that leaves a repository modified would one day be the reason a
commit carries a broken number. It runs inside `scripts/check_all.py`, so a
generator that cannot fail is caught in the same run that adds it.

## What is not in the list, and why

The JSON artefacts under `eval/` (`results.json`, `unseen.json`, `csic-engine.json`)
are the measurements themselves, not documents rendered from them. There is nothing
to regenerate them from, so the guard runs the other direction: a page that quotes
them must agree with them (`scripts/check_unseen_numbers.py`, `scripts/check_page.py`,
`scripts/check_csic_engine.py`). Breaking a number in `eval/results.json` is supposed
to be noticed by the page checks, not by the measurement, and that is what those do.

## Adding a ninth artefact

1. Write the generator so `--check` reads the committed file and compares it to
   what the generator produces, rather than validating its own fresh output.
2. Add a `(generator, artefact)` pair to `PAIRS` in
   `scripts/check_checks_can_fail.py`.
3. Run `python3 scripts/check_checks_can_fail.py`. If it prints
   `--check passed with ... altered`, the new check is the kind this page is
   about, and the fix is step 1, not a lower bar.
