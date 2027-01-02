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

## A generated page can still carry a typed number

Generating a page removes the drift between the page and its record. It does not
remove a number typed into the generator. `docs/UNSEEN.md` is generated, and its
closing paragraph said "The held-out set is 15 techniques" as a literal while the
suite it describes held 11: four techniques had been promoted out of the held-out
set when rules were written for their captures, which the same page explains two
paragraphs earlier. `--check` could not catch it, because both sides of that
comparison were the generator's own text - a `--check` that compares generated
output to generated output proves only that the generator is deterministic.

The rule that follows: a generator reads every number it prints, and the numbers it
cannot read from a record are the ones to look for by hand. `scripts/check_page.py`
catches a number on a page that no committed result produces, which is why the
README's tests badge at 303 was caught only after `check_test_count.py` learned to
read the badge's alt text and its shields.io URL: a badge states a count inside an
image URL, and a checker that reads prose sentences cannot see it.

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

## The shared guards and when each one runs

Three guards are shared with soc-suite's lanes and kept in `scripts/shared/`, run
through `scripts/check_shared_guards.py` because each needs a different moment:

`check_staged.py` runs **before a commit** with `--root . --intends` or
`--root . --intends-all` (the `--root` is needed because the shared file sits one
directory deeper than its own root calculation expects). It
compares `git hash-object` against HEAD's blob per file, so a same-size edit cannot
slip past a stat cache that believes the file is unchanged, and it prints the
`core.checkStat` value it found. With no arguments it examines nothing, which is why
it is not part of `check_all.py`: a guard that examines nothing must not report a
pass.

`check_svg_claims.py` runs **after a push**, against `origin/main`, because it reads
the SVGs and `results/figures.json` at that ref on purpose - a stale checkout must
not answer for the pushed tree. `docs/svg-claims.json` names, per SVG, the figures it
draws; the header animations are claimed, the generated charts are not, and an
unclaimed SVG is reported as advisory rather than failed.

`check_readme_numbers.py` is a **report**. It reads README rows against the file each
row names; `docs/readme-check-findings.md` records its first run here, what was a
real defect (a source cell naming one key while the row states numbers from the whole
suite node) and what is still noise.

`scripts/check_header_svg.py` stays as the failing guard for the header image,
because it reads the working tree and holds the drawn numbers to the figures and the
README alt text. The shared SVG guard is the wider net at the pushed ref; both run.

### The pre-commit hook, and why it is run by hand here

`.githooks/pre-commit` runs `scripts/shared/check_staged.py --intends-all`, which
fails when a file the commit would carry still has HEAD's blob. `git config
--show-origin core.hooksPath` in this sandbox reports `command line: /dev/null`: the
wrapper git runs through disables hooks, so the setting has to be passed on each
commit - `git -c core.hooksPath=.githooks commit` - and a plain `git commit` here runs
no hook at all. Proved both ways: an unstaged edit to `docs/MANY-FILES.md` was refused
with `STAGING: docs/MANY-FILES.md differs from HEAD but is not staged` and HEAD did
not move; a fully staged tree reports how many files it examined and that each staged
with a different blob than HEAD.

### Two header checks, deliberately

`scripts/check_header_svg.py` reads the working tree and holds the header's drawn
numbers to `results/figures.json` **and** to the README alt text, which is what most
readers of the repository see instead of the image.

`scripts/shared/check_svg_claims.py` reads the pushed tree and catches a number drawn
anywhere without a claim. It is claimed for `docs/charts/header-animated.svg` only:
`docs/img/loghawk-header.svg` draws "0.03 ALERTS PER 1,000", and the "1,000" inside
that label is a unit denominator that the shared check counts as an unclaimed number.
Rather than reword a correct label to satisfy it, the header stays with the local
check and the shared one reports it as advisory.

### The hook's own mode, and what this sandbox cannot prove

`.githooks/pre-commit` is 100755 in the index (`git ls-files -s`), because a hook
that arrives 100644 in a fresh clone says "Permission denied" and never runs - the
same class of failure as a hook that is installed but disabled.

`core.fileMode` is `false` in this sandbox, so `chmod` on a tracked file is invisible
to git here and the mode-only refusal that `check_staged.py` v4 adds cannot be
reproduced in this clone. What is verifiable, and was: `git add --chmod=+x` moves the
index entry to 100755 and the pass line reads "each staged with a different blob or
mode than HEAD"; `git ls-files -s` then shows the mode the commit would carry.

## Correction: the column measure's zero is not yet proven

ee0efaa's message said the column detector "was also checked against a page built
with a deliberate 300px imbalance, which it reports". That was written before the
check was run, and it does not hold: a page with two 1fr columns, the right one
300px taller, comes back with `grids: 0` from the same function that reports 8
grids and 26 columns on index.html. So the detector is unproven in the one way
that matters - it has never been seen finding a fault that is definitely there.

What that leaves standing, and what it does not:

- Real, independently verified: `.grid3` and `.grid2` computed `display:block`
  at 1440 before the fix, with their children 1114px wide in a 1116px column -
  the desktop page had no side-by-side columns at all. After the fix the same
  measure sees 8 grids and 26 columns at 1440, which it could not see before.
- Not verified: that the 89px imbalance and 34px trailing emptiness it reports
  are the right numbers. They may be; nothing has shown that they are.
- The `--max-column-gap` refusal does fire when the floor is tightened to 20px,
  so the reporting path works. That is not the same as the measurement being
  right.

Resolved the same hour. The cause was not an exclusion rule and not a second
origin: `measure_columns.mjs` interpolated the threshold into its page expression
as a bare identifier, so the injected script threw ReferenceError on its first
filter, the evaluate returned no value, and the caller parsed that as an empty
array. It said zero on every page, including the planted one.

Part of my own confusion was mine: the control page had been shortened by an edit
to "Short left." in the left column, which the label-rail exclusion correctly
drops, so it was no longer a two-column control at all. With the sentence restored,
the broken tool still reports nothing and the fixed one reports the planted fault:

    html>body>div.g  width 800  imbalance 332px
       body>div.g>div.a  trail 357px  paints true

Re-run on this page with the fixed tool, served build 6db7ff843f216e3d:

    1440, threshold 120   no grid over the floor
    1440, threshold 20    div.grid3  imbalance 89px (three cells trail 12px)
                          div.grid2  imbalance 1px (both cards trail 23px)
    390,  threshold 20    no grid over the floor

So the numbers this page's own measure prints are corroborated where they matter:
89px on the interoperability row and 23px on the install cards, both under the
120px floor. They disagree in one place - the page measure also prints a 34px
trailing emptiness on `button.searchbtn`, which the proven tool does not treat as
a column - and where they disagree the proven tool is the one to believe.

## Probe notes: three ways a check answers a question nobody asked

Every one of these produced a confident, plausible, wrong answer today.

**A file:// probe cannot read an http iframe.** A probe page opened from disk and
pointing an iframe at a served page gets `contentDocument === null`, so every
lookup inside it returns null and the probe reports "no toggle" on a page that has
one. Serve the probe from the same origin as the page, or the answer is about the
origin, not the page.

**A CDP `Page.navigate` can leave the target on about:blank.** The evaluate then
runs against a blank document - `document.scripts.length === 0` is the tell - and
every element you look for is missing. Print one fact you know must be true (the
script count, the title, the URL) beside the fact you are testing, so a blank page
cannot pass for an empty result.

**A check that passes on something that decides nothing.** The theme guard's first
version looked for `prefers-color-scheme: dark` anywhere in the page and found it
in `<meta name="theme-color" media="(prefers-color-scheme: dark)">`, which colours
the browser chrome and decides nothing about the page. It has to match the
`matchMedia` call inside the script that sets the attribute. The same shape as
`--muted` scoring 7:1 while painting 2.8: a check on the token instead of on what
the token does.

## Decision: two pages are deliberately light

`console.html` and `facts.html` ship one palette. They have no dark block, so they
have no control, and the theme guard prints "note console.html has no dark palette,
so it has no control to hold" on every run.

That line is a statement of fact, not a fault, and this is the record of the
decision so a later pass does not reopen it as a gap:

- The rule settled for this site is that a page which ships a dark palette must let
  a visitor reach it. It is not that every page must ship one.
- A one-palette page is a finished page. Adding a dark theme to an 84KB application
  surface - panels, drawers, a log viewer - to make a column of a table read evenly
  would be inventing a requirement rather than meeting one.
- If either page ever grows a dark block, the guard holds it automatically: the
  control, the stored choice and the system-preference fallback are required of
  every page that has a palette, with no list to update.

The four pages that do ship a palette - index, privacy, terms, 404 - carry the
control, record the choice, and fall back to `prefers-color-scheme`, and all four
measure 0 nodes under 4.5:1 in both themes at both widths.

## Open: the many-files bench has not been re-measured since the timestamp change

bench/many-files.json still holds 16.76s / 16.99s from before parse_clf_ts landed,
and that is deliberate rather than overlooked. The first re-run was discarded because
its "5% win" was noise, and the explanation I first wrote for the 12x gap between
two of my own probes - that the box was throttling - was wrong. The real cause was
a bug in my probe: `load_rules("rules")` was iterated as a string of characters,
matched no directory, and returned zero rules in silence, so a triage with no
detections at all ran twelve times faster than the real one. `load_rules` now
accepts a bare path, and a test holds it to the same result as a one-element list. The measurement that is published instead
(bench/weblog-ts.json) measures both paths in one process, alternating, and the
script says so in its own note.

Re-run `python3 scripts/bench_many_files.py --write` on an idle box and commit the
result with its figures entries. Until then the many-files row is a measurement of
the code before the change, and says nothing false about it.

## The matcher, compiled once instead of walked per event

`rules.matches` used to walk the JSON spec on every call: split each key on `:`,
lowercase each expected string, and hand each pattern to `re.search` as a string, which
resolves it through the module cache again every time. A profile of the 200,000-line
weblog triage put 84% of the wall time there: 7.8 million regex searches and 13.8
million comparisons for 199,672 events.

A spec is now compiled once into a tree of tuples - field names resolved, operators
turned into small integers, expected strings lowercased once, patterns compiled once,
conditions ordered cheapest first - and the tree is what runs. Reordering is safe
because every condition in a spec has to hold, none has a side effect, and the result is
only ever a bool.

The old implementation stays beside it as `matches_reference`, and
`tests/test_rule_matcher_compiled.py` runs both over every event of every sample capture
and every shipped rule plus a battery of awkward specs (missing fields, ints against
strings, lists, `any_of` inside `any_of`, a `gte` whose bound is not a number), failing
on a single disagreement. A pattern that does not compile is now a load error naming its
rule instead of a surprise on the first event that carries a value for the field.

Measured both ways in one process, alternating, median of three pairs, on the first
100,000 real NASA access-log lines with all 70 rules: 12,399 -> 20,326 lines/s, 39%
faster, same 99,777 events and the same single alert on both sides
(`scripts/bench_matcher.py`, `bench/matcher.json`).

## Two things measured on the matcher: one landed, one did not

**Landed: a pattern's verdict is remembered.** Log traffic repeats itself. On the first
100,000 lines of the NASA access log the weblog rules run 777,192 pattern searches over
33,433 distinct (pattern, value) pairs - 96% of the searches ask a question that has
already been answered. The verdict is now memoised, keyed by the pattern's own source
string and the value (never by the id of a compiled object, which can be reused after
the rule that held it is collected), capped at 200,000 entries and cleared when full.
Whole triage of those 100,000 lines: 4.91s -> 2.64s, 20,387 -> 37,836 lines/s, same
99,777 events and the same single alert. `scripts/bench_matcher.py` clears the memo
before each timed run, because a memo warmed by the previous pair would flatter the
number; the first measurement here was exactly that mistake.

**Did not land: a literal prefilter per pattern.** The idea was to extract the literals a
pattern provably requires and skip the scan when none is present. The extraction is
sound - over 19,928 real access-log events and every shipped pattern it produced zero
cases where a matching value failed its gate - and it is still slower: 0.53s -> 0.67s
with substring groups and 0.53s -> 0.84s with an alternation regex, on this corpus. The
reason is the corpus itself: it is attack traffic, 39,856 pattern matches over 19,928
events, so gates rarely fire and their cost is pure overhead. With two-character literals
the gates almost never rejected anything; with longer ones they cost more than the scan
they saved. Best case over every pattern was 0.018s of 0.416s. It stays out.

**A killed gate run must not change the repository.** `check_checks_can_fail.py` writes a
wrong number into a tracked artefact on purpose and restores it in a `finally`; a kill can
outrun the `finally`. On 30 December that happened four times in one night: `llms.txt` came
back stating a stale recall of 0.2804 after killed `check_all` runs, and nothing caught it
except the page guard that happens to read that file - so the next commit would have carried
a wrong published number. Two things now hold it. The audit writes a marker while an artefact
is mutated and removes it when the audit finishes, so a marker that outlives a run is a
positive statement that the last run died mid-audit. And `check_all` undoes any leftover
*before the first guard runs*, printing that a previous audit was killed rather than leaving
the next reader to work out why a file looks wrong. `tests/test_killed_audit.py` holds both
halves. A SIGKILL can still leave the file mutated - the marker is what makes the next run
say so instead of inheriting it silently. The rule is the same family as never reading a
gate through a pipe: a run's own machinery must not be able to alter the thing it measures.

**A generator longer than the command window runs detached, and the window stops mattering.**
`eval/run_eval.py` takes about two minutes on this box. Four foreground attempts were killed
at 110, 112, 114 and 116 seconds; the same run started detached and finished inside the same
call in under 75. It is worth being exact about what that shows: the run completed within the
call, it does not survive the call - a detached child is terminated when the bash call returns,
measured by two other lanes on this box. So the form below buys a poll and an exit code inside
one call, not immortality:

```
nohup sh -c 'cd /workspace/loghawk && python3 -m eval.run_eval --data datasets --out eval \
  > /tmp/eval.log 2>&1; echo $? > /tmp/eval.status' >/dev/null 2>&1 &
```

then poll `/tmp/eval.status`. The rule is that the output is not read until the status file
exists and says 0: a partial results file is worse than a stale one, because the stale one
matches a run that finished.

**Every results generator writes its file once, at the end.** So a killed run leaves the
previous results intact rather than half-written, which is why four killed eval runs cost
time and nothing else. The one append-mode writer in the tree is `loghawk/stream.py`'s alert
sink, which is a live output stream rather than a results file. Anything new that writes a
results file incrementally is the exception worth knowing about: it cannot be killed safely.

**A rule count that lives on nine surfaces is repaired by the check, not by hand.** Adding
one rule meant editing fourteen README sentences, eight documents and a header SVG, and then
finding eleven more things that depended on the number. `scripts/check_rule_count.py --write`
applies exactly the corrections the check would demand - same patterns, same groups - so the
repair cannot use a different rule than the one that catches the next drift. Proven both
ways: a stale count is flagged, `--write` repairs it, and the file comes back byte-identical
to the committed one.

**A hook runs only when the commit command names it, so the commit path is a script.**
This environment injects `core.hooksPath=/dev/null` through `GIT_CONFIG_PARAMETERS`, and a later
`-c` on the same command line beats it: `git config --get core.hooksPath` returns `/dev/null`,
while a commit passing `-c core.hooksPath=.githooks` prints the hook's own lines. So the hook is
dead unless it is named, which makes enforcement opt-in per command by a flag someone has to
remember. `scripts/commit.sh` is that memory: it exports both identities so they cannot be typed
wrong, names the hooks path, runs `check_commit_identity.py --staged-identity` and
`check_staged.py --intends` itself, commits, and reads the commit back. The refusal is proved by
running the identity check with a deliberately wrong name, which exits 1 and prints both the wrong
email and the wrong name. The hook stays wired for clones where hooks run by default.

**One cell cannot hold two facts.** The unseen page's table said `| Rules loaded | N |`, and two guards
owned that one cell: `check_rule_count.py` required it to equal the rule set in the repository, and
`build_unseen_page.py --check` required it to equal the rule count the measurement ran with. A rule
addition without re-measuring made both demand different values for the same line, and no regeneration
order satisfied both. Neither guard was wrong - the cell was carrying two facts. The table now states
the current set, which is what a reader checking the page against the rules expects, and a sentence
below it says what the measurement was taken with ("was taken with 70 rules"). The measurement owns
its provenance; the repository owns the current count. The alternative - re-running a load-dependent
measurement on every rule addition - was tried and rejected: it moved 4,762, 4,782 and 95.837 alerts
per 1,000 across six surfaces for no reason anyone chose, and makes an unrelated machine's speed part
of every rule commit.

**A guard that needs a browser names it.** `tests/test_permalink.py` loads the dashboard in a real
browser because the thing it checks - a link opening the incident it names - only happens on a page
load, and loading the page from the page itself is a same-document navigation that never reloads.
Its prerequisite is a Chrome binary (`google-chrome`, `google-chrome-stable` or `chromium` on PATH),
which it names in the module docstring and in the skip message when it is absent, so a runner without
one reports "could not check" rather than a quiet pass. The CI image has one, so the guard runs there.

**A cold corpus cache is a cost, not a regression.** The Windows benign scan caches one result
per file under `datasets/raw/evtx-baseline/.scan-cache*.json`, keyed on the rule set that
produced it, because a cached count is only valid for the rules that made it. Two consequences
worth knowing before reading a slow run as a fault. The **shipped-rules** cache goes cold on
every rule addition, so the first check after adding a rule takes about a hundred seconds and
then seconds thereafter. And a cache that is **partially** warm - 567 of 680 files, say - is
indistinguishable from a cold one by looking at it: the count of files cached is the only
signal, and the run that fills it writes as it goes, so it advances in slices of one run rather
than by a flag. A run that dies inside a file writes nothing for that file and leaves the count
where it was, which reads identically to a run that is working slowly; the two huge Sysmon logs
are why the published measurement excludes them by name, and a check that does not use the same
exclusion is comparing two different measurements rather than checking one.

## Running the gate in slices

The full sweep takes longer than one command may run on a small machine, so
`scripts/check_all.py --from N --to M` runs the guards at those indexes and prints
`partial run: guards N..M of T`. A slice does not check the floor or the test suite,
and it says so instead of printing the `guards: N of M ran and passed` line a full
run prints: a partial sweep that printed the gate's own summary would read as a pass.

Two things a lane should know before its first full run. A leftover `.git/rebase-merge`
directory from an interrupted rebase blocks every later rebase with a message that
reads as if a rebase were in progress; remove it after confirming `git status` shows
the branch and a clean tree. And the gate refuses a dirty tree by design, so stage
first.

## Adding or changing a rule: the checklist

A rule change is not a page change. It moves eight artefacts, and every one of them is
compared against the committed copy by a test that fails a commit later if it was
skipped. This is the list, and `python3 scripts/regen_after_rule_change.py` runs it in
order (`--list` prints it, `--only measurement` runs just the slow three):

1. `eval/results.json` - the five suites, via `eval/run_eval.py --suite <name>` then `--suite assemble`. Run each suite separately if the whole run does not fit in one command; a single-suite run writes only its own suite file, so the tree stays clean and the result stays quotable.
2. `results/sigma-scoring.json` - the Sigma interop scoring, which records the rule count it was measured with.
3. `eval/unseen.json` - the held-out measurement. If its rate moves, say whether the rule fires on held-out captures or the number was already stale; those mean different things.
4. `docs/UNSEEN.md`, then `docs/ATTACK-MATRIX.md`, then `docs/CLASS-COVERAGE.md`.
5. `docs/attack-layer.json` - the navigator layer, exported from the rule tree.
6. `docs/data/comparison.json` and the charts under `docs/charts/`.
7. `engine-bundle.json`.
8. The surfaces that restate counts: `check_test_count.py --write`, `render_figures.py --write`, `render_measurements.py --write`, `stamp_build.py --write`.

Then run the unit suite before committing, not the tests that come to mind: the six
artefacts found in the first round were found by CI, and the last two were found by CI
after that.

## A clean tree on this mount is not a clean tree

`git status` and `git diff HEAD` can both report clean while the bytes disagree. A
regenerated file was rewritten by `scripts/check_test_count.py --write`, `git add
README.md` staged the old blob, and the commit carried the stale count into CI: the
stat cache decided the file was unchanged because the mount's metadata does not
survive the way git expects. `git diff HEAD` printed nothing. The blob hashes did
not - `git rev-parse HEAD:README.md` was `71c3f22` and `git hash-object README.md`
was `475e372`.

The rule is the one `scripts/commit.sh` already applies after committing: compare
the blob, never the status. When a regenerated file claims to be unchanged, stage
it by hash:

    blob=$(git hash-object -w README.md)
    git update-index --cacheinfo 100644,$blob,README.md

The same mount has twice produced `error: file .git/objects/pack/... is not a GIT
packfile` in a fresh clone, with commits and pushes unaffected. Re-clone rather
than debug it: the corruption is the mount, not the repository. Check
`git rev-parse --is-shallow-repository` as well before trusting a verification run -
a shallow clone narrows every guard that reads history without saying so, and the
two are the same family of fault: a tree that looks complete and is not.

## A guard that reads the pushed tree cannot pass the commit that fixes it

Both shared guards read this repository's own files at `origin/main`, and
`check_readme_row_numbers.py` read them at `HEAD`. A stale row is fixed in the tree
being committed, which is neither of those: the repair was invisible to the guard
that asked for it, so the guard could only go green on the next commit - and the
commit that fixed the row would fail.

They read the working tree now, and fall back to a ref only where a ref is the
right answer: a sibling repository is still read at the commit this one pins it at,
and an unpinned sibling at its own `origin/main`. `check_svg_claims.py` also walks
the tree for SVGs rather than `ls-tree HEAD` for the same reason.

What that exposed in one pass, all stale since the rule set reached 72: the README
said "68 of 71" pinned where `results/rule-samples.json` says 69 of 72, the README
comparison table stopped at the 70-rule run and said 10 alerts where the captures
now produce 11, `docs/charts/header-animated.svg` drew "71 rules", and
`docs/img/loghawk-header.svg` drew a large "71" above the word RULES. None of the
four was visible to a guard reading a tree that already contained them.

## A format string is a type assertion

`%d` on a value that can be a string or `None` is a crash inside the branch that was
supposed to explain a failure. Three of them in one night across the fleet: a shallow
refusal that formatted a window as `%d`, and this repository's unnamed-guard reporter,
which printed `"  FAIL  %s (exit %d)" % (guard, code, ...)` where `code` is `"timeout"`
for a guard that ran too long. The job output showed one guard had failed and the line
that would have named it died with `TypeError`, so the only visible symptom was a red
step with no subject.

Exit codes and anything that may be a string or missing use `%s`, or are converted
explicitly before formatting. The same rule as never reading `$?` through a pipe: the
reporting path is code, and it fails the same way the thing it reports on does.

## A guard that is copied into another repository

Three repositories ended up with the test-count-delta guard tonight and no two agreed.
This one required the reason in brackets after the numbers: `tests: 719 -> 723 (+4: what
changed)`. Another demanded a different shape, and the commit message written here said
why in prose wrapped across two lines, which this guard read as no explanation at all - so
the first commit to meet its own guard was red on a movement the message accounted for. A
check whose subject is "an unexplained movement is a red" was red on an explained one.

The contract is that a reason exists and names the right numbers, not that it is
punctuated a particular way. This guard now accepts `tests: A -> B because <reason>` and
`tests: A -> B (+N: <reason>)`, reads a reason that runs onto the following lines, and does
not compare the delta in brackets - the bracket is the author's arithmetic, and refusing a
message over it refuses a message that says why. A statement whose numbers are not the real
movement still does not count.

Two rules follow for guards that travel. If a guard is meant to be shared it belongs in one
place and is imported, not copied. If it is copied anyway, the copy says in its own header
which contract it implements and why it differs, because a copy that silently demands
another shape teaches the next person to write to the guard instead of to the reader.

And a guard's failure line has to be self-contained. The runner prints the last line of a
guard's output, so a reason indented on a second line reaches the reader as
`check_test_count_delta.py (exit 1): ` with nothing after the colon - the one place the
explanation needed to be read is the place it was missing. Numbers, what is wanted, and the
shape accepted go on the FAIL line itself.

## Where a guard lives decides whether it runs

The sweep enumerates `scripts/` and `bench/` and runs each file it finds with the interpreter, so a
guard inside either directory is run the moment it exists. A guard anywhere else is in no register:
nothing runs it, and it reads as coverage because the file is there.

So a Python guard belongs in `scripts/`, never in `tools/`. `tools/` holds assets a guard or a page
uses (`build_reader_check.js` is a Node script), and adding that directory to `GUARD_DIRS` would mean
a future file there is executed as Python. If a guard is written in `tools/`, move it.

A guard that is not Python is the same hazard in another language. `tools/*.js` cannot be in the
sweep, which runs each file with the interpreter, so such a guard runs only because a workflow step
names it - and dropping the step leaves it unrun with the file still there. The register therefore
requires every `tools/*.js` to be named by a step in a workflow, and its count line prints how many
are, so the number going to zero is visible rather than silent.

## An automated commit runs as him, or it does not run

Every commit on this repository carries his name and his address on both author and committer, and
that includes anything a machine writes: a measurement job, a re-stamp, a regeneration. A workflow
that commits under its own name puts a bot on his public history, which is the one rule he has never
relaxed - so the job sets `user.name` and `user.email` to his before it commits, and
`scripts/check_commit_identity.py` fails the push if it ever does not.

It happened once: the re-measurement job committed two records as `loghawk measurements
<measurements@users.noreply.github.com>`, and the guard caught them on the next push.

## Which commits are machine-generated, and why they carry his identity

Every commit in this repository is authored and committed as Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>. That is his standing rule: an automated commit runs as him, with his
name and his address, or it does not run at all.

Some of those commits were generated by CI, not typed by him, and the history should say which:

- **The re-measure commits** - `Re-measure the unseen profile numbers in CI (run <id>)`, written by
  `.github/workflows/remeasure-unseen.yml` when `scripts/measure_unseen.py` changes. The run id is in
  the message.
- **The publish re-stamps** - `build.json` rewritten after a deploy so the served record names the
  commit whose tree it serves.

Both name themselves in their subject line. A reader who wants to know whether a commit was typed by
a person or produced by a run should read the subject first: the generated ones say so, and none of
them is presented as his own work.

## A stored copy of a corpus is frozen, and its pin moves only with the corpus

`datasets/fetch.py` keeps a last-good copy of a corpus as a release asset, tried after the origin and
the mirrors, so a nightly never depends on a third party answering. Its policy, so nobody later treats
a cache as a live feed:

- **The NASA July-1995 capture is frozen.** It is a fixed historical corpus: the same bytes in 2027 as
  in 1995. Its stored copy is not refreshed on a schedule, and the manifest pin never moves for it.
  Refreshing it would change what every published number was measured on, for no gain.
- **A stored copy is refreshed only when the corpus itself changes**, which for a historical capture
  means never and for a live source means when the repository deliberately re-pins it. The refresh is
  the same act as moving the pin: upload the new bytes to a release, update `datasets/manifest.json`,
  and update the hash in `LAST_GOOD` in the same commit. **A stored copy whose hash disagrees with the
  manifest is refused and deleted**, so the two cannot drift apart silently.
- **A fallback states its date.** The line a fallback prints carries the date the copy was taken, never
  today's date, so the age of the evidence is a fact a reader can weigh beside the number it produced.

## A failing step's output reaches the annotation only from a step that succeeds

Two lanes of this fleet probed the same question the same night and got opposite answers, which is why
the shape matters rather than the tool.

- **`::error::` emitted from inside the step that fails does not reach the check-run annotation.** Three
  probe runs on loghawk's publish workflow failed there; the annotation carried the exit code and a
  Node deprecation notice and nothing else.
- **`::error::` emitted from a follow-up `if: failure()` step that exits 0 does.** A probe carrying both
  shapes in one run showed it: the failing step's own emission produced nothing, and the follow-up step
  produced both of its lines in the annotation.

So the rule is: **re-state the failure from a step that succeeds.** Keep the failing step's work in a
file, and have an `if: failure()` step read it back and emit one `::error::` per line. The artifact
upload is the second channel and the more reliable one - a lane with a token but no `actions:read` can
download an artifact (take the redirect URL with the token, then fetch the storage host **without** it),
while a job log stays 404. Upload the output as an artifact too, with `if-no-files-found: warn`, and
create the log file at the start of the failing step so the upload always finds something.

## A guard that reads the page reads every place a page can name a file

The served-file guard asks the deployed site for every file the page fetches, so it can see a
hosting rule that a check of the tree cannot. Found in ioctrace on 2027-01-01: a page named two case
files in `data-case` attributes and fetched them from a click handler, and a guard that read only
`fetch(` calls could not see either. Both answered 200, so nothing was broken - but a 404 on either
would have been a green run, and a green run that could not have been red is worth nothing.

- **Every source is read on its own and counted on the first line**, including the ones that found
  nothing: `fetch` calls, `path:` literals, `data-` attributes, attributes a handler reads,
  document references (`src`/`href`), and `EXTRA_PATHS`. A source that stops contributing then
  reads `0 from ...` instead of disappearing into a total that still looks healthy. A sixth source
  added later shows up as a missing line, not as quiet agreement.
- **A handler's attribute is found from the handler.** `dataset.caseFile`, `getAttribute("file")`
  and `closest("[file]")` are read out of the page and the script it loads, so the attribute names
  the guard looks for come from the code that reads them rather than from a list someone maintains.
- **`EXTRA_PATHS` is empty on purpose**, and only a path computed at runtime belongs in it, with the
  reason. Its entries go through the same cleaning as the rest, so a remote URL there is not fetched
  and counts as zero.
- **A fetch built at runtime is named, with what covers it, and then covered.** `fetch("./rules/"
  + f)` used to be skipped as "a directory, not a file". It is neither: the page walks an array
  literal two lines above, so the guard reads `RULES_FILES` and fetches all five files by name, and
  `ENGINE_FILES` and its sixteen the same way. That is the console's *fallback* path, the one that
  only runs when the engine bundle fails and that nothing had ever watched. `fetch("./" +
  sample.path)` is covered by the `path:` literals it reads the value from. An expression no source
  covers is printed as `NOT COVERED` and the run fails, so a new computed path cannot arrive as
  silence. The guard went from 27 checked paths to 48 this way, and every one of the 21 new ones is
  served - including the two `__init__.py` files, which are exactly the underscore paths a Jekyll
  deploy eats, and which are served because `.nojekyll` is there.
- **Each new source was watched failing before it was published.** A scratch copy of the pages with
  one `data-case="samples/absent-probe.json"` appended ran the guard against the deployed site:
  `1 from data- attributes`, the path named, `samples/absent-probe.json answers 404`, exit 1. Then
  `absent-probe.json` inserted into the page's own `RULES_FILES` array: `rules/absent-probe.json
  answers 404`, exit 1. Then a `fetch("./api/" + response.next)` added to `index.html`, which no
  array or literal names: `NOT COVERED`, exit 1. A source nobody has seen catch anything is a step
  that looks like a source.

## A missing instrument is undecided, and CI is not allowed to read that as acceptable

`scripts/build_sbom.py --check` exited **1** when the CycloneDX validator could not run at all - on
this box its jsonschema has no `Draft7Validator.FORMAT_CHECKER` - which says "the SBOM is invalid"
about a file nothing examined. Two halves to the fix, and the second is the one that keeps it honest.

- **3 is a distinct outcome, not a quieter 1.** The guard raises `CannotValidate` when the
  validator is missing or throws, `--check` returns 3 with the reason on stdout, and the audit that
  proves every generator can fail prints it as `note: undecided <script> (<reason>)` and counts it
  separately in its summary. A skip and an undecided read the same to someone scanning for green,
  so they are different words and different counts.
- **CI asserts the instrument before the check runs.** `--check` may legitimately be 3 on a
  developer's box, so a matrix that accepted 3 would stay green forever while the SBOM stopped being
  checked - a dependency pin or a base-image change would do it silently. `build_sbom.py
  --require-validator` runs the validator against the generated document and **exits 1** when it
  cannot, so a missing validator in CI is a red leg. The 3 is for a box that cannot install it; it
  is never a licence for CI to stop looking.

## A rate on the page carries the denominator and the unit that produced it

96.259 per 1,000 was printed on the page beside "(24,026 alerts)" and "a 250,000-request slice".
The rate was computed over **249,597 events** - the events a 250,000-line slice parses to - and the
record wrote `lines: 250000` and never the events. So 24,026 over the number the page printed is
**96.104**, and a reader checking the arithmetic would have found the rate wrong when it was right.
That is the most confusing shape a wrong number takes: a rate, a count and a slice that are three
different facts.

`scripts/check_rate_denominators.py` asserts three identities, and holds no typed number - it reads
the page's rates out of the document and the records' out of the JSON:

- **The record's rate is its own counts.** Every per-1,000 rate in a record must have a count and a
  denominator beside it, a positive denominator, and `1000 * count / denominator` equal to the rate
  it states. A `_max` key is a floor rather than a measurement: it has no counts to agree with, and
  it still has to name the unit its key is counted over.
- **The page states a denominator for every rate it states.** No denominator beside it is a red, not
  a warning.
- **The page's denominator is the record's, and the unit matches.** A denominator can be events,
  lines, requests or files, and a rate over 1,000 events and a rate over 1,000 lines are different
  numbers a guard comparing denominators alone would accept as the same. The unit comes from the
  rate's own key (`alerts_per_1000_events` is per 1,000 events) and the page prints it; the guard
  asserts they agree.

Watched failing three times before it landed: the page's 249,597 changed to 250,000 (`the page
states 96.259 per 1,000 events over 250,000, and the record says 249,597`, exit 1); the record's
`events` deleted (exit 1, the arithmetic naming 96.1040 over lines); the record's rate changed to
96.104 (exit 1, `alerts 24026 over events 249597 is 96.2592`).

## A canvas on the page is not evidence that anything is drawn

The eighth item on the design standard is a WebGL hero, and it is the one item that can look done
while doing nothing: a `<canvas>` element is in the DOM, the page is green, and no context was ever
created. So the guard loads the real page in headless Chrome **twice** - once as a visitor sees it,
once with `prefers-reduced-motion: reduce` forced - and reads what the page recorded about its own
canvas: `data-webgl` for the context it got, `data-webgl-frames` for how many frames it drew.

- **Motion allowed: more than one frame.** A single frame is a canvas that drew once and stopped.
- **Reduced motion: exactly one frame.** A background that keeps moving with the preference set is
  the preference not existing.
- **No WebGL on the measuring box is a 3, not a 1.** The page falls back correctly, and that is not
  the same as drawing. The guard says so and names the reason, because a box without a GL
  implementation has measured its own lack of one.

Watched failing twice before it landed: the reduced-motion start guard removed (`reduced motion drew
3 frames; it must draw exactly one still frame`, exit 1), and the canvas lookup broken (`the page
recorded data-webgl=None with a context available`, exit 1).

The asset landed one push before the page named it: the served-file guard reads every document
reference, and a page that names a file the deploy does not have yet is a 404 in the window between a
push and a deploy. Measured: `hero-field.js` answered 404 for 50 seconds after its own push, then
200, and only then did the page reference it.
