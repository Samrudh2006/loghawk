# Decisions

Every choice in this repository that a reviewer might reasonably ask "why that
way?" about, written the way it was actually made: what was decided, what else
was on the table, why this one won, and what it cost. Decisions that were later
reversed keep both entries, because a log that only records wins is not a log.

Cite an entry as **LH-7**, for example in a review comment.

---

## LH-1 — Detection rules are data, not code

**Decision.** A rule is a JSON object: a match spec plus optional `window`,
`threshold`, `distinct` and `follows`. The engine interprets it.

**Alternatives.** A Python function per rule, which is what most hand-rolled
detectors do; or importing Sigma and its backend.

**Why this one.** A rule you can read, diff and count is a rule a reviewer can
argue with, and `docs/DETECTIONS.md` can be generated from the same objects the
engine runs. Importing Sigma would have given breadth (2,349 rules) without any
measurement of what those rules do on this data.

**Cost.** The rule language cannot express stateful joins or multi-source
correlation; anything past "success after five failures" has to become engine
code. The Sigma import is still on the roadmap for that reason.

---

## LH-2 — The HDFS split is by SHA-1 of the block id, replacing Python's `hash()`

**Decision.** Train, validation and test membership is
`sha1(block_id) % 100`, in `eval/suites.py`.

**Alternatives.** The obvious `hash(block_id) % 100`, which is what the first
version used.

**Why this one.** `hash()` on a string is salted per process, so the split moved
on every run. Two runs of the same code on the same data produced different
scores, which means neither number could be checked by anyone else.

**Cost.** The reproducible split reports *worse* numbers than the lucky one it
replaced: recall fell from 0.554 to 0.493. The old number was published before
it was found to be unreproducible, and the README now carries the explanation
next to the number rather than quietly swapping the value.

---

## LH-3 — The ATT&CK coverage figure is labelled circular, not removed

**Decision.** 19 of 19 evaluable techniques is published, with the sentence that
the rules were written while reading those captures, so the figure shows the
rules fire on the data they were built from.

**Alternatives.** Drop the figure entirely; or keep it and say nothing, which is
what most detection repositories do.

**Why this one.** It is still a real property of the library (it fires on the
behaviour it targets) and it is the number a reviewer will ask for. Publishing
it with its circularity named costs one sentence and keeps the reader's trust
for the numbers that are not circular.

**Cost.** The headline number looks weaker than a competitor's unqualified one.
That is the intended trade.

---

## LH-4 — A held-out ATT&CK set that no rule is allowed to target

**Decision.** Fifteen techniques from `splunk/attack_data` have no rule written
for them, and `tests/test_holdout.py` fails if a rule starts targeting one. The
published result is **0 of 15** on 103,153 events.

**Alternatives.** Tune the library until the number moves, then publish the
moved number; or publish only the circular 12 of 12.

**Why this one.** The only way to know whether a detection library generalises
is to keep something it has never seen and refuse to look at it. The test is
what makes the refusal real: adding a rule for a held-out technique would
improve the score by removing the benchmark, so the build stops instead.

**Cost.** 0 of 15 is an unflattering number, and it grew worse as the set grew
from eleven techniques to fifteen. It is the honest statement of the library's
breadth: precision on the families it targets, almost no coverage outside them.

---

## LH-5 — A scenario with no usable event is "not evaluable", not a miss

**Decision.** `T1543.003` (service install) ships no 7045 event in the capture,
so it is excluded from the coverage denominator and reported as not evaluable.

**Alternatives.** Count it as a miss, which is the conservative reading, or
synthesise the missing event to make the capture usable.

**Why this one.** Counting it as a miss would misstate what happened: there was
nothing to detect. Synthesising the event would be inventing test data.

**Cost.** The denominator is 12 rather than 13, which a hostile reader can call
cherry-picking. The README states which scenario and why, so the reader can
make that call themselves.

---

## LH-6 — Web recall is published twice: overall, and on payload-bearing attacks

**Decision.** The headline is the CSIC precision and recall on the held-out half of
the attack set, with the payload-restricted recall and a per-family table beside it.

**Alternatives.** Publish only the payload-restricted figure, which flatters the
engine; or only the overall figure, which hides what is missed.

**Why this one.** The two numbers answer different questions, and the split between
them is only visible if both are printed.

**Cost.** Two numbers where a reader wanted one.

**Partly superseded, 25 Dec 2026.** This entry treated the misses as unfixable
without application context. They were mostly a rule gap: a form field renamed by
one character, or a character in a field that never carries one. Three rules reading
a request profile learned from benign traffic lift held-out recall to 0.9628 at
precision 1.000, from the 0.28 the payload rules reached on their own. See LH-25.

---

## LH-7 — The Windows benign corpus is measured, and the weak rules are named

**Decision.** All Windows rules run over 1,026,289 events of ordinary Windows
activity: 31 alerts, 0.03 per 1,000, 10 of 27 rules firing. The per-rule
trade-offs are published, including that `LH-WIN-021` (32-bit binary with a
64-bit path) fires on ordinary WOW64 redirection.

**Alternatives.** Report a single family-level rate and stop there; or delete
the noisy rules to make the rate look better.

**Why this one.** A family rate hides which rule is costing the analyst time.
Deleting rules trades coverage for a cleaner number without saying so.

**Cost.** The false positives are visible and attributable: service installs,
local accounts, privileged group changes, LSASS handle opens, schtasks and
explicit-credential logons all fire on things administrators legitimately do.
The README says each of those is an alert someone has to close.

---

## LH-8 — Every rule must be pinned by a real sample or carry a written exception

**Decision.** 32 of 48 rules are pinned by a fixture taken from the public
captures; the other 16 have a reason in
`tests/fixtures/coverage_exceptions.json`. CI fails when a rule arrives with
neither.

**Alternatives.** A coverage percentage target; or trusting that rules work
because they were written carefully.

**Why this one.** A rule that stops firing is invisible without a fixture, and a
percentage target invites tests written to hit the target.

**Cost.** Adding a rule now costs a fixture or a written justification, which
slows rule work down. The 16 exceptions are a standing debt that the file makes
visible instead of hiding.

---

## LH-9 — The Chainsaw comparison keeps both runs, including the one we lost

**Decision.** The first comparison (38 rules: LogHawk 2 alerts / 2 techniques
against Chainsaw's 20 / 9) is published next to the second (46 rules: 10 / 9),
and the rules that closed the gap are named.

**Alternatives.** Publish only the improved run, which is what a marketing page
would do.

**Why this one.** The first run is the evidence that the comparison was run
honestly, and the delta is the most useful thing in the document: it shows what
eight rules bought.

**Cost.** A reader skimming sees a tool that was worse than Chainsaw until it
was fixed. The caveats are printed with it: six files, 69 events, 2,349 Sigma
rules against 48, attack-only captures so neither precision is measured.

---

## LH-10 — CI floors sit just under the published numbers

**Decision.** `eval/gate.json` fails the build below precision 0.99, recall
0.24, or a benign flag rate above 0.005.

**Alternatives.** Pin the exact published numbers, which is stricter; or gate
only on the unit tests.

**Why this one.** Exact pinning makes every legitimate regeneration a red build
and tempts someone to edit the floor instead of the rule. Floors just under the
published values catch a regression without punishing a re-run.

**Cost.** A slow slide (precision 1.000 to 0.991) passes the gate. The published
number would move and nobody would be told, so the README has to stay the
source of truth.

---

## LH-11 — Alerts correlate on a shared address, or account *and* host, never account alone

**Decision.** Two alerts become one incident when they share a source address,
or the same account on the same host, inside the window.

**Alternatives.** Correlate on any shared entity, which is simpler and produces
fewer, larger incidents.

**Why this one.** Account alone merges every alert naming `Administrator` into
one incident, which is exactly the wrong shape: unrelated hosts, one ticket.

**Cost.** Related activity from one account across two hosts stays as two
incidents. The analyst merges by hand; the engine does not invent a link.

---

## LH-12 — Scoring is a fixed formula, not a learned ranker

**Decision.** `severity x confidence + volume bonus + distinct-entity bonus`,
times an asset weight, capped at 100, banded P1-P4.

**Alternatives.** Learn the weights from the labelled captures; or rank by raw
alert count.

**Why this one.** The labelled data is attack-only, so a learned ranker would be
fitting the circular corpus. A fixed formula can be explained in a ticket line
and argued with by an analyst.

**Cost.** The weights are judgement, not measurement, and the README does not
claim otherwise. A deployment with its own priorities has to edit them.

---

## LH-13 — Results record the commit, the rule-set hash and whether they are quotable

**Decision.** `eval/results.json` carries the commit, a hash of the rule set and
a `quotable` flag, written by the evaluation run.

**Alternatives.** Timestamp the file and trust the reader to notice when it is
stale.

**Why this one.** A number is only useful if you can say which code produced it.
The hash catches the case where results and rules drifted apart without a
commit, and the flag keeps a run that was not clean out of the README.

**Cost.** Every rule change now requires regenerating the results before the
figures mean anything, which is the next entry.

---

## LH-14 — Charts and the console read the results file, never a literal

**Decision.** `docs/build_charts.py`, the console and the facts page all read
`eval/results.json`.

**Alternatives.** Hand-written numbers in the page, which is how the first
version was built.

**Why this one.** A chart with a typed-in number is a claim nobody regenerates.
This was not theoretical: a chart was found reading a literal after the results
had moved (fixed in `c6342f1`), which is exactly the drift the generated path
prevents.

**Cost.** The build is slower and a broken results file breaks the whole page,
which is the correct failure.

---

## LH-15 — No third-party runtime dependencies, and the browser engine is the same code

**Decision.** The engine is standard library only. The console runs the same
`loghawk/` and `rules/` files through Pyodide, shipped as one generated
`engine-bundle.json` whose currency CI checks.

**Alternatives.** A separate JavaScript re-implementation for the browser; or a
server the console calls.

**Why this one.** Two implementations of a detector is two sets of numbers. A
server costs money and uploads the analyst's log.

**Cost.** Roughly an order of magnitude slower in the browser, and the bundle
has to be regenerated and checked on every rule change.

---

## LH-16 — Datasets are fetched from the publisher, never re-hosted

**Decision.** `datasets/fetch.py` downloads from the original URLs and records a
sha256 for each file in `datasets/manifest.json`.

**Alternatives.** Commit the data, or mirror it for reproducibility.

**Why this one.** Re-hosting other people's captures is a licence problem and a
staleness problem, and a manifest with hashes gives the same reproducibility.

**Cost.** A fresh clone cannot reproduce the numbers without network access, and
a publisher who removes a file breaks the fetch. Both are stated in the README.

---

## LH-17 — CI fails when the committed results stop matching the code

**Decision.** A CI job reruns the evaluation against the committed results and
fails on a mismatch (`1917f1a`).

**Alternatives.** Trust the author to regenerate; or only check that the results
file parses.

**Why this one.** Every failure mode in this list (a chart literal, a stale
figure, a rule change without a re-run) ends the same way: the published number
no longer describes the code. This job is the general defence against all of
them.

**Cost.** CI time, and a red build whenever someone changes a rule without
regenerating. That is the point.

---

## LH-18 — The probe pass: what happens when the first file is not the one we tested with

**Decision.** Before the last push, the engine was pointed at the files a
stranger actually opens: a native EVTX-JSON export, a truncated `.evtx`, a file
with a UTF-8 BOM and CRLF endings, and a one-megabyte line. Four defects came
out and all four were fixed (`d186558`, `109456a`, `a7f3fbf`, `ba831b3`).

**Alternatives.** Trust the fixture suite, which was green, and ship.

**Why this one.** The fixtures were built from files that parsed. A native
EVTX-JSON export parsed to zero events and reported "no alerts", which is
indistinguishable from a clean host; a truncated `.evtx` printed the reader's
traceback; a BOM silently dropped the first record. Each of those is a wrong
answer that looks like a right one, which is worse than an error.

**Cost.** Some inputs that previously produced a partial or empty analysis now
stop with a named error, and the analyst has to fix the file first. That is the
intended trade: a failed read is not a finding.

---

## LH-19 — The Markdown ticket escapes what it quotes

**Decision.** Every value interpolated into a ticket is HTML-escaped. The
dashboard already escaped; the Markdown renderer did not (`ba831b3`).

**Alternatives.** Stop quoting raw log lines in the ticket, which would remove
the evidence an analyst needs; or leave it and rely on the reader's tooling.

**Why this one.** The ticket is the artefact that leaves the tool: it gets
pasted into a wiki, a chat, a ticket system, all of which render HTML. A log
line is attacker-controlled text, so an incident that includes a crafted
`<img onerror=...>` becomes stored XSS in whatever renders the ticket. Escaping
keeps the evidence and removes the execution.

**Cost.** A ticket that quotes markup now shows entities (`&lt;`, `&quot;`)
instead of the raw characters, which is uglier when the evidence is itself
HTML. Twenty-two tests were added around the seams this pass touched.

---

## LH-20 — The Windows benign suite is 682 files and 1,026,289 events, and the number published is a rate

**Decision.** Windows false positives are measured on the Nextron evtx-baseline
corpus (682 files, 1,026,289 events of ordinary Windows activity), and the
published figure is 0.03 alerts per 1,000 events plus the per-rule counts.

**Alternatives.** A small hand-built benign sample; or publishing "31 false
positives", which is the same fact without a denominator.

**Why this one.** A count alone says nothing about exposure: 31 alerts over a
million events is a different tool from 31 alerts over ten thousand. The corpus
is goodware from trial Windows VMs installing software and being used, which is
the closest thing to an analyst's estate that is public and licensed.

**Cost.** The rate is low partly because most Windows rules never fired at all
on that corpus, so it measures the family's noise rather than each rule's. The
per-rule table is published for that reason, and the weakest rule is named.

---

## LH-21 — The duplicate T1003.001 mapping on LH-WIN-009 and LH-WIN-024 stays

**Decision.** Two rules map to the same ATT&CK technique: `LH-WIN-009` ("Process
opened a handle to LSASS") and `LH-WIN-024` ("Handle opened on the LSASS
process"). Both ship.

**Alternatives.** Delete one, or merge them into a single rule.

**Why this one.** They match different event shapes and carry different fields
and fixtures, and the ATT&CK table de-duplicates by technique when it prints
coverage, so the duplicate costs nothing in the published numbers. Merging them
would mean one rule with two match branches, which is harder to read and to pin
with a fixture.

**Cost.** A reader counting techniques against rules will find the overlap and
wonder. Fixing it properly means re-mapping one rule to a sibling technique
(T1003.001 is the LSASS memory sub-technique; handle-open sits between it and
T1057), which changes the coverage table for a cosmetic gain.

---

## LH-22 — Every surface is regenerated in the same commit, not trusted to review

**Decision.** A rule change regenerates the results, the charts, the facts page
and the console in the same commit, and CI fails when the committed results do
not match what the code produces (`1917f1a`).

**Alternatives.** Regenerate the numbers at release time; or rely on a reviewer
to notice a stale figure.

**Why this one.** This repository has already produced three stale numbers (a
chart literal, the ATT&CK alert rate in the console's structured data, and the
roadmap's rule count), and every one was invisible to review because each
surface looked plausible on its own. A single regeneration step makes staleness
a build failure instead of a reading exercise.

**Cost.** A rule change is now a multi-file commit, and a reviewer has to read a
diff that includes generated files. Both are cheaper than a published number
that no longer describes the code.

---

## LH-23 — The parsers read what the tools emit, not what the specifications say

**Decision.** Syslog lines with no year, double-URL-encoded web payloads,
auditd records split across `type=` lines, Windows records in both XML and the
Splunk text rendering, and native EVTX-JSON exports all parse.

**Alternatives.** One strict parser per format, which is cleaner to test and
rejects anything unusual.

**Why this one.** Every one of those shapes is what a real collection pipeline
produces, and a strict parser turns a format quirk into "no findings". The probe
pass (LH-18) is the evidence: the strict version reported a clean host for a
file it could not read.

**Cost.** Six parsers with tolerance rules that are hard to specify, and a
parser bug can silently produce zero events, which is why LH-18's rule (fail
loudly) exists next to this one.

---

## LH-24 — Scope: this is a triage engine for files, not a collector

**Decision.** No tail mode, no forwarding, no SIEM query, no threat-intel
enrichment. It reads files and writes tickets.

**Alternatives.** Add a tail mode and an intel feed so the tool looks like a
platform.

**Why this one.** Every one of those is a system to operate (a spool, a retry
path, a feed contract) and none of them is what the measurements are about. A
half-built collector would be a liability in a review, where "it reads a file
and produces a ticket with evidence" is a claim that survives being tested.

**Cost.** A reviewer comparing against a SIEM will find the tool narrow, and the
roadmap has to say so: tail mode is listed as future work, not as a gap that was
missed.

---

## LH-25 — Web detection reads a request profile learned from benign traffic

**Decision.** Three rules (`LH-WEB-013/014/015`) match on fields computed from a
profile of the application's benign traffic: a parameter name one edit from a name
the application receives, an injection metacharacter in a field that has never
carried one, and a path outside the served vocabulary. The profile ships as
`rules/request-profile.json`, learned from the CSIC benign training capture, and
`loghawk triage --profile` loads one for another application.

**Alternatives.** Leave recall at what the payload rules reach and call the misses a
property of the corpus (the position LH-6 took); or add application-specific rules
naming this shop's fields, which would be a rule set for one website rather than a
detector.

**Why this one.** The profile is learned from benign traffic, so it needs no labels,
and it answers the question a payload rule cannot: does this request look like
something this application ever receives. Measured on a held-out half of the attack
set that no change was written against, recall is 0.9628 at precision 1.000, with 0
of 36,000 benign test requests flagged.

**Cost.** The shipped profile is CSIC's vocabulary and is wrong for any other
application until it is retrained, which is one command but is a step a user must
know to take. The rules fire nothing without a profile, so the engine loads the one
beside the rules by default and says so in the README.

**Not done, deliberately.** The two remaining classes (a tampered value or method
under legitimate parameter names, and segments appended to a served path) were
identified by inspecting the held-out half after it was measured. Rules written
against that half would make the published number stop being held out, so they are
written down in `NEXT.md` with their counts and the split the next measurement needs.

## A number is quoted from the committed file, never from a run's stdout

**The drift.** The commit message of be38709 and the report that accompanied it
quoted the Windows directory run as 15.02 s, and the many-files pair as 17.07 s and
17.06 s. The committed record (`bench/many-files.json`, and therefore
`docs/MANY-FILES.md` and `results/figures.json`) says 15.27 s at 15,861 events/s for
the Windows directory, and 16.76 s against 16.99 s with a 0.14 s run-to-run spread
for the many-files pair. Both wrong figures came from earlier standalone runs whose
output was still on screen when the message was written; the benchmark re-runs each
measurement twice and publishes the median, so its numbers are the ones that exist.

**The rule.** A benchmark's numbers are quoted from the file it writes, not from the
stdout of a run that preceded it, because a re-run changes them and only the file
carries the run that was published. The two surfaces that can drift this way are the
ones no guard reads - a commit message and a report - and the check on them is the
habit, not a script: read `bench/*.json` before writing either.

**Why it is worth a paragraph.** Every number in this repository has a file behind
it and a guard in front of it. The one time one did not, it was in prose about the
numbers rather than in them, which is where a reader is least able to check it.
