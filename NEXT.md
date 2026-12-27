# Next on the web-detection recall work

## 0. A profile is a vocabulary for one application, and it now has to be named

`docs/UNSEEN.md` measures what an implicit profile costs: pointed at NASA's July
1995 web logs, the engine raised **95.2 alerts per 1,000 events**, and **9,498 of
the 9,499 alerts were `LH-WEB-015`**, the unseen-path rule, because the profile it
read was CSIC's vocabulary. That is the gain and its cost in one place.

Fixed on 25 Dec: the engine no longer loads a profile implicitly.
`LH-WEB-013/014/015` are off unless the caller passes `--profile`, the CLI says so
on stderr and records it in the run metadata, and the eval and the console load the
CSIC profile explicitly so the published 0.964 stays a CSIC measurement.

What is left of this thread:

* A profile per application, and a file name that says which. The shipped
  `rules/request-profile.json` is CSIC's; a second one from a different
  application would make the point by example.
* `LH-WEB-015` on its own is a weak signal in any application, and corroboration
  was measured on 28 Dec 2026 rather than assumed. Giving it a window (2 or 3
  unseen paths from one address within 300 s) took the NASA profile-loaded run
  from **95.573 to 84.749 alerts per 1,000 events**, an 11% cut, because in a
  foreign application *every* request is unseen: a client does not have to be a
  scanner to send two of them. So corroboration is not the lever here, and the
  rule keeps its single-request shape. What fell out of the measurement is worse
  and is fixed: a rule with a window leaves the per-event pass CSIC is scored in,
  and it left silently - CSIC recall read 0.892 with nothing saying why.
  `eval.suites.unscored_per_event` now names every rule that pass cannot score
  (`LH-WEB-007`, the request-flood rule, is one today) and the result carries it
  under `not_scored_per_event`.

The request profile took CSIC 2010 recall from 0.280 to 0.9628 on a held-out half
of the attack set at precision 1.000 (`docs/REQUEST-PROFILE.md`). This file is the
next step written down so it starts from measurement instead of being re-derived.

## 0b. The engine pass agrees with the published CSIC number, and now checks it

Measured 28 Dec 2026 (`scripts/measure_csic_engine.py`): running the CSIC attack
capture through the engine in request order, with the CSIC profile loaded, gives
**12,655 of 13,144 held-out requests detected = 0.9628**, the same number the
per-request pass publishes, and **0 of 36,000 benign requests flagged**, also the
same. So the published figure is confirmed by a second code path rather than only
by the harness that produces it.

Two things this pass needs, and both are in the script:

* **Deduplication off.** Dedupe is an alert-volume control (one alert per hour per
  entity), and a capture where every request comes from one host would report a
  handful of alerts and read as if the rules never fired: with dedupe on this pass
  reported 0.0038, with it off 0.9628. The measurement asks "did a rule see this
  request", not "how many pages would it wake someone for".
* **A window rule is credited to the request that reaches its threshold.** The
  rest of its window is not counted as detected by it, which is the conservative
  reading.

What it settles: **`LH-WEB-007`, the 200-request flood rule, detects nothing on
the CSIC held-out half** (0 requests), so its exclusion from the published recall
was hiding nothing on this capture. That is now measured rather than assumed, and
`scripts/check_csic_engine.py` re-runs the pass in `check_all` and fails if the
recorded measurement goes stale or if the engine and the per-request pass ever
disagree on the recall.

## 0c. A second corpus: what was found, and what blocks it

The page's headline numbers all come from one capture (CSIC 2010), and a single
capture is what a reader will assume was tuned to. Candidates checked on 28 Dec
2026, with what each can and cannot support:

| Candidate | What it is | Can this rule set be scored on it? |
| --- | --- | --- |
| **SR-BH 2020** ([doi:10.7910/DVN/OGOIXX](https://doi.org/10.7910/DVN/OGOIXX), CC0) | 907,814 requests over 12 days from a WordPress server exposed to the internet, ModSecurity + CRS 3.3.0 in detection-only mode, hand-corrected labels: 525,195 normal, 382,619 anomalous, 13 CAPEC labels | **Yes, and it is the one to use.** Real benign traffic and real attacks from a different application, different era, different server. 416 MB CSV |
| WEB-IDS23 ([doi:10.26249/FK2/MOCIY8](https://doi.org/10.26249/FK2/MOCIY8)) | 12M Zeek flows, 22 labels including benign, generated attacks | Only for connection-level rules: flows carry no HTTP payload, so the payload rules cannot be scored on it at all |
| ECML/PKDD 2007 | labelled attack requests | Attacks only, no benign side, so a false-positive figure is impossible; recall alone is not generalisation |
| msudol/Web-Application-Attack-Datasets | ECML/PKDD 2007 and CSIC 2010, converted to ARFF | Not independent: it is the capture already in use, re-encoded |

**Blocker on SR-BH 2020, checked three ways on 28 Dec 2026:**

* **curl**, metadata API: `403` after a redirect to
  `support.dataverse.harvard.edu/status`. The dataset landing page itself reads
  fine, so the refusal is on the API and the file, not the site.
* **A mirror**: none found that can be hash-matched. Kaggle's copy
  (`realhugnne/srbh2020`) needs an account; the GitHub repos that mention the
  dataset (`skolpin/SR-BH-2020-web-attack-dataset` and others) carry a notebook
  and point back at Dataverse rather than hosting the CSV.
* **The cloud browser**, one bounded attempt: navigating to the same metadata API
  URL landed on `support.dataverse.harvard.edu/status`, the browser refused the
  same way, so this is not a curl user-agent problem.

It needs the file fetched from a machine Dataverse will serve, then put in
`datasets/raw/srbh/` with a sha256 in `datasets/manifest.json` like every other
capture. Until then the honest sentence stays: every headline figure is one
capture. When it lands, hash the file before scoring it, and if the label column
does not split the way the description says (525,195 normal / 382,619 anomalous),
stop and say so rather than inferring which column is the label from its values.

## The two levers, with what each is worth

**Re-measured 27 Dec 2026** with `scripts/analyse_csic_misses.py --data datasets`,
which is now the only source for these figures. The table that stood here before
was wrong in three ways: it called 489 misses 12.9% (they are 3.7% of the 13,144
held-out requests), it put name-only misses at 62.1% (measured 97.7% of the 1,044
misses across both halves), and it put appended-path misses at 37.9% (measured
2.3% carry no parameters at all).

| What the miss is | Share of the 1,044 misses | What would catch it |
| --- | --- | --- |
| Only parameter names the application really receives | 97.7% | nothing shaped like a name; the tampering is the value, and the value is plausible |
| A long digit run inside those (a substituted `dni`, a filled-in registration) | 63.8% | the application's own records - was this identifier ever issued - not a log rule |
| A quote or angle bracket in a field whose benign values already carry one | 4.3% | nothing; the field legitimately holds those characters |
| No parameters at all | 2.3% | a stricter exact-path rule, at the cost of firing on assets added after training |
| Malformed email, extra `@` | 1.7% | a typed-field rule: one `@`, a dot after it |

**The two levers this file used to propose are written and measured.** The
profile fills `profile_path_appended`, `profile_path_unserved` and
`profile_value_domain`, and `LH-WEB-017`, `LH-WEB-018` and `LH-WEB-019` read them,
each with a real-sample fixture. Measured 27 Dec 2026: they fire on 1,428, 1,831
and 6,152 attack requests, **0 of the 1,044 misses carries any of them**, and 0
of 36,000 benign test requests does. Tightening them would not move recall. What
is left of this thread is the class at 63.8%, and that class is not a detection
problem: it needs the application's data beside the log.

Correction, 27 Dec 2026: this file said the three signals had no rule reading
them. That was true when written and stopped being true when the rules landed.
The numbers above are the re-measurement, printed by
`scripts/analyse_csic_misses.py`.

## Why they are not written yet, and how to take them honestly

They were identified by inspecting the **held-out** half after it had been
measured. A rule written against that half is not a held-out result, and the
0.9628 would stop meaning what it says. So the next measurement needs a split
this analysis has not seen:

* **Option A - a third slice.** Carve the CSIC attack capture into three by
  `sha1(method + target + body) mod 100` before looking: 40% dev, 30%
  validation, 30% test. Everything above was measured on what is now the middle
  slice; the new test slice has never been read. Change `eval.suites.csic_split`
  to a three-way split, develop on dev, tune on validation, publish test.
* **Option B - a different corpus.** Add a second labelled web corpus that is
  genuinely public and citable, and develop the method and value-domain rules
  there. This is the stronger result, because it also answers whether the
  profile approach transfers at all, which the NASA check only begins to
  (`docs/REQUEST-PROFILE.md`: 0.05% of a later period flagged).

Option B is worth the extra work; Option A is the cheap version if a citable
corpus cannot be found.

## Also open

* **The shipped profile is CSIC's vocabulary.** `rules/request-profile.json` is
  trained on the CSIC benign training capture, so it is right for that
  application and wrong for any other. Retraining is one command
  (`scripts/build_request_profile.py` against your own benign logs), and the
  README says so, but a reader can still mistake a shipped profile for a
  general-purpose one. A second shipped profile from a different application
  would make the point by example.
* **The `publish` workflow shows a red run from 23 December, and it is not current
  breakage.** It triggers on `release: published` and on `workflow_dispatch`, so it
  runs only when a release is made. The v1.0.1 run (51379950374) built the sdist and
  wheel, proved the wheel installs into a clean environment, uploaded to PyPI, and
  then failed at **Attach the SBOM to the release**: that job's permissions are
  `contents: read`, and uploading a release asset needs `contents: write`. Nothing
  else in the run failed. It will stay red on the repository until the next release,
  which will fail the same step the same way; the fix, when a release is actually
  wanted, is to give that job `contents: write` and nothing more. Left alone here on
  purpose: it is a release route, and we are not publishing.
* **HDFS recall is 0.493 and this change did not touch it.** Its ceiling is the
  template baseline, not the rule set: the threshold is the 99th percentile of
  training-normal surprise and the sweep is in `eval/RESULTS.md`. Raising it
  means a sequence-aware model, which is a different piece of work with its own
  held-out split to defend.
* **The coverage-comparison workflow was red on main, and is not any more.** It
  failed five times from 2026-12-24T19:00Z because the page stated 59 rules while
  the tree held 60, and it has been green since the page was regenerated on
  26 December (`8ba45d9`; the workflow last ran green on 26 Dec and the check is
  in `scripts/check_all.py` now). The half of it that does not need the network -
  the LogHawk column against `rules/` - is what the local check covers, so a rule
  added without regenerating the page fails on a laptop instead of in CI. The
  upstream columns (3163 Sigma rule files, 2267 Splunk analytics, 499 Zeek
  scripts) are verified against `docs/upstream-pins.json` and unchanged.