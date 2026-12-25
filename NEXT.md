# Next on the web-detection recall work

## 0. A profile is a vocabulary for one application, and it now has to be named

`docs/UNSEEN.md` measures what an implicit profile costs: pointed at NASA's July
1995 web logs, the engine raised **95.2 alerts per 1,000 events**, and **9,498 of
the 9,499 alerts were `LH-WEB-015`**, the unseen-path rule, because the profile it
read was CSIC's vocabulary. That is the gain and its cost in one place.

Fixed on 25 Dec: the engine no longer loads a profile implicitly.
`LH-WEB-013/014/015` are off unless the caller passes `--profile`, the CLI says so
on stderr and records it in the run metadata, and the eval and the console load the
CSIC profile explicitly so the published 0.871 stays a CSIC measurement.

What is left of this thread:

* A profile per application, and a file name that says which. The shipped
  `rules/request-profile.json` is CSIC's; a second one from a different
  application would make the point by example.
* `LH-WEB-015` on its own is a weak signal in any application: consider requiring
  corroboration (a run of unseen paths from one address, or a 404), so one unseen
  path is not an alert.

The request profile took CSIC 2010 recall from 0.280 to 0.8712 on a held-out half
of the attack set at precision 1.000 (`docs/REQUEST-PROFILE.md`). This file is the
next step written down so it starts from measurement instead of being re-derived.

## The two levers, with what each is worth

1,693 of the 13,144 held-out attack requests are still missed (12.9%). They are
almost entirely two classes, and the dev half has the same two in the same
proportions, so this is not noise from one slice:

| What the miss is | Held-out half | Dev half | Signal that would catch it |
| --- | --- | --- | --- |
| Only legitimate parameter names; the tampering is in the value or the method (a `PUT` where the application only ever receives `GET`/`POST`, or a plausible value substituted for another plausible value) | 1,052 (62.1%) | 984 (52.5%) | the method vocabulary, and per-field value domains, learned from benign traffic the same way the parameter names are |
| No parameters at all; a served path with extra segments appended (`/tienda1/global/estilos.css/6909030637832563290.jsp`, `/tienda1/publico/registro.jsp/asf-logo-wide`) | 641 (37.9%) | 892 (47.5%) | a stricter path rule: a known path must match exactly, and a segment appended to a static file path is not a request any browser makes |
| Malformed email, extra `@` | 102 (6.0%) | 101 (5.4%) | a typed-field rule: one `@`, a dot after it |
| A quote or angle bracket in a field whose benign values already carry one | 30 (1.8%) | 25 (1.3%) | leave it; the field legitimately holds those characters |

Both classes are the same shape of work as the profile that exists now: learn the
vocabulary (methods, value domains, exact paths) from benign traffic, add a rule
per signal, and measure. The `profile_param_renamed` / `profile_value_metachar` /
`profile_path_unseen` fields and the three rules that read them are the template.

## Why they are not written yet, and how to take them honestly

They were identified by inspecting the **held-out** half after it had been
measured. A rule written against that half is not a held-out result, and the
0.8712 would stop meaning what it says. So the next measurement needs a split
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
* **HDFS recall is 0.493 and this change did not touch it.** Its ceiling is the
  template baseline, not the rule set: the threshold is the 99th percentile of
  training-normal surprise and the sweep is in `eval/RESULTS.md`. Raising it
  means a sequence-aware model, which is a different piece of work with its own
  held-out split to defend.
* **The coverage-comparison workflow is red on main** and was red before this
  work: five consecutive failures from 2026-12-24T19:00Z, last success
  `ddbde84` at 06:33Z. The step that fails is "The page is what those trees
  produce", and the cause is the page's own column: it states 59 rules while the
  tree holds 60, because the workflow triggers on `rules/**` but the page is only
  regenerated by hand. Fixing it is
  `python scripts/compare_coverage.py --sigma <sigma> --splunk <sc> --zeek <zeek>`
  against the pins in `docs/upstream-pins.json` and committing the page. The
  three upstream columns were verified against those pins on 2026-12-25 and are
  unchanged (3163 Sigma rule files, 2267 Splunk analytics, 499 Zeek scripts), so
  the regeneration is mechanical. A better fix, worth doing at the same time:
  split the check so the pinned-upstream half stays in CI and the LogHawk column
  is verified locally against `rules/` without network.
