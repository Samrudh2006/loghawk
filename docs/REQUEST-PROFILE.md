# The request profile: what a request profile is, and what it bought

Most of the attacks the rule set used to miss had nothing for a payload rule to
match. This page is the measurement behind that claim, the mechanism that
answers it, and what it still does not catch.

## What was missed, and why

The published CSIC 2010 recall was 0.280. The parser is not the problem: it
keeps 25,065 of 25,065 attack requests and 36,000 of 36,000 benign ones, so no
request disappears before a rule sees it. Classifying every miss:

| What the miss looks like | Share of the 18,037 misses |
| --- | --- |
| A legitimate form field renamed by one character (`remember` to `rememberA`, `precio` to `precioA`, `B1` to `B1A`) | 36.7% |
| A character in a field whose real values never carry one (`id=2/`, `B2=Vaciar+carrito\|`) | 13.4% |
| A path the application does not serve (`/asf-logo-wide.gif~`, `_vti_bin/`, `CFIDE/administrator/login.cfm`) | 17.6% |
| A long digit run (mostly an ordinary field with a long value, which is why numeric ranges are the wrong lever: they explain 5 cases) | 26.3% |
| Malformed email, extra `@` | 1.1% |

None of those is a threshold that could be moved. They are three separate gaps:
no rule knows which parameter names the application has, which characters its
fields carry, or which paths it serves.

## What the profile is

`loghawk/profile.py` learns exactly those three things from benign traffic:

* `names` - the parameter names the application receives, with counts.
* `chars` and `values` - for each parameter, the characters its benign values
  have carried, and how many values that is (a field seen twice is not a
  vocabulary).
* `paths` and `directories` - the paths served, and the directories they sit in.

Three rules read the annotated fields:

| Rule | Signal | Field |
| --- | --- | --- |
| `LH-WEB-013` | a parameter name not in the vocabulary but one edit from a name in it | `profile_param_renamed` |
| `LH-WEB-014` | an injection metacharacter in a field that has never carried one | `profile_value_metachar` |
| `LH-WEB-015` | a path neither served nor under a served directory | `profile_path_unseen` |

The profile ships as `rules/request-profile.json`, learned from the benign
training capture of CSIC 2010 (36,000 requests, 20 parameter names, 28 paths) by
`python scripts/build_request_profile.py`. **Retrain it on your own application's
benign traffic**; a vocabulary learned from someone else's application is a
vocabulary for someone else's application. `loghawk triage --profile FILE`
loads one explicitly, and the engine loads the one committed beside the rules by
default.

## What it bought, on a split the change never saw

The attack capture is split by `sha1(method + target + body) mod 100`: below 50
is the dev half, where the rules and the character set were developed; the rest
is the held-out half, which every published figure is measured on.

| | Dev half (11,921) | Held-out half (13,144) |
| --- | --- | --- |
| Content rules alone | 0.2909 | 0.2708 |
| With the request profile | 0.8426 | 0.9628 |

Precision stays 1.000: 0 of 36,000 benign test requests are flagged. The
payload-bearing recall moves from 0.620 to 0.9883. `eval/results.json` carries
these numbers, `eval/RESULTS.md` renders them, and the README and the landing
page quote the same file.

## The character set, and why `&` is not in it

`INJECTION_METACHARS` is `' " < > | ; \` ? ~ \ ( ) [ ] { } * % space tab cr lf /`.
Two exclusions are deliberate:

* `&` and `=` are absent because parameters are split before values are decoded,
  so an `&` in a decoded value is data - a username like `dpnq&a` - not a
  separator. Including them flagged exactly two benign requests and gained
  nothing.
* `%` is present because after one decode a remaining percent sign means the
  value was encoded twice to slip past a filter that decodes once.

`/` is present because a path separator in a field that never carries one is
path injection, while a field that legitimately holds an address keeps working:
`direccion` carries `/` in benign traffic. Measured on the dev half, the set
above catches 77.8% of misses against 70.8% for the wider first attempt, with no
benign flag either way (`scripts/ablate_metachars.py`).

## What it still misses

On the held-out half, **489 of 13,144 attacks (3.7%)** are still missed. Across
both halves the miss population is 1,044 requests, and a request can sit in more
than one class; `python scripts/analyse_csic_misses.py --data datasets` prints
every figure below, and it is the only source for them:

* **97.7%** use only parameter names the application really receives, so nothing
  shaped like a name can see them. Inside that, **63.8%** carry a plausible value
  substituted for another plausible value: a `dni` that looks like a `dni`, a
  registration form filled with someone else's details, `errorMsg=%2B`. Nothing
  in the shape of the request separates those from a customer registering, and
  this engine does not pretend otherwise; catching them is a data check (was
  this `dni` ever issued, does this address belong to this account), which is a
  different component reading the application's own records.
* **2.3%** carry no parameters at all, **1.7%** a malformed email with a second
  `@`, and **4.3%** a quote or angle bracket in a field whose benign values
  already carry one.

Two of those numbers were wrong here until 27 Dec 2026: this section said 12.9%
missed (489 over the whole attack capture, not over the held-out half), 57.0%
name-only and 43.0% no-parameter, and none of those three shares reproduced.
They are replaced by the script's output rather than re-typed.

## The three signals the profile fills are covered, and the misses are elsewhere

`RequestProfile.annotate` fills `profile_path_appended` (a served path with
segments appended), `profile_path_unserved` (a file name in a directory the
application serves that it never served) and `profile_value_domain` (a value
outside the domain, shape or single-address rule learned for its field). Each
has a rule - `LH-WEB-017`, `LH-WEB-018`, `LH-WEB-019` - and each has a real
sample it fires on in `tests/fixtures/rule_samples.json`.

Measured on 27 Dec 2026 over the whole CSIC capture
(`scripts/analyse_csic_misses.py --data datasets`, which prints this table): they
fire on **1,428**, **1,831** and **6,152** attack requests, **0 of the 1,044
misses carries any of them**, and **0 of 36,000 benign test requests** does. So
the miss population is not in these three classes at all: every request they
flag is already caught, and the requests that are still missed carry none of
their signals. Tightening those rules would not move recall by a request.

An earlier version of this section, and of `NEXT.md`, said these signals had no
rule reading them and proposed writing one per signal. That was true when it was
written and stopped being true when the three rules landed; it was re-measured
rather than re-argued on 27 Dec 2026.

## A profile on an application it was not trained on

The path signal is the one most likely to fire on ordinary traffic, so it was
measured on a second application: NASA HTTP, July 1995, unlabelled. A profile
trained on the first half of the month flagged 354 of 738,670 requests (0.05%)
in the second half. That is the number that says the profile is a vocabulary,
not a fingerprint of one capture.
