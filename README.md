<p align="center"><img src="https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/img/loghawk-header.svg" alt="LogHawk: 73 rules each with a false-positive count, 1,026,289 benign events measured at 0.03 alerts per 1,000, and 0 of 11 held-out techniques caught" width="940"></p>

<p align="center">
  <a href="https://samrudh2006.github.io/loghawk/"><img alt="Live page" src="https://img.shields.io/badge/live-page-f0a726?style=flat-square"></a>
  <a href="https://github.com/Samrudh2006/loghawk/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Samrudh2006/loghawk/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="tests: 826" src="https://img.shields.io/badge/tests-826%20checked%20in%20CI-f0a726?style=flat-square">
  <img alt="python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-f0a726?style=flat-square">
  <a href="LICENSE"><img alt="licence: MIT" src="https://img.shields.io/badge/licence-MIT-f0a726?style=flat-square"></a>
  <a href="https://doi.org/10.5281/zenodo.25574350"><img alt="DOI" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25574350.svg"></a>
</p>

**826 tests**, CI green - `python -m pytest` runs them on every push, and `scripts/check_test_count.py` fails when this line stops matching what the suite collects.

**Scale:** [`docs/SCALE.md`](https://github.com/Samrudh2006/loghawk/blob/main/docs/SCALE.md) - 1,000,000 real log lines through parsing, the full rule set, scoring and correlation: 229,662 lines/s (16,794 events/s, 0.0731 events per line) and 57.2 MB peak on one vCPU of an AMD EPYC 9755 128-Core, measured by `scripts/bench_scale.py`, which is committed with its input hash.

**Checks:** [`docs/CHECKS.md`](https://github.com/Samrudh2006/loghawk/blob/main/docs/CHECKS.md) - why a generated page needs a `--check` that reads the committed file, and the meta-guard (`scripts/check_checks_can_fail.py`) that breaks every generated artefact in turn and requires its check to notice.

**LogHawk is a SOC log triage engine you can hand a folder of real logs to.** It parses sshd, syslog, web, Windows EVTX, Sysmon, auditd and Suricata eve.json, maps what it finds to ATT&CK, groups the findings into scored incidents, and writes a ticket an analyst can work - with the number that says how often each rule is wrong on benign traffic. It is for the analyst who has a capture and no SIEM, and for the one who has a SIEM and wants the evidence offline.

### Try it now

**<https://samrudh2006.github.io/loghawk/>** - the engine runs in the tab through Pyodide: pick the bundled sample or drop in a log, get the findings, the incidents and the ticket. No install, no account, no key. "Use now" on the page opens the console.

### Screenshots

| Landing page | The console with a real run in it |
| --- | --- |
| <img src="https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/img/hero-1440.png" alt="LogHawk landing page at 1440" width="640"> | <img src="https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/img/console-1440.png" alt="LogHawk console after running the bundled SSH sample" width="640"> |
| What a visitor sees first: the claim, and beside it the per-rule false-positive table read straight out of `eval/results.json` - 34 alerts, 0.03 per 1,000 events, 11 of the 36 Windows rules. | The same engine after one click on "Load a sample capture" and "Run engine": 300 events parsed, 4 alerts, 2 incidents, and the measured panel showing CSIC 2010 precision 1.000, recall 0.963. Captured from <https://samrudh2006.github.io/loghawk/console.html>, not from a local build. |

### Architecture

<img src="https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/img/architecture-1440.png" alt="The engine pipeline as the console draws it" width="720">

The same pipeline, drawn by the console on the live page for readers who do not render Mermaid: parsers, event model, rules, engine, score, correlate, ticket - each box naming the fields it carries.

```mermaid
flowchart LR
  A[log files<br/>sshd · syslog · web<br/>EVTX · Sysmon · auditd] --> B[parsers<br/>format sniffed per file]
  B --> C[rules<br/>73 JSON rules<br/>match + window + threshold]
  C --> D[engine<br/>correlation, scoring]
  D --> E[incidents<br/>priority, entity]
  E --> F[ticket<br/>what to do next]
  D --> G[exports<br/>Sigma · STIX · MISP · Navigator]
  C --> H[eval<br/>precision, recall, FP per rule]
```

| Component | What it does | Where |
| --- | --- | --- |
| `loghawk/parsers` | one parser per input format; the format is sniffed, not declared | `loghawk/parsers/` |
| `loghawk/rules.py` | the rule model: a match, a window, a threshold, ATT&CK mapping, severity | `loghawk/rules.py` |
| `loghawk/engine.py` | runs the rules over parsed events, correlates, scores | `loghawk/engine.py` |
| `loghawk/tickets.py` | turns an incident into the printable ticket | `loghawk/tickets.py` |
| `loghawk/export.py` | a rule leaves as Sigma, STIX or a MISP event, or the whole set as an ATT&CK Navigator layer | `loghawk/export.py` |
| `loghawk/cli.py` | `triage`, `stream`, `explain`, `report`, `serve`, `rules`, `export`, `demo` | `loghawk/cli.py` |
| `eval/` | the measurement: every published number is produced here | `eval/`, `scripts/` |

### How it works, A to Z

1. **Sniff.** Each file's format is detected from its first lines; `--format` overrides it when a file is ambiguous.
2. **Parse.** One parser per format turns lines or EVTX records into events with named fields, keeping the line number so every finding can point back at the line.
3. **Match.** A rule is a base condition plus an optional window, threshold and "follows" precondition. 73 rules ship in `rules/`.
4. **Correlate.** Events that match one rule inside its window become a finding; findings that share an entity inside a short window become an incident with a priority.
5. **Score and explain.** Each incident carries a score, and `loghawk explain` turns it into a paragraph that names the floor it crossed.
6. **Write the ticket.** The run becomes a directory: findings, incidents, a printable ticket, and the run metadata (including whether a request profile was loaded).

   **Evidence quotes real traffic.** Each alert keeps up to five contributing events, 300 characters of the formatted message and 600 of the raw line, because a finding nobody can check is not a finding. Values whose parameter, flag or header name looks like a secret (`password`, `token`, `api_key`, `cookie`, `authorization`, `otp`, `pin`, `secret`, `session`, `csrf`) are masked as `[redacted:N chars]` before anything is written, so the artifact says a value was there and how long it was rather than pretending the capture contained the marker. Matching always reads the real bytes, so redaction moves no detection. It is name-based only: a secret that is not named like one (a bare token in a path, an identifier in a referer) is not masked, so treat the output as being as sensitive as the capture. `--no-redact` keeps exact bytes, and the run prints how many values it masked.
7. **Measure.** `eval` runs the same engine over labelled corpora and writes `eval/results.json`, which is where every number below comes from.

A real example, the bundled sample:

```console
$ loghawk demo
verdict  SSH password guessing from one source · high
        8 failed logons for root from 203.0.113.7 in 300s
        LH-AUTH-001 · T1110.001 · ticket in runs/demo/
```

### Install and run

```bash
pip install git+https://github.com/Samrudh2006/loghawk.git   # or: pip install -e .
loghawk demo                                                 # the bundled sample, no arguments
loghawk triage --input /var/log/auth.log /var/log/nginx/access.log --format auto --out runs/today
python -m pytest                                             # the suite the badge counts
```

No service, no database, no agent: a Python file tree and the standard library.

### Measured numbers

| What | Result | Method | Committed file |
| --- | --- | --- | --- |
| CSIC 2010 web requests, held-out half | precision **1.000**, recall **0.963**, F1 0.981 | 13,144 held-out labelled requests, none used to write the rules | `eval/results.json` → `suites[0]` |
| LogHub HDFS baseline | precision **1.000**, recall **0.493** | 1,561 held-out labelled blocks; the ceiling is the template baseline, not the rules | `eval/results.json` → `suites[1]` |
| Windows rules on benign activity | **0.03 alerts per 1,000 events** | 1,026,289 events from 682 real Windows VMs | `eval/results.json` → `suites[4]` |
| ATT&CK capture coverage | **17 of 17** evaluable techniques | coverage and alert volume only; these captures are attacks only, so precision is not measurable here | `eval/results.json` → `suites[2]` |
| Held-out techniques | **0 of 11** | eleven techniques frozen before any rule targeted them | `eval/results.json` → `suites[3]` |
| Rule regression suite | **69 of 72** rules pinned by a real sample | the other 3 carry a written reason | `results/rule-samples.json` |

![Precision, recall and coverage, from eval/results.json](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/precision-recall.svg)

*Every bar in that chart is a field in `eval/results.json`: CSIC 2010 precision 1.000 and recall 0.963 on the held-out half, HDFS recall 0.493, ATT&CK coverage 17 of 17, held-out techniques 0 of 11. The chart is generated by `scripts/` from that file, so it cannot drift from it.*

The full table, with the caveat on each number, is under [Measured results](#measured-results) below.

### Limits

* **Live collection is a follower and a syslog listener, not a collector.** `loghawk stream` tails text files and reads stdin, and `loghawk listen` receives syslog over UDP and TCP. Neither speaks OTLP, and neither reads the EVTX binary while Windows is writing it.
* **Windows precision is one benign corpus, not your estate.** 35 of the 73 rules are Windows rules, and 11 of them fired at least once on ordinary activity.
* **The 17 of 17 is not a blind test.** Those rules were written while reading those captures. The held-out set is 0 of 11, and that is the number to trust about breadth.
* **73 rules is a working set, not a detection library.** `docs/DETECTIONS.md` lists every rule.
* **No threat-intel enrichment.** Rules fire on behaviour, not on a feed.

### Roadmap

* Import SigmaHQ rules into the rule model so the community set and these 73 hand-written rules can be scored on the same captures.
* Read a live EVTX file while Windows is still writing it, which `stream` cannot do today.
* Measure Windows precision on a second benign corpus.
* Raise HDFS recall with a sequence-aware model, on its own held-out split.

### Layout

```
loghawk/        the engine: parsers, rules, engine, tickets, exports, cli
rules/          73 rules as JSON, reviewed like code
eval/           the measurement and the results it writes
tests/          the suite the badge counts, plus the fixtures that pin rules
docs/           method, detections, walkthrough, charts
scripts/        guards: test count, page numbers, assets, identity, check_all
```

MIT licensed. Built by [Venkata Satya Samrudh Dwivedula](https://github.com/Samrudh2006).

---

## Deep dive

## Where this sits beside the incumbents

Wazuh, Suricata and Splunk ES already do log detection, and this does not replace any of them. LogHawk is the offline evidence layer: one Python file tree with no agent, no server, no database and no runtime dependency, which takes a directory of real logs (sshd, syslog, web, Windows EVTX, Sysmon, auditd, Suricata eve.json) and produces ATT&CK-mapped alerts, correlated incidents and a ticket an analyst can work, with the number that says how often each rule is wrong on benign traffic. What it does that they do not: it runs on a laptop with no install, it publishes a per-rule false-positive count measured on 1,026,289 events, and every rule leaves as Sigma the reference parser accepts, so a detection written here can be handed to the SIEM that already runs in the estate.

<img src="https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/terminal.svg" alt="A real LogHawk run: 50 events, 5 alerts, 1 incident" width="940">

## Wazuh rules, checked against Wazuh's own ruleset

LogHawk's Windows detections also leave as Wazuh rules, because that is where a
lot of Windows telemetry already lands:

```bash
python scripts/build_wazuh.py          # writes interop/wazuh/loghawk_rules.xml
python scripts/build_wazuh.py --check  # verifies it, and the pins, without writing
```

Each rule is a Wazuh rule in the local id range: the Security-channel parent
(`if_sid` 60001), a `win.system.eventID` match, the `same_field` correlation the
LogHawk rule groups on, the `frequency` and `timeframe` for its burst threshold,
its ATT&CK id, and the LogHawk id in the description so a ticket can be traced
back.

The burst threshold goes where Wazuh puts it: `frequency` and `timeframe` are
attributes on `<rule>` (`<rule id="100000" level="12" frequency="10"
timeframe="300">`), not child elements. Written as elements they load and are
ignored, and the rule fires on a single event instead of a burst; the check below
is what caught that, and it now validates element and attribute names against
Wazuh's own rules as well as field names.

**34 of 36 Windows rules export** (35 in `rules/windows.json`; 19 key on one Windows
event id and 15 on a set of them, exported as an anchored alternation, so only
LH-WIN-035 is left out - it fires on an `any_of` over image and command line and
names no event id at all, and it is listed in `interop/wazuh/wazuh-summary.json`
rather than guessed at). This paragraph said "19 of 35, the other 15 are behaviour
rules with no single event id" until the exporter learned to read `event_id:in`:
they were not behaviour rules, they were multi-event rules that a scalar-only
exporter skipped. Every
emitted rule parses, every rule id is inside Wazuh's reserved local range, the
parent rule 60001 exists in Wazuh's shipped ruleset, and all three field names
the file uses (`win.system.eventID`, `win.eventdata.targetUserName`,
`win.eventdata.ipAddress`) appear in Wazuh's own Windows rules, and so do all 8
element names and all 5 rule attributes the file emits. The two ruleset
files it is checked against are pinned by sha256, so an upstream change fails the
check instead of quietly passing it.

The check runs in CI on every push (`ci.yml`, step "the Wazuh rules parse and
resolve against Wazuh's shipped ruleset"), so a field name that stops existing
upstream, or a parent rule that moves, fails the build rather than the reader.

What this is not: an import. No Wazuh manager ran here, and the summary file says
so in its own field. Validation against the shipped ruleset is what is measured;
a live `wazuh-logtest` against a manager is the next step and this paragraph
changes with it.

## Screenshots

All three are captures of the running console at the current commit, not mockups: the queue with the measured panel, a ticket opened from it, and the same page at 390px.

![LogHawk console after running its OpenSSH sample: 300 events, 4 alerts, the triage queue with ATT&CK techniques and risk, ATT&CK coverage, alert timeline, priority mix and the measured-results table](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/screen-console.png)

![A LogHawk incident ticket: entities, ATT&CK techniques, alerts with rule and risk, timeline, evidence](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/screen-ticket.png)

<img src="https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/screen-mobile.png" alt="The same console at 390px: stacked incident cards, 44px controls" width="390">

## Measured results

Three suites, all from public labelled data. "Measured" says what the number is a measurement of, because the three do not measure the same thing. "Source" is the file and field the number is read from.

| Suite | Corpus | Measured | Result | Source |
| --- | --- | --- | --- | --- |
| CSIC 2010 web requests | 61,065 labelled requests, 25,065 of them attacks, 13,144 held out | precision, recall on labelled requests | precision **1.000**, recall **0.963**, F1 0.981 on the held-out half | `eval/results.json` → `suites[0]` |
| LogHub HDFS baseline | 7,940 labelled blocks from the 100k-line sample, 1,561 held out for test | precision, recall on labelled blocks | precision **1.000**, recall **0.493**, F1 **0.660** | `eval/results.json` → `suites[1]` |
| MITRE ATT&CK captures | 18 scenarios, 39,339 events, 17 evaluable techniques | technique coverage and alert volume, not precision | coverage **17/17**, **1.8 alerts per 1,000 events** | `eval/results.json` → `suites[2]` |
| Windows rules on benign activity | 682 evtx files from real Windows VMs, 1,026,289 events | false positives per rule and for the family | **0.03 alerts per 1,000 events**, 34 alerts, 11 of 36 Windows rules fired | `eval/results.json` → `suites[4]`, `.per_rule` |
| Held-out ATT&CK techniques | 11 techniques, none of them used to write a rule | technique coverage | coverage **0/11** | `eval/results.json` → `suites[3]` |
| Rule regression suite | 73 rules | rules pinned by a real sample from the public captures | **70 of 73** pinned, 3 with a written reason | `results/rule-samples.json` |

The held-out set was frozen on 23 December 2026, and the earlier set of fifteen techniques measured nothing before any rule targeted them; both are recorded in [`docs/UNSEEN.md`](docs/UNSEEN.md). `results/rule-samples.json` is written by `scripts/check_rule_samples.py`, which fails when a rule gains or loses its sample without the sentence above changing.

![Measured precision, recall and coverage](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/precision-recall.svg)

![Recall by payload family](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/payload-recall.svg)

![Per-capture ATT&CK coverage](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/attack-coverage.svg)

![Alerts per ATT&CK capture, split by priority](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/alerts-by-capture.svg)

Read the recall numbers carefully, because they say different things:

* **Web (CSIC 2010).** On 36,000 normal test requests the rules raised **0 false positives**. The attack set is split by a hash of the request: the dev half (11,921 requests) is what the rules and the request profile were developed and tuned on, and every figure quoted here is measured on the other 10,144, which no change was written against. Recall is **0.963** on that held-out half (0.843 on the dev half, 0.858 over all 25,065), Restricted to attacks that carry a payload it is **0.988** (2,448 of 2,477).

  Most of what used to be missed was not a parser problem or a threshold problem. The parser keeps all 25,065 attack requests. The misses were three classes: a legitimate form field renamed by one character (`remember` to `rememberA`, `precio` to `precioA`), a character in a field whose real values never carry one (`id=2/`), and a path the application does not serve. None of those has an attack signature to match, so three rules now read a request profile learned from benign traffic: a parameter name one edit from a known one, an injection metacharacter in a field that never carries one, and a path outside the application's vocabulary. `docs/REQUEST-PROFILE.md` has the method, the ablation and what is still missed, and `NEXT.md` carries the two levers this change deliberately left and the split the next measurement needs.

  Two things about that number. It is measured **with the CSIC request profile loaded**, and those three rules are off unless you pass `--profile`: a profile learned from one application fires on ordinary requests in another, and the same rules produce **0.046 alerts per 1,000 events** on a different application's traffic with no profile loaded, and far more per 1,000 once the CSIC profile is loaded. That profile-loaded rate is **96.259 per 1,000 over a 250,000-request slice** (24,026 alerts), measured in CI by `.github/workflows/remeasure-unseen.yml` so anyone can re-run it. Retrain the profile on your own benign traffic before pointing the engine at your logs.

  | Payload family | Attacks (held-out half) | Recall |
  | --- | --- | --- |
  | Cross-site scripting | 390 | 1.00 |
  | CRLF injection | 285 | 1.00 |
  | SQL injection | 157 | 1.00 |
  | Path traversal | 107 | 1.00 |
  | Command injection | 107 | 1.00 |
  | File or backup probe | 18 | 1.00 |

* **HDFS.** Blocks are split by SHA-1 of the block id into train (60%), validation (20%) and test (20%), so the split is the same on every run and on every machine. The template model is trained on normal training blocks only, the threshold is the 99th percentile of training-normal surprise, and the number is on the untouched test split: 34 of 69 anomalous blocks found with 0 false positives. Validation F1 was 0.674 and test F1 0.660, so the split is not flattering the result. This number moved when the split became deterministic: the earlier 0.554 recall came from a split that Python reseeded on every process, so it could not be reproduced. 0.493 is the reproducible number.

* **ATT&CK captures.** These captures contain attacks only, so precision cannot be measured on them. What is measured is whether at least one detection maps to the technique a capture exercises (17 of 17 evaluable) and how much noise the engine produces at realistic volume (1.8 alerts per 1,000 events). One scenario (`T1543.003`, service install) ships no 7045 event, so it is reported as **not evaluable** rather than counted as a miss. Read this as an upper bound: the rules were written while looking at these captures, so it is a coverage check, not a blind test.

`MEASUREMENTS.md` lists every rate this project states with the file it comes from, and is generated from `eval/results.json`. `eval/RESULTS.md` has the full tables, per-rule precision and the HDFS threshold sweep. `eval/gate.json` holds the floors CI enforces.

<img src="https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/windows-benign.svg" alt="False positives per Windows rule over 1,026,289 events of benign Windows activity" width="940">

## Compared with Chainsaw + SigmaHQ

The same six EVTX captures, 69 events, both tools run on them. Chainsaw v2.18.1 with SigmaHQ `r2026-01-01`, pinned commands in [`docs/COMPARISON.md`](https://github.com/Samrudh2006/loghawk/blob/main/docs/COMPARISON.md). The per-capture file is generated by `scripts/build_comparison_json.py` from the captures and Chainsaw's own output (`docs/data/chainsaw-2.18.1.json`), so the table cannot drift from what the tools produced.

| Run | LogHawk alerts | LogHawk techniques | Chainsaw detections | Chainsaw techniques | Source |
| --- | --- | --- | --- | --- | --- |
| First run | 2 | 2 | 20 | 9 | `docs/COMPARISON.md`, first table |
| Second run | **10** | **9** | 20 | 9 | `docs/data/comparison.json` |
| Re-run, 29 Dec 2026 | **10** | **9** | 20 | 9 | `docs/data/comparison.json`, generated from the captures |
| Re-run, 73 rules (30 Dec 2026) | **11** | **9** | 20 | 9 | `docs/data/comparison.json`, generated from the captures |
| Per capture | 11 alerts across 6 files | 9 | 20 detections on 13 documents | 9 | `docs/data/comparison.json`, `captures[]` |

![LogHawk and Chainsaw on the same captures](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/comparison.svg)

The first run found a real gap: Chainsaw covered DCSync, AD object access, scheduled task creation, masquerading, rundll32 proxy execution, DSRM password change and 8.3 short-name use, and LogHawk had no rule for any of them. Rules `LH-WIN-018` to `LH-WIN-025` close that gap, each with a real fixture in the regression suite, and the second run repeats the comparison on the same files. Both numbers are published; the improvement does not overwrite the first result.

What the comparison does not say:

* It is six files and 69 events. A shape check, not a benchmark.
* Chainsaw ships 2,349 Sigma rules against LogHawk's 73. Breadth is Chainsaw's, and a tuned deployment would do better still.
* The Sigma rules were run as shipped, with the default mapping, no tuning and no environment filters.
* The captures are attack-only, so neither tool's precision is measured here.
* LogHawk's single alert on `kerberos_pwd_spray_4771.evtx` is a log-cleared detection on a Kerberos spray capture: technically correct, practically noise. Count it as noise, not a win.

## As a container, or as a CI step

```bash
docker build -t loghawk .
docker run --rm -v "$PWD/logs:/data:ro" loghawk triage --input auth.log
docker run --rm loghawk demo        # nothing mounted, still works
```

The image is a Python base plus this source tree, runs as uid 10001, and has no
dependency outside the standard library. `container.yml` builds it on every push,
asserts the uid, runs the demo with nothing mounted, triages a mounted log into a
mounted output directory and checks `run.json` against the CLI output.

For CI there is a composite action (`action.yml`):

```yaml
- uses: Samrudh2006/loghawk@main
  with:
    paths: logs/
    fail-on-priority: P2
```

It triages every log under the path, writes `run.json`, `queue.md` and the tickets,
posts the queue to the job summary, exposes `incidents` and `queue` outputs, and fails
the job when an incident at or above the floor exists. The numbers come from the run the
CLI wrote (`scripts/action_counts.py`), so the summary cannot disagree with the tickets.
`action-selftest.yml` runs the action on the sample and asserts the floor actually fails
a step.

## Ion output, when a pipeline wants types instead of strings

```bash
pip install "loghawk[ion]"
loghawk triage --input auth.log --ion run.ion
```

`--ion` writes the same run as Amazon Ion beside the JSON. Measured on the demo run
(300 events, 4 alerts, 2 incidents): **16,383 bytes of Ion against 27,264 bytes of
JSON**, every field round-tripping equal. The gain is not compression - it is that a run
is mostly typed values, and Ion keeps the types JSON flattens into strings.

It is an optional extra on purpose: the engine has no dependencies and that stays true
for everyone who does not ask for Ion. Asking for it without the extra prints the
`pip install "loghawk[ion]"` line and exits 2 rather than raising an ImportError.

## Try it in one command

```bash
pip install loghawk
loghawk demo
```

`demo` runs the whole pipeline on a bundled sample of 300 sshd lines: it triages,
writes `run.json`, `queue.md` and the ticket files into `loghawk-demo/`, prints the
queue, and tells you the one command to run next. No arguments, no data to fetch, and
the sample ships inside the wheel so it works in a fresh virtualenv.

## On logs it has never seen

[`docs/UNSEEN.md`](docs/UNSEEN.md) is the generated held-out page (0 of 11 techniques,
next to the 17 of 17 on the tuned set). [`docs/UNSEEN-CORPORA.md`](docs/UNSEEN-CORPORA.md)
is the other measurement: this engine run over nine public LogHub samples it was never
tuned on. Three parsed (OpenSSH
2,000 lines gave 16 alerts and 2 incidents, Linux and Mac gave none), one parsed to zero
events from 2,000 non-empty lines - **a silent clean-looking zero that is now refused** -
and five formats were refused by name because there is no parser for them. The full LogHub
corpora are on Zenodo and the download is 403 from this environment, so this is a smoke
set; labelled unseen logs are the next step, and the page says so.

## Model integrations that were measured and not shipped

GluonTS and AutoGluon were both evaluated for this engine and neither is here, because
neither moved a number: [`docs/ML-ASSESSMENT.md`](docs/ML-ASSESSMENT.md) has the
measurement. AutoGluon on the HDFS split reaches exactly the template baseline's F1
0.6602 (34 true positives, 35 missed, with or without the baseline's own signals), which
says the ceiling is the features rather than the model. GluonTS forecasts numeric series
and every labelled task here is a classification, so it could only be demonstrated, not
measured. The threshold rule stays, and `scripts/measure_automl_hdfs.py` reproduces the
comparison.

## How this rule set compares with SigmaHQ, Splunk and Zeek

[`docs/COMPARISON-COVERAGE.md`](docs/COMPARISON-COVERAGE.md) is generated by
`scripts/compare_coverage.py` from three upstream trees at pinned commits - SigmaHQ
`7e5653f` (3,163 rule files), Splunk Security Content `f6a6e42` (2,267 analytics), Zeek
`13366d6` (499 scripts) - and counts techniques by reading each project's own rule files.

56 rules across 37 techniques here. 32 techniques are shared with SigmaHQ, **1**
(`T1070.001`) is carried here and by neither of the other rule sets, and **358** Sigma
techniques have no LogHawk rule. Zeek publishes no ATT&CK mapping at all, so it is stated
as uncomparable rather than counted as a gap - comparing a protocol parser with a
detection rule set by technique count would be comparing two different things.

The page counts written rules, not working ones, and it says which of the 358 are
deliberate (12, listed in `docs/ATTACK-MATRIX.md`) and which are simply unwritten
(the rest, unclassified). `comparison.yml` fetches the pinned SHAs and fails when the
page and those trees disagree.

## Start here if you are new: [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md)

One SSH burst, start to finish - triage, read the ticket, read the score
arithmetic and check it on paper, and the two failure modes (working the queue
top-down, and skipping a ticket instead of fixing an asset weight).

## The streaming core (24 December 2026)

A capture is finite and a sensor is not, so the engine now has a streaming path:
`loghawk listen --udp 0.0.0.0:5514 --tcp 0.0.0.0:5514` receives syslog from sensors
that send it instead of writing a file, and feeds each message to the same engine and
the same `alerts.jsonl`. A message that parses to no event is counted as unparsed in
the status line rather than dropped in silence.

`loghawk stream --sensor name=/var/log/auth.log` follows a growing file (reopening
on rotation, restarting when the file shrinks), tags every event with its sensor,
and runs the same rules, scoring and correlation with **bounded state** - 4,096
live host-and-rule groups, each window capped at its own rule's threshold, the
last 2,000 alerts in memory and every alert written to `alerts.jsonl` as it fires.
Worst case at those defaults is **31.3 MB**, and that bound is a test: ten million
events across two hundred thousand hosts run at **148,297 events per second** in
67 seconds with **6.4 MB** of resident growth and the live table held at its cap.

The caps have a cost, and it is stated rather than hidden: when the table is full
the least recently seen group is evicted with its window, so **a slow attack on an
evicted host restarts its window from nothing**. Evictions are counted and printed
in every status line. What it is not: a live EVTX reader. Windows event logs are a
chunked binary container, and a chunk read while Windows writes it needs a native
reader, so a Windows sensor here is a text stream of rendered events. Several
sensors feed one process, read round-robin in one loop rather than with a thread
per file, so there is one engine, one ordering and one state table, and every
event keeps its sensor into the ticket.

A second detection family - judge a host against its own history - is written,
tested and **deliberately not shipped in `rules/`**. Measured before publication
with its parameters fixed first: **0 alerts on 11,158 events of benign Windows
activity**, and on 13 labelled attack captures it fires on 2, adds no coverage the
match rules do not already have, and never warms up on 11 of them because a host
needs 100 events of history before "never seen before" means anything. A
behavioural baseline needs host-weeks of history, and no public labelled corpus has
host-weeks. It is unproven on the traffic it is for, not waiting to be switched on.

Everything above, with the formula and the per-capture table, is in
[`docs/STREAMING.md`](https://github.com/Samrudh2006/loghawk/blob/main/docs/STREAMING.md), generated from `eval/stream.json` and
`eval/baseline.json`.

## The printable ticket (24 December 2026)

A queue entry is not something you hand to a person; a ticket is. `triage` writes
one per incident under `runs/latest/tickets/`:

```text
I-7f3a.md      the markdown ticket, for a wiki or a chat
I-7f3a.html    a single printable page - open it, print to PDF
I-7f3a.json    the same incident as data, for a case store or a script
```

The page is one self-contained document: the stylesheet is inline, there is no
font, image or script to fetch, and `@page` sets A4 with real margins, so
"Print to PDF" from any browser produces the ticket rather than a screenshot of a
web page. There is no server and no PDF library - the browser is the renderer,
which is the only renderer every machine already has.

Every field on it is escaped, quotes included, because a log message is
attacker-controlled text and the page is meant to be opened from a file. It
carries what a ticket needs and nothing it cannot support: priority, severity,
risk, first and last seen, the entities, the ATT&CK techniques with the names
from the alerts that mapped them, the alerts, the evidence timeline, and the
response steps the rules name.

**Verified:** the page was rendered to PDF with headless Chrome and looked at, not
assumed - that is how the empty version string, the ATT&CK table falling back to
"mapped by the rule" and a timestamp wrapping mid-value were caught before this
shipped. Four tests hold the properties: the document is self-contained (no
`<link>`, `<script>`, `<img>`, `@import` or `src=`), a `<script>` in a log
message arrives as text, the fields a ticket needs are present, and a run writes
page, JSON and markdown together.

## `explain`: the finding, in a paragraph (24 December 2026)

A queue row says `P2 62.0 SSH password guessing`. Someone on their first shift
needs the sentence after it:

```text
$ loghawk explain --input samples/openssh-sample.txt
INC-0002 - SSH password guessing from a single source
2 alert(s) over 31 event(s), first at 2024-12-10 08:24:32, last at 2024-12-10 08:26:00, across sshd.
What it touches: host LabSZ, src_ip 5.188.10.180, user default.
What behaviour it maps to: T1110.001, T1589.001.

The strongest alert in it, in full:
SSH password guessing from a single source (LH-AUTH-001) fired on 8 event(s).
Why it scored 62.0: a high rule starts at 70, confidence 0.80 multiplies that to 56.0,
8 events add a volume bonus of 6.0, and the asset weight of 1.00 takes it to 62.0.
62.0 puts it in P2 (the band starts at 60); 18.0 more would reach P1.
What would make this benign: a jump host retrying with a stale key; a monitoring probe
with an outdated credential.
What to do next: Block the source address at the edge if it is not a known host. Check
whether any of the attempted accounts are valid and in use. Look for a successful
authentication from the same address in the following hour.
```

Every number in that paragraph is read off the alert it describes - the severity
base, the confidence multiplier, the volume bonus, the asset weight, the band
floor it crossed and the distance to the next one - so the paragraph cannot drift
from the score. A test asserts the text changes when the score does, and that a
lower score does not carry the higher score's number: a template that could
survive a score change would be a template that lies about the finding.

It re-runs the engine on the files you name rather than reading a stale run, so
what it explains is what the rules do now.

## Filing a run in a case queue (26 December 2026)

A run is only evidence once an analyst's queue has it. `--post <url>` sends the run the
command just wrote to a case queue, with the engine's own alert id (a hash of the input
files, so re-posting the same evidence is the same alert and the queue keeps one case for
it) and the 40-hex commit that produced it. It is off unless you pass it.

```console
$ export LOGHAWK_INGEST_TOKEN=...      # the workspace token, never on the command line
$ loghawk triage --input auth.log --out runs/latest --post https://your-queue/api/ingest
posted to the queue: case 0b0d...
```

The token is read from the environment variable `--post-token-env` names, so it does not
land in a shell history or a process list, and nothing prints it. A post the queue refuses
prints the queue's own reason and exits 3; a queue that cannot be reached exits 4. The run
is written before the post either way, so a refusal costs no work - but it does change the
exit code, because an alert that never reached the queue has to be visible in whatever ran
the engine.

## What it does not do

* **Live collection is a follower and a syslog listener, not a collector.** `loghawk stream` tails text files and reads stdin; `loghawk listen` takes syslog over UDP and TCP, newline-framed or octet-counted, without TLS or RFC 5424 structured data. Neither speaks OTLP, and neither reads the EVTX binary while Windows is writing it.
* **A line that produces no event is counted, and the run exits 3.** For the one-line-per-event formats (sshd, syslog, HDFS, Suricata eve.json) `loghawk` compares non-empty lines with parsed events and, past 10% of a file of 20 lines or more, names the file and the count. Before this, a 1,000-line file with one parseable line reported `events: 1, alerts: 0` and exited 0, which reads as a quiet host rather than a failed read. It fires on none of this repository's own corpora: OpenSSH_2k 2,000 of 2,000 lines, `samples/openssh-sample.txt` 300 of 300, HDFS_100k 104,815 of 104,816 (the one header line is below the share). A Windows capture is about 31 lines per event and 10 of the 18 ATT&CK captures parse under 4% of their lines, so the count is not applied there, and `loghawk stream` does not report it yet.
* **No threat-intel enrichment.** No IP or hash reputation lookups; rules fire on behaviour, not on a feed.
* **Windows precision is measured on one benign corpus, not on your estate.** 35 of the 73 rules are Windows rules. Run over 1,026,289 events of ordinary Windows activity (Nextron evtx-baseline, Apache-2.0: goodware logs from trial Windows VMs installing software and being used), the family raised **34 alerts, 0.03 per 1,000 events**, and 11 of the 36 Windows rules fired at least once. Four rules added on 23 Dec for techniques the held-out set exposed cost three of those alerts. The three rules added on 24 Dec (certutil -addstore, bitsadmin job, the ms-settings shell open write) cost none: the first version of the UAC rule also matched Event Viewer opening through mmc.exe, one false positive, and that branch was removed rather than kept. Per-rule counts are in `eval/RESULTS.md`. What is left is a trade-off, not a clean pass: service installs (8), local accounts created (3), privileged group changes (2), LSASS handle opens (2), schtasks (2) and explicit-credential logons (9) all fire on things an installer or an administrator legitimately does, and each of those alerts is a false positive an analyst would have to close. `LH-WIN-021` (32-bit binary with a 64-bit path) fires on ordinary WOW64 redirection and is the weakest rule in the set.
* **The ATT&CK 17 of 17 is not a blind test.** Those rules were written while reading these captures, so the coverage number is circular: it shows the rules fire on the data they were built from, not that they would catch an attack nobody has seen. The measured precision and recall come from CSIC 2010 and HDFS, which were not used to write rules.

  **The honest number is 0 of 11, and it was 0 of 15 before that.** Fifteen techniques were held out first; measured on 23 Dec 2026 before any rule targeted them, the engine raised 42 alerts across 103,153 events and not one mapped to the technique its capture exercises, so coverage was **0 of 15**. Four rules were then written against captures from that set (T1218.010, T1490, T1547.001), which is what makes a set stop being blind, so it is kept as `PREVIOUSLY_HELDOUT` and a new set of 11 techniques that no rule targets was frozen the same day. On 24 Dec three of those twelve got rules (T1197, T1548.002, T1553.004), so they moved into the tuned set, where the matrix reports whether each rule fires on the capture it was written against, and three techniques no rule targets were measured and added in their place (T1036.003, T1218.001, T1218.007). The held-out set is still twelve: T1003.002, T1021.002, T1036.003, T1069.001, T1087.001, T1218.001, T1218.007, T1222.001, T1485, T1546.003, T1550.002, T1562.004. On it the engine raises alerts but maps none of them to the technique, so coverage is **0 of 11**. `tests/test_holdout.py` fails if a rule starts targeting one of those twelve, because a rule for the capture would remove it from the benchmark instead of improving the score. What this says is that the library has precision on the families it targets and almost no breadth, which is the next thing to fix.
* **Rule coverage is a subset.** 73 rules is a working set, not a detection library. `docs/DETECTIONS.md` lists every rule, and the ATT&CK table in `eval/RESULTS.md` shows which techniques are covered.
* **70 of 73 rules are pinned by a real fixture.** The other 3 have a documented reason in `tests/fixtures/coverage_exceptions.json`, and CI fails when a rule arrives without either.
* **The HDFS baseline is not a security detector.** It is an anomaly model on a labelled operational dataset, included because it is the largest public labelled log set available and it exercises the same pipeline.

## Install

```bash
pip install loghawk
```

Standard library only, so the wheel has no dependencies to resolve. The console script is `loghawk`; the repository is at <https://github.com/Samrudh2006/loghawk>.

`sbom.cdx.json` is a CycloneDX 1.5 document for the published package: the
component, its Python floor, its MIT licence, and an empty dependency list -
which is the claim a supply-chain review actually wants checked, since the engine
imports nothing outside the standard library. It is generated by
[`scripts/build_sbom.py`](scripts/build_sbom.py), validated as it is written by
the official CycloneDX schema validator (`cyclonedx-python-lib`, strict JSON,
1.5), and carries no timestamp so the same source produces the same bytes and
`--check` can prove the committed file is not stale. CI runs that check; the
publish workflow regenerates the file and attaches it to the release.

## Quickstart

```bash
git clone https://github.com/Samrudh2006/loghawk && cd loghawk
# commits on this repository carry one identity; the hook refuses anything else
git config core.hooksPath .githooks
git config user.name "Venkata Satya Samrudh Dwivedula"
git config user.email samrudhdwivedula12@gmail.com
```

```bash
python datasets/fetch.py --data datasets --update-manifest
```

```bash
python -m eval.run_eval --data datasets --out eval
```

```bash
python datasets/fetch.py --only evtx-baseline && python -m eval.run_eval --suite windows-benign --data datasets --out eval
```

```bash
python -m eval.gate --data datasets --floors eval/gate.json
```

```bash
python -m unittest discover -s tests
```

```bash
python -m loghawk.cli triage --input datasets/attack/*.log --out runs/demo && python -m loghawk.cli report --run runs/demo --out docs/report.html
```

`--format` accepts `sshd`, `syslog`, `weblog`, `httpraw`, `windows`, `auditd`, `hdfs` or `auto`, which sniffs each file. Point it at a real host the same way:

```bash
python -m loghawk.cli triage --input /var/log/auth.log /var/log/nginx/access.log --format auto --out runs/today
```

The console and every image on this page are generated from the repository:

```bash
python docs/build_charts.py && python docs/build_readme_assets.py
```

## Architecture

![LogHawk architecture](https://raw.githubusercontent.com/Samrudh2006/loghawk/main/docs/charts/architecture.svg)

1. **Parse.** 8 parsers, tolerant of the real formats: syslog without a year, Windows records in XML and in the Splunk text rendering, double-URL-encoded web payloads, auditd records split across `type=` lines, Suricata `eve.json` and NGINX `key=value` access logs.
2. **Detect.** 73 rules in JSON. A rule is a match spec plus optional window, threshold, distinct-field count and a `follows` precondition, so "success after five failures" is one readable object rather than code.
3. **Score.** `severity x confidence + volume bonus + distinct-entity bonus`, multiplied by an asset weight, capped at 100, banded into P1-P4.
4. **Correlate.** Alerts merge into one incident when they share a source address, or the same account on the same host, inside the window. Account alone is deliberately not enough, or every alert naming `Administrator` becomes one incident.
5. **Ticket.** Each incident gets a markdown ticket with entities, ATT&CK mapping, alert table, timeline, raw evidence and the response steps for the techniques involved. The queue is written as `queue.md` and as a self-contained HTML dashboard.

Scoring maths, correlation rule and extension points: [`docs/ARCHITECTURE.md`](https://github.com/Samrudh2006/loghawk/blob/main/docs/ARCHITECTURE.md).

```
loghawk/     parsers/ (auditd, hdfs, nginxkv, sshd, suricata, syslog, weblog, windows), rules, engine, scoring, tickets, report, baseline, cli, serve
rules/       73 detection rules as JSON
eval/        suites (csic, hdfs, attack), runner, gate, results
datasets/    fetch.py, manifest.json, downloaded data (gitignored)
tests/       parsers, rules, engine, tickets, report, rule regression fixtures
docs/        charts/, icons/, data/ and the scripts that draw them; architecture, detection catalogue, comparison
index.html   the browser console (runs the engine client-side)
```

## Detections

73 rules across five log families. Full table with false-positive notes and response steps: [`docs/DETECTIONS.md`](https://github.com/Samrudh2006/loghawk/blob/main/docs/DETECTIONS.md).

| Family | Rules | Examples |
| --- | --- | --- |
| Authentication (sshd/auth.log) | 6 | password guessing, username enumeration, success after failures, root login, reverse-DNS scanning |
| Web access | 10 | SQLi, XSS, path traversal, command injection, CRLF, LDAP/XPath, scanner UA, sensitive-path probing, flood |
| Windows Security / Sysmon | 25 | 4625 bursts, 4624 after failures, 1102 log cleared, 4720 account created, 4728 group add, 4698 task, 7045 service, LSASS access, LSASS object access, DCSync, DSRM change, encoded PowerShell, download cradles, mshta/regsvr32, rundll32, masquerading, spray, lockout, RC4 service ticket |
| Linux (syslog/auditd) | 5 | /etc/shadow read, sudo shell, curl-pipe-bash, cron from /tmp, new local user |
| Log anomaly baseline | model | HDFS-style template surprise for sources with no signature |

## Tests

```bash
python -m unittest discover -s tests -v
```

No downloaded dataset is needed: the tests use real log lines embedded in `tests/fixtures/`, taken from the public captures, to pin parser behaviour, rule matching, windowing, correlation, scoring bands and dashboard rendering. The rule regression test fails when a rule stops firing on its fixture, and when a new rule arrives with neither a fixture nor an entry in the exception list.

## Running the guards on your machine

`python scripts/check_all.py` runs every guard and the test suite. Three guards need
something a bare clone does not have, and they say so instead of failing: they print
`skip` with the reason, and the sweep counts skips apart from passes, so the number it
prints is the number of guards that actually examined the repository. To turn all of
them into real runs:

```bash
python datasets/fetch.py --only csic --only auth-syslog   # the two fetched captures
pip install 'cyclonedx-python-lib[json-validation]'        # SBOM schema validation
git config user.name 'Your Name' && git config user.email you@example.com  # identity guard
```

Everything else runs on the standard library and the committed fixtures.

## Datasets

Every log line used here is public and listed in `datasets/manifest.json` with its URL and sha256.

| Dataset | What it is | Used for |
| --- | --- | --- |
| [CSIC 2010 HTTP](https://github.com/march0/CSIC-2010-HTTP-dataset-classificatin-with-TFidf) | 61,065 real HTTP requests to a web app, labelled attack/normal | web detection precision and recall |
| [LogHub / Loglizer HDFS](https://github.com/logpai/loglizer) | 100k structured HDFS log lines plus the 575k-block label file; the 7,940 labelled blocks present in the sample are the ones scored | anomaly baseline precision and recall |
| [LogHub OpenSSH](https://github.com/logpai/loghub) | 2,000 real sshd lines from a 28-day capture | parser and SSH rule smoke test (no labels, not scored) |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Windows Security / Sysmon and auditd captures, one directory per ATT&CK technique | technique coverage and alert volume |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0) | six EVTX captures used for the Chainsaw comparison, converted to XML in `samples/evtx/`; the upstream binaries are GPL-3.0 and are fetched, not committed (see `samples/evtx/PROVENANCE.md` and `scripts/fetch_evtx_corpus.py`) | rule fixtures and the comparison |
| [Nextron evtx-baseline](https://github.com/NextronSystems/evtx-baseline) (Apache-2.0) | goodware evtx from trial Windows VMs: software installs and ordinary user work, Sysmon and default audit policy on. 682 files, 1,026,289 events | Windows false-positive rate |

## Roadmap

* Import SigmaHQ rules into the rule model so the 73 hand-written rules and the community set can be scored on the same captures.
* Read a live EVTX file while Windows is still writing it, which `stream` cannot do today.
* Measure Windows precision on a benign Windows corpus, which is the number this project cannot currently produce.
* Tail mode for a live file, keeping the same parsers and rules.
* Export an ATT&CK Navigator layer from a run, so coverage can be read as a heat map.
