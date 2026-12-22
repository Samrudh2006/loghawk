<p align="center"><img src="docs/brand/loghawk-mark.svg" width="72" alt="LogHawk"></p>

# LogHawk

**A SOC log triage engine.** It reads real auth, syslog, web, Windows and audit
logs, runs ATT&CK-mapped detections, scores and correlates what it finds, and
writes an incident ticket for each thing that matters.

No mock data, no generated events, no third-party dependencies. Every number in
this README is produced by `python -m eval.run_eval` from public labelled
datasets that `datasets/fetch.py` downloads and checks by sha256.

**Live console:** <https://samrudh2006.github.io/loghawk/> - drop your own log file
or paste lines and the real engine runs in your browser (Pyodide, loading the same
`loghawk/` and `rules/` files from this repository). Analyst actions work: mark a
finding false positive with a reason, assign it, close it, export the ticket, and the
queue and counts update. Replay mode replays the capture at 1x/20x/200x and fires
alerts in order. Keyboard: `/` search, `j`/`k` move, `enter` open, `f` false positive,
`a` assign, `c` close, `e` export, `r` replay, `esc` close.
**Static report of the demo run:** <https://samrudh2006.github.io/loghawk/docs/report.html>.

![LogHawk triage queue](docs/dashboard.png)

Every row opens a full ticket: entities, ATT&CK techniques, timeline, raw
evidence and response steps.

![Incident ticket](docs/incident.png)

---

## Measured results

| Suite | Data | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| CSIC 2010 web requests | 61,065 labelled requests (25,065 attacks) | **1.000** | **0.252** | 0.403 |
| HDFS log anomaly baseline | 7,940 labelled blocks, 1,609 held-out test blocks | **0.973** | **0.554** | 0.706 |
| MITRE ATT&CK captures | 12 scenarios, 17,961 events, 11 evaluable techniques | not measurable | **1.000 coverage** | n/a |

Read the recall numbers carefully, because they say different things:

* **Web (CSIC 2010).** Every request in the set is labelled. On 36,000 normal
  test requests the rules raised **0 false positives**, and on a second,
  separate 36,000-request benign capture also **0**. Recall is 25.2% of the
  whole attack set, but the set includes parameter tampering (a price changed
  from 85 to 3228, a form field renamed `cantidad` -> `cantidadA`) which is
  indistinguishable from normal traffic without application context. Restricted
  to attacks that actually carry a payload, recall is **51.2%**, and every
  payload family the rules target is caught completely:

  | Payload family | Attacks | Recall |
  | --- | --- | --- |
  | Cross-site scripting | 736 | 1.00 |
  | CRLF injection | 548 | 1.00 |
  | SQL injection | 286 | 1.00 |
  | Path traversal | 194 | 1.00 |
  | Command injection | 194 | 1.00 |
  | File / backup probe | 34 | 1.00 |

* **HDFS.** Blocks are split by hash into train (60%), validation (20%) and
  test (20%). The template model is trained on normal training blocks only, the
  threshold is the 99th percentile of training-normal surprise, and the reported
  number is on the untouched test split: 36 of 65 anomalous blocks found with 1
  false positive. Validation F1 was 0.639, test F1 0.706, so the split is not
  flattering the result.

* **ATT&CK captures.** These captures contain attacks only, so precision cannot
  be measured on them; what is measured is whether at least one detection maps
  to the technique the capture exercises (11 of 11 evaluable) and how much noise
  the engine produces on realistic volumes (3.2 alerts per 1,000 events). One scenario (`T1543.003`, service
  install) ships no 7045 event, so it is reported as **not evaluable** instead of
  being counted as a miss. Read this number as an upper bound: the rules were
  written while looking at these captures, so it is a coverage check, not a
  blind test.

`eval/RESULTS.md` has the full tables, per-rule precision and the HDFS threshold
sweep.

**Compared against Chainsaw + SigmaHQ** on the same events, with pinned versions
and the exact commands, including the captures where Chainsaw wins:
[`docs/COMPARISON.md`](docs/COMPARISON.md).

---

## Quick start

```bash
git clone https://github.com/Samrudh2006/loghawk
cd loghawk

# 1. download the public captures the demo run uses (~66 MB, verified by sha256)
python datasets/fetch.py --data datasets --only attack

# 2. run the detections over them
python -m loghawk.cli triage --input datasets/attack/*.log --out runs/demo

# 3. build the dashboard and open it
python -m loghawk.cli report --run runs/demo --out docs/report.html
python -m loghawk.cli serve --run runs/demo --port 8000
```

```
$ python -m loghawk.cli triage --input datasets/attack/*.log --out runs/demo
events: 19961
alerts: 34
incidents: 18
  INC-0001  P1    81.0  Windows security log cleared
  INC-0002  P2    71.6  Successful Windows logon after a failure burst
  INC-0003  P2    62.6  Windows failed logon burst against one account
  INC-0004  P2    62.0  SSH password guessing from a single source
  INC-0005  P2    70.0  SSH password guessing from a single source
```

Point it at your own logs the same way:

```bash
python -m loghawk.cli triage \
  --input /var/log/auth.log /var/log/nginx/access.log \
  --format auto \
  --out runs/today
```

`--format` accepts `sshd`, `syslog`, `weblog`, `httpraw`, `windows`, `auditd`,
`hdfs` or `auto`. `auto` sniffs each file.

### Reproduce the evaluation

```bash
python datasets/fetch.py --data datasets --update-manifest   # ~96 MB, public datasets
python -m eval.run_eval --data datasets --out eval           # writes eval/results.json + RESULTS.md
```

---

## What it does

```
logs ──► parse ──► normalise ──► detect ──► score ──► correlate ──► tickets
         │            │             │          │          │
    sshd/auth    Event model   38 JSON     risk 0-100   union-find on
    syslog       (ts, host,    rules with  from         source IP or
    web          user, src_ip, ATT&CK      severity x   user+host inside
    Windows      event_type,   mapping     confidence   1 hour window
    auditd       fields)                  x volume
    HDFS                                 x asset
```

1. **Parse.** Six parsers, all tolerant of the real formats: syslog without a
   year, Windows records in both XML and the Splunk text rendering, double-URL-
   encoded web payloads, auditd records split across `type=` lines.
2. **Detect.** 38 rules in JSON. A rule is a match spec plus optional window,
   threshold, distinct-field count and a `follows` precondition, so
   "success after five failures" is one readable object rather than code.
3. **Score.** `severity x confidence + volume bonus + distinct-entity bonus`,
   multiplied by an asset weight, capped at 100, banded into P1-P4. A critical
   detection with high confidence lands at 81 and sorts above a medium one at
   49, without an analyst reading either.
4. **Correlate.** Alerts merge into one incident when they share a source
   address, or the same account on the same host, inside the correlation
   window. Account alone is deliberately not enough, otherwise every alert
   naming `Administrator` in a fleet becomes one incident.
5. **Ticket.** Each incident gets a markdown ticket with the entities, ATT&CK
   mapping, alert table, timeline, raw evidence and the response steps that
   belong to the techniques involved. The queue is also written as `queue.md`.

---

Architecture, scoring maths, correlation rule and extension points:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Detections

38 rules across five log families. Full table with false-positive notes and
response steps: [`docs/DETECTIONS.md`](docs/DETECTIONS.md).

| Family | Rules | Examples |
| --- | --- | --- |
| Authentication (sshd/auth.log) | 6 | password guessing, username enumeration, success after failures, root login, reverse-DNS scanning |
| Web access | 10 | SQLi, XSS, path traversal, command injection, CRLF, LDAP/XPath, scanner UA, sensitive-path probing, flood |
| Windows Security / Sysmon | 17 | 4625 bursts, 4624 after failures, 1102 log cleared, 4720 account created, 4728 group add, 4698 task, 7045 service, LSASS access, encoded PowerShell, download cradles, mshta/regsvr32, spray, lockout, RC4 service ticket |
| Linux (syslog/auditd) | 5 | /etc/shadow read, sudo shell, curl-pipe-bash, cron from /tmp, new local user |
| Log anomaly baseline | model | HDFS-style template surprise for sources with no signature |

---

## Repository layout

```
loghawk/
  parsers/      sshd, syslog, weblog, windows, auditd, hdfs + format sniffing
  rules.py      rule model, matcher (regex / contains / gte / any_of / none_of)
  engine.py     detection loop, sliding windows, correlation, run persistence
  scoring.py    risk score and priority bands
  tickets.py    markdown incident ticket and queue rendering
  report.py     self-contained HTML dashboard
  baseline.py   template model for anomaly detection
  cli.py        triage | eval | report | serve | rules
rules/          38 detection rules as JSON
eval/           suites (csic, hdfs, attack), runner, results
datasets/       fetch.py, manifest.json, downloaded data (gitignored)
docs/report.html the generated dashboard for the demo run
index.html      the browser console (runs the engine client-side)
docs/           architecture, detection catalogue, screenshots
tests/          unit tests for parsers, rules, engine, tickets, report
```

---

## What it does not do

Being explicit about this is part of the design:

* **No live collection.** LogHawk reads files. It does not tail, forward or
  query a SIEM.
* **No threat-intel enrichment.** No IP or hash reputation lookups; a rule
  fires on behaviour, not on a feed.
* **Windows precision is unmeasured.** The public ATT&CK captures contain
  attacks only, so the engine's false-positive rate on Windows is not known from
  this data. The number reported there is coverage, not precision.
* **Rule coverage is a subset.** 38 rules is a working set, not a complete
  detection library. The ATT&CK coverage table in `eval/RESULTS.md` shows
  exactly which techniques are covered and which are not.
* **The HDFS baseline is not a security detector.** It is an anomaly model
  measured on a labelled operational dataset, included because it is the only
  large labelled log set available publicly and it exercises the same pipeline.

---

## Datasets

Every log line used here is public and listed in `datasets/manifest.json` with
its URL and sha256.

| Dataset | What it is | Used for |
| --- | --- | --- |
| [CSIC 2010 HTTP](https://github.com/march0/CSIC-2010-HTTP-dataset-classificatin-with-TFidf) | 61,065 real HTTP requests to a web app, labelled attack/normal | web detection precision and recall |
| [LogHub / Loglizer HDFS](https://github.com/logpai/loglizer) | 100k structured HDFS log lines, 575k labelled blocks | anomaly baseline precision and recall |
| [LogHub OpenSSH](https://github.com/logpai/loghub) | 2,000 real sshd lines from a 28-day capture | parser and SSH rule smoke test (no labels, not scored) |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Windows Security / Sysmon and auditd captures, one directory per ATT&CK technique | technique coverage and alert volume |

---

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests run without any downloaded dataset: they use the real log lines
embedded in the fixtures (a few lines each, taken from the public captures) to
pin parser behaviour, rule matching, windowing, correlation, scoring bands and
dashboard rendering.
