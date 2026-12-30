# LogHawk compared with Chainsaw + SigmaHQ

An honest comparison on the same events, run twice, with pinned versions. It is not a benchmark of detection engineering in the abstract: Chainsaw carries a community rule set of thousands of rules and a mature EVTX parser, LogHawk carried 46 rules written for this project when the runs below were made; the tree carries 70 now, so the sentences here describe that run and not the current rule set. The point is to show where each one lands on real captures, including the cases where Chainsaw wins, and what changed after the first run showed a gap.

## Versions and commands

| Component | Version | How it was obtained |
| --- | --- | --- |
| Chainsaw | v2.18.1 (`chainsaw 2.18.1`) | `curl -L -o chainsaw.tar.gz https://github.com/WithSecureOpenSource/chainsaw/releases/download/v2.18.1/chainsaw_x86_64-unknown-linux-gnu.tar.gz`, then `tar xzf chainsaw.tar.gz && chmod +x chainsaw/chainsaw` |
| Sigma rules | `SigmaHQ/sigma` tag `r2026-01-01` | `git clone --depth 1 --branch r2026-01-01 https://github.com/SigmaHQ/sigma.git` |
| Sigma mapping | `mappings/sigma-event-logs-all.yml` from the Chainsaw release | passed with `-m` |
| Captures | `sbousseaden/EVTX-ATTACK-SAMPLES` at `master` | six `.evtx` files, committed as XML in `samples/evtx/` |
| LogHawk, first run | commit `bcb2a75`, 38 rules | `python -m loghawk.cli triage` |
| LogHawk, second run | commit `7c81b1d`, 46 rules | `python -m loghawk.cli triage` |
| EVTX to XML for LogHawk | `python-evtx` 0.7.4 | `pip install python-evtx`; used for the first two runs only, because LogHawk reads `.evtx` itself now and the re-run below reads the binaries |
| LogHawk, re-run (30 Dec 2026) | commit `3ee4b2f`, 72 rules | `python -m loghawk.cli triage --input datasets/raw/evtx-attack-samples/*.evtx --out runs/evtx` |

Chainsaw reads EVTX natively. LogHawk reads `.evtx` with its own reader today; the
XML conversion below is how the first two runs were made, and the converted files are
kept in `samples/evtx/` as fixtures. The conversion was lossless:

```bash
python - <<'PY'
import glob, os
from Evtx.Evtx import Evtx
os.makedirs("evtx/xml", exist_ok=True)
for path in sorted(glob.glob("evtx/*.evtx")):
    with Evtx(path) as log, open("evtx/xml/" + os.path.basename(path) + ".xml", "w") as fh:
        for record in log.records():
            fh.write(record.xml() + "\n")
PY
```

Chainsaw, run once and used for both runs because the captures did not change:

```bash
chainsaw hunt evtx \
  -s sigma/rules/windows \
  -m chainsaw/mappings/sigma-event-logs-all.yml \
  --json -o chainsaw.json
# [+] Loaded 2349 detection rules (30 not loaded)
# [+] Loaded 6 forensic artefacts (408.0 KiB)
# [+] 20 Detections found on 13 documents
```

LogHawk:

```bash
python -m loghawk.cli triage --input samples/evtx/*.xml --format windows --out runs/evtx
```

## First run, 38 rules

| Capture | Events | Chainsaw detections | Chainsaw techniques | LogHawk alerts | LogHawk techniques |
| --- | --- | --- | --- | --- | --- |
| `4794_DSRM_password_change_t1098.evtx` | 1 | 1 | T1098 | 0 | - |
| `CA_DCSync_4662.evtx` | 3 | 6 | T1003.006 | 0 | - |
| `CA_hashdump_4663_4656_lsass_access.evtx` | 2 | 3 | T1003.001 | 0 | - |
| `kerberos_pwd_spray_4771.evtx` | 12 | 0 | - | 1 | T1070.001 |
| `rundll32_cmd_schtask.evtx` | 50 | 9 | T1036.005, T1053.005, T1059, T1218.011, T1564, T1564.004 | 0 | - |
| `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` | 1 | 1 | T1003.001 | 1 | T1003.001 |
| **Total** | **69** | **20** | **9 technique tags** | **2** | **2** |

An earlier version of this table counted 7 Chainsaw techniques. The detections never changed; that count dropped the two parent tags T1059 and T1564, whose sub-techniques LogHawk reports separately. It is corrected here rather than left as the nicer number.

### The gap this run found

Chainsaw covered DCSync (T1003.006), AD object access (T1003.001), scheduled task creation (T1053.005), masquerading (T1036.005), rundll32 proxy execution (T1218.011), DSRM password change (T1098) and 8.3 short names on a rundll32 command line (T1564.004). LogHawk had no rule for any of them and produced nothing on four of the six files.

The same run exposed a real bug in this project, not in Chainsaw: the XML reader only accepted single-quoted attributes, so every event from a python-evtx export lost its EventData. That is fixed in `bcb2a75`, and this comparison is what found it.

### What changed

Rules `LH-WIN-018` to `LH-WIN-025` add those detections. Each has a real fixture in `tests/fixtures/rule_samples.json`, taken from these captures, and the regression test fails if a rule stops firing on it or arrives without one. The comparison was then re-run on the same files, against the same Chainsaw output, at commit `7c81b1d`.

## Second run, 46 rules

| Capture | Events | Chainsaw detections | Chainsaw techniques | LogHawk alerts | LogHawk techniques |
| --- | --- | --- | --- | --- | --- |
| `4794_DSRM_password_change_t1098.evtx` | 1 | 1 | T1098 | 1 | T1098 |
| `CA_DCSync_4662.evtx` | 3 | 6 | T1003.006 | 1 | T1003.006 |
| `CA_hashdump_4663_4656_lsass_access.evtx` | 2 | 3 | T1003.001 | 1 | T1003.001 |
| `kerberos_pwd_spray_4771.evtx` | 12 | 0 | - | 1 | T1070.001 |
| `rundll32_cmd_schtask.evtx` | 50 | 9 | T1036.005, T1053.005, T1059, T1218.011, T1564, T1564.004 | 5 | T1036.005, T1053.005, T1059.003, T1218.011, T1564.004 |
| `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` | 1 | 1 | T1003.001 | 1 | T1003.001 |
| **Total** | **69** | **20** | **9 technique tags** | **10** | **9** |

The LogHawk alerts are one per rule per file, from `LH-WIN-003`, `LH-WIN-009` and `LH-WIN-018` to `LH-WIN-025`. Chainsaw's 20 detections are 20 raw Sigma hits across 13 documents.

Matched at family level, LogHawk now reports every technique Chainsaw named on these captures: Chainsaw's T1059 and T1564 are parents, and LogHawk reports T1059.003 and T1564.004 under them. It also reports one thing Chainsaw does not on these files, the log-cleared event in the Kerberos capture, which is noise rather than a win.

## Re-run on the binaries, 29 December 2026

The comparison above was made before LogHawk could read `.evtx`, so it used XML
conversions. Chainsaw reads `.evtx` and nothing else, which meant the section could
not be re-run from this repository once those binaries were gone. They are fetched
again by `scripts/fetch_evtx_corpus.py` at the pinned upstream commit
`4ceed2f4706daf601c212a8f91c113dd85349a2c` and checked against their MD5s, so the
whole thing runs again with one command per tool:

```bash
python scripts/fetch_evtx_corpus.py
chainsaw hunt datasets/raw/evtx-attack-samples -s sigma/rules/windows \
  -m sigma-event-logs-all.yml --json -o chainsaw.json
python -m loghawk.cli triage --input datasets/raw/evtx-attack-samples/*.evtx --out runs/evtx
```

Run on 29 December 2026 at Chainsaw 2.18.1 and SigmaHQ `r2026-01-01`, on the
binaries themselves:

| Capture | Chainsaw 2.18.1 detections | LogHawk alerts (72 rules) | LogHawk techniques |
| --- | --- | --- | --- |
| `4794_DSRM_password_change_t1098.evtx` | 1 | 1 | T1098 |
| `CA_DCSync_4662.evtx` | 6 | 1 | T1003.006 |
| `CA_hashdump_4663_4656_lsass_access.evtx` | 3 | 1 | T1003.001 |
| `kerberos_pwd_spray_4771.evtx` | 0 | 1 | T1070.001 |
| `rundll32_cmd_schtask.evtx` | 9 | 6 | T1036.005, T1053.005, T1059.003, T1218.011, T1564.004 |
| `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` | 1 | 1 | T1003.001 |
| **Total** | **20 detections on 13 documents** | **11** | **9 technique tags** |

`[!] Loaded 2349 detection rules (30 not loaded)` on that run, the same line the
first run printed. Every Chainsaw number and every LogHawk alert count is identical
to the tables above: the captures did not change, and the 24 rules added since the
46-rule run did not fire on them. What changed is that both tools can now be pointed
at the same `.evtx` files, and the XML conversion is no longer a step in the
comparison at all - the committed XML files are the rule fixtures, not the input.

## What one detection is worth: volume against grouping

The counts above say how much each tool emits. They do not say what one item is
worth, and that is the difference a reader actually cares about. Measured on the
same run, from `results/comparison.json`:

| Measure | Chainsaw 2.18.1 | LogHawk (71 rules) |
| --- | --- | --- |
| Output items | 20 detections | 11 alerts, grouped into 6 incidents |
| Distinct rules that fired | 12 | 10 |
| Events behind those items | 13 documents | 11 events |
| Largest item | 1 event | 6 alerts in one incident |
| Items holding more than one event | 0 | 1 |

Chainsaw's `hunt` has no correlation layer: every one of the 20 detections carries
exactly one document, so 12 rules over 13 events are printed as 20 rows, four of them
the same behaviour (`Use NTFS Short Name in Command Line`) on the same host. LogHawk
prints 11 alerts and then 6 incidents, and one of those incidents holds six alerts:
on `MSEDGEWIN10` between 21:57:36 and 21:58:17 an 8.3-path `rundll32` launch, a
`cmd.exe` wrapping `schtasks`, a scheduled task registered from a temp XML, and two
more `rundll32` loads become one ticket instead of six rows.

Where Chainsaw won on the first run: twelve distinct rules fired against LogHawk's
ten, and one of the twelve, `Potentially Suspicious Execution From Parent Process In
Public Folder`, had no LogHawk rule behind it at all. That was a real gap of one
behaviour, not a volume artefact, and it is closed: `LH-WIN-036` matches a parent
process under `C:\Users\Public` and was written from this comparison. On the re-run
below it raises the sixth alert in the rundll32 capture and joins the incident that was
already open there, so a new detection arrived as more evidence on a ticket rather than
as one more row. Where LogHawk wins: the 1102 log clear inside the Kerberos capture is
one LogHawk alert and zero Chainsaw detections, and Chainsaw's 20 rows cover 13 events
where LogHawk's 11 alerts cover 11.

Reproducibility: re-run on 30 December 2026 at the same pins (Chainsaw 2.18.1,
SigmaHQ `r2026-01-01` at `478120e`, captures at `4ceed2f`), Chainsaw returns the same
20 detections on 13 documents it returned on 29 December, from the same bytes at the
same upstream commit. LogHawk returns 11 alerts rather than 10, and the difference is
named: `LH-WIN-036` did not exist on the earlier run, and it raises the sixth alert in
the rundll32 capture. `results/comparison.json` records the pins, both runs, and the
per-capture counts, so the difference between them is a rule that was added rather
than a number that drifted.

## Where Chainsaw still wins

* **Breadth.** 2,349 Sigma rules against 46 LogHawk rules (46 at the time of the first runs; the tree carries 72 today, and the re-run uses them). Two of the six captures are still covered by a single LogHawk rule each, while Chainsaw files three detections on the hashdump capture and six on the DCSync capture for the same events.
* **A mature EVTX parser.** Chainsaw's reader is Rust, widely deployed and exercised on formats this one is not. LogHawk's EVTX reader is its own, checked against these six captures and the 1,026,289-event Windows benign corpus, which is a narrower claim than Chainsaw's.
* **Community maintenance.** Sigma rules carry authors, references, status and false-positive notes; LogHawk's rule set is one person's.

## Where LogHawk holds its ground

* **Grouping, not just volume.** 11 scored alerts collapse into 6 incidents on the same 69 events, while 20 Chainsaw detections stay 20 separate items covering 13 events: no Chainsaw item holds more than one event. The count is in `results/comparison.json` and in the section above.
* **Every rule is pinned by a real sample.** 69 of the 72 rules have a fixture from these captures or the other public sets, and CI fails when that changes. The three without one have a documented reason each: `LH-WEB-010` cannot be exercised by widening its pattern, `LH-LNX-003`'s Cowrie JSON has no parser to feed it, and `LH-LNX-004`'s candidate captures were refused as synthetic rather than used to make a number.
* **Measured quality.** Chainsaw's precision on these captures cannot be measured because the captures are attack-only; LogHawk's web and log-anomaly numbers are measured on labelled data (see the README). That is not a win over Chainsaw, it is a different claim, and it is the one this project makes.

## What this comparison does not say

* It is six files and 69 events. It is a shape check, not a benchmark.
* The Sigma rules were run as shipped, with the default mapping, no tuning and no filters for this environment. A tuned Chainsaw deployment would do better.
* These captures are attack-dense, so LogHawk's 11 alerts on 69 events is about 159 per 1,000 events, far above the 2.5 per 1,000 it produces on the broader ATT&CK suite. Do not read that as its normal alert rate.
* LogHawk's alert on `kerberos_pwd_spray_4771.evtx` is a T1070.001 log-cleared detection. It fired because that file contains a log-cleared event, which is technically correct and practically unhelpful for the scenario. Count it as noise.
* The rules that closed the gap were written while looking at these captures, so the second run is a regression check on those rules, not a blind test.
