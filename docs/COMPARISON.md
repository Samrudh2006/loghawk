# LogHawk compared with Chainsaw + SigmaHQ

An honest comparison on the same events, run once, with pinned versions. It is
not a benchmark of detection engineering in the abstract: Chainsaw carries a
community rule set of thousands of rules and a mature EVTX parser, LogHawk
carries 38 rules written for this project. The point is to show where each one
lands on real captures, including the cases where Chainsaw wins.

## Versions and commands

| Component | Version | How it was obtained |
| --- | --- | --- |
| Chainsaw | v2.18.1 (`chainsaw 2.18.1`) | `curl -L -o chainsaw.tar.gz https://github.com/WithSecureOpenSource/chainsaw/releases/download/v2.18.1/chainsaw_x86_64-unknown-linux-gnu.tar.gz`, then `tar xzf chainsaw.tar.gz && chmod +x chainsaw/chainsaw` |
| Sigma rules | `SigmaHQ/sigma` tag `r2026-01-01` | `git clone --depth 1 --branch r2026-01-01 https://github.com/SigmaHQ/sigma.git` |
| Sigma mapping | `mappings/sigma-event-logs-all.yml` from the Chainsaw release | passed with `-m` |
| Captures | `sbousseaden/EVTX-ATTACK-SAMPLES` at `master` | six `.evtx` files, listed below |
| LogHawk | this repository, commit `bcb2a75` | `python -m loghawk.cli triage` |
| EVTX to XML for LogHawk | `python-evtx` 0.7.4 | `pip install python-evtx` |

Chainsaw reads EVTX natively. LogHawk reads the same events after a lossless
conversion to XML:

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

Chainsaw:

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
python -m loghawk.cli triage --input evtx/xml/*.xml --format windows --out runs/evtx
```

## Result on the same six captures

| Capture | Events | Chainsaw detections | Chainsaw techniques | LogHawk alerts | LogHawk techniques |
| --- | --- | --- | --- | --- | --- |
| `4794_DSRM_password_change_t1098.evtx` | 1 | 1 | T1098 | 0 | - |
| `CA_DCSync_4662.evtx` | 3 | 6 | T1003.006 | 0 | - |
| `CA_hashdump_4663_4656_lsass_access.evtx` | 2 | 3 | T1003.001 | 0 | - |
| `kerberos_pwd_spray_4771.evtx` | 12 | 0 | - | 1 | T1070.001 |
| `rundll32_cmd_schtask.evtx` | 50 | 9 | T1036.005, T1053.005, T1059, T1218.011, T1564 | 0 | - |
| `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` | 1 | 1 | T1003.001 | 1 | T1003.001 |
| **Total** | **69** | **20** | 7 techniques | **2** | 2 techniques |

## Where Chainsaw wins, plainly

* **Breadth.** 2,349 Sigma rules against 38 LogHawk rules. On these captures
  Chainsaw covered DCSync (T1003.006), AD object access, scheduled tasks,
  masquerading, rundll32 proxy execution and hidden-window behaviour; LogHawk has
  no rule for any of those and produced nothing on four of the six files.
* **Native EVTX.** Chainsaw reads `.evtx` directly. LogHawk needed a conversion
  step, and that step exposed a real bug in this project: the XML reader only
  accepted single-quoted attributes, so every event from a python-evtx export lost
  its EventData. It is fixed in `bcb2a75`, and this comparison is what found it,
  not our own tests.
* **Community maintenance.** Sigma rules carry authors, references, status and
  false-positive notes; LogHawk's rule set is one person's.

## Where LogHawk holds its ground

* **The LSASS case.** On `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx`
  both tools detect it: Chainsaw through a generic process-access rule, LogHawk
  through `LH-WIN-009`, which maps it to T1003.001 with the granted access mask and
  a response plan in the ticket.
* **Alert volume.** 20 detections on 13 documents from Chainsaw is about 1.5
  alerts per document on captures this small, and each is a raw Sigma hit. LogHawk
  produced 2 alerts, both scored, correlated and ticketed. On a real queue the
  difference is what an analyst has to read, not what the tool found.
* **Measured quality.** Chainsaw's precision on these captures cannot be measured
  because the captures are attack-only; LogHawk's web and log-anomaly numbers are
  measured on labelled data (see the README). That is not a win over Chainsaw, it
  is a different claim, and it is the one this project makes.

## What this comparison does not say

* It is six files and 69 events. It is a shape check, not a benchmark.
* The Sigma rules were run as shipped, with the default mapping, no tuning and no
  filters for this environment. A tuned Chainsaw deployment would do better.
* LogHawk's single alert on `kerberos_pwd_spray_4771.evtx` is a T1070.001
  log-cleared detection on a Kerberos spray capture. It fired because that file
  contains a log-cleared event, which is technically correct and practically
  unhelpful for the scenario. Count it as noise, not as a win.
