# Architecture

LogHawk is a straight pipeline with one stateful object in the middle. Every
stage is a plain function over plain data, so a stage can be tested and replaced
on its own.

```
files ─► sniff ─► parser ─► Event ─► rule matcher ─► Alert ─► correlate ─► Incident ─► ticket / dashboard
                                 │        │                       │
                                 │        └── window state,       └── union-find over
                                 │            de-duplication,         identity keys
                                 └── normalised schema              inside a time window
```

## Event schema

```python
Event(
    ts,                 # datetime or None when the source has no timestamps
    source,             # auditd | evtx | hdfs | httpraw | nginxkv | sshd | suricata | syslog | weblog | windows
    host, event_type,   # auth_failure | http_request | process_create | log_cleared | ...
    user, src_ip, dst_ip,
    service, status,
    message, raw,       # what a human reads / what the evidence block shows
    fields,             # source-specific extras: event_id, command_line, url_decoded, block_id
)
```

Rules see `event.flat()`, a single dictionary of the fields above plus every
entry in `fields`. Nothing in a rule depends on a parser class, so a new source
only needs to produce events.

## What the run record counts

Two numbers in `run.json` describe what the run did not read, and both are exact.

`stats.dropped_lines` is the number of non-empty lines that produced no event, in
the formats that promise one event per line. It is counted whenever a line is
dropped, with no floor and no rounding, so a script can trust a zero.

`stats.parse_gaps` holds one entry per file with a drop, each carrying `dropped`,
`share` and `warn`. The floor (`GAP_MIN_LINES`, `GAP_MIN_SHARE`) sets `warn` only:
a single unreadable line in a 10,000-line capture is counted and not warned
about, because the message would be noise while the number is a fact. A gap with
`warn` true is printed on stderr and makes the run exit 3.

`stats.changed_inputs` lists files whose size changed between the start and the
end of the read. A log rotated under the reader is normal on a live host, and the
run then covers only the part that was there: it is named on stderr and the run
exits 3, because a partial read must not report as a clean one.

`stats.skipped_inputs` lists entries a directory walk left out because they are
not files at all - a named pipe, a socket, a device. They are named on stderr as
well, so a directory that was partly read never looks fully read.

## Rule model

```json
{
  "id": "LH-WIN-002",
  "title": "Successful Windows logon after a failure burst",
  "source": ["windows"],
  "match": {"event_id": 4624},
  "follows": {"match": {"event_id": 4625}},
  "group_by": ["target_user"],
  "window": 1800,
  "threshold": 5,
  "mitre": [{"id": "T1070.001", "tactic": "Defense Evasion", "name": "..."}],
  "severity": "critical",
  "confidence": 0.7,
  "response": ["Verify with the account owner ..."]
}
```

* `match` supports `field`, `field:regex`, `:contains`, `:startswith`,
  `:endswith`, `:in`, `:ne`, `:gte`, `:lte`, plus `any_of` / `none_of` groups.
* `threshold` + `window` turn a rule into an aggregation over a sliding window
  keyed by `group_by`.
* `distinct_field` counts distinct values instead of events (password spray).
* `follows` requires an earlier event matching a second spec inside the window
  (success after failures), and the threshold then counts those earlier events.
* De-duplication is per rule and per entity key, so a burst produces one alert
  per entity per hour instead of one alert per event.

## Scoring

```
risk = ( severity_base x confidence
         + min(10, 2 * log2(count))
         + min(8, 2 * log2(distinct_entities)) )      # only when more than one entity
       x asset_weight                                 # host name based, configurable
       capped at 100
```

The asset weight multiplies the whole sum, not the last term: `loghawk/scoring.py`
applies it after the bonuses are added. Written the other way, a reader
implementing this would put a domain controller's alerts above a workstation's by
a factor of 1.25 on one term only.

| Severity | Base |
| --- | --- |
| critical | 90 |
| high | 70 |
| medium | 50 |
| low | 30 |

Priority bands: P1 >= 80, P2 >= 60, P3 >= 40, otherwise P4. A critical
detection at 0.9 confidence lands at 81 and sorts above a medium one at 49,
which is the point: the queue is ordered without an analyst reading every row.

## Correlation

Alerts become one incident when they share a source address, or the same
account on the same host, inside `--correlate-window` (default 3600s). Account
alone is deliberately not a key: in a fleet, every alert naming `Administrator`
would otherwise collapse into a single incident. Incident risk is the highest
alert risk plus 4 points per additional distinct technique, capped at 100.

## Anomaly baseline

For sources without signature rules, `loghawk.baseline` learns the message
templates normal activity produces (from the dataset when it ships them, from a
token masker otherwise) and scores a unit of work by two signals: templates
never seen in normal data, and mean surprise. On HDFS the unseen-template signal
does most of the work, which is why the README reports both the threshold and
the split the number was measured on.

## Extension points

* **New log source**: add `loghawk/parsers/<name>.py` with a `@register("name")`
  function yielding `Event` objects, and a line in `sniff()`.
* **New detection**: drop a JSON file in `rules/`. `python -m loghawk.cli rules`
  lists what loaded, `docs/build_detections.py` regenerates the catalogue.
* **New evaluation**: add a suite in `eval/suites.py` returning the same shape
  (`precision`, `recall`, `f1`, `detail`, plus evidence) and register it in
  `eval/run_eval.py`.
