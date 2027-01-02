# Measurements

Every rate this project states, with the file it comes from. Cite this file rather
than a page: the pages are prose and change, this table is generated from the run.

Source: `eval/results.json`, written by `python3 -m eval.run_eval` at 2027-01-02 02:23 UTC (newest input commit), rules sha256 `6ab11da5405fb95d`.

| suite | metric | value | what the value counts |
| --- | --- | --- | --- |
| CSIC 2010 web requests | recall, held-out half | 0.9628 | 12655 of 13144 held-out attack requests |
| CSIC 2010 web requests | precision, held-out half | 1.0000 | 0 false positives |
| CSIC 2010 web requests | F1, held-out half | 0.9810 | from the recall and precision above |
| CSIC 2010 web requests | payload-bearing recall | 0.9883 | 2448 of 2477 attacks that carry a payload |
| CSIC 2010 web requests | normal-traffic false-positive rate | 0.0000 | 0 of 36000 normal test requests |
| LogHub HDFS baseline | recall | 0.4928 | 34 of 69 anomalous test blocks |
| LogHub HDFS baseline | precision | 1.0000 | 0 false positives on 1492 normal test blocks |
| LogHub HDFS baseline | F1 | 0.6602 | from the two above |
| MITRE ATT&CK captures | technique coverage | 1.0000 | 20 scenarios, 19 evaluable, 58681 events, 79 alerts |
| MITRE ATT&CK captures | alerts per 1,000 events | 1.3 | 20 scenarios, 19 evaluable, 58681 events, 79 alerts |
| Held-out ATT&CK techniques | coverage | 0.0000 | no rule was written for these; 11 techniques, 153824 events, 37 alerts, coverage 0/11 |
| Held-out ATT&CK techniques | alerts per 1,000 events | 0.2 | 11 techniques, 153824 events, 37 alerts, coverage 0/11 |
| Windows benign corpus | alerts per 1,000 events | 0.04 | 36 alerts over 1026289 events |
| Windows benign corpus | rules fired | 12 of 37 | every alert on this corpus is a false positive by construction |

## Why the ATT&CK alert rate moved

The rate fell from 1.8 to 1.3 alerts per 1,000 events between the 18-scenario run
and the 20-scenario run of 2 Jan 2027, and that is the corpus's character changing
rather than the tool getting quieter. The two captures added that day are 19,332
events for 7 alerts (`T1048.003`, a DNS tunnel) and 10 events for 1 (`T1071.004`,
the same technique with a label under the protocol limit). They add 19,342 events
and 8 alerts to the denominator and the numerator at very different rates, so the
ratio falls even though both captures are detected. Compare the two rates only
with that in mind.

## Numbers in this repository that are not measurements

`tests/test_page_numbers.py` substitutes stale figures into published files and
requires the guard to reject them, and `scripts/check_page.py` names two of those
figures in a comment. They are the recall from before the CSIC request profile was
loaded, kept as the negative case, and they are deliberately not measurements. Any
figure in this repository that is not in the table above is one of those fixtures.

Regenerate this file with `python3 scripts/render_measurements.py --write`.
