# Measurements

Every rate this project states, with the file it comes from. Cite this file rather
than a page: the pages are prose and change, this table is generated from the run.

Source: `eval/results.json`, written by `python3 -m eval.run_eval` at 2027-01-01 09:13 UTC (newest input commit), rules sha256 `246600163c60716e`.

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
| MITRE ATT&CK captures | technique coverage | 1.0000 | 18 scenarios, 17 evaluable, 39339 events, 71 alerts |
| MITRE ATT&CK captures | alerts per 1,000 events | 1.8 | 18 scenarios, 17 evaluable, 39339 events, 71 alerts |
| Held-out ATT&CK techniques | coverage | 0.0000 | no rule was written for these; 11 techniques, 153824 events, 37 alerts, coverage 0/11 |
| Held-out ATT&CK techniques | alerts per 1,000 events | 0.2 | 11 techniques, 153824 events, 37 alerts, coverage 0/11 |
| Windows benign corpus | alerts per 1,000 events | 0.03 | 34 alerts over 1026289 events |
| Windows benign corpus | rules fired | 11 of 36 | every alert on this corpus is a false positive by construction |

## Numbers in this repository that are not measurements

`tests/test_page_numbers.py` substitutes stale figures into published files and
requires the guard to reject them, and `scripts/check_page.py` names two of those
figures in a comment. They are the recall from before the CSIC request profile was
loaded, kept as the negative case, and they are deliberately not measurements. Any
figure in this repository that is not in the table above is one of those fixtures.

Regenerate this file with `python3 scripts/render_measurements.py --write`.
