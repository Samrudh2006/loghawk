# LogHawk detection results

Generated 2026-12-22 16:52 UTC by `python -m eval.run_eval`.

Precision and recall are computed only where the dataset ships per-record labels (CSIC 2010 requests, HDFS blocks). The ATT&CK captures are attack-only, so they measure technique coverage and alert volume, not precision, and the coverage figure is an upper bound because the rules were written against these captures rather than held out from them.

## Headline

| Suite | Data | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| CSIC 2010 (web requests) | 61065 labelled requests (25065 attack, 36000 normal), request-level detection | 1.000 | 0.252 | 0.403 |
| HDFS 100k (log anomaly baseline) | 7940 labelled blocks: 4543 normal training blocks, 1604 validation, 1609 test (65 anomalous). Threshold = 99th percentile of training-normal surprise, unseen templates always alert. | 0.973 | 0.554 | 0.706 |
| MITRE ATT&CK captures (technique coverage) | 13 scenarios, 12 evaluable, 25921 events, 65 alerts | not measurable | 1.000 | n/a |

## CSIC 2010 (web requests)

61065 labelled requests (25065 attack, 36000 normal), request-level detection

Confusion: TP 6318, FP 0, FN 18747, TN 36000

### Per-rule

| Rule | Attack requests hit | Normal requests hit | Precision |
| --- | --- | --- | --- |
| LH-WEB-001 | 1243 | 0 | 1.000 |
| LH-WEB-002 | 1504 | 0 | 1.000 |
| LH-WEB-003 | 194 | 0 | 1.000 |
| LH-WEB-004 | 194 | 0 | 1.000 |
| LH-WEB-006 | 2445 | 0 | 1.000 |
| LH-WEB-008 | 932 | 0 | 1.000 |

Second benign capture (normalTrafficTraining): 36000 requests, 0 flagged (0.00%).

## HDFS 100k (log anomaly baseline)

7940 labelled blocks: 4543 normal training blocks, 1604 validation, 1609 test (65 anomalous). Threshold = 99th percentile of training-normal surprise, unseen templates always alert.

### Threshold sweep

| Train-normal percentile | Threshold | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| 90.0% | 1.737 | 0.259 | 0.569 | 0.356 |
| 95.0% | 1.879 | 0.391 | 0.554 | 0.459 |
| 99.0% | 2.005 | 0.973 | 0.554 | 0.706 |

## MITRE ATT&CK captures (technique coverage)

13 scenarios, 12 evaluable, 25921 events, 65 alerts

Confusion: TP -, FP -, FN -, TN -

### ATT&CK scenarios

| Technique | Scenario | Events | Alerts | Result | Techniques alerted |
| --- | --- | --- | --- | --- | --- |
| T1003.001 |  | 7960 | 7 | detected | T1003.001, T1059.001, T1059.003, T1105, T1218.011, T1564.003 |
| T1003.008 | Read of /etc/shadow (Linux auditd) | 14 | 1 | detected | T1003.008 |
| T1053.005 | Scheduled task created | 1762 | 1 | detected | T1053.005 |
| T1059.001 | Encoded / bypassed PowerShell | 1 | 2 | detected | T1059.001, T1105, T1564.003 |
| T1070.001 | Windows security log cleared | 1 | 1 | detected | T1070.001 |
| T1078.002 | Account lockout / valid accounts | 9245 | 29 | detected | T1078, T1098, T1110.001, T1136.001 |
| T1098 | Account added to a privileged group | 228 | 2 | detected | T1078, T1098 |
| T1105 | PowerShell download of a remote tool | 93 | 2 | detected | T1059.001, T1105 |
| T1110.003 | Password spray across accounts | 162 | 1 | detected | T1110.003 |
| T1136.001 | Local account created | 5494 | 15 | detected | T1078, T1098, T1136.001 |
| T1218.005 | mshta remote payload | 44 | 3 | detected | T1059.001, T1218.005 |
| T1543.003 | Service installed (capture has no 7045) | 459 | 0 | not evaluable | - |
| T1558.003 | Kerberoasting (RC4 service ticket) | 458 | 1 | detected | T1558.003 |

Alert volume across the captures: 2.5 alerts per 1,000 events.
