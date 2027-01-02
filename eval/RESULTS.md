# LogHawk detection results

Generated 2027-01-02 15:17 UTC (newest input commit) by `python -m eval.run_eval`.

Precision and recall are computed only where the dataset ships per-record labels (CSIC 2010 requests, HDFS blocks). The ATT&CK captures are attack-only, so they measure technique coverage and alert volume, not precision, and the coverage figure is an upper bound because the rules were written against these captures rather than held out from them.

## Headline

| Suite | Data | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| CSIC 2010 (web requests) | 61065 labelled requests: 36000 benign, and 25065 attack requests of which 13144 are the held-out half every attack figure below is measured on | 1.000 | 0.963 | 0.981 |
| HDFS 100k (log anomaly baseline) | 7940 labelled blocks: 4615 normal training blocks, 1580 validation, 1561 test (69 anomalous). Threshold = 99th percentile of training-normal surprise, unseen templates always alert. | 1.000 | 0.493 | 0.660 |
| MITRE ATT&CK captures (technique coverage) | 20 scenarios, 19 evaluable, 58681 events, 79 alerts | not measurable | 1.000 | n/a |
| Held-out ATT&CK techniques (no rule written for them) | 11 techniques, 153824 events, 37 alerts, coverage 0/11 | not measurable | 0.000 | n/a |
| Windows false positives (benign corpus) | 682 evtx files, 1026289 events of ordinary Windows activity from Nextron evtx-baseline (Apache-2.0). Every alert raised on this corpus is a false positive by construction: 36 alerts, 0.04 per 1,000 events, 12 of 37 Windows rules fired. | not measurable | n/a | n/a |

## CSIC 2010 (web requests)

61065 labelled requests: 36000 benign, and 25065 attack requests of which 13144 are the held-out half every attack figure below is measured on

Confusion: TP 12655, FP 0, FN 489, TN 36000

### Per-rule

| Rule | Attack requests hit | Normal requests hit | Precision |
| --- | --- | --- | --- |
| LH-WEB-001 | 642 | 0 | 1.000 |
| LH-WEB-002 | 792 | 0 | 1.000 |
| LH-WEB-003 | 107 | 0 | 1.000 |
| LH-WEB-004 | 107 | 0 | 1.000 |
| LH-WEB-006 | 1202 | 0 | 1.000 |
| LH-WEB-008 | 472 | 0 | 1.000 |
| LH-WEB-011 | 377 | 0 | 1.000 |
| LH-WEB-012 | 75 | 0 | 1.000 |
| LH-WEB-013 | 4028 | 0 | 1.000 |
| LH-WEB-014 | 5280 | 0 | 1.000 |
| LH-WEB-015 | 1254 | 0 | 1.000 |
| LH-WEB-016 | 264 | 0 | 1.000 |
| LH-WEB-017 | 749 | 0 | 1.000 |
| LH-WEB-018 | 763 | 0 | 1.000 |
| LH-WEB-019 | 3066 | 0 | 1.000 |
| LH-WEB-020 | 55 | 0 | 1.000 |
| LH-WEB-021 | 1 | 0 | 1.000 |

### Split

Attack-side figures are measured on the held-out half. The split key is sha1(method + target + body) mod 100; below 50 is dev. The dev half was used to develop and tune the rules; the test half was not.

| Half | Attack requests | Detected | Recall |
| --- | --- | --- | --- |
| dev | 11921 | 11366 | 0.9534 |
| test (held out) | 13144 | 12655 | 0.9628 |
| all | 25065 | 24021 | 0.9583 |

Attack-side figures are on the test half. The rules and the request profile were developed and tuned on the dev half only, and the profile was trained on benign traffic alone.

### Rules this pass cannot score

This capture is scored one request at a time, so a rule with a window or a precondition cannot fire here and its detections are not in the recall above: `LH-WEB-007`. They are scored by the engine (`loghawk triage`) instead, and the number above is a per-event number, not a total.

### Request profile

The rules that catch parameter renaming, unseen metacharacters and unseen paths read a profile learned from benign traffic: CSIC 2010 HTTP dataset, benign training capture (normalTrafficTraining.txt), 36000 requests, 20 parameter names, 28 paths, fingerprint `57efb650e675ab4c`.

Benign test capture: 36000 requests, 0 flagged (0.0000).

Second benign capture (normalTrafficTraining): 36000 requests, 0 flagged (0.00%).

## HDFS 100k (log anomaly baseline)

7940 labelled blocks: 4615 normal training blocks, 1580 validation, 1561 test (69 anomalous). Threshold = 99th percentile of training-normal surprise, unseen templates always alert.

### Threshold sweep

| Train-normal percentile | Threshold | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| 90.0% | 1.740 | 0.273 | 0.522 | 0.358 |
| 95.0% | 1.881 | 0.405 | 0.493 | 0.444 |
| 99.0% | 2.006 | 1.000 | 0.493 | 0.660 |

## MITRE ATT&CK captures (technique coverage)

20 scenarios, 19 evaluable, 58681 events, 79 alerts

Confusion: TP -, FP -, FN -, TN -

### ATT&CK scenarios

| Technique | Scenario | Events | Alerts | Result | Techniques alerted |
| --- | --- | --- | --- | --- | --- |
| T1003.001 |  | 7960 | 9 | detected | T1003.001, T1036.005, T1055, T1059.001, T1059.003, T1105, T1218.011, T1564.003 |
| T1003.008 | Read of /etc/shadow (Linux auditd) | 14 | 1 | detected | T1003.008 |
| T1021.002 |  | 10 | 2 | detected | T1021.002, T1059.001, T1105, T1569.002 |
| T1048.003 |  | 19332 | 7 | detected | T1003.001, T1036.005, T1048.003, T1059.001, T1059.003, T1071.004, T1547.001, T1564.003 |
| T1053.005 | Scheduled task created | 1762 | 1 | detected | T1053.005 |
| T1059.001 | Encoded / bypassed PowerShell | 1 | 2 | detected | T1059.001, T1105, T1564.003 |
| T1070.001 | Windows security log cleared | 1 | 1 | detected | T1070.001 |
| T1071.004 |  | 10 | 1 | detected | T1048.003, T1071.004 |
| T1078.002 | Account lockout / valid accounts | 9245 | 18 | detected | T1078, T1098, T1110.001, T1136.001 |
| T1098 | Account added to a privileged group | 228 | 2 | detected | T1078, T1098 |
| T1105 | PowerShell download of a remote tool | 93 | 2 | detected | T1059.001, T1105 |
| T1110.003 | Password spray across accounts | 162 | 1 | detected | T1110.003 |
| T1136.001 | Local account created | 5494 | 11 | detected | T1078, T1098, T1136.001 |
| T1197 |  | 130 | 5 | detected | T1059.001, T1105, T1197 |
| T1218.005 | mshta remote payload | 44 | 3 | detected | T1059.001, T1218.005 |
| T1543.003 | Service installed | 2 | 2 | detected | T1543.003 |
| T1543.003 | Service installed | 459 | 0 | not evaluable | - |
| T1548.002 |  | 6715 | 5 | detected | T1003.001, T1036.005, T1059.001, T1059.003, T1548.002, T1564.003 |
| T1553.004 |  | 6561 | 5 | detected | T1003.001, T1036.005, T1059.001, T1059.003, T1553.004, T1564.003 |
| T1558.003 | Kerberoasting (RC4 service ticket) | 458 | 1 | detected | T1558.003 |

Alert volume across the captures: 1.3 alerts per 1,000 events.

## Held-out ATT&CK techniques (no rule written for them)

11 techniques, 153824 events, 37 alerts, coverage 0/11

Confusion: TP -, FP -, FN -, TN -

### ATT&CK scenarios

| Technique | Scenario | Events | Alerts | Result | Techniques alerted |
| --- | --- | --- | --- | --- | --- |
| T1003.002 | held out (no rule targets it) | 7016 | 4 | missed | T1003.001, T1036.005, T1059.001, T1059.003, T1564.003 |
| T1036.003 | held out (no rule targets it) | 6951 | 4 | missed | T1003.001, T1036.005, T1059.001, T1059.003, T1564.003 |
| T1069.001 | held out (no rule targets it) | 67509 | 4 | missed | T1003.001, T1055, T1059.003 |
| T1087.001 | held out (no rule targets it) | 11090 | 2 | missed | T1003.001, T1059.003 |
| T1218.001 | held out (no rule targets it) | 6858 | 2 | missed | T1003.001, T1059.001, T1564.003 |
| T1218.007 | held out (no rule targets it) | 1760 | 0 | missed | - |
| T1222.001 | held out (no rule targets it) | 6868 | 4 | missed | T1003.001, T1036.005, T1059.001, T1059.003, T1564.003 |
| T1485 | held out (no rule targets it) | 9721 | 5 | missed | T1003.001, T1036.005, T1059.001, T1059.003, T1564.003 |
| T1546.003 | held out (no rule targets it) | 11867 | 5 | missed | T1003.001, T1036.005, T1059.001, T1059.003, T1564.003 |
| T1550.002 | held out (no rule targets it) | 10000 | 1 | missed | T1003.001 |
| T1562.004 | held out (no rule targets it) | 14184 | 6 | missed | T1003.001, T1036.005, T1059.001, T1059.003, T1564.003 |

Alert volume across the captures: 0.2 alerts per 1,000 events.

## Windows false positives (benign corpus)

682 evtx files, 1026289 events of ordinary Windows activity from Nextron evtx-baseline (Apache-2.0). Every alert raised on this corpus is a false positive by construction: 36 alerts, 0.04 per 1,000 events, 12 of 37 Windows rules fired.

Events read: 1026289 in 682 files. Alerts: 36, which is 0.04 alerts per 1,000 events. 12 of 37 Windows rules fired at least once.

Corpus: Nextron evtx-baseline (Apache-2.0), https://github.com/NextronSystems/evtx-baseline

### Per rule, on benign activity

| Rule | Title | Severity | Alerts | Files | Events per alert |
| --- | --- | --- | --- | --- | --- |
| LH-WIN-008 | Logon with explicit credentials | medium | 9 | 2 | 114032 |
| LH-WIN-007 | New Windows service installed | high | 8 | 2 | 128286 |
| LH-WIN-004 | Local user account created | high | 3 | 1 | 342096 |
| LH-WIN-031 | Run key written to start a program at logon | high | 3 | 1 | 342096 |
| LH-WIN-005 | Account added to a privileged group | high | 2 | 1 | 513144 |
| LH-WIN-009 | Process opened a handle to LSASS | critical | 2 | 2 | 513144 |
| LH-WIN-019 | Scheduled task created with schtasks | high | 2 | 1 | 513144 |
| LH-WIN-026 | Remote thread created inside another process | high | 2 | 2 | 513144 |
| LH-WIN-037 | DNS query label longer than a hostname label should be | high | 2 | 1 | 513144 |
| LH-WIN-012 | Remote payload through mshta or regsvr32 | high | 1 | 1 | 1026289 |
| LH-WIN-016 | PowerShell started with execution policy bypass | medium | 1 | 1 | 1026289 |
| LH-WIN-021 | 32-bit system binary invoked with a 64-bit path | medium | 1 | 1 | 1026289 |
| LH-WIN-001 | Windows failed logon burst against one account | high | 0 | 0 | - |
| LH-WIN-002 | Successful Windows logon after a failure burst | critical | 0 | 0 | - |
| LH-WIN-003 | Windows security log cleared | critical | 0 | 0 | - |
| LH-WIN-006 | Scheduled task created | medium | 0 | 0 | - |
| LH-WIN-010 | Encoded PowerShell command line | high | 0 | 0 | - |
| LH-WIN-011 | File download through a signed Windows binary | high | 0 | 0 | - |
| LH-WIN-013 | Account lockout burst | medium | 0 | 0 | - |
| LH-WIN-014 | Kerberos service ticket requested with RC4 | high | 0 | 0 | - |
| LH-WIN-015 | PowerShell download cradle | high | 0 | 0 | - |
| LH-WIN-017 | Password spray across many accounts from one address | high | 0 | 0 | - |
| LH-WIN-018 | Directory replication request from a non-machine account | critical | 0 | 0 | - |
| LH-WIN-020 | Rundll32 loading a module from a user-writable path | high | 0 | 0 | - |
| LH-WIN-022 | cmd.exe running an administrative or scripting command | low | 0 | 0 | - |
| LH-WIN-023 | Directory Services Restore Mode password changed | high | 0 | 0 | - |
| LH-WIN-024 | Handle opened on the LSASS process | high | 0 | 0 | - |
| LH-WIN-025 | Rundll32 loading a DLL through an 8.3 short name | medium | 0 | 0 | - |
| LH-WIN-027 | InstallUtil loading an assembly from outside the .NET directory | high | 0 | 0 | - |
| LH-WIN-028 | regsvr32 loading a remote scriptlet | critical | 0 | 0 | - |
| LH-WIN-029 | Volume shadow copies deleted or recovery disabled | critical | 0 | 0 | - |
| LH-WIN-030 | Recovery disabled through bcdedit | high | 0 | 0 | - |
| LH-WIN-032 | Root certificate installed through certutil | high | 0 | 0 | - |
| LH-WIN-033 | BITS job created or repurposed from the command line | medium | 0 | 0 | - |
| LH-WIN-034 | UAC bypass through a shell open command hijack | high | 0 | 0 | - |
| LH-WIN-035 | PsExec-style tool used to run a command on another host | high | 0 | 0 | - |
| LH-WIN-036 | A program in the Public folder launched another process | medium | 0 | 0 | - |

### Every alert on the benign corpus

| Rule | File | Event ID | Grouped events | Entities |
| --- | --- | --- | --- | --- |
| LH-WIN-009 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3 |
| LH-WIN-012 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Windows\SysWOW64\regsvr32.exe, user=DESKTOP-A8CALR3\user |
| LH-WIN-019 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Windows\SysWOW64\schtasks.exe, user=DESKTOP-A8CALR3\user |
| LH-WIN-019 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Windows\SysWOW64\schtasks.exe, user=NT AUTHORITY\SYSTEM |
| LH-WIN-026 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3 |
| LH-WIN-031 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Users\user\AppData\Local\Temp\.opera\Opera Installer Temp\opera_package_202202081242101\assistant\assistant_installer.exe, user=DESKTOP-A8CALR3\user |
| LH-WIN-031 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Windows\TEMP\is-9D13O.tmp\target.tmp, user=NT AUTHORITY\SYSTEM |
| LH-WIN-037 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, user=DESKTOP-A8CALR3\user |
| LH-WIN-037 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, user=NT AUTHORITY\SYSTEM |
| LH-WIN-031 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe, user=DESKTOP-A8CALR3\user |
| LH-WIN-021 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Windows\SysWOW64\cmd.exe, user=DESKTOP-A8CALR3\user |
| LH-WIN-016 | Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx | - | 1 | host=DESKTOP-A8CALR3, process_name=C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe, user=DESKTOP-A8CALR3\user |
| LH-WIN-004 | Logs_Client/Security.evtx | - | 1 | host=WIN-VR474TJ38H3, target_user=WDAGUtilityAccount, user=WDAGUtilityAccount |
| LH-WIN-004 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, target_user=defaultuser0, user=defaultuser0 |
| LH-WIN-005 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, member_name=-, user=Administrators |
| LH-WIN-004 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, target_user=user, user=user |
| LH-WIN-005 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, member_name=-, user=Administrators |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, target_user=defaultuser0, user=defaultuser0 |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, src_ip=127.0.0.1, target_user=defaultuser0, user=defaultuser0 |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, target_user=user, user=user |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, src_ip=127.0.0.1, target_user=user, user=user |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, src_ip=127.0.0.1, target_user=user, user=user |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, src_ip=127.0.0.1, target_user=user, user=user |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, src_ip=127.0.0.1, target_user=user, user=user |
| LH-WIN-008 | Logs_Client/Security.evtx | - | 1 | host=DESKTOP-A8CALR3, src_ip=127.0.0.1, target_user=user, user=user |
