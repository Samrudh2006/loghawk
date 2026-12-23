# Public log corpora this tool has never seen

Every number in the README comes from corpora the rules were developed against, or from
splits of them. This page is the other measurement: LogHawk run over public logs it has
never been tuned on, with whatever came out - including the refusals.

Measured 24 December 2026 against the LogHub sample files
(`github.com/logpai/loghub`, one 2,000-line sample per dataset). Those samples are small
on purpose: the full corpora are on Zenodo (`zenodo.org/records/8196385`) and the download
returned **403 Forbidden** from this environment ("access to this resource has been
restricted due to unusual traffic"), so this is the smoke set, not the full measurement.

| LogHub sample | Result |
| --- | --- |
| OpenSSH_2k | 2,000 events, **16 alerts, 2 incidents** (0.8% alert rate) |
| Linux_2k | 2,000 events, 0 alerts |
| Mac_2k | 2,000 events, 0 alerts |
| OpenStack_2k | **0 events parsed** from 2,000 non-empty lines, exit 0 - see below |
| Apache_2k | refused: Apache `error_log` shape is not a parser here |
| BGL_2k, HPC_2k, Hadoop_2k, Spark_2k | refused: HPC/BGL-style logs are not parsed |
| Android_2k, HealthApp_2k, Proxifier_2k, Thunderbird_2k, Windows_2k, Zookeeper_2k | refused: no parser shape matched |

## What this says, honestly

**The refusals are correct behaviour.** A tool that silently scored zero alerts over an
unknown format would be worse than one that says it cannot read it, and the refusal names
the shapes it tried and the first line it saw.

**The OpenStack result was a real defect, and it is fixed.** 2,000 non-empty lines went
in, "events: 0" came out, and the command exited 0 having written a run. That is the
quietest wrong answer this tool can give: a zero alert count over a non-empty log reads
like clean traffic. `triage` now refuses that case, naming the line count and the file,
and writes no run - the same standard as the unknown-shape path, applied to a shape that
matched and then produced nothing.

**The alert rate on unseen sshd is the interesting number.** 16 alerts over 2,000 lines of
a university SSH server's log is 0.8%, against 34 alerts over 1,026,289 events (0.003%) on
the Windows benign corpus. One is a different data source with real brute-force noise in
it and the other is a quiet Windows estate, so the two numbers are not a regression
signal - but the sshd rate is the one to watch, and it is worth knowing it before a reader
finds it.

## Precision and recall on the one sample that allows it

The LogHub samples ship no labels, so there is no recall to compute in the usual sense. One
of them can still be measured, because its content is a brute-force attack and a simple
count is a defensible ground truth: **a source address with at least N failed-password lines
in the sample**. The rule is mine, not a publisher's, and it only measures whether the tool
finds what a `grep | sort | uniq -c` finds. It says nothing about attacks that leave no
failure burst.

Ground truth: 631 failure lines from 24 sources in `OpenSSH_2k.log`. LogHawk raised 16
alerts naming 8 of those sources and 2 incidents.

| Ground-truth rule | Sources in truth | Alerted and in truth | Precision | Recall | Incidents |
| --- | ---: | ---: | ---: | ---: | ---: |
| >= 2 failures | 22 | 8 | 1.000 | 0.364 | 2 |
| >= 3 failures | 17 | 8 | 1.000 | 0.471 | 2 |
| >= 5 failures | 12 | 8 | 1.000 | 0.667 | 2 |
| >= 10 failures | 7 | 8 | 0.750 | 0.857 | 2 |

Read it with the recall column doing the work: at the alert level precision stays at 1.000
until the rule is drawn so tight that the tool's own threshold (a burst of failures, not a
single one) starts flagging sources the rule excludes - 123.235.32.19 with 7 failures is
flagged and is not in the >= 10 set. Recall rises as the rule loosens, which is the tool
behaving as designed: it does not alert on one failed login, so a truth set made of
single-attempt sources is mostly out of its reach by construction.

At the incident level the two incidents are 112.95.230.3 (28 failures) and 5.188.10.180
(25), which are the top two sources by failure count. Both are correct and both are the
strongest cases in the file, so incident precision is 1.000 and incident recall against
these rules is 2 of 22 down to 2 of 7.

## What is not measured yet

A labelled corpus with per-line ground truth, so recall can be measured against someone
else's judgement rather than a count. What was checked for one:

| Candidate | Why it does not serve |
| --- | --- |
| LogHub full corpora (Zenodo 8196385) | **403 Forbidden** from this environment; the 2,000-line samples are what is reachable |
| LogHub samples | unlabelled; measured above against a stated rule, not against labels |
| CICIDS-2017 (GitHub mirrors) | network-flow CSV, not log lines, so LogHawk cannot parse it |
| COW160x4 Cowrie honeypot logs | JSON honeypot records, not the sshd/auth shapes this tool parses, and no per-incident labels |
| HDFS/BGL anomaly sets | labelled for failure anomalies, not for security incidents |

The Zenodo block is the thing standing in the way of the first row; the rest are the wrong
shape.
