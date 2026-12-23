# What happens on logs this tool has never seen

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

## What is not measured yet

Precision and recall on unseen data need labels, and none of these samples ship any: the
LogHub samples are unlabelled, so the honest output is an alert count and a refusal, not a
score. Getting labelled unseen logs (a capture set with per-line ground truth) is the next
step, and the Zenodo block is the thing standing in the way.
