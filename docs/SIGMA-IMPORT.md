# How much of SigmaHQ this engine can express, and why the rest is refused

The roadmap's first item is to import SigmaHQ's rules so the community set and the 70
hand-written rules here can be scored on the same captures. This is the first half of
that job: a converter (`scripts/import_sigma.py`) that maps a Sigma rule onto this
engine's rule model, and a count of the rules it cannot map with the reason for each, so
the size of the remaining work is a number rather than an impression.

Measured on SigmaHQ/sigma at the commit checked out for this run: **1,034 of 3,163 rules
are expressible (32.7%)**. Every converted rule is built into a `Rule` before it is
counted, so the number is of rules that load, not rules that parsed.

The refusals, largest first:

| Reason | Rules |
| --- | --- |
| log source `windows/registry_set` is not one this engine reads | 207 |
| a selection expands past 8 alternatives | 205 |
| log source `windows/file_event` is not one this engine reads | 167 |
| log source `windows/ps_script` is not one this engine reads | 165 |
| log source `azure/-` is not one this engine reads | 123 |
| log source `windows/image_load` is not one this engine reads | 101 |
| a condition that joins clauses with or | 90 |
| field Provider_Name is not one this parser fills | 78 |
| log source `linux/-` is not one this engine reads | 75 |
| modifier windash has no operator here | 71 |
| log source `macos/process_creation` is not one this engine reads | 67 |
| log source `aws/-` is not one this engine reads | 58 |

Two forms this model does not carry appear nowhere in this corpus, and that is measured
rather than assumed: `grep -rlE '\|[[:space:]]*(count|sum|min|max|avg)[[:space:]]*\(' rules`
and `grep -rl '^correlation:' rules` both return nothing over the 3,163 files. A word match is
not a form: the one rule in `rules/` containing "timeframe" has it in its description, which is
why the count that belongs on a page is the one taken with the command, and why a hit count of
one is worth opening before it is published.

The field map is measured, not assumed. Every Sigma field this engine maps to itself is
one `scripts/measure_sigma_fields.py` saw in parsed events (310 field names over 39,408
events across the committed captures and the ATT&CK corpus), and the record it writes,
`results/sigma-fields.json`, is what `tests/test_import_sigma.py` checks the map against.
Extending the map to the 35 refused fields the parser already fills took the import from
197 to 341 rules with no change to the model. Adding `all_of` to the rule model - a
conjunction of OR-groups, which one `any_of` and one `none_of` could not hold - took it to
1,034, and `tests/test_import_sigma.py` covers both shapes of conjunction a condition can
ask for.

Two of the refusals are worth naming because they are the shape of the next two pieces of work.
The largest single reason left is the alternative cap: 205 rules expand a selection past
eight alternatives, which is a number to raise deliberately rather than by accident. The
log-source refusals are the honest statement that this engine reads Windows Security
events and process creation, not the registry, file events, PowerShell script blocks or
cloud audit logs: a rule imported against a source the parsers do not read is a rule that
can never fire, and importing it would inflate a coverage number with dead rules.

Two cases the converter refuses rather than approximates, both caught by writing the
test for the behaviour it was supposed to have:

* A field listing several values without `|all` is an OR over one field. It is expanded
  into alternatives (capped at eight), which is the same thing. A field with `|all` and
  several values is an AND on one field: for a contains-like operator the model carries
  it as one condition, `field:contains_all: [a, b]`, which is what Sigma means. On plain
  equality there is no such reading - "field is a and field is b" cannot both hold unless
  the values are the same one - so that shape is refused.
* `all of selection_*` where more than one selection can itself be an OR is a conjunction
  of groups, and becomes one `all_of` entry per group. Collapsing it into a single OR would
  make the rule fire on either half, which is wider than the rule says.

The 1,034 converted rules are scored on the same captures as the hand-written set, and
the 2,129 refusals are a work list rather than a gap in the count.

## Scored on the same captures as the hand-written set

`scripts/score_sigma.py` runs the 1,034 converted rules over the corpora the hand-written
rules are already measured on, and runs the hand-written Windows rules over the same files
in the same pass, so the comparison is like for like. The current numbers, with the method
and the per-rule table, are on [SIGMA-SCORING.md](SIGMA-SCORING.md); the four that matter
here: the converted set fires **1.69 times per 1,000 benign Windows events** where the
hand-written set fires 0.03, it alerts on **2 of the 6 ATT&CK captures** the hand-written
rules alert on all of, and it reaches **6 of the 17 techniques** the hand-written set
covers. The community rules are the noisier and shallower set on a corpus they were not
written against, which is what a generic rule set is expected to be.

The scan covers 680 of the corpus's 682 files. The two `Microsoft-Windows-Sysmon%4Operational.evtx`
logs - 763 MB and 199 MB, the bulk of the corpus's events - are excluded and named in
`results/sigma-scoring.json`, because a single file that large does not finish inside one
bounded command, and a partial scan is not published as a number: `--write` exits 3 until
`files_scanned` equals `files_total`. The published Windows figure of 1,026,289 events does
include them; this comparison deliberately uses the subset both sides can cover in the same
run, which is why its event count is 105,834.

## What a channel would add, and what it would cost

The largest refusals left are log sources this engine does not read. Whether loghawk should
read them is a scope decision, and a scope decision needs a number: `scripts/size_sigma_channels.py`
takes each refused channel, points its rules at the Windows parser this engine already has,
and counts what converts with the field extraction that exists today. Recorded in
`results/sigma-channels.json`.

| channel | rules refused | would convert with today's fields | new fields those rules need |
| --- | --- | --- | --- |
| `linux/process_creation` | 123 | 98 | none |
| `macos/process_creation` | 67 | 56 | none |
| `windows/dns_query` | 23 | 20 | none |
| `windows/image_load` | 101 | 3 | `ImageLoaded` on 84 of them |
| `windows/file_event` | 167 | 1 | `TargetFilename` on 157 |
| `windows/ps_script` | 165 | 0 | `ScriptBlockText` on 158 |
| `windows/registry_set` | 207 | 0 | `TargetObject` on 152, `Details` on 47 |

The split is not about size, it is about fields. The three biggest Windows channels carry
fields that only their own events have - a registry path, a file name, a script block - so
each one needs a new event reader before a single rule can fire, and the count of rules
waiting behind them says nothing about the cost of getting there. The process-creation
channels, on the other hand, are written against the same field names this engine's Sysmon
parser already fills (`Image`, `CommandLine`, `User`, `ParentImage`), which is why 98 of 123
Linux rules and 56 of 67 macOS rules convert with nothing new at all.

Sized as choices: one channel in, cheapest first, is `linux/process_creation` at 1,034 rules
(32.7% of the checkout) for no new fields; adding `macos/process_creation` takes it to 1,090
(34.5%); adding `windows/dns_query` to 1,110 (35.1%). All 91 refused channels together would
reach 1,120 rules (35.4%), so almost the whole remaining gain is in the first three, and the
three Windows channels that look largest in the refusal table add nothing without new readers.

One caveat stated rather than buried: pointing a Linux or macOS rule at the Windows parser
measures that its fields overlap, not that its events parse the same way. A Linux reader
would still have to be written; what the sizing measured is that its rules would need no new
fields once it existed.

The Linux reader exists now, and it converted exactly what the sizing predicted: the auditd
parser fills `process_name` from the record's `exe` (or `comm`) and `command_line` from its
argv, under the same names the Sysmon parser uses, and `linux/process_creation` maps to that
reader. The import went from 936 rules to 1,034 - the 98 the sizing said, not one fewer -
which is the prediction holding rather than being adjusted to. What the reader does not
invent is a parent path: an audit record carries a parent pid, not a parent image, so
`parent_process` stays absent and a rule needing `ParentImage` is refused for that field.
