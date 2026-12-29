# How much of SigmaHQ this engine can express, and why the rest is refused

The roadmap's first item is to import SigmaHQ's rules so the community set and the 70
hand-written rules here can be scored on the same captures. This is the first half of
that job: a converter (`scripts/import_sigma.py`) that maps a Sigma rule onto this
engine's rule model, and a count of the rules it cannot map with the reason for each, so
the size of the remaining work is a number rather than an impression.

Measured on SigmaHQ/sigma at the commit checked out for this run: **197 of 3,163 rules
are expressible (6.2%)**. Every converted rule is built into a `Rule` before it is
counted, so the number is of rules that load, not rules that parsed.

The refusals, largest first:

| Reason | Rules |
| --- | --- |
| a conjunction of several alternative groups | 520 |
| log source `windows/registry_set` is not one this engine reads | 207 |
| log source `windows/file_event` is not one this engine reads | 167 |
| log source `windows/ps_script` is not one this engine reads | 165 |
| log source `azure/-` is not one this engine reads | 123 |
| log source `linux/process_creation` is not one this engine reads | 123 |
| a condition with more than one positive clause | 115 |
| log source `windows/image_load` is not one this engine reads | 101 |

Two of those are worth naming because they are the shape of the next two pieces of work.
The largest group, 520 rules, need a condition of the form "A and B" where A and B are
each a group of alternatives; `match` holds one `any_of` and one `none_of`, so that shape
has no home yet. The log-source refusals are the honest statement that this engine reads
Windows Security events and process creation, not the registry, file events, PowerShell
script blocks or cloud audit logs: a rule imported against a source the parsers do not
read is a rule that can never fire, and importing it would inflate a coverage number with
dead rules.

Two cases the converter refuses rather than approximates, both caught by writing the
test for the behaviour it was supposed to have:

* A field listing several values without `|all` is an OR over one field. It is expanded
  into alternatives (capped at eight), which is the same thing. A field with `|all` and
  several values is an AND on one field, which a spec cannot hold twice: writing the
  second value would replace the first and the rule would match more than it says, so it
  is refused.
* `all of selection_*` where more than one selection can itself be an OR is a conjunction
  of groups. Refused, not collapsed into one OR.

Scoring the converted rules on the same captures as the hand-written set is the next
step, and it needs this number first: 197 rules is a set worth measuring, and the 2,966
refusals are a work list rather than a gap in the count.
