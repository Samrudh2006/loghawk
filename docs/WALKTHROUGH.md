# You are on shift: one SSH burst, start to finish

Not a manual. One shift, one log file, the commands in the order you would run
them. Run it once with the sample file beside you and you have done the job.

The file: `samples/openssh-sample.txt`, 300 lines of sshd from a lab box, handed
to you with "the SOC dashboard is red, this is the box it is pointing at."

Every command and every line of output below is real output from this repository.

## 1. Triage first, read later

```bash
loghawk triage --input samples/openssh-sample.txt --out out
```

```text
events: 300
alerts: 4
incidents: 2
  INC-0001  P2    62.0  SSH password guessing from a single source
  INC-0002  P2    66.0  SSH password guessing from a single source
run written to out/run.json
```

300 lines, 4 alerts, 2 incidents. That is the shape of a useful first pass: it
collapsed a log into two things a person can act on, and it did it without asking
you which rule set to use or which parser.

Note the queue is sorted by risk and INC-0002 outranks INC-0001 even though their
alert scores are identical. That is correlation, and section 3 explains why it is
not a second opinion about the alert.

`out/` now holds `run.json` (the machine record), `queue.md` (the shift list), and
`tickets/` with an `.md`, `.json` and printable `.html` per incident. The HTML is
what you attach to the ticket.

## 2. Read the ticket, not the log

```bash
sed -n '1,20p' out/tickets/INC-0001.md
```

```text
# INC-0001 - SSH password guessing from a single source

| Field | Value |
| --- | --- |
| Severity | HIGH |
| Priority | P2 |
| Risk score | 62.0 / 100 |
| Status | Open - triage required |
| First seen | 2024-12-10 07:27:50 |
| Last seen | 2024-12-10 07:34:04 |
| Events behind alerts | 16 |
| Data sources | sshd |

## Entities
- `src_ip`: 112.95.230.3
- `user`: root
- `host`: LabSZ

## ATT&CK
- **T1110.001** Brute Force: Password Guessing (Credential Access)
```

Sixteen events across seven minutes, from one address, against `root`, on one
host. Before you read another word: is `112.95.230.3` a scanner you know about, or
is it new? That single question decides how the next ten minutes go, and no tool
can answer it for you.

## 3. Ask why it scored what it scored

```bash
loghawk explain --input samples/openssh-sample.txt
```

```text
INC-0002 - SSH password guessing from a single source
2 alert(s) over 31 event(s), first at 2024-12-10 08:24:32, last at 2024-12-10 08:26:00, across sshd.
What it touches: host LabSZ, src_ip 5.188.10.180, user default.
What behaviour it maps to: T1110.001, T1589.001.

The strongest alert in it, in full:
SSH password guessing from a single source (LH-AUTH-001) fired on 8 event(s).
One source address produced a burst of failed SSH authentications. At this volume the pattern is password guessing rather than a mistyped password.
Why it scored 62.0: a high rule starts at 70, confidence 0.80 multiplies that to 56.0, 8 events add a volume bonus of 6.0, and the asset weight of 1.00 takes it to 62.0.
62.0 puts it in P2 (the band starts at 60); 18.0 more would reach P1.
What would make this benign: a jump host retrying with a stale key; a monitoring probe with an outdated credential.
What to do next: Block the source address at the edge if it is not a known host. Check whether any of the attempted accounts are valid and in use. Look for a successful authentication from the same address in the following hour.

The rest of the incident: LH-AUTH-002 SSH username enumeration from a single source at 48.7.

The incident's own risk is 66.0 (P2), which is the strongest alert's score raised by the incident's correlation: it is what the queue sorts on, not a second opinion about the alert.
```

The line that matters is the arithmetic: `70 * 0.80 = 56.0`, `+6.0` for eight
events, `* 1.00` asset weight, `= 62.0`. You can check it on paper, which means
you can argue with it. If you think a lab box should carry a lower asset weight,
that is a config change and the number moves - it is not a black box you have to
accept.

And the last line tells you what the 66.0 in the queue is: the incident's
correlation-raised score, not a stronger claim about the alert.

## 4. The two things this incident is actually telling you

**Enumeration, then guessing.** INC-0002 has both: `LH-AUTH-002` username
enumeration at 48.7 and `LH-AUTH-001` password guessing at 62.0, in that order.
Something tried to learn which accounts exist, then tried passwords against them.
That is a person running a tool, not a mistyped password, and it is the reason to
treat the burst as an attack rather than noise.

**Two sources, same host, 57 minutes apart.** INC-0001 from `112.95.230.3` at
07:27, INC-0002 from `5.188.10.180` at 08:24. Same rule, same host, different
addresses. Either two unrelated scanners found the same box (common, and means the
box is exposed), or one actor rotated addresses. You cannot tell from this file.
What you can tell is that the host is reachable from the internet and being tried
against, which is the finding worth escalating even if neither burst succeeded.

## 5. Write it down

The ticket is not "P2, 62.0". It is the evidence plus the two facts a reader cannot
recover from the log:

> Two SSH password-guessing incidents on LabSZ 57 minutes apart, from two
> different addresses (`112.95.230.3`, `5.188.10.180`), one preceded by username
> enumeration. Both against `root` and `default`. No successful authentication in
> the window. Host appears internet-reachable; recommend firewall review.

Then do the part the score cannot do: grep the same source addresses across the
rest of your logs for a *successful* login in the following hour. A failed brute
force is a ticket. A successful one after a brute force is an incident with a
clock on it.

## 6. The trap: 300 events, 2 incidents, and the ones that are not there

This file produces 2 incidents. A busier file produces 200, and the temptation is
to work the queue top-down until it is empty. That is the wrong instinct, because
the number that matters is not how many incidents you closed, it is how many real
ones you never saw.

Two rules of thumb for this tool:

- **A P3 that fires on a host nobody can name is worth more of your time than a P2
  you have already explained.** Priority is a score, not a queue position you owe
  obedience to.
- **When a rule fires on a host you know is noisy, fix the asset weight** rather
  than skipping the ticket every shift. The config is the record of what you
  learned; skipping is the record of what you forgot.

`docs/RULE-FALSE-POSITIVES.md` has the per-rule firing counts on benign traffic,
so you can tell a noisy rule from a noisy host before you touch either.

## What you should be able to do now

- Turn a raw log into a queue in one command and know what landed in `out/`.
- Read the score arithmetic and disagree with it in a specific, checkable way.
- Tell an alert's score from an incident's correlated risk.
- Spot enumeration followed by guessing as one actor's two steps.
- Write a ticket note that lets the next person verify you.
