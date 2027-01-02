"""LogHawk command line interface.

    loghawk triage   - run rules over log files and write tickets
    loghawk eval     - reproduce the precision/recall numbers in the README
    loghawk report   - build the static dashboard from a run
    loghawk serve    - serve a run and its dashboard locally
    loghawk rules    - list loaded rules with their ATT&CK mapping
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List, Optional, Tuple

from . import __version__, engine, explain, export, ingest, ionout, listen as listen_mod, parsers, report, rules as rules_mod, scoring, stream as stream_mod, tickets
from . import profile as profile_mod
from .model import SEVERITY_BASE

from .atomic_io import open_atomic

def _default_rules_dir() -> str:
    """Find rules/ whether running from the repository or an installed package."""
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (
        os.path.join(os.path.dirname(here), "rules"),
        os.path.join(here, "rules"),
        os.path.join(os.getcwd(), "rules"),
    ):
        if os.path.isdir(candidate):
            return candidate
    return os.path.join(os.path.dirname(here), "rules")


DEFAULT_RULES = _default_rules_dir()


def _format_help() -> str:
    """The ``--format`` list, taken from the parser registry.

    It was hand-typed and it went stale: it named seven of the ten formats, so an
    analyst holding an eve.json or an NGINX Plus access log read the help, found no
    format for their file and concluded the tool could not read it. Adding a parser
    is the only thing that should ever change this list, so the registry supplies it.
    """
    return " | ".join(parsers.available() + ["auto"])


def _load_assets(path: str = "") -> Dict[str, float]:
    if not path:
        return dict(scoring.DEFAULT_ASSET_WEIGHTS)
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    weights = dict(scoring.DEFAULT_ASSET_WEIGHTS)
    weights.update(payload.get("asset_weights", payload))
    return weights


def cmd_stream(args: argparse.Namespace) -> int:
    """Follow live sensors with bounded state and write alerts as they fire."""
    rules = rules_mod.load_rules(args.rules)
    if not rules:
        print("no rules loaded from %s" % args.rules, file=sys.stderr)
        return 2
    sensors = stream_mod.parse_sensors(args.sensor, formats=_load_sensor_formats(args.sensor_format))
    runner = stream_mod.StreamRunner(
        rules,
        sensors,
        out_dir=args.out,
        max_groups=args.max_hosts,
        max_alerts=args.max_alerts,
        correlate_window=args.correlate_window,
        status_every=args.status_every,
        status=lambda stats: print(
            "events=%(events)d alerts=%(alerts)d groups=%(groups_live)d "
            "evicted=%(groups_evicted)d not_retained=%(alerts_not_retained)d "
            "state=%(_kb).0fKB" % dict(stats, _kb=stats["state_bytes_estimate"] / 1024.0),
            file=sys.stderr, flush=True),
    )
    for sensor in sensors:
        print("following %s as %s (%s)" % (sensor.path, sensor.name, sensor.fmt), file=sys.stderr)
    follower = stream_mod.Follower(sensors, from_start=not args.tail_only,
                                   poll_seconds=args.poll)
    try:
        runner.feed_tagged(follower.follow())
    except KeyboardInterrupt:          # pragma: no cover - interactive
        pass
    stats = runner.finish()
    print(json.dumps(stats, indent=2, sort_keys=True))
    return 0


def _address(spec: str) -> Optional[Tuple[str, int]]:
    """``host:port`` from the command line, or None when the flag was left off."""
    if not spec:
        return None
    host, _, port = spec.rpartition(":")
    if not port.isdigit():
        raise SystemExit("%r is not host:port" % spec)
    return (host or "0.0.0.0", int(port))


def cmd_listen(args: argparse.Namespace) -> int:
    """Take syslog over UDP and TCP, and triage it as it arrives."""
    rules = rules_mod.load_rules(args.rules)
    if not rules:
        print("no rules loaded from %s" % args.rules, file=sys.stderr)
        return 2
    udp = _address(args.udp)
    tcp = _address(args.tcp)
    if udp is None and tcp is None:
        print("nothing to listen on: pass --udp, --tcp, or both", file=sys.stderr)
        return 2
    runner = stream_mod.StreamRunner(
        rules,
        [stream_mod.Sensor(args.sensor, "", "syslog")],
        out_dir=args.out,
        max_groups=args.max_hosts,
        max_alerts=args.max_alerts,
        correlate_window=args.correlate_window,
    )
    listener = listen_mod.SyslogListener(runner, udp=udp, tcp=tcp, sensor=args.sensor,
                                         max_clients=args.max_clients)
    for name, address in sorted(listener.addresses().items()):
        print("listening on %s %s:%d as %s" % (name, address[0], address[1], args.sensor),
              file=sys.stderr)
    try:
        counts = listener.serve(status=lambda counts: print(
            "messages=%(messages)d events=%(events)d unparsed=%(unparsed)d "
            "clients=%(clients)d" % counts, file=sys.stderr, flush=True))
    except KeyboardInterrupt:          # pragma: no cover - interactive
        counts = {name: listener.counts[name] for name in listen_mod.COUNTERS}
    finally:
        listener.close()
    stats = runner.finish()
    stats["listen"] = counts
    print(json.dumps(stats, indent=2, sort_keys=True))
    return 0


def _load_sensor_formats(spec: str) -> Dict[str, str]:
    """Per-sensor formats, as name=format pairs or a JSON file of them."""
    if not spec:
        return {}
    if spec.endswith(".json") and os.path.exists(spec):
        with open(spec, "r", encoding="utf-8") as handle:
            return {str(k): str(v) for k, v in json.load(handle).items()}
    formats: Dict[str, str] = {}
    for pair in spec.split(","):
        if "=" in pair:
            name, _, fmt = pair.partition("=")
            formats[name.strip()] = fmt.strip()
    return formats


def cmd_triage(args: argparse.Namespace) -> int:
    rules = rules_mod.load_rules(args.rules)
    if not rules:
        print("no rules loaded from %s" % args.rules, file=sys.stderr)
        return 2
    if getattr(args, "dedupe_seconds", None) is not None:
        # Dedupe decides how many alerts a rule may raise, not whether it fires.
        # On a single-host capture the default (one alert per hour per entity)
        # can make a rule set that works look blind, so the override is said out
        # loud rather than applied quietly.
        for rule in rules:
            rule.dedupe = args.dedupe_seconds
        print("loghawk: dedupe overridden to %ds for every rule%s"
              % (args.dedupe_seconds,
                 " (every detection is reported)" if args.dedupe_seconds == 0 else ""),
              file=sys.stderr)
    profile = None
    profile_path = getattr(args, "profile", "") or ""
    if profile_path:
        try:
            profile = profile_mod.RequestProfile.load(profile_path)
        except (OSError, ValueError) as exc:
            print("loghawk: cannot read the request profile at %s (%s)" % (profile_path, exc),
                  file=sys.stderr)
            return 2
    try:
        result = engine.triage_files(
            args.input,
            rules,
            fmt=args.format,
            asset_weights=_load_assets(args.config),
            correlate_window=args.correlate_window,
            assume_year=args.assume_year,
            profile=profile,
            redact=not getattr(args, "no_redact", False),
        )
    except engine.NoSuchInput as exc:
        print("loghawk: %s" % exc, file=sys.stderr)
        return 2
    except engine.NotARegularFile as exc:
        print("loghawk: %s" % exc, file=sys.stderr)
        return 2
    except engine.NoInputFiles as exc:
        # A directory with nothing readable in it is a real answer, not a crash: the pages
        # tell a reader to point the tool at a directory of logs.
        print("loghawk: %s" % exc, file=sys.stderr)
        return 2
    # A rule that reads a request profile cannot fire without one, and a silent
    # zero is the wrong answer: say which rules are off and what turns them on.
    off = [rule.id for rule in rules if profile_mod.profile_fields(rule.match)] if profile is None else []
    if off:
        print("loghawk: no request profile loaded, so %s are off. Pass --profile "
              "<file> to turn them on; train one on your own benign traffic with "
              "scripts/build_request_profile.py." % ", ".join(off), file=sys.stderr)
    stats = result.stats()
    # A run that masked evidence has to say so: the files it just wrote are the
    # ones an analyst shares, and masked evidence is not reproducible byte for
    # byte. Printed next to where the dedupe override prints.
    if stats.get("redaction") == "on":
        masked = stats.get("redacted_values", 0)
        if masked:
            print("loghawk: evidence redacted, %d value(s) masked as [redacted:N chars] "
                  "(--no-redact keeps exact bytes)" % masked, file=sys.stderr)
        else:
            # "evidence redacted, 0 value(s) masked" says a thing happened when
            # nothing did. The mode is on and the files are byte-exact, which is
            # worth saying in those words instead.
            print("loghawk: evidence redaction is on and nothing needed masking in "
                  "this run, so the files are byte-exact (--no-redact turns the mode off)",
                  file=sys.stderr)
    if not stats.get("events"):
        # A file the parsers accepted but produced nothing from is the quietest
        # wrong answer this tool can give: "0 alerts" over a non-empty log reads
        # like clean traffic. The refusal path says this for an unknown shape; this
        # says it for a shape that matched and then yielded nothing, which is what
        # an unseen vendor format does (OpenStack's nova-api log, measured on
        # 2,000 lines with the auto-detector).
        lines = 0
        for path in args.input:
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    lines += sum(1 for line in handle if line.strip())
            except OSError:
                continue
        if lines:
            # The advice has to fit the case: telling someone to pass --format when they
            # already passed one is the tool not reading its own command line. Measured on
            # samples/http-capture-sample.txt with --format weblog, which is a combined-log
            # parser and this file is raw requests: it said "pass --format <name>" back.
            asked = getattr(args, "format", "auto") or "auto"
            if asked == "auto":
                message = ("loghawk: %d non-empty line(s) in %s, and 0 events parsed: no "
                           "parser understood this file, so a zero-alert result would mean "
                           "nothing.\npass --format <name> if you know what this file is."
                           % (lines, ", ".join(args.input)))
            else:
                message = ("loghawk: %d non-empty line(s) in %s, and the %s parser read 0 "
                           "events from them: a zero-alert result would mean nothing. The "
                           "file may be another shape, so try --format auto, or the format "
                           "it really is." % (lines, ", ".join(args.input), asked))
            print(message, file=sys.stderr)
            return 2

    # One-line-per-event formats promise an event per line. When some lines
    # produce none, the run covers less of the file than it looks like it does,
    # and "0 alerts" over a half-read log reads as clean traffic. Say the count
    # and fail, because a script that checks the exit code is the reader that
    # matters here.
    # A directory can hold a pipe or a socket that is not a log. Those entries were
    # left out of the run, and saying so is the difference between "this directory
    # was scanned" and "part of this directory was scanned".
    for entry in stats.get("skipped_inputs") or []:
        print("loghawk: skipped %s: %s, so nothing was read from it"
              % (entry["path"], entry["kind"]), file=sys.stderr)

    # Every dropped line is counted in run.json; only a gap over the floor is
    # printed and fails the run. The count is exact, the warning is proportional.
    # A file that changed size during the read was only partly covered, whatever its
    # event count says. This is a rotation on a live host, not a malformed input.
    changed = stats.get("changed_inputs") or []
    for entry in changed:
        print("loghawk: %s changed while it was being read: %d bytes at open, %d after. "
              "The run covers only what was there, so a low alert count here may be a "
              "read that was cut short." % (entry["file"], entry["bytes_at_open"],
                                            entry["bytes_after"]), file=sys.stderr)

    gaps = [gap for gap in (stats.get("parse_gaps") or []) if gap.get("warn", True)]
    for gap in gaps:
        print(
            "loghawk: %s: %d of %d non-empty line(s) produced no event as %s (%.1f%%). "
            "Those lines are not covered by this run, so a low alert count here may be a "
            "read that failed rather than a quiet host. Pass --format if this file is not %s."
            % (
                gap["file"],
                gap["dropped"],
                gap["lines"],
                gap["format"],
                100.0 * float(gap["share"]),
                gap["format"],
            ),
            file=sys.stderr,
        )

    meta = {
        "tool": "loghawk",
        "version": __version__,
        "format": args.format,
        "rules": len(rules),
        "inputs": args.input,
        "profile": profile_path or None,
        "rules_without_profile": off,
    }
    path = engine.write_run(result, args.out, meta=meta,
                            write_tickets=getattr(args, "ticket", True))
    ion_path = getattr(args, "ion", None)
    if ion_path:
        if not ionout.available():
            print(ionout.MISSING, file=sys.stderr)
            return 2
        with open(path, encoding="utf-8") as handle:
            run = json.load(handle)
        written = ionout.write(run, ion_path)
        print("wrote %s (%d bytes of Ion)" % (ion_path, written))
    queue = os.path.join(args.out, "queue.md")
    with open_atomic(queue, "w", encoding="utf-8") as handle:
        handle.write(tickets.render_queue(result.incidents))
    stats = result.stats()
    print("events: %d" % stats["events"])
    print("alerts: %d" % stats["alerts"])
    print("incidents: %d" % stats["incidents"])
    for incident in result.incidents[:10]:
        print("  %s  %-3s  %5.1f  %s" % (incident.incident_id, incident.priority, incident.risk, incident.title))
    print("run written to %s" % path)
    if gaps or changed:
        return 3
    post_url = getattr(args, "post", "") or ""
    if post_url:
        # Off unless asked. The run is already written, so a refused post loses no work;
        # it only changes the exit code and says why.
        try:
            alert_id = getattr(args, "post_alert_id", "") or ingest.input_alert_id(args.input)
            revision = ingest.engine_revision(getattr(args, "post_revision", ""))
        except (OSError, ValueError) as exc:
            print("loghawk: %s" % exc, file=sys.stderr)
            return 2
        with open(path, encoding="utf-8") as handle:
            report = json.load(handle)
        label = os.path.basename(args.input[0]) if args.input else "run"
        if len(args.input) > 1:
            label += " +%d more" % (len(args.input) - 1)
        return ingest.deliver(post_url, report, alert_id=alert_id, revision=revision,
                              title=("LogHawk: %s" % label)[:200],
                              token_var=getattr(args, "post_token_env", ingest.TOKEN_VAR))
    return 0


def nothing_to_explain(events: int, alerts: int, window: int, near: "list | None" = None) -> str:
    """What to say when a run produced no incident to explain.

    The old sentence was "no incident crossed the correlation window ... 0 alert(s) fired on
    their own", which described the tool's internal step and read as though alerts existed
    that had failed to correlate. Measured on samples/windows-security-sample.txt: 73 events,
    0 alerts, and the message still blamed the correlation window. Each case says what the
    capture contained, because that is the thing the reader cannot see.
    """
    if not events:
        return ("the parsers read no events from this input, so there is nothing to explain. "
                "Check the format (--format) or the file.")
    if not alerts:
        sentence = ("%d %s parsed and no rule fired, so there is no alert and no incident to "
                    "explain." % (events, "event" if events == 1 else "events"))
        # "No rule fired" is not "the traffic is clean": a capture can sit under a threshold or
        # outside a window, and a reader who is told only that nothing fired stops looking. The
        # nearest threshold rule says which of the two it was, and what would have been needed.
        closest = (near or [None])[0]
        if closest:
            if closest.get("follows"):
                counted = ("it saw %d earlier event%s%s before one that would complete the "
                           "sequence, and needs %d"
                           % (closest["closest"], "" if closest["closest"] == 1 else "s",
                              " from " + closest["group"].split("|")[0] if closest.get("group")
                              else "", closest["threshold"]))
            else:
                counted = ("it counted %d match%s inside %ds and needs %d"
                           % (closest["closest"], "" if closest["closest"] == 1 else "es",
                              closest["window"], closest["threshold"]))
            sentence += (" The closest was %s (%s): %s, so it stayed silent - %s short of firing. "
                         "That is not a clean capture, it is a capture under the bar."
                         % (closest["rule"], closest.get("title", ""), counted, closest["gap"]))
        return sentence
    return ("%d %s fired but none shared an entity inside the %d-second correlation window, so "
            "there is no incident to explain. Run loghawk triage for the alert list, or raise "
            "--correlate-window." % (alerts, "alert" if alerts == 1 else "alerts", window))


def cmd_explain(args: argparse.Namespace) -> int:
    """Explain one incident in plain language, from the run that produced it."""
    rules = rules_mod.load_rules(args.rules)
    if not rules:
        print("no rules loaded from %s" % args.rules, file=sys.stderr)
        return 2
    result = engine.triage_files(
        args.input, rules, fmt=args.format,
        asset_weights=_load_assets(args.config),
        correlate_window=args.correlate_window, assume_year=args.assume_year,
    )
    if not result.incidents:
        near = []
        if not result.alerts:
            from loghawk.nearmiss import near_misses
            events = []
            for path in args.input:
                events.extend(parsers.parse_file(path, fmt=args.format,
                                                 assume_year=args.assume_year))
            near = near_misses(events, rules, fired=[], limit=1)
        print(nothing_to_explain(result.stats().get("events", 0), len(result.alerts),
                                 args.correlate_window, near))
        return 0
    if args.incident:
        chosen = [i for i in result.incidents if i.incident_id.lower() == args.incident.lower()]
        if not chosen:
            print("no incident %s in this run; it has %s"
                  % (args.incident, ", ".join(i.incident_id for i in result.incidents)), file=sys.stderr)
            return 2
        incident = chosen[0]
    else:
        incident = max(result.incidents, key=lambda i: i.risk)
    print(explain.explain_incident(incident))
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    try:
        from eval import run_eval  # local import keeps the CLI light
    except ImportError:
        # The harness measures the numbers in the README against downloaded
        # corpora, so it ships with the source repository and not with the
        # wheel. Naming the two is more useful than a traceback.
        print(
            "the evaluation harness ships with the source repository, not the wheel:\n"
            "  git clone https://github.com/Samrudh2006/loghawk && cd loghawk\n"
            "  python -m eval.run_eval --help",
            file=sys.stderr,
        )
        return 2

    return run_eval.main(args)


def cmd_report(args: argparse.Namespace) -> int:
    html = report.build(args.run, title=args.title)
    out = args.out or os.path.join(args.run, "dashboard.html")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open_atomic(out, "w", encoding="utf-8") as handle:
        handle.write(html)
    print("dashboard written to %s (%d bytes)" % (out, len(html)))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from . import serve

    serve.run(args.run, port=args.port, open_browser=args.open)
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    rules = rules_mod.load_rules(args.rules)
    if args.json:
        print(json.dumps([rule.__dict__ for rule in rules], indent=2, default=str))
        return 0
    print("%-14s %-8s %-6s %s" % ("RULE", "SEVERITY", "TECH", "TITLE"))
    for rule in sorted(rules, key=lambda r: r.id):
        techniques = ",".join(entry.get("id", "") for entry in rule.mitre)
        print("%-14s %-8s %-6s %s" % (rule.id, rule.severity, techniques, rule.title))
    print("\n%d rules" % len(rules))
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    rules = rules_mod.load_rules(args.rules)
    if not rules:
        print("no rules loaded from %s" % args.rules, file=sys.stderr)
        return 2
    if args.rule:
        rules = [rule for rule in rules if rule.id == args.rule]
        if not rules:
            print("no rule with id %s" % args.rule, file=sys.stderr)
            return 2
    sys.stdout.write(export.export_rules(rules, args.format))
    return 0


DEMO_NOTE = (
    "This is the demo: one bundled sample, the real engine, and nothing else to "
    "supply. Point `loghawk triage --input` at your own log when you have one."
)


def demo_sample() -> str:
    """The bundled sample, whether this is a wheel, an sdist or a checkout."""
    try:
        from importlib.resources import files
        return str(files("loghawk").joinpath("demo", "openssh-sample.txt"))
    except (ImportError, FileNotFoundError):  # pragma: no cover - very old Python
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo",
                            "openssh-sample.txt")


def cmd_demo(args: argparse.Namespace) -> int:
    """Run the whole pipeline on the bundled sample and say where it landed."""
    sample = demo_sample()
    if not os.path.exists(sample):
        print("the demo sample is missing from this installation (%s)" % sample,
              file=sys.stderr)
        return 2
    print(DEMO_NOTE)
    print("sample: %s" % sample)
    print()
    shipped = os.path.join(os.path.dirname(DEFAULT_RULES), "request-profile.json")
    triage_args = argparse.Namespace(
        input=[sample], format="auto", rules=[DEFAULT_RULES], out=args.out,
        config="", correlate_window=3600, assume_year=2024,
        profile=shipped if os.path.exists(shipped) else "")
    code = cmd_triage(triage_args)
    if code != 0:
        return code
    print()
    print("Now read the paragraph behind the top incident:")
    print("  loghawk explain --input %s" % sample)
    if getattr(args, "ticket", True):
        print("The ticket files are in %s/tickets/ - the .html one is what you attach."
              % args.out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="loghawk", description="SOC log triage engine")
    parser.add_argument("--version", action="version", version="loghawk %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    # `detect` is the verb the page and the README sell, and the landing page shows
    # `loghawk detect ./logs ...` as the first command a visitor copies. It was not a subcommand at
    # all, so the first keystroke got a usage error; an alias costs nothing and breaks nothing.
    triage = sub.add_parser("triage", aliases=["detect"], help="run detections over log files")
    # The files are a positional argument because that is how a person runs a command-line tool:
    # `loghawk triage auth.log`. --input stays as an alias, and both may be given - a run that
    # names files two ways triages all of them rather than silently picking one form.
    triage.add_argument("files", nargs="*", metavar="FILE", help="log files to triage")
    triage.add_argument("--input", nargs="+", default=[], help="log files to triage (alias)")
    triage.add_argument("--format", default="auto", help=_format_help())
    triage.add_argument("--rules", nargs="+", default=[DEFAULT_RULES], help="rule directory or files")
    triage.add_argument("--out", default="runs/latest", help="output directory")
    # The ticket files were always written and nothing named the control. This names it, and its
    # negation makes it a control: --no-ticket writes the run and the alerts without the per-incident
    # markdown, html and json, which is what a pipeline that only reads run.json wants.
    triage.add_argument("--ticket", action=argparse.BooleanOptionalAction, default=True,
                        help="write one ticket per incident into <out>/tickets/ (default: yes)")
    triage.add_argument("--config", default="", help="JSON file with asset weights")
    triage.add_argument("--correlate-window", type=int, default=3600, help="seconds to correlate alerts")
    triage.add_argument("--no-redact", action="store_true",
                        help="keep exact bytes in alert evidence. Evidence masks the values of "
                             "password/token/cookie/authorization-shaped parameters and flags as "
                             "[redacted:N chars] by default; matching always sees the real bytes")
    triage.add_argument("--dedupe-seconds", type=int, default=None, metavar="N",
                        help="override every rule's dedupe window: N seconds, 0 to report every "
                             "detection. Dedupe is an alert-volume control (one alert per window "
                             "per entity), so a capture from a single host reports a handful of "
                             "alerts unless this is 0, which is what measuring detection needs")
    triage.add_argument("--assume-year", type=int, default=2024, help="year for syslog lines without one")
    triage.add_argument("--profile", default="",
                        help="request profile JSON; without it the rules that read one are off")
    triage.add_argument("--ion", metavar="PATH",
                        help="also write the run as Amazon Ion (needs loghawk[ion])")
    triage.add_argument("--post", default="", metavar="URL",
                        help="post the finished run to a case queue at this URL (off by default)")
    triage.add_argument("--post-token-env", default=ingest.TOKEN_VAR, metavar="VAR",
                        help="environment variable holding the workspace token (default %(default)s)")
    triage.add_argument("--post-revision", default="", metavar="SHA",
                        help="40-hex commit of the engine that produced this run; defaults to "
                             "%s or the checkout's HEAD" % ingest.REVISION_VAR)
    triage.add_argument("--post-alert-id", default="", metavar="ID",
                        help="alert id for this run; defaults to a hash of the input files")
    triage.set_defaults(func=cmd_triage)

    demo = sub.add_parser("demo", help="run the bundled sample, no arguments needed")
    demo.add_argument("--out", default="loghawk-demo", help="output directory")
    demo.set_defaults(func=cmd_demo)

    explain_cmd = sub.add_parser("explain", help="say what a finding means, in plain language")
    # The same shape as triage, for the same reason: `loghawk explain auth.log` is what a person
    # types, and a usage message is not an answer to it.
    explain_cmd.add_argument("files", nargs="*", metavar="FILE", help="log files to triage first")
    explain_cmd.add_argument("--input", nargs="+", default=[], help="log files to triage first (alias)")
    explain_cmd.add_argument("--format", default="auto", help=_format_help())
    explain_cmd.add_argument("--rules", nargs="+", default=[DEFAULT_RULES], help="rule directory or files")
    explain_cmd.add_argument("--config", default="", help="JSON file with asset weights")
    explain_cmd.add_argument("--correlate-window", type=int, default=3600, help="seconds to correlate alerts")
    explain_cmd.add_argument("--assume-year", type=int, default=2024, help="year for syslog lines without one")
    explain_cmd.add_argument("--incident", default="", help="incident id; default is the highest risk")
    explain_cmd.set_defaults(func=cmd_explain)

    streaming = sub.add_parser("stream", help="follow live sensors with bounded state")
    streaming.add_argument("--sensor", nargs="+", required=True, metavar="NAME=PATH",
                           help="a sensor name and the file it writes, repeatable")
    streaming.add_argument("--sensor-format", default="",
                           help="name=format pairs or a JSON file, when auto-detection "
                                "cannot tell (formats: %s)" % _format_help())
    streaming.add_argument("--rules", nargs="+", default=[DEFAULT_RULES])
    streaming.add_argument("--out", default="runs/live", help="directory for alerts.jsonl")
    streaming.add_argument("--max-hosts", type=int, default=4096,
                           help="live host-and-rule groups held at once")
    streaming.add_argument("--max-alerts", type=int, default=2000,
                           help="alerts kept in memory; the rest go to alerts.jsonl")
    streaming.add_argument("--correlate-window", type=int, default=3600)
    streaming.add_argument("--status-every", type=int, default=10000,
                           help="print a status line every N events")
    streaming.add_argument("--poll", type=float, default=0.5, help="seconds between reads")
    streaming.add_argument("--tail-only", action="store_true",
                           help="start at the end of each file instead of the beginning")
    streaming.set_defaults(func=cmd_stream)

    listening = sub.add_parser("listen", help="take syslog over UDP and TCP, live")
    listening.add_argument("--udp", default="0.0.0.0:5514", metavar="HOST:PORT",
                           help="address to receive datagrams on, or empty for none")
    listening.add_argument("--tcp", default="", metavar="HOST:PORT",
                           help="address to accept connections on, or empty for none")
    listening.add_argument("--sensor", default="syslog", help="the sensor name alerts carry")
    listening.add_argument("--rules", nargs="+", default=[DEFAULT_RULES])
    listening.add_argument("--out", default="runs/live", help="directory for alerts.jsonl")
    listening.add_argument("--max-hosts", type=int, default=4096,
                           help="live host-and-rule groups held at once")
    listening.add_argument("--max-alerts", type=int, default=2000,
                           help="alerts kept in memory; the rest go to alerts.jsonl")
    listening.add_argument("--max-clients", type=int, default=64,
                           help="concurrent TCP connections held")
    listening.add_argument("--correlate-window", type=int, default=3600)
    listening.set_defaults(func=cmd_listen)

    evaluate = sub.add_parser("eval", help="measure detections on labelled datasets")
    evaluate.add_argument("--suite", default="all", help="csic | hdfs | attack | windows-benign | all")
    evaluate.add_argument("--data", default="datasets", help="dataset directory")
    evaluate.add_argument("--out", default="eval", help="output directory")
    evaluate.add_argument("--rules", nargs="+", default=[DEFAULT_RULES])
    evaluate.set_defaults(func=cmd_eval)

    dashboard = sub.add_parser("report", help="build the static dashboard")
    dashboard.add_argument("--run", required=True, help="run directory")
    dashboard.add_argument("--out", default="", help="output html path")
    dashboard.add_argument("--title", default="LogHawk")
    dashboard.set_defaults(func=cmd_report)

    server = sub.add_parser("serve", help="serve a run locally")
    server.add_argument("--run", required=True)
    server.add_argument("--port", type=int, default=8000)
    server.add_argument("--open", action="store_true")
    server.set_defaults(func=cmd_serve)

    listing = sub.add_parser("rules", help="list rules and ATT&CK coverage")
    listing.add_argument("--rules", nargs="+", default=[DEFAULT_RULES])
    listing.add_argument("--json", action="store_true")

    exporting = sub.add_parser("export", help="export rules as Sigma, STIX or an ATT&CK Navigator layer")
    exporting.add_argument("--rules", nargs="+", default=[DEFAULT_RULES])
    exporting.add_argument("--rule", default="", help="one rule id; every rule when empty")
    exporting.add_argument("--format", default="sigma", choices=["sigma", "stix", "misp", "navigator"])
    exporting.set_defaults(func=cmd_export)
    listing.set_defaults(func=cmd_rules)
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "files", None):
        args.input = list(args.input or []) + list(args.files)
    if args.command in ("triage", "detect", "explain") and not args.input:
        # No file named either way is a usage error, and it is said as one: the run would
        # otherwise read nothing and report a clean host.
        parser.error("loghawk %s needs at least one log file: loghawk %s FILE, or --input FILE"
                     % (args.command, args.command))
    try:
        return args.func(args)
    except parsers.ParseError as exc:
        print("loghawk: %s" % exc, file=sys.stderr)
        return 2
    except parsers.UnknownInputs as exc:
        print("loghawk: %s" % exc, file=sys.stderr)
        return 2
    except parsers.UnknownFormat as exc:
        # A wrong-format file produces zero events, which looks like a clean
        # host. Say why nothing was read instead of printing an empty run.
        print("loghawk: %s" % exc, file=sys.stderr)
        return 2
    except KeyError as exc:
        print("loghawk: %s" % (exc.args[0] if exc.args else exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
