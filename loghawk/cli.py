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
from typing import Dict, List

from . import __version__, engine, export, parsers, report, rules as rules_mod, scoring, tickets
from .model import SEVERITY_BASE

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


def _load_assets(path: str = "") -> Dict[str, float]:
    if not path:
        return dict(scoring.DEFAULT_ASSET_WEIGHTS)
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    weights = dict(scoring.DEFAULT_ASSET_WEIGHTS)
    weights.update(payload.get("asset_weights", payload))
    return weights


def cmd_triage(args: argparse.Namespace) -> int:
    rules = rules_mod.load_rules(args.rules)
    if not rules:
        print("no rules loaded from %s" % args.rules, file=sys.stderr)
        return 2
    result = engine.triage_files(
        args.input,
        rules,
        fmt=args.format,
        asset_weights=_load_assets(args.config),
        correlate_window=args.correlate_window,
        assume_year=args.assume_year,
    )
    meta = {
        "tool": "loghawk",
        "version": __version__,
        "format": args.format,
        "rules": len(rules),
        "inputs": args.input,
    }
    path = engine.write_run(result, args.out, meta=meta)
    queue = os.path.join(args.out, "queue.md")
    with open(queue, "w", encoding="utf-8") as handle:
        handle.write(tickets.render_queue(result.incidents))
    stats = result.stats()
    print("events: %d" % stats["events"])
    print("alerts: %d" % stats["alerts"])
    print("incidents: %d" % stats["incidents"])
    for incident in result.incidents[:10]:
        print("  %s  %-3s  %5.1f  %s" % (incident.incident_id, incident.priority, incident.risk, incident.title))
    print("run written to %s" % path)
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from eval import run_eval  # local import keeps the CLI light

    return run_eval.main(args)


def cmd_report(args: argparse.Namespace) -> int:
    html = report.build(args.run, title=args.title)
    out = args.out or os.path.join(args.run, "dashboard.html")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="loghawk", description="SOC log triage engine")
    parser.add_argument("--version", action="version", version="loghawk %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    triage = sub.add_parser("triage", help="run detections over log files")
    triage.add_argument("--input", nargs="+", required=True, help="log files to triage")
    triage.add_argument("--format", default="auto", help="sshd | syslog | weblog | httpraw | windows | auditd | hdfs | auto")
    triage.add_argument("--rules", nargs="+", default=[DEFAULT_RULES], help="rule directory or files")
    triage.add_argument("--out", default="runs/latest", help="output directory")
    triage.add_argument("--config", default="", help="JSON file with asset weights")
    triage.add_argument("--correlate-window", type=int, default=3600, help="seconds to correlate alerts")
    triage.add_argument("--assume-year", type=int, default=2024, help="year for syslog lines without one")
    triage.set_defaults(func=cmd_triage)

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

    exporting = sub.add_parser("export", help="export rules as Sigma or STIX")
    exporting.add_argument("--rules", nargs="+", default=[DEFAULT_RULES])
    exporting.add_argument("--rule", default="", help="one rule id; every rule when empty")
    exporting.add_argument("--format", default="sigma", choices=["sigma", "stix"])
    exporting.set_defaults(func=cmd_export)
    listing.set_defaults(func=cmd_rules)
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except parsers.ParseError as exc:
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
