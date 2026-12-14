"""The pyapicheck CLI: `pyapicheck discover <spec>` / `pyapicheck remediate <spec>`."""

import argparse
import difflib
import json
import os
import sys

from . import _family
from . import baseline as _baseline
from . import diff as _diff_specs
from . import discover as _discover_inventory
from . import discover_directory as _discover_directory
from . import graph_add_agent as _graph_add_agent
from . import graph_blast_radius as _graph_blast_radius
from . import graph_load_mcp as _graph_load_mcp
from . import graph_reachable as _graph_reachable
from . import investigate as _investigate
from . import persist as _persist
from . import policies_diff as _policies_diff
from . import policies_emit_envoy as _policies_emit_envoy
from . import policies_recommend as _policies_recommend
from . import policies_validate as _policies_validate
from . import remediate as _remediate_spec
from . import report as _report
from . import sarif as _sarif

_LEVEL_COLORS = {
    "CRITICAL": "\033[1;97;41m",
    "HIGH": "\033[1;31m",
    "MEDIUM": "\033[1;33m",
    "LOW": "\033[1;32m",
}
_RESET = "\033[0m"


def _colorize(level: str) -> str:
    if not sys.stdout.isatty():
        return level
    return f"{_LEVEL_COLORS.get(level, '')}{level}{_RESET}"


def _print_report(inventory: dict) -> None:
    summary = inventory["summary"]
    print(f"\n{inventory['title']} ({inventory['api_version']})")
    print(f"source: {inventory['source']}\n")
    print(
        f"{summary['total_endpoints']} endpoints discovered  |  "
        f"{summary['high_or_critical']} high/critical  |  "
        f"{summary['unauthenticated']} unauthenticated  |  "
        f"{summary['sensitive_endpoints']} touch sensitive data\n"
    )

    endpoints = sorted(
        inventory["endpoints"], key=lambda e: e["risk"]["score"], reverse=True
    )

    for ep in endpoints:
        risk = ep["risk"]
        label = _colorize(risk["level"])
        print(f"{ep['method']:<7} {ep['path']:<28} {label:<18} score={risk['score']}")
        for factor in risk["factors"]:
            print(f"    - [{factor['severity']}] {factor['description']}")
        if ep["sensitive_fields"]:
            by_name = {}
            for f in ep["sensitive_fields"]:
                entry = by_name.setdefault(f["name"], {"category": f["category"], "locations": []})
                entry["locations"].append(f["location"])
            fields = ", ".join(
                f"{name} ({info['category']}, {'+'.join(sorted(set(info['locations'])))})"
                for name, info in by_name.items()
            )
            print(f"    fields: {fields}")
        print()


def _paif_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group(
        "PAIF (the Data Pipeline Reliability & Quality family's finding format)"
    )
    group.add_argument(
        "--paif", action="store_true", help="Write every result as a PAIF document instead of the report"
    )
    group.add_argument("--output", default=None, help="PAIF output path (default: stdout)")
    group.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "never"],
        default="high",
        help="With --paif: exit 1 when a finding is at least this severe (default: high)",
    )


def _paif_error(args: argparse.Namespace, legacy: int) -> int:
    """Family convention with --paif: usage and input errors exit 2."""
    return 2 if getattr(args, "paif", False) else legacy


def _emit_paif(args: argparse.Namespace, build) -> int:
    from . import paif_report

    doc = paif_report.new_document(["pyapicheck", *sys.argv[1:]], getattr(args, "_inputs", []))
    try:
        with __import__("pyapicheck._paif", fromlist=["otel_span"]).otel_span(
            "pyapicheck." + args.command, doc
        ):
            build(paif_report, doc)
        doc.write(args.output)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return paif_report.exit_code(doc, args.fail_on)


def _cmd_discover(args: argparse.Namespace) -> int:
    is_directory = os.path.isdir(args.spec)
    if args.db_url and is_directory:
        print("error: --db-url is only supported for a single spec file, not a directory", file=sys.stderr)
        return 1
    try:
        if is_directory:
            inventories = _discover_directory(args.spec)
        else:
            inventories = [_discover_inventory(args.spec)]
        if args.db_url:
            inventory_id = _persist(args.db_url, args.spec)
            print(f"persisted as inventory id {inventory_id}", file=sys.stderr)
    except Exception as exc:  # surfaces parser/classification errors directly to the user
        print(f"error: {exc}", file=sys.stderr)
        return _paif_error(args, 1)

    if args.paif:
        args._inputs = [i.get("source") for i in inventories]
        return _emit_paif(args, lambda m, doc: m.add_inventories(doc, inventories))
    if args.sarif:
        print(json.dumps(_sarif.build_sarif(inventories), indent=2))
    elif args.json:
        print(json.dumps(inventories if is_directory else inventories[0], indent=2))
    else:
        if is_directory:
            print(f"\n{len(inventories)} spec(s) found under {args.spec}")
        for inventory in inventories:
            _print_report(inventory)
        if is_directory and len(inventories) > 1:
            total_high = sum(i["summary"]["high_or_critical"] for i in inventories)
            total_endpoints = sum(i["summary"]["total_endpoints"] for i in inventories)
            print(
                f"--- aggregate: {total_endpoints} endpoints across "
                f"{len(inventories)} specs, {total_high} high/critical ---\n"
            )

    total_high_or_critical = sum(i["summary"]["high_or_critical"] for i in inventories)
    if args.fail_on_high and total_high_or_critical > 0:
        return 2
    return 0


def _cmd_lint(args: argparse.Namespace) -> int:
    from .lint import LinterUnavailable, run_lint

    try:
        result = run_lint(args.spec, tool=args.tool)
    except (LinterUnavailable, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _paif_error(args, 1)
    if args.paif:
        args._inputs = [args.spec]
        return _emit_paif(args, lambda m, doc: m.add_lint(doc, result.to_dict(), spec=args.spec))
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"{result.tool}: {'PASS' if result.passed else 'FINDINGS'}")
        for finding in result.findings:
            print(f"  - {finding}")
    if args.fail_on_findings and not result.passed:
        return 1
    return 0


def _cmd_active(args: argparse.Namespace) -> int:
    from .active import SchemathesisUnavailable, run_active_tests

    headers = {}
    for item in args.header:
        name, _, value = item.partition(":")
        if name and value:
            headers[name.strip()] = value.strip()
    try:
        result = run_active_tests(
            args.spec,
            args.url,
            checks=args.checks.split(",") if args.checks else None,
            phases=args.phases.split(",") if args.phases else None,
            max_time=args.max_time,
            max_failures=args.max_failures,
            workers=args.workers,
            headers=headers,
            auth=args.auth,
        )
    except SchemathesisUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _paif_error(args, 1)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _paif_error(args, 1)

    if args.paif:
        args._inputs = [args.spec]
        return _emit_paif(
            args,
            lambda m, doc: m.add_active(doc, result.failures, result.errors, base_url=args.url),
        )
    if args.json:
        print(json.dumps({"summary": result.summary(), "failures": result.failures, "errors": result.errors}, indent=2))
    else:
        summary = result.summary()
        print(f"Schemathesis: {'PASS' if result.passed else 'FAIL'}")
        print(f"operations: {summary['operations']}")
        print(f"test cases: {summary['test_cases']}")
        print(f"failures: {summary['failures']} errors: {summary['errors']}")
        print(f"stop reason: {summary['stop_reason']}")
        for failure in result.failures:
            print(f"  FAIL {failure.get('title') or failure.get('check') or failure}")
        for error in result.errors:
            print(f"  ERROR {error.get('title') or error}")

    if args.fail_on_failure and not result.passed:
        return 1
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    try:
        report = _diff_specs(args.old_spec, args.new_spec)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _paif_error(args, 1)

    if args.paif:
        args._inputs = [args.old_spec, args.new_spec]
        return _emit_paif(
            args, lambda m, doc: m.add_diff(doc, report, old=args.old_spec, new=args.new_spec)
        )

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"\ndrift: {args.old_spec} -> {args.new_spec}\n")

    if report["added"]:
        print(f"added ({len(report['added'])}):")
        for ep in report["added"]:
            print(f"  + {ep['method']:<7} {ep['path']}")
        print()

    if report["removed"]:
        print(f"removed ({len(report['removed'])}):")
        for ep in report["removed"]:
            print(f"  - {ep['method']:<7} {ep['path']}")
        print()

    if report["changed"]:
        print(f"changed ({len(report['changed'])}):")
        for ep in report["changed"]:
            print(f"  ~ {ep['method']:<7} {ep['path']}")
            for change in ep["changes"]:
                print(f"      {change['field']}: {change['before']} -> {change['after']}")
        print()

    if not (report["added"] or report["removed"] or report["changed"]):
        print("no drift detected\n")

    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    try:
        result = _report(args.spec, args.access_log)
        if args.db_url:
            inventory_id = _persist(args.db_url, args.spec, args.access_log)
            print(f"persisted as inventory id {inventory_id}", file=sys.stderr)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return _paif_error(args, 1)

    if args.paif:
        args._inputs = [args.spec, args.access_log]
        return _emit_paif(
            args, lambda m, doc: m.add_lifecycle(doc, result, access_log=args.access_log)
        )
    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    inventory = result["inventory"]
    lifecycle = result["lifecycle"]
    counts = {
        (ep["method"], ep["path"]): ep["request_count"] for ep in lifecycle["active"]
    }
    zombie_keys = {(ep["method"], ep["path"]) for ep in lifecycle["zombie"]}

    _print_report(inventory)

    print(
        f"lifecycle (from {args.access_log}): "
        f"{len(lifecycle['active'])} active, {len(lifecycle['zombie'])} zombie, "
        f"{len(lifecycle['shadow'])} shadow\n"
    )
    for ep in inventory["endpoints"]:
        key = (ep["method"], ep["path"])
        if key in zombie_keys:
            status = "ZOMBIE (0 requests observed)"
        else:
            status = f"active ({counts.get(key, 0)} requests observed)"
        print(f"  {ep['method']:<7} {ep['path']:<28} {status}")

    if lifecycle["shadow"]:
        print("\nshadow endpoints (observed traffic, not in any spec):")
        for ep in lifecycle["shadow"]:
            print(f"  {ep['method']:<7} {ep['path']:<28} {ep['request_count']} requests")
    print()

    return 0


def _cmd_remediate(args: argparse.Namespace) -> int:
    try:
        with open(args.spec, "r", encoding="utf-8") as f:
            original_text = f.read()
        plan = _remediate_spec(args.spec)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    fixes = plan["fixes"]
    if not fixes:
        print("No fixable findings (no_auth with a declared scheme, or missing_metadata).")
        return 0

    print(f"{len(fixes)} fixable finding(s):\n")
    for fix in fixes:
        print(f"  [{fix['factor_id']}] {fix['method']:<7} {fix['path']:<28} {fix['description']}")

    if args.json:
        print(json.dumps(plan, indent=2))
    else:
        diff = "".join(
            difflib.unified_diff(
                original_text.splitlines(keepends=True),
                plan["patched_spec_text"].splitlines(keepends=True),
                fromfile=f"a/{args.spec}",
                tofile=f"b/{args.spec}",
            )
        )
        print(f"\n{diff}")

    if args.apply:
        with open(args.spec, "w", encoding="utf-8") as f:
            f.write(plan["patched_spec_text"])
        print(f"\nApplied {len(fixes)} fix(es) to {args.spec}")
    else:
        print("\nDry run: no changes written. Re-run with --apply to write these changes.")

    return 0


def _cmd_policies_validate(args: argparse.Namespace) -> int:
    try:
        summary = _policies_validate(args.policy)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(f"\n{len(summary)} valid Cedar polic(y/ies) in {args.policy}:\n")
    for p in summary:
        annotations = ", ".join(f"{k}={v}" for k, v in p["annotations"])
        suffix = f"  [{annotations}]" if annotations else ""
        print(f"  {p['id']:<12} {p['effect']}{suffix}")
    print()
    return 0


def _cmd_policies_recommend(args: argparse.Namespace) -> int:
    try:
        recommendations = _policies_recommend(
            args.spec, args.historical_log, args.current_log, known_agents=args.agent or []
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(recommendations, indent=2))
        return 0

    print(f"\n{len(recommendations)} policy recommendation(s):\n")
    for rec in recommendations:
        print(rec["policy_text"])
        print()
    return 0


def _cmd_policies_diff(args: argparse.Namespace) -> int:
    try:
        gaps = _policies_diff(
            args.policy,
            args.spec,
            args.historical_log,
            args.current_log,
            known_agents=args.agent or [],
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(gaps, indent=2))
        return 0

    if not gaps:
        print(f"\nno policy gaps: {args.policy} already covers every finding\n")
        return 0

    print(f"\n{len(gaps)} policy gap(s) -- currently ALLOWED by {args.policy}:\n")
    for gap in gaps:
        print(f"  {gap['principal']:<20} {gap['resource']:<32} {gap['reason']}")
        print(f"    fix:\n{gap['recommended_fix']}\n")
    return 0


def _cmd_policies_emit_envoy(args: argparse.Namespace) -> int:
    try:
        snippet = _policies_emit_envoy(args.policy)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if snippet is None:
        print(f"no forbid policies in {args.policy}: nothing to emit", file=sys.stderr)
        return 0

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(snippet)
        print(f"wrote Envoy RBAC filter snippet to {args.out}", file=sys.stderr)
    else:
        print(snippet)
    return 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    try:
        result = _baseline(
            args.spec, args.historical_log, args.current_log, known_agents=args.agent or []
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    baselines = result["baselines"]
    bola_findings = result["bola_findings"]
    first_time_ops = result["first_time_operations"]

    print(f"\n{len(baselines)} identit(y/ies) observed:\n")
    for b in baselines:
        agent_tag = " [agent]" if b["is_known_agent"] else ""
        regularity = (
            f"{b['timing_regularity']:.3f}" if b["timing_regularity"] is not None else "n/a"
        )
        print(
            f"  {b['identity']:<20}{agent_tag}  requests={b['total_requests']:<5} "
            f"resources={b['distinct_resources']:<4} error_rate={b['error_rate']:.2f} "
            f"req/min={b['requests_per_minute']:.2f} timing_cv={regularity}"
        )

    if bola_findings:
        print(f"\n{len(bola_findings)} BOLA-shaped finding(s) (sequential ID access):")
        for f in bola_findings:
            print(
                f"  {f['identity']:<20} {f['method']:<7} {f['path_template']:<28} "
                f"run of {f['run_length']} sequential IDs: {f['accessed_ids']}"
            )

    if first_time_ops:
        print(f"\n{len(first_time_ops)} first-time-observed operation(s):")
        for op in first_time_ops:
            ts = f" at {op['timestamp']}" if op["timestamp"] else ""
            print(f"  {op['identity']:<20} {op['method']:<7} {op['path']}{ts}")

    print()
    return 0


def _cmd_investigate(args: argparse.Namespace) -> int:
    try:
        result = _investigate(
            args.spec,
            args.historical_log,
            args.current_log,
            known_agents=args.agent or [],
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    findings = result["findings"]
    print(
        f"\n{len(findings)} cited finding(s) "
        f"({len(result['tool_calls'])} tool call(s) recorded)\n"
    )
    for finding in findings:
        print(
            f"[{finding['severity'].upper()}] {finding['title']} "
            f"(confidence={finding['confidence']:.2f})"
        )
        print(f"  {finding['summary']}")
        for evidence in finding["evidence"]:
            call = result["tool_calls"][evidence["citation"]]
            print(f"  evidence: {evidence['claim']} <- {call['tool']}")
        print(f"  counter-evidence: {finding['counter_evidence']}")
        if "remediation" in finding:
            print("  remediation: see cited Cedar recommendations")
        print()
    print("Limits:")
    for limit in result["limits"]:
        print(f"  - {limit}")
    print()
    return 0


def _cmd_graph_load_mcp(args: argparse.Namespace) -> int:
    try:
        servers = _graph_load_mcp(args.db_url, args.config, args.timeout)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(servers, indent=2))
        return 0

    for server in servers:
        config = server["config"]
        tools = server["tools"]
        if "Tools" in tools:
            status = f"{len(tools['Tools'])} tool(s): {', '.join(tools['Tools'])}"
        else:
            status = f"unavailable: {tools['Unavailable']}"
        print(f"  {config['name']:<20} {status}")
    print(f"\n{len(servers)} MCP server(s) written to the graph")
    return 0


def _cmd_graph_add_agent(args: argparse.Namespace) -> int:
    try:
        _graph_add_agent(
            args.db_url,
            args.name,
            args.owner,
            allowed_tools=args.tool or [],
            allowed_apis=args.api or [],
            declared_scope=args.scope or "",
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"agent {args.name!r} written to the graph")
    return 0


def _cmd_graph_reachable(args: argparse.Namespace) -> int:
    try:
        nodes = _graph_reachable(args.db_url, args.agent_name)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(nodes, indent=2))
        return 0

    print(f"\n{args.agent_name} can reach {len(nodes)} node(s):")
    for node in nodes:
        print(f"  {node['label']:<12} {node['name']}")
    return 0


def _cmd_graph_blast_radius(args: argparse.Namespace) -> int:
    try:
        nodes = _graph_blast_radius(args.db_url, args.resource_name)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(nodes, indent=2))
        return 0

    print(f"\n{len(nodes)} identit(y/ies) can reach {args.resource_name}:")
    for node in nodes:
        print(f"  {node['label']:<12} {node['name']}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="pyapicheck")
    sub = parser.add_subparsers(dest="command", required=True)

    lint_parser = sub.add_parser(
        "lint", help="Lint an OpenAPI spec with vacuum or Spectral"
    )
    lint_parser.add_argument("spec")
    lint_parser.add_argument("--tool", choices=["auto", "vacuum", "spectral"], default="auto")
    lint_parser.add_argument("--json", action="store_true", help="Output structured findings")
    lint_parser.add_argument("--fail-on-findings", action="store_true")
    _paif_options(lint_parser)
    lint_parser.set_defaults(func=_cmd_lint)


    discover_parser = sub.add_parser(
        "discover",
        help="Discover a risk-scored API inventory from a spec file or a directory of specs",
    )
    discover_parser.add_argument(
        "spec",
        help=(
            "Path to an OpenAPI 3.x YAML/JSON file, a Postman Collection v2.1 JSON "
            "export, or a directory to search recursively for either"
        ),
    )
    discover_format = discover_parser.add_mutually_exclusive_group()
    discover_format.add_argument(
        "--json", action="store_true", help="Output raw JSON instead of a report"
    )
    discover_format.add_argument(
        "--sarif",
        action="store_true",
        help="Output SARIF 2.1.0 for GitHub code scanning instead of a report",
    )
    discover_parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit non-zero if any endpoint scores HIGH or CRITICAL (for CI)",
    )
    discover_parser.add_argument(
        "--db-url",
        default=None,
        help="Postgres URL to persist this inventory to, in addition to printing it (single spec file only)",
    )
    _paif_options(discover_parser)
    discover_parser.set_defaults(func=_cmd_discover)

    active_parser = sub.add_parser(
        "active",
        help="Run Schemathesis property-based/fuzzing tests from an OpenAPI spec",
    )
    active_parser.add_argument("spec", help="Path to an OpenAPI 3.x file")
    active_parser.add_argument("--url", required=True, help="Base URL of the running API")
    active_parser.add_argument(
        "--checks",
        default=None,
        help="Comma-separated Schemathesis checks (default: Schemathesis default)",
    )
    active_parser.add_argument(
        "--phases",
        default=None,
        help="Comma-separated phases: examples,coverage,fuzzing,stateful",
    )
    active_parser.add_argument("--max-time", type=int, default=None)
    active_parser.add_argument("--max-failures", type=int, default=None)
    active_parser.add_argument("--workers", type=int, default=None)
    active_parser.add_argument(
        "--header", action="append", default=[], metavar="NAME:VALUE"
    )
    active_parser.add_argument("--auth", default=None, metavar="USER:PASS")
    active_parser.add_argument("--json", action="store_true", help="Output raw report summary")
    active_parser.add_argument(
        "--fail-on-failure",
        action="store_true",
        help="Exit 1 when Schemathesis finds failures or errors",
    )
    _paif_options(active_parser)
    active_parser.set_defaults(func=_cmd_active)

    remediate_parser = sub.add_parser(
        "remediate",
        help="Generate (and optionally apply) safe, mechanical spec fixes for fixable findings",
    )
    remediate_parser.add_argument("spec", help="Path to an OpenAPI 3.x YAML or JSON file")
    remediate_parser.add_argument(
        "--apply", action="store_true", help="Write the patched spec back to `spec` (default: dry-run)"
    )
    remediate_parser.add_argument(
        "--json", action="store_true", help="Also print the full remediation plan as JSON"
    )
    remediate_parser.set_defaults(func=_cmd_remediate)

    diff_parser = sub.add_parser(
        "diff", help="Diff two spec snapshots and report added/removed/changed endpoints"
    )
    diff_parser.add_argument("old_spec", help="Path to the older OpenAPI 3.x YAML or JSON file")
    diff_parser.add_argument("new_spec", help="Path to the newer OpenAPI 3.x YAML or JSON file")
    diff_parser.add_argument(
        "--json", action="store_true", help="Output the raw drift report as JSON"
    )
    _paif_options(diff_parser)
    diff_parser.set_defaults(func=_cmd_diff)

    report_parser = sub.add_parser(
        "report",
        help="Cross-reference a spec against a gateway access log for shadow/zombie endpoints",
    )
    report_parser.add_argument("spec", help="Path to an OpenAPI 3.x YAML or JSON file")
    report_parser.add_argument(
        "access_log", help="Path to an NDJSON gateway access log (NGINX- or Envoy-shaped)"
    )
    report_parser.add_argument(
        "--json", action="store_true", help="Output the raw inventory + lifecycle report as JSON"
    )
    report_parser.add_argument(
        "--db-url",
        default=None,
        help="Postgres URL to persist this inventory + traffic to, in addition to printing it",
    )
    _paif_options(report_parser)
    report_parser.set_defaults(func=_cmd_report)

    baseline_parser = sub.add_parser(
        "baseline",
        help="Per-identity behavioral baselines, BOLA-shaped findings, and first-time operations",
    )
    baseline_parser.add_argument("spec", help="Path to an OpenAPI 3.x YAML or JSON file")
    baseline_parser.add_argument(
        "historical_log", help="Path to an NDJSON gateway access log covering the baseline window"
    )
    baseline_parser.add_argument(
        "current_log", help="Path to an NDJSON gateway access log covering the window to evaluate"
    )
    baseline_parser.add_argument(
        "--agent",
        action="append",
        help="Identity known to be a declared agent, not inferred from timing (repeatable)",
    )
    baseline_parser.add_argument(
        "--json", action="store_true", help="Output the raw baseline report as JSON"
    )
    baseline_parser.set_defaults(func=_cmd_baseline)

    investigate_parser = sub.add_parser(
        "investigate",
        help="Cited, deterministic security investigation over a spec and two traffic windows",
    )
    investigate_parser.add_argument("spec", help="Path to an OpenAPI 3.x YAML or JSON file")
    investigate_parser.add_argument(
        "historical_log", help="Path to an NDJSON gateway access log covering the baseline window"
    )
    investigate_parser.add_argument(
        "current_log", help="Path to an NDJSON gateway access log covering the window to evaluate"
    )
    investigate_parser.add_argument(
        "--agent",
        action="append",
        help="Identity known to be a declared agent (repeatable)",
    )
    investigate_parser.add_argument(
        "--json", action="store_true", help="Output the full cited report as JSON"
    )
    investigate_parser.set_defaults(func=_cmd_investigate)

    policies_parser = sub.add_parser(
        "policies", help="Cedar policy validation, recommendations, and drift detection"
    )
    policies_sub = policies_parser.add_subparsers(dest="policies_command", required=True)

    validate_parser = policies_sub.add_parser(
        "validate", help="Validate a Cedar policy file's syntax"
    )
    validate_parser.add_argument("policy", help="Path to a Cedar policy file")
    validate_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    validate_parser.set_defaults(func=_cmd_policies_validate)

    recommend_parser = policies_sub.add_parser(
        "recommend",
        help="Generate Cedar policy recommendations from Phase 4 baseline findings",
    )
    recommend_parser.add_argument("spec", help="Path to an OpenAPI 3.x YAML or JSON file")
    recommend_parser.add_argument(
        "historical_log", help="Path to an NDJSON gateway access log covering the baseline window"
    )
    recommend_parser.add_argument(
        "current_log", help="Path to an NDJSON gateway access log covering the window to evaluate"
    )
    recommend_parser.add_argument(
        "--agent",
        action="append",
        help="Identity known to be a declared agent (repeatable)",
    )
    recommend_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    recommend_parser.set_defaults(func=_cmd_policies_recommend)

    policies_diff_parser = policies_sub.add_parser(
        "diff",
        help="Find findings an existing Cedar policy would currently allow, with fixes",
    )
    policies_diff_parser.add_argument("policy", help="Path to the existing Cedar policy file")
    policies_diff_parser.add_argument("spec", help="Path to an OpenAPI 3.x YAML or JSON file")
    policies_diff_parser.add_argument(
        "historical_log", help="Path to an NDJSON gateway access log covering the baseline window"
    )
    policies_diff_parser.add_argument(
        "current_log", help="Path to an NDJSON gateway access log covering the window to evaluate"
    )
    policies_diff_parser.add_argument(
        "--agent",
        action="append",
        help="Identity known to be a declared agent (repeatable)",
    )
    policies_diff_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    policies_diff_parser.set_defaults(func=_cmd_policies_diff)

    emit_envoy_parser = policies_sub.add_parser(
        "emit-envoy",
        help="Emit an Envoy RBAC HTTP filter config snippet from a Cedar policy's forbid rules",
    )
    emit_envoy_parser.add_argument("policy", help="Path to a Cedar policy file")
    emit_envoy_parser.add_argument(
        "--out", default=None, help="Write the snippet to this file instead of stdout"
    )
    emit_envoy_parser.set_defaults(func=_cmd_policies_emit_envoy)

    graph_parser = sub.add_parser(
        "graph", help="Security graph: MCP/agent discovery, reachability, blast radius"
    )
    graph_sub = graph_parser.add_subparsers(dest="graph_command", required=True)

    load_mcp_parser = graph_sub.add_parser(
        "load-mcp", help="Discover MCP servers from a config file and write them into the graph"
    )
    load_mcp_parser.add_argument(
        "config", help="Path to an mcpServers-shaped config (claude_desktop_config.json / .mcp.json)"
    )
    load_mcp_parser.add_argument("--db-url", required=True, help="Postgres+AGE URL")
    load_mcp_parser.add_argument(
        "--timeout", type=int, default=10, help="Seconds to wait for each server's tools/list response"
    )
    load_mcp_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    load_mcp_parser.set_defaults(func=_cmd_graph_load_mcp)

    add_agent_parser = graph_sub.add_parser(
        "add-agent", help="Write an agent identity into the graph, linked to its declared tools/APIs"
    )
    add_agent_parser.add_argument("name", help="Agent name")
    add_agent_parser.add_argument("--owner", required=True, help="Who owns/is responsible for this agent")
    add_agent_parser.add_argument(
        "--tool", action="append", help="Name of a Tool vertex this agent can call (repeatable)"
    )
    add_agent_parser.add_argument(
        "--api", action="append", help="Name of an Endpoint vertex this agent can call (repeatable)"
    )
    add_agent_parser.add_argument("--scope", default="", help="Declared scope, free text")
    add_agent_parser.add_argument("--db-url", required=True, help="Postgres+AGE URL")
    add_agent_parser.set_defaults(func=_cmd_graph_add_agent)

    reachable_parser = graph_sub.add_parser(
        "reachable", help="What can this agent reach (multi-hop traversal)"
    )
    reachable_parser.add_argument("agent_name", help="Agent name")
    reachable_parser.add_argument("--db-url", required=True, help="Postgres+AGE URL")
    reachable_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    reachable_parser.set_defaults(func=_cmd_graph_reachable)

    blast_radius_parser = graph_sub.add_parser(
        "blast-radius", help="What can reach this resource (reverse multi-hop traversal)"
    )
    blast_radius_parser.add_argument("resource_name", help="Resource (or any vertex) name")
    blast_radius_parser.add_argument("--db-url", required=True, help="Postgres+AGE URL")
    blast_radius_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    blast_radius_parser.set_defaults(func=_cmd_graph_blast_radius)

    family_parser = sub.add_parser("family", help=_family.HELP)
    _family.configure_parser(family_parser)
    family_parser.set_defaults(func=lambda a: _family.run_args(a, "PyAPICheck"))

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
