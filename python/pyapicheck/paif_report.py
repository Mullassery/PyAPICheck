"""PAIF output for PyAPICheck.

PyAPICheck owns *the security of the APIs a pipeline exposes or calls* in
the Data Pipeline Reliability & Quality family: ingestion endpoints, webhook
receivers, reverse-ETL targets and internal data APIs. Every result of the
command that ran is exported; nothing is filtered.

Resources are ``api.endpoint:<METHOD> <path>``, each ``part_of`` an
``api:<title>`` resource. Rule ids are ``API.<AREA>.<NAME>``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from . import __version__
from ._paif import PaifDocument, scope_from

TOOL = "PyAPICheck"
_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
}
_FACTOR_CATEGORY = {
    "no_auth": "security",
    "sensitive_data": "privacy",
    "unauthenticated_sensitive_data": "privacy",
    "deprecated_still_live": "configuration",
    "missing_metadata": "configuration",
}
_RECOMMEND = {
    "no_auth": "Require authentication (add a security requirement) or confirm the endpoint is meant to be public.",
    "sensitive_data": "Declare why each personal-data field is needed and minimise what the endpoint returns.",
    "unauthenticated_sensitive_data": "Put authentication in front of this endpoint before it serves personal data.",
    "deprecated_still_live": "Retire the endpoint, or remove the deprecated flag if it is still supported.",
    "missing_metadata": "Add a summary and an operationId so owners and clients can find it.",
}


def new_document(command: Sequence[str], inputs: Sequence[str]) -> PaifDocument:
    return PaifDocument(
        TOOL,
        __version__,
        rule_set_version=__version__,
        command=list(command),
        inputs=[p for p in inputs if p],
        # One report per set of inputs: a newer report on the same spec(s)
        # replaces this one in the family inbox, a report on another spec
        # does not.
        scope=scope_from(mode="snapshot", key="|".join(sorted(p for p in inputs if p)) or None),
    )


def endpoint_id(method: str, path: str) -> str:
    return f"api.endpoint:{str(method).upper()} {path}"


def api_id(inventory: Mapping[str, Any]) -> str:
    return "api:" + str(inventory.get("title") or inventory.get("source") or "unknown")


def add_inventories(doc: PaifDocument, inventories: Iterable[Mapping[str, Any]]) -> None:
    """One finding per named risk factor on each endpoint (as in SARIF)."""
    for inventory in inventories:
        source = inventory.get("source")
        part_of = [{"id": api_id(inventory), "relation": "part_of"}]
        for ep in inventory.get("endpoints", []):
            rid = endpoint_id(ep.get("method", "?"), ep.get("path", "?"))
            fields = ep.get("sensitive_fields") or []
            categories = sorted({str(f.get("category")) for f in fields if f.get("category")})
            names = sorted({str(f.get("name")) for f in fields if f.get("name")})
            for factor in (ep.get("risk") or {}).get("factors", []):
                fid = str(factor.get("id", "unknown"))
                category = _FACTOR_CATEGORY.get(fid, "security")
                privacy = None
                if category == "privacy":
                    privacy = {
                        "personal_data": True,
                        "categories": categories,
                        "special_category": any(c in ("health", "biometric") for c in categories),
                    }
                doc.add(
                    "API.RISK." + fid.upper(),
                    _SEVERITY.get(str(factor.get("severity", "")).upper(), "medium"),
                    category,
                    rid,
                    f"{ep.get('method')} {ep.get('path')}: {factor.get('description', fid)}",
                    evidence={
                        "risk_score": (ep.get("risk") or {}).get("score"),
                        "risk_level": (ep.get("risk") or {}).get("level"),
                        "weight": factor.get("weight"),
                        "authenticated": ep.get("authenticated"),
                        "auth_schemes": ep.get("auth_schemes"),
                        "sensitive_fields": names,
                        "operation_id": ep.get("operation_id"),
                    },
                    recommendation=_RECOMMEND.get(fid),
                    related=part_of,
                    privacy=privacy,
                    discriminator=fid,
                    path=source,
                )


def add_diff(doc: PaifDocument, report: Mapping[str, Any], *, old: str, new: str) -> None:
    """Spec drift between two snapshots. Removals break the pipelines that call them."""
    for ep in report.get("removed", []):
        doc.add(
            "API.DRIFT.ENDPOINT_REMOVED",
            "high",
            "schema_evolution",
            endpoint_id(ep["method"], ep["path"]),
            f"{ep['method']} {ep['path']} was removed between {old} and {new}; "
            "clients and pipelines calling it will fail",
            evidence={"old_spec": old, "new_spec": new},
            recommendation="Deprecate before removing, or confirm no client still calls it "
            "(pyapicheck report with an access log).",
            path=new,
        )
    for ep in report.get("changed", []):
        changes = ep.get("changes") or []
        doc.add(
            "API.DRIFT.ENDPOINT_CHANGED",
            "medium",
            "schema_evolution",
            endpoint_id(ep["method"], ep["path"]),
            f"{ep['method']} {ep['path']} changed: "
            + "; ".join(
                f"{c.get('field')}: {c.get('before')} -> {c.get('after')}" for c in changes
            ),
            evidence={"changes": changes, "old_spec": old, "new_spec": new},
            recommendation="Check that consumers of this endpoint handle the change.",
            discriminator=",".join(sorted(str(c.get("field")) for c in changes)),
            path=new,
        )
    for ep in report.get("added", []):
        doc.add(
            "API.DRIFT.ENDPOINT_ADDED",
            "info",
            "schema_evolution",
            endpoint_id(ep["method"], ep["path"]),
            f"{ep['method']} {ep['path']} was added",
            evidence={"old_spec": old, "new_spec": new},
            path=new,
        )


def add_lifecycle(doc: PaifDocument, result: Mapping[str, Any], *, access_log: str) -> None:
    inventory = result.get("inventory") or {}
    add_inventories(doc, [inventory])
    lifecycle = result.get("lifecycle") or {}
    part_of = [{"id": api_id(inventory), "relation": "part_of"}] if inventory else []
    for ep in lifecycle.get("shadow", []):
        doc.add(
            "API.LIFECYCLE.SHADOW",
            "high",
            "security",
            endpoint_id(ep["method"], ep["path"]),
            f"{ep['method']} {ep['path']} served {ep.get('request_count', 0)} requests but is in no spec: "
            "nobody reviewed its authentication or the data it returns",
            evidence={"request_count": ep.get("request_count"), "access_log": access_log},
            recommendation="Document it in the spec (then pyapicheck discover scores it), or block it at the gateway.",
            related=part_of,
        )
    for ep in lifecycle.get("zombie", []):
        doc.add(
            "API.LIFECYCLE.ZOMBIE",
            "medium",
            "security",
            endpoint_id(ep["method"], ep["path"]),
            f"{ep['method']} {ep['path']} is in the spec but received no requests in {access_log}",
            evidence={"request_count": 0, "access_log": access_log},
            recommendation="Retire it if it is unused: every live endpoint is attack surface.",
            related=part_of,
        )
    for ep in lifecycle.get("active", []):
        doc.count(endpoint_id(ep["method"], ep["path"]), int(ep.get("request_count") or 0), "input")


_LINT_SEVERITY = {
    "error": "high",
    "0": "high",
    "warn": "medium",
    "warning": "medium",
    "1": "medium",
    "info": "low",
    "2": "low",
    "hint": "info",
    "3": "info",
}


def add_lint(doc: PaifDocument, result: Mapping[str, Any], *, spec: str) -> None:
    for item in result.get("findings", []):
        code = str(item.get("code") or item.get("rule") or item.get("ruleId") or "lint")
        where = item.get("path")
        if isinstance(where, list):
            where = ".".join(str(p) for p in where)
        line = None
        rng = item.get("range") or {}
        if isinstance(rng, dict) and isinstance(rng.get("start"), dict):
            line = rng["start"].get("line")
            line = line + 1 if isinstance(line, int) else None
        doc.add(
            "API.LINT." + "".join(ch if ch.isalnum() else "_" for ch in code).upper(),
            _LINT_SEVERITY.get(str(item.get("severity", "warn")).lower(), "medium"),
            "configuration",
            "api.spec:" + spec,
            str(item.get("message") or code),
            evidence={"linter": result.get("tool"), "code": code, "path": where},
            discriminator=f"{where}|{item.get('message')}",
            path=spec,
            line=line,
        )


def add_active(
    doc: PaifDocument,
    failures: list[Mapping[str, Any]],
    errors: list[Mapping[str, Any]],
    *,
    base_url: str,
) -> None:
    for kind, items, severity in (("FAILURE", failures, "high"), ("ERROR", errors, "medium")):
        for item in items:
            method = item.get("method") or (item.get("operation") or {}).get("method") or "?"
            path = (
                item.get("path")
                or (item.get("operation") or {}).get("path")
                or item.get("label")
                or "?"
            )
            check = str(item.get("check") or item.get("name") or item.get("title") or kind.lower())
            doc.add(
                "API.ACTIVE." + kind,
                severity,
                "security" if kind == "FAILURE" else "execution",
                endpoint_id(method, path),
                f"{method} {path}: {item.get('message') or check} (against {base_url})",
                evidence={"check": check, "base_url": base_url},
                recommendation="Reproduce with the Schemathesis report and fix the handler or the spec.",
                discriminator=check + "|" + str(item.get("message") or ""),
            )


def write(doc: PaifDocument, output: str | None) -> None:
    doc.write(output)


def exit_code(doc: PaifDocument, fail_on: str) -> int:
    from ._paif import SEVERITIES

    if fail_on == "never":
        return 0
    limit = SEVERITIES.index(fail_on)
    return 1 if any(SEVERITIES.index(f["severity"]) <= limit for f in doc.findings) else 0


def summary(doc: PaifDocument) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in doc.findings:
        out[f["severity"]] = out.get(f["severity"], 0) + 1
    return out
