"""Finding model, severity ordering and stable fingerprints."""

from __future__ import annotations

import hashlib
from typing import Any

SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
SEVERITY_ORDER = {name: rank for name, rank in SEVERITY_RANK.items()}
VALID_CERTAINTY = {"exact", "heuristic"}


def rank(severity: str) -> int:
    return SEVERITY_RANK[severity]


def severity_at_least(severity: str, threshold: str) -> bool:
    if threshold == "none":
        return False
    return rank(severity) >= rank(threshold)


def make_finding(
    *,
    rule_id: str,
    category: str,
    certainty: str,
    severity: str,
    title: str,
    target_id: str,
    repo: str | None = None,
    fork: str | None = None,
    branch: str | None = None,
    commit: str | None = None,
    path: str | None = None,
    line: int | None = None,
    evidence: str = "",
    details: dict[str, Any] | None = None,
    entity: str = "",
    persistent: bool = False,
) -> dict[str, Any]:
    if certainty not in VALID_CERTAINTY:
        raise ValueError(f"invalid certainty: {certainty}")
    if severity not in SEVERITY_RANK:
        raise ValueError(f"invalid severity: {severity}")
    details = dict(details or {})
    finding: dict[str, Any] = {
        "rule_id": rule_id,
        "category": category,
        "certainty": certainty,
        "severity": severity,
        "title": title,
        "target_id": target_id,
        "repo": repo,
        "fork": fork,
        "branch": branch,
        "commit": commit,
        "path": path,
        "line": line,
        "evidence": evidence,
        "details": details,
        "entity": entity or (fork or target_id),
        "persistent": persistent,
    }
    finding["fingerprint"] = fingerprint(finding)
    return finding


def fingerprint(finding: dict[str, Any]) -> str:
    """Stable identity across scans.

    It deliberately excludes mutable details (counts, seen timestamps) but
    includes immutable coordinates and an optional match_key for findings that
    share a commit/path.
    """
    details = finding.get("details") or {}
    parts = [
        finding.get("rule_id", ""),
        finding.get("target_id", ""),
        finding.get("repo") or "",
        finding.get("fork") or "",
        finding.get("branch") or "",
        finding.get("commit") or "",
        finding.get("path") or "",
        str(finding.get("line") if finding.get("line") is not None else ""),
        str(details.get("match_key", "")),
    ]
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()
    return digest[:40]


def sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def key(f: dict[str, Any]) -> tuple:
        # Only severity + location are returned for deterministic output.
        return (
            -rank(f["severity"]),
            0 if f["certainty"] == "exact" else 1,
            f.get("target_id") or "",
            f.get("fork") or "",
            f.get("rule_id") or "",
            f.get("branch") or "",
            f.get("commit") or "",
            f.get("path") or "",
            f.get("line") if f.get("line") is not None else 0,
            f.get("fingerprint") or "",
        )

    return sorted(findings, key=key)
