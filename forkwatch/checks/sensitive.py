"""Exact sensitive-path matching against changed paths."""

from __future__ import annotations

import re
from typing import Any

from ..config import compile_glob


def match_sensitive_paths(
    path: str,
    *,
    rules: list[dict[str, str]],
    ignore_patterns: list[str] | None = None,
) -> list[dict[str, str]]:
    if ignore_patterns and any(compile_glob(p).match(path) for p in ignore_patterns):
        return []
    hits: list[dict[str, str]] = []
    for rule in rules:
        if compile_glob(rule["pattern"]).match(path):
            hits.append(rule)
    return hits


def highest_severity(hits: list[dict[str, str]]) -> str | None:
    from ..model import rank

    if not hits:
        return None
    return max((h["severity"] for h in hits), key=rank)


def build_path_findings(
    *,
    changed_paths: list[tuple[str, str]],
    commit: str,
    context: dict[str, Any],
    rules: list[dict[str, str]],
    ignore_patterns: list[str] | None,
) -> list[dict[str, Any]]:
    from ..model import make_finding

    out: list[dict[str, Any]] = []
    for path, status in changed_paths:
        hits = match_sensitive_paths(path, rules=rules, ignore_patterns=ignore_patterns)
        if not hits:
            continue
        # Highest severity wins, but record every rule category that matched.
        from ..model import rank

        best = max(hits, key=lambda h: rank(h["severity"]))
        severity = best["severity"]
        categories = sorted({h["category"] for h in hits})
        patterns = sorted({h["pattern"] for h in hits})
        out.append(
            make_finding(
                rule_id="SENSITIVE_PATH_CHANGED",
                category="sensitive_path",
                certainty="exact",
                severity=severity,
                title=f"Sensitive path changed in fork-only commit: {path}",
                target_id=context["target_id"],
                repo=context.get("repo"),
                fork=context.get("fork"),
                branch=context.get("branch"),
                commit=commit,
                path=path,
                evidence=f"{status} {path}",
                details={
                    "status": status,
                    "categories": categories,
                    "matched_patterns": patterns,
                    "match_key": path,
                },
                entity=context["entity"],
            )
        )
    return out


def looks_like_path(path: str) -> bool:
    return bool(re.match(r"^[^\x00]+$", path))
