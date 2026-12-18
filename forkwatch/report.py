"""JSON and Markdown report rendering."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .model import SEVERITY_RANK, rank, sort_findings


def build_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_severity = Counter(f["severity"] for f in findings)
    by_certainty = Counter(f["certainty"] for f in findings)
    highest = "none"
    if findings:
        highest = max((f["severity"] for f in findings), key=rank)
    return {
        "findings_total": len(findings),
        "by_severity": {sev: by_severity.get(sev, 0) for sev in sorted(SEVERITY_RANK, key=rank, reverse=True)},
        "by_certainty": {"exact": by_certainty.get("exact", 0), "heuristic": by_certainty.get("heuristic", 0)},
        "highest_severity": highest,
    }


def build_report(
    *,
    run_id: str,
    generated_at: str,
    config: dict[str, Any],
    strict_exact: bool,
    targets: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    scan_errors: list[dict[str, Any]],
) -> dict[str, Any]:
    findings = sort_findings(findings)
    summary = build_summary(findings)
    summary.update({
        "targets_total": len(targets),
        "targets_ok": sum(1 for t in targets if t.get("status") == "ok"),
        "targets_partial": sum(1 for t in targets if t.get("status") == "partial"),
        "targets_error": sum(1 for t in targets if t.get("status") == "error"),
        "forks_scanned": sum(int(t.get("stats", {}).get("forks_scanned", 0)) for t in targets),
        "forks_with_unique_commits": sum(
            int(t.get("stats", {}).get("forks_with_unique_commits", 0)) for t in targets
        ),
        "commits_scanned": sum(int(t.get("stats", {}).get("commits_scanned", 0)) for t in targets),
    })
    return {
        "schema_version": 1,
        "tool": "forkwatch",
        "version": __version__,
        "run_id": run_id,
        "generated_at": generated_at,
        "config": {
            "path": config.get("path"),
            "fail_on_severity": config["settings"]["fail_on_severity"],
            "strict_exact": strict_exact,
            "allow_partial": config["settings"]["allow_partial"],
        },
        "summary": summary,
        "targets": targets,
        "findings": findings,
        "scan_errors": scan_errors,
    }


def _md_escape_inline(text: str) -> str:
    return text.replace("`", "\\`").replace("|", "\\|").replace("\n", " ")


def _code_block(text: str) -> list[str]:
    text = text.rstrip("\n")
    # Four-space indent is unambiguous and cannot be broken by backticks.
    return ["    " + line for line in text.splitlines()] or ["    "]


def _details_brief(details: dict[str, Any]) -> str:
    keys_priority = [
        "unique_count", "behind_baseline", "ahead_of_baseline", "head", "old_head", "new_head",
        "dropped_commits", "uses", "ref", "expression", "triggers", "runs_on", "job", "status",
        "categories", "matched_patterns", "reasons", "reason", "size", "limit",
    ]
    parts: list[str] = []
    for key in keys_priority:
        if key in details and details[key] not in (None, "", []):
            val = details[key]
            if isinstance(val, (list, dict)):
                val = json.dumps(val, sort_keys=True, ensure_ascii=False)
            parts.append(f"{key}={val}")
    if not parts:
        filtered = {k: v for k, v in details.items() if k not in {"match_key", "pattern", "fallback"}}
        if filtered:
            parts.append(json.dumps(filtered, sort_keys=True, ensure_ascii=False)[:300])
    return "; ".join(parts)


def render_markdown(
    report: dict[str, Any],
    *,
    max_findings: int | None = None,
    max_chars: int | None = None,
    marker: str | None = None,
) -> str:
    lines: list[str] = []
    if marker:
        lines.append(marker)
        lines.append("")
    lines.append("# Fork Watch report")
    lines.append("")
    lines.append(f"Generated: `{report['generated_at']}`  ")
    lines.append(f"Run: `{report['run_id']}`  ")
    lines.append(
        f"Mode: {'strict-exact (deterministic findings only)' if report['config']['strict_exact'] else 'all findings (exact + heuristic)'}"
    )
    lines.append("")
    s = report["summary"]
    status = "OK" if s["targets_ok"] == s["targets_total"] and not report.get("scan_errors") else "INCOMPLETE"
    lines.append(f"**Scan integrity:** {status} — {s['targets_ok']}/{s['targets_total']} targets fully scanned, "
                 f"{len(report.get('scan_errors', []))} scan error(s)")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Count |")
    lines.append("|---|---:|")
    lines.append(f"| Findings | {s['findings_total']} |")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev} | {s['by_severity'].get(sev, 0)} |")
    lines.append(f"| exact certainty | {s['by_certainty']['exact']} |")
    lines.append(f"| heuristic certainty | {s['by_certainty']['heuristic']} |")
    lines.append(f"| forks scanned | {s['forks_scanned']} |")
    lines.append(f"| forks with unique commits | {s['forks_with_unique_commits']} |")
    lines.append(f"| commits analyzed | {s['commits_scanned']} |")
    lines.append("")

    lines.append("## Targets")
    lines.append("")
    lines.append("| Target | Type | Status | Forks | Unique-fork commits | Findings | Notes |")
    lines.append("|---|---|---|---:|---:|---:|---|")
    finding_counts = Counter(f["target_id"] for f in report["findings"])
    for t in report["targets"]:
        stats = t.get("stats", {})
        notes = []
        if t.get("warnings"):
            notes.extend(t["warnings"])
        if t.get("errors"):
            notes.append(f"{len(t['errors'])} error(s)")
        lines.append(
            "| {id} | {type} | {status} | {forks} | {unique} | {fc} | {notes} |".format(
                id=_md_escape_inline(str(t.get("id"))),
                type=_md_escape_inline(str(t.get("type"))),
                status=_md_escape_inline(str(t.get("status"))),
                forks=stats.get("forks_scanned", 0),
                unique=stats.get("unique_commit_forks", stats.get("forks_with_unique_commits", 0)),
                fc=finding_counts.get(t.get("id"), 0),
                notes=_md_escape_inline("; ".join(notes) if notes else "—"),
            )
        )
    lines.append("")

    if report.get("scan_errors"):
        lines.append("## Scan errors (results are incomplete)")
        lines.append("")
        for err in report["scan_errors"][:50]:
            loc = " / ".join(str(err.get(k)) for k in ("target_id", "stage", "fork", "branch", "commit", "path") if err.get(k))
            lines.append(f"- `{_md_escape_inline(loc)}`: {_md_escape_inline(str(err.get('message', ''))[:300])}")
        if len(report["scan_errors"]) > 50:
            lines.append(f"- … and {len(report['scan_errors']) - 50} more (see JSON report)")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    findings = report["findings"]
    if not findings:
        lines.append("No active findings.")
        lines.append("")
    shown = findings if max_findings is None else findings[:max_findings]
    for f in shown:
        lines.append(
            f"### [{f['severity'].upper()}] [{f['certainty']}] `{f['rule_id']}` — {f['title']}"
        )
        lines.append("")
        loc_parts = []
        if f.get("fork"):
            loc_parts.append(f"fork `{f['fork']}`")
        if f.get("branch"):
            loc_parts.append(f"branch `{f['branch']}`")
        if f.get("commit"):
            loc_parts.append(f"commit `{f['commit']}`")
        if f.get("path"):
            path_part = f"path `{f['path']}`"
            if f.get("line") is not None:
                path_part += f":{f['line']}"
            loc_parts.append(path_part)
        if loc_parts:
            lines.append("- Location: " + ", ".join(loc_parts))
        if f.get("first_seen"):
            lines.append(f"- First seen: `{f['first_seen']}`")
        brief = _details_brief(f.get("details") or {})
        if brief:
            lines.append(f"- Details: {_md_escape_inline(brief)}")
        if f.get("evidence"):
            lines.append("- Evidence:")
            lines.append("")
            lines.extend(_code_block(str(f["evidence"])))
            lines.append("")
        lines.append("")
    if max_findings is not None and len(findings) > max_findings:
        lines.append(f"_Showing {max_findings} of {len(findings)} findings; see the JSON report for all._")
        lines.append("")

    if report.get("notifications"):
        lines.append("## Notifications")
        lines.append("")
        for name, status in report["notifications"].items():
            lines.append(f"- {name}: {status}")
        lines.append("")

    text = "\n".join(lines).rstrip() + "\n"
    if max_chars is not None and len(text) > max_chars:
        note = "\n\n_Report truncated to fit the destination limit; see the JSON artifact for full details._\n"
        # Truncate at a line boundary when possible.
        cut = text[: max(0, max_chars - len(note))]
        cut = cut.rsplit("\n", 1)[0]
        text = cut + note
    return text


def report_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def brief_console_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"ForkWatch {report['run_id']}: {s['findings_total']} active finding(s) "
        f"[critical={s['by_severity']['critical']} high={s['by_severity']['high']} "
        f"medium={s['by_severity']['medium']} low={s['by_severity']['low']} info={s['by_severity']['info']}]"
    ]
    for t in report["targets"]:
        stats = t.get("stats", {})
        lines.append(
            f"  - {t['id']} ({t['type']}): {t['status']}; "
            f"forks={stats.get('forks_scanned', 0)}, unique_forks={stats.get('forks_with_unique_commits', 0)}, "
            f"commits={stats.get('commits_scanned', 0)}"
        )
    if report["scan_errors"]:
        lines.append(f"  - scan errors: {len(report['scan_errors'])} (results incomplete)")
    return "\n".join(lines)
