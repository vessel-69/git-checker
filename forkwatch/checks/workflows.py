"""GitHub Actions workflow auditing (structure-aware with fail-closed parsing)."""

from __future__ import annotations

import re
from typing import Any

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None

UNTRUSTED_PR_REFS = (
    "github.event.pull_request.head",
    "github.event.pull_request.merge_commit_sha",
    "github.head_ref",
    "refs/pull/",
)

UNTRUSTED_EXPR_TOKENS: list[re.Pattern[str]] = [
    re.compile(r"github\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)\b"),
    re.compile(r"github\.head_ref\b"),
    re.compile(r"github\.event\.issue\.(?:title|body)\b"),
    re.compile(r"github\.event\.comment\.body\b"),
    re.compile(r"github\.event\.review\.body\b"),
    re.compile(r"github\.event\.review_comment\.body\b"),
    re.compile(r"github\.event\.commits\b"),
    re.compile(r"github\.event\.workflow_run\.head_(?:branch|commit\.message)\b"),
    re.compile(r"github\.event\.discussion\.(?:title|body)\b"),
    re.compile(r"github\.event\.pages\b"),
]

EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")


def _clip(text: str, limit: int = 500) -> str:
    text = text.rstrip("\r\n")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _raw_lines(text: str) -> list[str]:
    return text.splitlines()


def _locate_line(lines: list[str], needle: str, used: set[int] | None = None) -> int | None:
    for idx, line in enumerate(lines, start=1):
        if used is not None and idx in used:
            continue
        if needle and needle in line:
            if used is not None:
                used.add(idx)
            return idx
    return None


def _locate_uses_line(lines: list[str], uses: str, used: set[int]) -> int | None:
    for idx, line in enumerate(lines, start=1):
        if idx in used:
            continue
        if "uses:" in line and uses in line:
            used.add(idx)
            return idx
    return None


def _triggers(data: dict[str, Any]) -> list[str]:
    # PyYAML 1.1 parses the unquoted key `on` as boolean True.
    raw = data.get("on", data.get(True))
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, dict):
        return [str(k) for k in raw.keys()]
    return []


def _perm_is_write_all(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower() == "write-all"


def _perm_has_write(value: Any) -> bool:
    if _perm_is_write_all(value):
        return True
    if isinstance(value, dict):
        return any(str(v).strip().lower() == "write" for v in value.values())
    return False


def _runs_on_self_hosted(value: Any) -> bool:
    if isinstance(value, str):
        return "self-hosted" in value.lower()
    if isinstance(value, list):
        return any(_runs_on_self_hosted(v) for v in value)
    if isinstance(value, dict):
        return _runs_on_self_hosted(value.get("labels")) or _runs_on_self_hosted(value.get("group"))
    return False


class WorkflowAuditor:
    def __init__(self, config: dict[str, Any]):
        self.config = config or {}
        self.unpinned_third = self.config.get("unpinned_third_party_severity", "high")
        self.unpinned_first = self.config.get("unpinned_first_party_severity", "medium")
        self.max_bytes = int(self.config.get("max_file_bytes", 2_000_000))

    def audit(self, path: str, text: str) -> list[dict[str, Any]]:
        raw_bytes = text.encode("utf-8", "replace")
        if len(raw_bytes) > self.max_bytes:
            out = [{
                "rule_id": "WF_TOO_LARGE_TO_AUDIT",
                "category": "workflow",
                "certainty": "exact",
                "severity": "medium",
                "title": "Workflow file exceeds audit size limit",
                "path": path,
                "line": None,
                "evidence": f"{len(raw_bytes)} bytes > limit {self.max_bytes}",
                "details": {"match_key": "size", "size": len(raw_bytes), "limit": self.max_bytes},
            }]
            out.extend(self._fallback_regex_audit(path, text, large=True))
            return out
        if yaml is None:
            raise RuntimeError("PyYAML is required for workflow auditing; pip install pyyaml")
        lines = _raw_lines(text)
        try:
            data = yaml.safe_load(text)
        except Exception as exc:  # yaml.YAMLError or bad alias expansion
            mark_line = getattr(getattr(exc, "problem_mark", None), "line", None)
            if isinstance(mark_line, int):
                mark_line += 1
            out = [{
                "rule_id": "WF_YAML_PARSE_ERROR",
                "category": "workflow",
                "certainty": "exact",
                "severity": "low",
                "title": "Workflow YAML could not be parsed; structural audit incomplete",
                "path": path,
                "line": mark_line,
                "evidence": _clip(str(exc)),
                "details": {"match_key": "parse_error", "error": str(exc)[:400]},
            }]
            out.extend(self._fallback_regex_audit(path, text, large=False))
            return out
        if not isinstance(data, dict):
            out = [{
                "rule_id": "WF_YAML_PARSE_ERROR",
                "category": "workflow",
                "certainty": "exact",
                "severity": "low",
                "title": "Workflow YAML root is not a mapping; structural audit incomplete",
                "path": path,
                "line": None,
                "evidence": f"root type: {type(data).__name__}",
                "details": {"match_key": "root_type"},
            }]
            out.extend(self._fallback_regex_audit(path, text, large=False))
            return out

        out: list[dict[str, Any]] = []
        triggers = _triggers(data)
        pr_target = "pull_request_target" in triggers
        raw = text
        non_comment = "\n".join(
            ln for ln in lines if not ln.lstrip().startswith("#")
        )
        secrets_used = bool(re.search(r"\bsecrets\s*[.\[]", non_comment)) or bool(
            re.search(r"\bsecrets\s*:\s*inherit\b", non_comment)
        )
        top_perms = data.get("permissions")
        write_perms = _perm_has_write(top_perms)
        jobs = data.get("jobs")
        if not isinstance(jobs, dict):
            jobs = {}
        for job in jobs.values():
            if isinstance(job, dict):
                write_perms = write_perms or _perm_has_write(job.get("permissions"))

        if pr_target:
            line_no = _locate_line(lines, "pull_request_target")
            out.append({
                "rule_id": "WF_PULL_REQUEST_TARGET",
                "category": "workflow",
                "certainty": "exact",
                "severity": "medium",
                "title": "Workflow triggers on pull_request_target",
                "path": path,
                "line": line_no,
                "evidence": _clip(lines[line_no - 1]) if line_no else "pull_request_target",
                "details": {
                    "match_key": "trigger:pull_request_target",
                    "triggers": triggers,
                },
            })

        if _perm_is_write_all(top_perms):
            line_no = _locate_line(lines, "write-all")
            out.append({
                "rule_id": "WF_WRITE_ALL_PERMISSIONS",
                "category": "workflow",
                "certainty": "exact",
                "severity": "high",
                "title": "Workflow grants write-all permissions",
                "path": path,
                "line": line_no,
                "evidence": _clip(lines[line_no - 1]) if line_no else "permissions: write-all",
                "details": {"match_key": "permissions:top"},
            })

        used_uses_lines: set[int] = set()
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            if _perm_is_write_all(job.get("permissions")):
                line_no = _locate_line(lines, "write-all")
                out.append({
                    "rule_id": "WF_WRITE_ALL_PERMISSIONS",
                    "category": "workflow",
                    "certainty": "exact",
                    "severity": "high",
                    "title": f"Job {job_id} grants write-all permissions",
                    "path": path,
                    "line": line_no,
                    "evidence": _clip(lines[line_no - 1]) if line_no else "permissions: write-all",
                    "details": {"match_key": f"permissions:job:{job_id}", "job": job_id},
                })
            if _runs_on_self_hosted(job.get("runs-on")):
                line_no = _locate_line(lines, "self-hosted")
                out.append({
                    "rule_id": "WF_SELF_HOSTED_RUNNER",
                    "category": "workflow",
                    "certainty": "exact",
                    "severity": "high",
                    "title": f"Job {job_id} targets a self-hosted runner",
                    "path": path,
                    "line": line_no,
                    "evidence": _clip(lines[line_no - 1]) if line_no else "self-hosted",
                    "details": {"match_key": f"runs-on:{job_id}", "job": job_id},
                })
            job_uses = job.get("uses")
            if isinstance(job_uses, str):
                out.extend(self._audit_uses(path, lines, used_uses_lines, job_uses, f"{job_id}:reusable"))
            steps = job.get("steps")
            if not isinstance(steps, list):
                continue
            for step_idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if isinstance(uses, str):
                    uses_findings = self._audit_uses(path, lines, used_uses_lines, uses, f"{job_id}:{step_idx}")
                    out.extend(uses_findings)
                    if pr_target and uses.strip().startswith("actions/checkout@"):
                        with_cfg = step.get("with") if isinstance(step.get("with"), dict) else {}
                        ref_val = str(with_cfg.get("ref", ""))
                        if any(tok in ref_val for tok in UNTRUSTED_PR_REFS):
                            severity = "critical" if (secrets_used or write_perms) else "high"
                            line_no = (
                                uses_findings[0].get("line")
                                if uses_findings
                                else _locate_uses_line(lines, uses, set())
                            )
                            reason = []
                            if secrets_used:
                                reason.append("secrets referenced")
                            if write_perms:
                                reason.append("write permissions")
                            out.append({
                                "rule_id": "WF_PR_TARGET_HEAD_CHECKOUT",
                                "category": "workflow",
                                "certainty": "exact",
                                "severity": severity,
                                "title": "pull_request_target checks out untrusted PR head code",
                                "path": path,
                                "line": line_no,
                                "evidence": _clip(f"{uses} ref={ref_val}"),
                                "details": {
                                    "match_key": f"checkout:{job_id}:{step_idx}",
                                    "job": job_id,
                                    "step": step_idx,
                                    "uses": uses,
                                    "ref": ref_val,
                                    "secrets_used": secrets_used,
                                    "write_permissions": write_perms,
                                    "escalated_by": reason,
                                },
                            })
                for field in ("run", "script"):
                    script = step.get(field)
                    if not isinstance(script, str):
                        continue
                    out.extend(self._audit_script(path, lines, script, triggers, f"{job_id}:{step_idx}:{field}"))

        return out

    def _audit_uses(
        self,
        path: str,
        lines: list[str],
        used_lines: set[int],
        uses: str,
        where: str,
    ) -> list[dict[str, Any]]:
        uses_s = uses.strip()
        if not uses_s or uses_s.startswith(("./", "../")):
            return []
        line_no = _locate_uses_line(lines, uses_s, used_lines)
        evidence = _clip(lines[line_no - 1]) if line_no else f"uses: {uses_s}"
        if uses_s.startswith("docker://"):
            if DOCKER_DIGEST_RE.search(uses_s):
                return []
            return [{
                "rule_id": "WF_UNPINNED_DOCKER_IMAGE",
                "category": "workflow",
                "certainty": "exact",
                "severity": "medium",
                "title": f"Docker action image not pinned by digest: {uses_s}",
                "path": path,
                "line": line_no,
                "evidence": evidence,
                "details": {"match_key": f"docker:{where}:{uses_s}", "uses": uses_s, "where": where},
            }]
        if "@" in uses_s:
            action, ref = uses_s.rsplit("@", 1)
        else:
            action, ref = uses_s, ""
        if SHA_RE.match(ref):
            return []
        owner = action.split("/", 1)[0].lower()
        first_party = owner in {"actions", "github"}
        severity = self.unpinned_first if first_party else self.unpinned_third
        return [{
            "rule_id": "WF_UNPINNED_ACTION",
            "category": "workflow",
            "certainty": "exact",
            "severity": severity,
            "title": f"GitHub Action not pinned to a commit SHA: {uses_s}",
            "path": path,
            "line": line_no,
            "evidence": evidence,
            "details": {
                "match_key": f"uses:{where}:{uses_s}",
                "uses": uses_s,
                "action": action,
                "ref": ref,
                "first_party": first_party,
                "where": where,
            },
        }]

    def _audit_script(
        self,
        path: str,
        lines: list[str],
        script: str,
        triggers: list[str],
        where: str,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for expr_match in EXPR_RE.finditer(script):
            expr = expr_match.group(1).strip()
            hit = None
            for token_re in UNTRUSTED_EXPR_TOKENS:
                m = token_re.search(expr)
                if m:
                    hit = m.group(0)
                    break
            if not hit:
                continue
            snippet = script[: expr_match.end()].splitlines()[-1] if script[: expr_match.end()].splitlines() else script
            line_no = _locate_line(lines, snippet.strip()) if snippet.strip() else None
            if line_no is None:
                line_no = _locate_line(lines, "${{")
            out.append({
                "rule_id": "WF_UNTRUSTED_INTERPOLATION",
                "category": "workflow",
                "certainty": "exact",
                "severity": "high",
                "title": "Untrusted event context interpolated into script",
                "path": path,
                "line": line_no,
                "evidence": _clip(snippet.strip() or expr),
                "details": {
                    "match_key": f"expr:{where}:{expr[:120]}:{expr_match.start()}",
                    "expression": expr,
                    "untrusted_token": hit,
                    "triggers": triggers,
                    "where": where,
                },
            })
        return out

    def _fallback_regex_audit(self, path: str, text: str, *, large: bool) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        lines = _raw_lines(text)
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "pull_request_target" in line:
                out.append({
                    "rule_id": "WF_PULL_REQUEST_TARGET",
                    "category": "workflow",
                    "certainty": "heuristic",
                    "severity": "medium",
                    "title": "Workflow text references pull_request_target (regex fallback)",
                    "path": path,
                    "line": idx,
                    "evidence": _clip(line),
                    "details": {"match_key": "fallback:prt", "fallback": True},
                })
            if "uses:" in line:
                m = re.search(r"uses:\s*([^\s#]+)", line)
                if m:
                    uses = m.group(1).strip("'\"")
                    if not uses.startswith(("./", "../")) and not (
                        uses.startswith("docker://") and DOCKER_DIGEST_RE.search(uses)
                    ):
                        if not uses.startswith("docker://"):
                            if "@" in uses:
                                action, ref = uses.rsplit("@", 1)
                            else:
                                action, ref = uses, ""
                            if not SHA_RE.match(ref):
                                owner = action.split("/", 1)[0].lower()
                                severity = self.unpinned_first if owner in {"actions", "github"} else self.unpinned_third
                                out.append({
                                    "rule_id": "WF_UNPINNED_ACTION",
                                    "category": "workflow",
                                    "certainty": "heuristic",
                                    "severity": severity,
                                    "title": f"GitHub Action not pinned to a commit SHA (regex fallback): {uses}",
                                    "path": path,
                                    "line": idx,
                                    "evidence": _clip(line),
                                    "details": {"match_key": f"fallback:uses:{idx}:{uses}", "uses": uses, "fallback": True},
                                })
                        else:
                            out.append({
                                "rule_id": "WF_UNPINNED_DOCKER_IMAGE",
                                "category": "workflow",
                                "certainty": "heuristic",
                                "severity": "medium",
                                "title": f"Docker action not pinned by digest (regex fallback): {uses}",
                                "path": path,
                                "line": idx,
                                "evidence": _clip(line),
                                "details": {"match_key": f"fallback:docker:{idx}", "uses": uses, "fallback": True},
                            })
            for expr_match in EXPR_RE.finditer(line):
                expr = expr_match.group(1)
                if any(tok.search(expr) for tok in UNTRUSTED_EXPR_TOKENS):
                    out.append({
                        "rule_id": "WF_UNTRUSTED_INTERPOLATION",
                        "category": "workflow",
                        "certainty": "heuristic",
                        "severity": "high",
                        "title": "Untrusted context expression present (regex fallback; script context unverified)",
                        "path": path,
                        "line": idx,
                        "evidence": _clip(line),
                        "details": {"match_key": f"fallback:expr:{idx}", "expression": expr.strip(), "fallback": True},
                    })
            if "write-all" in stripped:
                out.append({
                    "rule_id": "WF_WRITE_ALL_PERMISSIONS",
                    "category": "workflow",
                    "certainty": "heuristic",
                    "severity": "high",
                    "title": "write-all permissions referenced (regex fallback)",
                    "path": path,
                    "line": idx,
                    "evidence": _clip(line),
                    "details": {"match_key": f"fallback:writeall:{idx}", "fallback": True},
                })
            if "self-hosted" in stripped.lower():
                out.append({
                    "rule_id": "WF_SELF_HOSTED_RUNNER",
                    "category": "workflow",
                    "certainty": "heuristic",
                    "severity": "high",
                    "title": "self-hosted runner referenced (regex fallback)",
                    "path": path,
                    "line": idx,
                    "evidence": _clip(line),
                    "details": {"match_key": f"fallback:selfhosted:{idx}", "fallback": True},
                })
        return out
