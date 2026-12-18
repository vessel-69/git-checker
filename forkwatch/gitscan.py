"""Git object-graph operations: fetching, diffs and commit analysis."""

from __future__ import annotations

import ast
import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .checks.secrets import scan_added_lines
from .checks.sensitive import build_path_findings
from .checks.workflows import WorkflowAuditor
from .gitutil import (
    GitError,
    commit_exists,
    ensure_bare_cache,
    ensure_remote,
    git_env_for_url,
    list_refs,
    run_git,
    update_refs_delete,
)
from .model import make_finding


class PatchLimitExceeded(RuntimeError):
    def __init__(self, size: int, limit: int):
        super().__init__(f"patch size {size} exceeds limit {limit}")
        self.size = size
        self.limit = limit


def safe_alias(full_name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", full_name)
    digest = hashlib.sha1(full_name.encode("utf-8", "replace")).hexdigest()[:8]
    return f"{cleaned[:80]}-{digest}"


def fetch_upstream(cache: Path, url: str, token: str | None, timeout: int) -> list[str]:
    ensure_bare_cache(cache)
    ensure_remote(cache, "upstream", url, timeout=min(timeout, 60))
    run_git(["config", "remote.upstream.promisor", "true"], cwd=cache, timeout=30)
    run_git(["config", "remote.upstream.partialclonefilter", "blob:none"], cwd=cache, timeout=30)
    env = git_env_for_url(url, token)
    args = [
        "fetch",
        "--no-tags",
        "--prune",
        "--no-write-fetch-head",
        "--filter=blob:none",
        "upstream",
        "+refs/heads/*:refs/remotes/upstream/*",
    ]
    proc = run_git(args, cwd=cache, env=env, timeout=timeout, check=False)
    warnings: list[str] = []
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace")
        if "filter" in stderr.lower() and ("not" in stderr.lower() or "unsupported" in stderr.lower()):
            # Server without partial-clone support: fetch fully instead.
            args_full = [a for a in args if not a.startswith("--filter=")]
            proc = run_git(args_full, cwd=cache, env=env, timeout=timeout)
            warnings.append("server does not support partial clone; fetched full upstream objects")
        else:
            raise GitError(f"upstream fetch failed: {stderr.strip()[:800]}", args=args, returncode=proc.returncode)
    else:
        stderr = proc.stderr.decode("utf-8", "replace")
        if "filtering not recognized" in stderr.lower():
            warnings.append("server ignored blob filter; fetched full upstream objects")
    if not list_refs(cache, "refs/remotes/upstream/"):
        raise GitError("upstream fetch produced no branch refs")
    return warnings


def fetch_fork(
    cache: Path,
    url: str,
    alias: str,
    *,
    default_branch: str,
    scan_branches: str,
    token: str | None,
    timeout: int,
) -> None:
    prefix = f"refs/remotes/forks/{alias}/"
    existing = list_refs(cache, prefix)
    if existing:
        update_refs_delete(cache, [prefix + branch for branch in existing], timeout=min(timeout, 60))
    env = git_env_for_url(url, token)
    if scan_branches == "default":
        refspec = f"+refs/heads/{default_branch}:{prefix}{default_branch}"
    else:
        refspec = f"+refs/heads/*:{prefix}*"
    args = ["fetch", "--no-tags", "--no-write-fetch-head", "--no-prune", url, refspec]
    try:
        run_git(args, cwd=cache, env=env, timeout=timeout)
    except GitError:
        # If default branch is weird or server rejected auth, surface as-is.
        raise


def list_upstream_refs(cache: Path) -> dict[str, str]:
    return list_refs(cache, "refs/remotes/upstream/")


def list_fork_refs(cache: Path, alias: str) -> dict[str, str]:
    return list_refs(cache, f"refs/remotes/forks/{alias}/")


def rev_list(cache: Path, args: list[str], timeout: int = 120) -> list[str]:
    proc = run_git(["rev-list", *args], cwd=cache, timeout=timeout)
    return [line.strip() for line in proc.stdout.decode().splitlines() if line.strip()]


def unique_commits_fork(cache: Path, fork_ref: str, timeout: int = 120) -> list[str]:
    return rev_list(cache, ["--topo-order", "--reverse", fork_ref, "--not", "--remotes=upstream"], timeout=timeout)


def unique_commits_local(cache: Path, branch_ref: str, baseline_ref: str, timeout: int = 120) -> list[str]:
    return rev_list(cache, ["--topo-order", "--reverse", branch_ref, f"^{baseline_ref}"], timeout=timeout)


def range_commits(cache: Path, range_expr: str, timeout: int = 120) -> list[str]:
    if not range_expr or range_expr.startswith("-"):
        raise GitError(f"invalid history range: {range_expr!r}")
    return rev_list(cache, ["--topo-order", "--reverse", range_expr], timeout=timeout)


def rev_count(cache: Path, args: list[str], timeout: int = 120) -> int:
    proc = run_git(["rev-list", "--count", *args], cwd=cache, timeout=timeout)
    text = proc.stdout.decode().strip().splitlines()
    if not text:
        raise GitError("empty git rev-list --count output")
    return int(text[-1])


LOG_FORMAT = "%H%x1f%P%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%aI%x1f%cI%x1f%s%x1e"


def commit_metadata(cache: Path, shas: list[str], timeout: int = 120) -> list[dict[str, Any]]:
    """Fetch metadata for an explicit list of commit SHAs, preserving order."""
    out: list[dict[str, Any]] = []
    for start in range(0, len(shas), 100):
        chunk = shas[start : start + 100]
        proc = run_git(
            ["show", "-s", f"--format={LOG_FORMAT}", *chunk],
            cwd=cache,
            timeout=timeout,
        )
        text = proc.stdout.decode("utf-8", "replace")
        for record in text.split("\x1e"):
            record = record.strip("\n")
            if not record:
                continue
            fields = record.split("\x1f")
            if len(fields) < 9:
                raise GitError(f"unexpected git log metadata format: {record[:200]!r}")
            sha, parents, an, ae, cn, ce, adate, cdate, subject = fields[:9]
            out.append({
                "sha": sha.strip(),
                "parents": parents.split() if parents.strip() else [],
                "author_name": an,
                "author_email": ae,
                "committer_name": cn,
                "committer_email": ce,
                "author_date": adate,
                "committer_date": cdate,
                "subject": subject,
            })
    return out


def _unquote_git_path(path: str) -> str:
    if len(path) >= 2 and path.startswith('"') and path.endswith('"'):
        try:
            value = ast.literal_eval(path)
            if isinstance(value, str):
                return value
        except Exception:
            return path[1:-1]
    return path


def commit_changed_paths(
    cache: Path,
    sha: str,
    parents: list[str],
    timeout: int = 120,
    env: dict[str, str] | None = None,
) -> list[tuple[str, str]]:
    if len(parents) <= 1:
        proc = run_git(
            ["diff-tree", "--no-commit-id", "--root", "-r", "--no-renames", "--name-status", "-z", sha],
            cwd=cache,
            timeout=timeout,
            env=env,
        )
    else:
        proc = run_git(
            ["diff-tree", "--no-commit-id", "-r", "--no-renames", "--cc", "--name-status", "-z", sha],
            cwd=cache,
            timeout=timeout,
            env=env,
        )
    raw = proc.stdout
    tokens = raw.split(b"\x00")
    result: list[tuple[str, str]] = []
    i = 0
    while i + 1 < len(tokens):
        status_b = tokens[i]
        path_b = tokens[i + 1]
        if status_b == b"":
            i += 1
            continue
        status = status_b.decode("utf-8", "replace")
        path = path_b.decode("utf-8", "replace")
        result.append((path, status))
        i += 2
    return result


NONMERGE_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
COMBINED_HUNK_RE = re.compile(r"^@+ (?:-\d+(?:,\d+)? )+\+(\d+)(?:,(\d+))? @+")


def _parse_nonmerge_patch(text: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    added: list[dict[str, Any]] = []
    current_path: str | None = None
    in_hunk = False
    new_line = 0
    old_rem = 0
    new_rem = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        if not in_hunk:
            if line.startswith("diff --git "):
                current_path = None
                i += 1
                continue
            if line.startswith("+++ "):
                rest = line[4:]
                if rest == "/dev/null":
                    current_path = None
                else:
                    if rest.startswith("b/"):
                        rest = rest[2:]
                    current_path = _unquote_git_path(rest)
                i += 1
                continue
            m = NONMERGE_HUNK_RE.match(line)
            if m:
                new_line = int(m.group(3))
                old_rem = int(m.group(2)) if m.group(2) is not None else 1
                new_rem = int(m.group(4)) if m.group(4) is not None else 1
                in_hunk = True
            i += 1
            continue
        # Inside a hunk, consume exact line counts so content that looks like
        # a file header is never mistaken for metadata.
        if line.startswith("\\"):
            i += 1
            continue
        if line.startswith("+"):
            if current_path is not None:
                added.append({"path": current_path, "line": new_line, "text": line[1:]})
            new_line += 1
            new_rem -= 1
        elif line.startswith("-"):
            old_rem -= 1
        elif line.startswith(" "):
            new_line += 1
            old_rem -= 1
            new_rem -= 1
        else:
            in_hunk = False
            continue
        if old_rem <= 0 and new_rem <= 0:
            in_hunk = False
        i += 1
    return added


def _parse_combined_patch(text: str, n_parents: int) -> list[dict[str, Any]]:
    lines = text.splitlines()
    added: list[dict[str, Any]] = []
    current_path: str | None = None
    in_hunk = False
    new_line = 0
    for line in lines:
        if line.startswith("diff --cc "):
            current_path = _unquote_git_path(line[len("diff --cc ") :])
            in_hunk = False
            continue
        if line.startswith("diff --combined "):
            current_path = _unquote_git_path(line[len("diff --combined ") :])
            in_hunk = False
            continue
        m = COMBINED_HUNK_RE.match(line)
        if m:
            new_line = int(m.group(1))
            in_hunk = True
            continue
        if not in_hunk or current_path is None:
            continue
        if line.startswith("\\"):
            continue
        prefix = line[:n_parents]
        if len(prefix) < n_parents:
            in_hunk = False
            continue
        if "-" in prefix:
            # Line absent from the merge result.
            continue
        if all(ch == "+" for ch in prefix):
            added.append({"path": current_path, "line": new_line, "text": line[n_parents:]})
        new_line += 1
    return added


def added_lines_for_commit(
    cache: Path,
    sha: str,
    parents: list[str],
    *,
    max_bytes: int,
    timeout: int = 120,
    env: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    if len(parents) <= 1:
        proc = run_git(
            ["diff-tree", "--no-commit-id", "--root", "-r", "--no-renames", "--unified=0", "-p", sha],
            cwd=cache,
            timeout=timeout,
            env=env,
        )
        raw = proc.stdout
        if len(raw) > max_bytes:
            raise PatchLimitExceeded(len(raw), max_bytes)
        return _parse_nonmerge_patch(raw.decode("utf-8", "replace"))
    proc = run_git(
        ["diff-tree", "--no-commit-id", "-r", "--no-renames", "--cc", "--unified=0", "-p", sha],
        cwd=cache,
        timeout=timeout,
        env=env,
    )
    raw = proc.stdout
    if len(raw) > max_bytes:
        raise PatchLimitExceeded(len(raw), max_bytes)
    return _parse_combined_patch(raw.decode("utf-8", "replace"), len(parents))


def get_blob_text(
    cache: Path,
    commit: str,
    path: str,
    timeout: int = 60,
    env: dict[str, str] | None = None,
) -> str:
    proc = run_git(["cat-file", "-p", f"{commit}:{path}"], cwd=cache, timeout=timeout, env=env)
    return proc.stdout.decode("utf-8", "replace")


def _parse_iso(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _is_noreply(email: str) -> bool:
    low = email.strip().lower()
    return low == "noreply@github.com" or low.endswith("noreply.github.com")


def analyze_commits(
    cache: Path,
    commits: list[dict[str, Any]],
    context: dict[str, Any],
    checks: dict[str, Any],
    settings: dict[str, Any],
    ignore_paths: list[str] | None = None,
    *,
    repo_label: str | None = None,
    git_env: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Analyze commits already known to be unique to a fork/branch/range.

    Returns (findings, errors). Git-level failures are collected as errors so
    the caller can mark the scan incomplete instead of silently skipping.
    """
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    auditor = WorkflowAuditor(checks["workflow"])
    now = datetime.now(timezone.utc)
    max_patch = int(settings.get("max_patch_bytes", 10_000_000))
    redact = bool(settings.get("redact_secrets", True))
    timeout = int(settings.get("git_timeout", 300))
    ignore = set(ignore_paths or []) | set(settings.get("ignore_paths") or [])
    ignore_list = sorted(ignore)
    from .config import compile_glob

    compiled_ignore = [compile_glob(p) for p in ignore_list]

    def ignored(path: str) -> bool:
        return any(rx.match(path) for rx in compiled_ignore)

    for meta in commits:
        sha = meta["sha"]
        parents = meta["parents"]
        try:
            changed = commit_changed_paths(cache, sha, parents, timeout=timeout, env=git_env)
            changed = [(p, s) for p, s in changed if not ignored(p)]
        except GitError as exc:
            errors.append({"stage": "commit_changed_paths", "commit": sha, "message": str(exc)})
            changed = []
        # Metadata anomalies (exact observations; low severity review signals).
        ae = meta.get("author_email", "")
        ce = meta.get("committer_email", "")
        if ae != ce and not (_is_noreply(ae) and _is_noreply(ce)):
            findings.append(make_finding(
                rule_id="COMMIT_AUTHOR_COMMITTER_MISMATCH",
                category="history",
                certainty="exact",
                severity="low",
                title="Author and committer identities differ",
                target_id=context["target_id"],
                repo=context.get("repo"),
                fork=context.get("fork"),
                branch=context.get("branch"),
                commit=sha,
                evidence=f"author={meta.get('author_name')} <{ae}>; committer={meta.get('committer_name')} <{ce}>",
                details={
                    "match_key": "author_committer",
                    "author": f"{meta.get('author_name')} <{ae}>",
                    "committer": f"{meta.get('committer_name')} <{ce}>",
                    "subject": meta.get("subject"),
                },
                entity=context["entity"],
            ))
        a_dt = _parse_iso(meta.get("author_date", ""))
        c_dt = _parse_iso(meta.get("committer_date", ""))
        ts_reason: list[str] = []
        if a_dt and c_dt and c_dt < a_dt:
            ts_reason.append("committer date precedes author date")
        if a_dt and a_dt > now + timedelta(hours=24):
            ts_reason.append("author date is more than 24h in the future")
        if c_dt and c_dt > now + timedelta(hours=24):
            ts_reason.append("committer date is more than 24h in the future")
        if ts_reason:
            findings.append(make_finding(
                rule_id="COMMIT_TIMESTAMP_ANOMALY",
                category="history",
                certainty="exact",
                severity="low",
                title="Commit timestamp anomaly",
                target_id=context["target_id"],
                repo=context.get("repo"),
                fork=context.get("fork"),
                branch=context.get("branch"),
                commit=sha,
                evidence=f"author_date={meta.get('author_date')}; committer_date={meta.get('committer_date')}",
                details={
                    "match_key": ";".join(ts_reason),
                    "reasons": ts_reason,
                    "author_date": meta.get("author_date"),
                    "committer_date": meta.get("committer_date"),
                    "subject": meta.get("subject"),
                },
                entity=context["entity"],
            ))

        if changed:
            findings.extend(build_path_findings(
                changed_paths=changed,
                commit=sha,
                context=context,
                rules=checks["sensitive_paths"],
                ignore_patterns=ignore_list,
            ))

        # Workflow files modified/added in this commit: audit the exact blob.
        for path, status in changed:
            if status.strip() == "D":
                continue
            if not (path.startswith(".github/workflows/") and (path.endswith(".yml") or path.endswith(".yaml"))):
                continue
            try:
                blob_text = get_blob_text(cache, sha, path, timeout=timeout, env=git_env)
                wf_findings = auditor.audit(path, blob_text)
            except Exception as exc:
                errors.append({"stage": "workflow_audit", "commit": sha, "path": path, "message": str(exc)})
                continue
            for item in wf_findings:
                findings.append(make_finding(
                    rule_id=item["rule_id"],
                    category=item["category"],
                    certainty=item["certainty"],
                    severity=item["severity"],
                    title=item["title"],
                    target_id=context["target_id"],
                    repo=context.get("repo"),
                    fork=context.get("fork"),
                    branch=context.get("branch"),
                    commit=sha,
                    path=item.get("path", path),
                    line=item.get("line"),
                    evidence=item.get("evidence", ""),
                    details=item.get("details", {}),
                    entity=context["entity"],
                ))
                if item["rule_id"] in {"WF_YAML_PARSE_ERROR", "WF_TOO_LARGE_TO_AUDIT"}:
                    errors.append({
                        "stage": "workflow_audit_incomplete",
                        "commit": sha,
                        "path": path,
                        "message": item.get("evidence") or item.get("title", "workflow audit incomplete"),
                    })

        # Added-line secret / risky-code patterns.
        try:
            added = added_lines_for_commit(cache, sha, parents, max_bytes=max_patch, timeout=timeout, env=git_env)
        except PatchLimitExceeded as exc:
            findings.append(make_finding(
                rule_id="PATCH_TOO_LARGE_TO_SCAN",
                category="history",
                certainty="exact",
                severity="medium",
                title="Commit patch exceeded content-scan limit; added-line scanning skipped",
                target_id=context["target_id"],
                repo=context.get("repo"),
                fork=context.get("fork"),
                branch=context.get("branch"),
                commit=sha,
                evidence=str(exc),
                details={"match_key": "patch_limit", "size": exc.size, "limit": exc.limit},
                entity=context["entity"],
            ))
            errors.append({
                "stage": "content_scan_limit",
                "commit": sha,
                "message": str(exc),
            })
            added = []
        except GitError as exc:
            errors.append({"stage": "added_lines", "commit": sha, "message": str(exc)})
            added = []
        if added:
            added = [item for item in added if not ignored(item["path"])]
            for item in scan_added_lines(
                added,
                secret_config=checks["secrets"],
                risky_config=checks["risky_code"],
                redact=redact,
            ):
                findings.append(make_finding(
                    rule_id=item["rule_id"],
                    category=item["category"],
                    certainty=item["certainty"],
                    severity=item["severity"],
                    title=item["title"],
                    target_id=context["target_id"],
                    repo=context.get("repo"),
                    fork=context.get("fork"),
                    branch=context.get("branch"),
                    commit=sha,
                    path=item["path"],
                    line=item.get("line"),
                    evidence=item.get("evidence", ""),
                    details=item.get("details", {}),
                    entity=context["entity"],
                ))

    # Deduplicate by fingerprint inside this analysis unit.
    dedup: dict[str, dict[str, Any]] = {}
    for f in findings:
        dedup.setdefault(f["fingerprint"], f)
    return list(dedup.values()), errors
