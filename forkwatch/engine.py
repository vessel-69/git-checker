"""Scan orchestration: GitHub fork auditing, local repo auditing, state, reports."""

from __future__ import annotations

import copy
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import compile_glob
from .github import GitHubClient, GitHubError, default_api_base, resolve_token
from .gitutil import GitError, commit_exists, git_env_for_url, is_ancestor, is_git_repo, list_refs, run_git
from .gitscan import (
    analyze_commits,
    commit_metadata,
    fetch_fork,
    fetch_upstream,
    get_blob_text,
    list_fork_refs,
    list_upstream_refs,
    range_commits,
    rev_count,
    safe_alias,
    unique_commits_fork,
    unique_commits_local,
)
from .model import make_finding, severity_at_least, sort_findings
from .notify import notify_github, notify_webhook
from .report import brief_console_summary, build_report, render_markdown, report_json
from .state import State


def utc_now() -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ"), now.strftime("%Y%m%dT%H%M%SZ")


def detect_ref_rewrites(
    cache: Path,
    old_refs: dict[str, str],
    old_present: set[str],
    new_refs: dict[str, str],
    *,
    rule_id: str,
    title_prefix: str,
    target_id: str,
    repo: str | None,
    fork: str | None,
    entity: str,
    branch_for_ref,
    timeout: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare consecutive ref snapshots. Any update that is not a
    fast-forward (old head is not an ancestor of new head) is a history
    rewrite / force-push. This is an exact git graph fact.

    old_refs may include tombstones for branches deleted in the previous
    snapshot (old_present excludes them), so delete-and-recreate rewrite
    attempts are still compared against the last known head.
    """
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for ref, new_sha in new_refs.items():
        old_sha = old_refs.get(ref)
        if not old_sha or old_sha == new_sha:
            continue
        reappeared = ref not in old_present
        branch = branch_for_ref(ref)
        if not commit_exists(cache, old_sha, timeout=min(timeout, 60)):
            findings.append(make_finding(
                rule_id="REF_UPDATE_UNVERIFIABLE",
                category="history",
                certainty="exact",
                severity="medium",
                title="Ref updated but old commit is unavailable; fast-forward check impossible",
                target_id=target_id,
                repo=repo,
                fork=fork,
                branch=branch,
                commit=new_sha,
                evidence=f"{ref}: {old_sha} -> {new_sha} (old object missing locally)",
                details={
                    "match_key": f"{ref}:{old_sha}->{new_sha}",
                    "ref": ref,
                    "old_head": old_sha,
                    "new_head": new_sha,
                    "reappeared_after_deletion": reappeared,
                    "reason": "old commit object unavailable",
                },
                entity=entity,
            ))
            errors.append({
                "stage": "history_rewrite_check",
                "ref": ref,
                "commit": new_sha,
                "message": f"old commit {old_sha} unavailable in cache; fast-forward check impossible",
            })
            continue
        try:
            ancestor = is_ancestor(cache, old_sha, new_sha, timeout=min(timeout, 120))
        except GitError as exc:
            errors.append({
                "stage": "history_rewrite_check",
                "ref": ref,
                "commit": new_sha,
                "message": str(exc),
            })
            continue
        if ancestor:
            continue
        dropped = 0
        try:
            dropped = rev_count(cache, [old_sha, f"^{new_sha}"], timeout=min(timeout, 120))
        except (GitError, ValueError):
            dropped = 0
        findings.append(make_finding(
            rule_id=rule_id,
            category="history",
            certainty="exact",
            severity="high",
            title=f"{title_prefix}: non-fast-forward update on {branch}",
            target_id=target_id,
            repo=repo,
            fork=fork,
            branch=branch,
            commit=new_sha,
            evidence=(
                f"{ref}: {old_sha} -> {new_sha}; old head is not an ancestor of new head; "
                f"commits dropped from old history: {dropped}"
                + ("; branch reappeared after deletion" if reappeared else "")
            ),
            details={
                "match_key": f"{ref}:{old_sha}->{new_sha}",
                "ref": ref,
                "old_head": old_sha,
                "new_head": new_sha,
                "dropped_commits": dropped,
                "reappeared_after_deletion": reappeared,
            },
            entity=entity,
            persistent=True,
        ))
    return findings, errors


class Scanner:
    def __init__(self, config: dict[str, Any], *, allow_partial: bool = False):
        self.config = config
        self.settings = config["settings"]
        self.checks = config["checks"]
        self.allow_partial = bool(allow_partial or self.settings.get("allow_partial"))
        self.timeout = int(self.settings.get("git_timeout", 300))
        self.cache_root = Path(self.settings["cache_dir"])

    # ------------------------------------------------------------------
    def scan_github_target(
        self,
        target: dict[str, Any],
        state: State,
        client: GitHubClient,
        now_iso: str,
    ) -> dict[str, Any]:
        target_id = target["id"]
        repo = target["repo"]
        result: dict[str, Any] = {
            "id": target_id,
            "type": "github",
            "repo": repo,
            "status": "ok",
            "stats": {
                "forks_total": 0,
                "forks_scanned": 0,
                "forks_skipped_ignored": 0,
                "forks_with_unique_commits": 0,
                "branches_scanned": 0,
                "commits_scanned": 0,
            },
            "warnings": [],
            "errors": [],
        }
        findings: list[dict[str, Any]] = []
        entity_ok: set[tuple[str, str]] = set()
        try:
            info = client.get_repo(repo)
            default_branch = str(info.get("default_branch") or "")
            if not default_branch:
                raise GitHubError(f"repository {repo} has no default_branch in API response")
            upstream_url = target.get("clone_url") or info.get("clone_url") or f"https://github.com/{repo}.git"
            cache = self.cache_root / "repos" / f"{safe_alias(repo)}.git"
            warnings = fetch_upstream(cache, upstream_url, client.token, self.timeout)
            result["warnings"].extend(warnings)
            git_env = git_env_for_url(upstream_url, client.token)
            upstream_refs = list_upstream_refs(cache)
            if default_branch not in upstream_refs:
                raise GitHubError(
                    f"upstream default branch {default_branch!r} missing after fetch (got {len(upstream_refs)} branches)"
                )
            # Upstream history-rewrite detection.
            old_up_refs, old_up_present = state.get_refs_state(target_id, "upstream")
            up_findings, up_errors = detect_ref_rewrites(
                cache,
                old_up_refs,
                old_up_present,
                upstream_refs,
                rule_id="UPSTREAM_HISTORY_REWRITE",
                title_prefix="Upstream history rewritten",
                target_id=target_id,
                repo=repo,
                fork=None,
                entity=target_id,
                branch_for_ref=lambda ref: ref,
                timeout=self.timeout,
            )
            findings.extend(up_findings)
            result["errors"].extend(up_errors)
            if not up_errors:
                entity_ok.add((target_id, target_id))
            state.set_refs(target_id, "upstream", upstream_refs, now_iso)

            forks, truncated = client.list_forks(repo, max_forks=int(target.get("max_forks", 0) or 0))
            result["stats"]["forks_total"] = len(forks)
            if truncated:
                result["errors"].append({
                    "stage": "list_forks",
                    "message": (
                        f"fork list truncated by max_forks={target.get('max_forks')}; "
                        "not all forks were scanned"
                    ),
                })

            ignore_patterns = [compile_glob(p) for p in (target.get("ignore_forks") or [])]
            selected_forks: list[dict[str, Any]] = []
            for fork in forks:
                full_name = str(fork.get("full_name") or "")
                if not full_name:
                    result["errors"].append({"stage": "list_forks", "message": "fork entry without full_name"})
                    continue
                if any(rx.match(full_name) for rx in ignore_patterns):
                    result["stats"]["forks_skipped_ignored"] += 1
                    continue
                selected_forks.append(fork)

            scan_branches = target.get("scan_branches", "all")
            workers = int(self.settings.get("max_workers", 4))
            # Parallel network fetch (one refspec per fork), then sequential
            # analysis so lazy blob fetches never race on the object store.
            fetched: list[tuple[dict[str, Any], str | None]] = []
            if selected_forks:
                with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                    future_map = {}
                    for fork in selected_forks:
                        full_name = str(fork["full_name"])
                        alias = safe_alias(full_name)
                        url = fork.get("clone_url") or f"https://github.com/{full_name}.git"
                        fb = str(fork.get("default_branch") or default_branch)
                        fut = pool.submit(
                            fetch_fork,
                            cache,
                            url,
                            alias,
                            default_branch=fb,
                            scan_branches=scan_branches,
                            token=client.token,
                            timeout=self.timeout,
                        )
                        future_map[fut] = fork
                    for fut in as_completed(future_map):
                        fork = future_map[fut]
                        try:
                            fut.result()
                            fetched.append((fork, None))
                        except Exception as exc:
                            fetched.append((fork, str(exc)))
            # Preserve API order for deterministic reports.
            order = {str(f["full_name"]): i for i, f in enumerate(selected_forks)}
            fetched.sort(key=lambda pair: order.get(str(pair[0]["full_name"]), 0))

            for fork, fetch_error in fetched:
                full_name = str(fork["full_name"])
                alias = safe_alias(full_name)
                fork_errors: list[dict[str, Any]] = []
                if fetch_error:
                    result["errors"].append({
                        "stage": "fetch_fork",
                        "fork": full_name,
                        "message": fetch_error,
                    })
                    continue
                refs = list_fork_refs(cache, alias)
                if not refs:
                    result["errors"].append({
                        "stage": "fetch_fork",
                        "fork": full_name,
                        "message": "no branch refs fetched from fork",
                    })
                    continue
                fb = str(fork.get("default_branch") or default_branch)
                if fb not in refs:
                    result["errors"].append({
                        "stage": "fetch_fork",
                        "fork": full_name,
                        "message": f"default branch {fb!r} not present in fetched refs",
                    })
                    continue

                old_fork_refs, old_fork_present = state.get_refs_state(target_id, f"fork:{full_name}")
                rw_findings, rw_errors = detect_ref_rewrites(
                    cache,
                    old_fork_refs,
                    old_fork_present,
                    refs,
                    rule_id="FORK_HISTORY_REWRITE",
                    title_prefix="Fork history rewritten",
                    target_id=target_id,
                    repo=repo,
                    fork=full_name,
                    entity=full_name,
                    branch_for_ref=lambda ref: ref,
                    timeout=self.timeout,
                )
                findings.extend(rw_findings)
                fork_errors.extend(rw_errors)
                state.set_refs(target_id, f"fork:{full_name}", refs, now_iso)

                fork_unique = False
                for branch, head_sha in sorted(refs.items()):
                    ref = f"refs/remotes/forks/{alias}/{branch}"
                    result["stats"]["branches_scanned"] += 1
                    try:
                        unique = unique_commits_fork(cache, ref, timeout=self.timeout)
                    except GitError as exc:
                        fork_errors.append({
                            "stage": "rev_list",
                            "fork": full_name,
                            "branch": branch,
                            "message": str(exc),
                        })
                        continue
                    if not unique:
                        continue
                    fork_unique = True
                    baseline_branch = branch if branch in upstream_refs else default_branch
                    baseline_ref = f"refs/remotes/upstream/{baseline_branch}"
                    try:
                        behind = rev_count(cache, [f"{ref}..{baseline_ref}"], timeout=self.timeout)
                        ahead = rev_count(cache, [f"{baseline_ref}..{ref}"], timeout=self.timeout)
                    except (GitError, ValueError) as exc:
                        behind = ahead = None
                        fork_errors.append({
                            "stage": "divergence_count",
                            "fork": full_name,
                            "branch": branch,
                            "message": str(exc),
                        })
                    try:
                        metas = commit_metadata(cache, unique, timeout=self.timeout)
                    except GitError as exc:
                        fork_errors.append({
                            "stage": "commit_metadata",
                            "fork": full_name,
                            "branch": branch,
                            "message": str(exc),
                        })
                        continue
                    result["stats"]["commits_scanned"] += len(metas)
                    context = {
                        "target_id": target_id,
                        "repo": repo,
                        "fork": full_name,
                        "branch": branch,
                        "entity": full_name,
                    }
                    shown_commits = unique[:200]
                    findings.append(make_finding(
                        rule_id="FORK_UNIQUE_COMMITS",
                        category="divergence",
                        certainty="exact",
                        severity="info",
                        title=f"Fork branch {branch} has commits not present in upstream refs",
                        target_id=target_id,
                        repo=repo,
                        fork=full_name,
                        branch=branch,
                        evidence=(
                            f"{full_name}:{branch} head {head_sha}; {len(unique)} commit(s) not reachable "
                            f"from any upstream branch (baseline upstream/{baseline_branch}; "
                            f"ahead_of_baseline={ahead}; behind_baseline={behind})"
                        ),
                        details={
                            "match_key": "fork_unique_summary",
                            "head": head_sha,
                            "baseline": f"upstream/{baseline_branch}",
                            "unique_count": len(unique),
                            "ahead_of_baseline": ahead,
                            "behind_baseline": behind,
                            "unique_commits": shown_commits,
                            "unique_commits_truncated": len(unique) > len(shown_commits),
                        },
                        entity=full_name,
                    ))
                    cfindings, cerrors = analyze_commits(
                        cache,
                        metas,
                        context,
                        self.checks,
                        self.settings,
                        ignore_paths=target.get("ignore_paths"),
                        git_env=git_env,
                    )
                    findings.extend(cfindings)
                    for err in cerrors:
                        err = dict(err)
                        err["fork"] = full_name
                        err["branch"] = branch
                        fork_errors.append(err)
                if fork_unique:
                    result["stats"]["forks_with_unique_commits"] += 1
                result["stats"]["forks_scanned"] += 1
                if fork_errors:
                    result["errors"].extend(fork_errors)
                else:
                    entity_ok.add((target_id, full_name))

            # If the fork enumeration was complete (not truncated, no listing
            # error), resolve active findings for forks that no longer exist or
            # are now ignored. Forks still listed but failing to fetch remain in
            # keep_entities and keep their findings active.
            fork_list_complete = not truncated and not any(
                e.get("stage") == "list_forks" for e in result["errors"]
            )
            if fork_list_complete:
                keep_entities = {target_id} | {
                    str(f.get("full_name")) for f in selected_forks if f.get("full_name")
                }
                state.resolve_missing_entities(target_id, keep_entities, now_iso)

            if result["errors"]:
                result["status"] = "partial"
        except Exception as exc:
            result["status"] = "error"
            result["errors"].append({"stage": "target", "message": str(exc)})
        result["_findings"] = findings
        result["_entity_ok"] = entity_ok
        return result

    # ------------------------------------------------------------------
    def _local_heads(self, path: str) -> dict[str, str]:
        proc = run_git(
            ["for-each-ref", "--format=%(refname)%00%(objectname)", "refs/heads"],
            cwd=path,
            timeout=self.timeout,
        )
        heads: dict[str, str] = {}
        for line in proc.stdout.decode("utf-8", "replace").splitlines():
            if "\x00" not in line:
                continue
            ref, sha = line.split("\x00", 1)
            heads[ref] = sha
        return heads

    def _resolve(self, path: str, rev: str) -> str | None:
        proc = run_git(
            ["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
            cwd=path,
            timeout=min(self.timeout, 60),
            check=False,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout.decode().strip()

    def _symbolic_ref(self, path: str, rev: str) -> str | None:
        proc = run_git(
            ["rev-parse", "--symbolic-full-name", rev],
            cwd=path,
            timeout=min(self.timeout, 60),
            check=False,
        )
        if proc.returncode != 0:
            return None
        name = proc.stdout.decode().strip()
        return name or None

    def scan_local_target(
        self,
        target: dict[str, Any],
        state: State,
        now_iso: str,
    ) -> dict[str, Any]:
        target_id = target["id"]
        path = target["path"]
        result: dict[str, Any] = {
            "id": target_id,
            "type": "local",
            "path": path,
            "status": "ok",
            "stats": {
                "branches_scanned": 0,
                "commits_scanned": 0,
                "scope": "",
            },
            "warnings": [],
            "errors": [],
        }
        findings: list[dict[str, Any]] = []
        entity_ok: set[tuple[str, str]] = set()
        try:
            if not is_git_repo(path, timeout=min(self.timeout, 30)):
                raise GitError(f"not a git repository: {path}")
            heads = self._local_heads(path)
            old_heads, old_heads_present = state.get_refs_state(target_id, "local_heads")
            rw_findings, rw_errors = detect_ref_rewrites(
                Path(path),
                old_heads,
                old_heads_present,
                heads,
                rule_id="LOCAL_HISTORY_REWRITE",
                title_prefix="Local branch history rewritten",
                target_id=target_id,
                repo=path,
                fork=None,
                entity=target_id,
                branch_for_ref=lambda ref: ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref,
                timeout=self.timeout,
            )
            findings.extend(rw_findings)
            result["errors"].extend(rw_errors)
            state.set_refs(target_id, "local_heads", heads, now_iso)

            baseline_cfg = str(target.get("baseline") or "").strip()
            range_cfg = str(target.get("range") or "").strip()
            if not baseline_cfg and not range_cfg:
                for candidate in ("origin/HEAD", "upstream/HEAD"):
                    sha = self._resolve(path, candidate)
                    if sha:
                        baseline_cfg = candidate
                        break
                if not baseline_cfg:
                    raise GitError(
                        "local target needs one of 'baseline', 'range', or a remote HEAD (origin/HEAD or upstream/HEAD)"
                    )
            baseline_sha = None
            if baseline_cfg:
                baseline_sha = self._resolve(path, baseline_cfg)
                if not baseline_sha:
                    raise GitError(f"cannot resolve local baseline ref {baseline_cfg!r}")
                baseline_full = self._symbolic_ref(path, baseline_cfg)
                # Local branch baselines are already snapshotted under
                # local_heads; only snapshot non-local-branch baselines
                # (e.g. refs/remotes/origin/main) separately to avoid dupes.
                if baseline_full and not baseline_full.startswith("refs/heads/"):
                    old_base, old_base_present = state.get_refs_state(target_id, "local_baseline")
                    new_base = {baseline_full: baseline_sha}
                    base_findings, base_errors = detect_ref_rewrites(
                        Path(path),
                        old_base,
                        old_base_present,
                        new_base,
                        rule_id="BASELINE_HISTORY_REWRITE",
                        title_prefix="Baseline history rewritten",
                        target_id=target_id,
                        repo=path,
                        fork=None,
                        entity=target_id,
                        branch_for_ref=lambda ref: ref,
                        timeout=self.timeout,
                    )
                    findings.extend(base_findings)
                    result["errors"].extend(base_errors)
                    state.set_refs(target_id, "local_baseline", new_base, now_iso)
                result["stats"]["scope"] = f"baseline={baseline_cfg} ({baseline_sha[:12]})"
                branch_specs = target.get("branches") or ["HEAD"]
                if branch_specs == ["*"] or "*" in branch_specs:
                    resolved_branches = [(ref[len("refs/heads/"):], sha) for ref, sha in sorted(heads.items())]
                else:
                    resolved_branches = []
                    for spec in branch_specs:
                        sha = self._resolve(path, str(spec))
                        if not sha:
                            result["errors"].append({
                                "stage": "resolve_branch",
                                "branch": str(spec),
                                "message": f"cannot resolve branch {spec!r}",
                            })
                            continue
                        resolved_branches.append((str(spec), sha))
                seen_branches: set[tuple[str, str]] = set()
                for branch, sha in resolved_branches:
                    key = (branch, sha)
                    if key in seen_branches:
                        continue
                    seen_branches.add(key)
                    result["stats"]["branches_scanned"] += 1
                    try:
                        unique = unique_commits_local(path, sha, baseline_sha, timeout=self.timeout)
                    except GitError as exc:
                        result["errors"].append({
                            "stage": "rev_list",
                            "branch": branch,
                            "message": str(exc),
                        })
                        continue
                    if not unique:
                        continue
                    try:
                        metas = commit_metadata(Path(path), unique, timeout=self.timeout)
                    except GitError as exc:
                        result["errors"].append({
                            "stage": "commit_metadata",
                            "branch": branch,
                            "message": str(exc),
                        })
                        continue
                    result["stats"]["commits_scanned"] += len(metas)
                    context = {
                        "target_id": target_id,
                        "repo": path,
                        "fork": None,
                        "branch": branch,
                        "entity": target_id,
                    }
                    findings.append(make_finding(
                        rule_id="LOCAL_BRANCH_UNIQUE_COMMITS",
                        category="divergence",
                        certainty="exact",
                        severity="info",
                        title=f"Local branch {branch} has commits not in baseline {baseline_cfg}",
                        target_id=target_id,
                        repo=path,
                        fork=None,
                        branch=branch,
                        evidence=(
                            f"{path} {branch}@{sha}; {len(unique)} commit(s) not reachable from "
                            f"baseline {baseline_cfg} ({baseline_sha})"
                        ),
                        details={
                            "match_key": "local_unique_summary",
                            "head": sha,
                            "baseline": baseline_cfg,
                            "baseline_sha": baseline_sha,
                            "unique_count": len(unique),
                            "unique_commits": unique[:200],
                            "unique_commits_truncated": len(unique) > 200,
                        },
                        entity=target_id,
                    ))
                    cfindings, cerrors = analyze_commits(
                        Path(path),
                        metas,
                        context,
                        self.checks,
                        self.settings,
                        ignore_paths=target.get("ignore_paths"),
                    )
                    findings.extend(cfindings)
                    for err in cerrors:
                        err = dict(err)
                        err["branch"] = branch
                        result["errors"].append(err)
            if range_cfg:
                result["stats"]["scope"] = f"range={range_cfg}"
                try:
                    shas = range_commits(path, range_cfg, timeout=self.timeout)
                    metas = commit_metadata(Path(path), shas, timeout=self.timeout)
                except GitError as exc:
                    result["errors"].append({"stage": "history_range", "message": str(exc)})
                    metas = []
                result["stats"]["commits_scanned"] += len(metas)
                if metas:
                    context = {
                        "target_id": target_id,
                        "repo": path,
                        "fork": None,
                        "branch": range_cfg,
                        "entity": target_id,
                    }
                    cfindings, cerrors = analyze_commits(
                        Path(path),
                        metas,
                        context,
                        self.checks,
                        self.settings,
                        ignore_paths=target.get("ignore_paths"),
                    )
                    findings.extend(cfindings)
                    result["errors"].extend(cerrors)
            if result["errors"]:
                result["status"] = "partial"
            else:
                entity_ok.add((target_id, target_id))
        except Exception as exc:
            result["status"] = "error"
            result["errors"].append({"stage": "target", "message": str(exc)})
        result["_findings"] = findings
        result["_entity_ok"] = entity_ok
        return result

    # ------------------------------------------------------------------
    def run(
        self,
        *,
        target_filter: set[str] | None = None,
        strict_exact_override: bool | None = None,
        no_notify: bool = False,
        json_path: str | None = None,
        md_path: str | None = None,
        output_dir: str | None = None,
    ) -> tuple[dict[str, Any], int, str, str]:
        now_iso, stamp = utc_now()
        run_id = f"{stamp}-{secrets.token_hex(3)}"
        strict_exact = (
            bool(strict_exact_override)
            if strict_exact_override is not None
            else bool(self.settings.get("strict_exact"))
        )
        state = State(self.settings["state_db"])
        token = resolve_token(self.settings.get("token_env"))
        targets_cfg = self.config["targets"]
        if target_filter:
            targets_cfg = [t for t in targets_cfg if t["id"] in target_filter]
            if not targets_cfg:
                state.close()
                raise ValueError(f"no targets matched --target {sorted(target_filter)}")

        target_results: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        entity_ok: set[tuple[str, str]] = set()
        scan_errors: list[dict[str, Any]] = []
        try:
            for target in targets_cfg:
                if target["type"] == "github":
                    api_base = target.get("api_base") or default_api_base()
                    client = GitHubClient(token=token, api_base=api_base)
                    res = self.scan_github_target(target, state, client, now_iso)
                else:
                    res = self.scan_local_target(target, state, now_iso)
                findings = res.pop("_findings")
                eok = res.pop("_entity_ok")
                all_findings.extend(findings)
                entity_ok.update(eok)
                target_results.append(res)
                for err in res["errors"]:
                    e = dict(err)
                    e["target_id"] = target["id"]
                    scan_errors.append(e)

            # Deduplicate all findings across targets by fingerprint.
            dedup: dict[str, dict[str, Any]] = {}
            for f in sort_findings(all_findings):
                dedup.setdefault(f["fingerprint"], f)
            all_findings = list(dedup.values())

            new_fps = state.upsert_findings(
                all_findings,
                run_id,
                now_iso,
                int(self.settings.get("rewrite_event_ttl_days", 7)),
            )
            state.finalize_findings(set(dedup.keys()), run_id, entity_ok, now_iso)
            selected_ids = {t["id"] for t in targets_cfg}
            active = state.active_findings(target_ids=selected_ids)
            reported = [f for f in active if (not strict_exact or f["certainty"] == "exact")]
            reported = sort_findings(reported)

            report = build_report(
                run_id=run_id,
                generated_at=now_iso,
                config=self.config,
                strict_exact=strict_exact,
                targets=target_results,
                findings=reported,
                scan_errors=scan_errors,
            )

            notification_status: dict[str, str] = {}
            notify_errors: list[str] = []
            if not no_notify:
                for name, fn in (
                    ("github", lambda: notify_github(self.config["notify"], self.config, state, report, new_fps)),
                    ("webhook", lambda: notify_webhook(self.config["notify"], report, new_fps)),
                ):
                    try:
                        notification_status[name] = fn()
                    except Exception as exc:
                        notification_status[name] = f"error: {exc}"
                        notify_errors.append(f"{name}: {exc}")
            report["notifications"] = notification_status

            # Write reports.
            if output_dir:
                out_dir = Path(output_dir).expanduser().resolve()
            else:
                out_dir = Path(self.settings["report_dir"])
            out_dir.mkdir(parents=True, exist_ok=True)
            json_out = Path(json_path).expanduser().resolve() if json_path else out_dir / "forkwatch-report.json"
            md_out = Path(md_path).expanduser().resolve() if md_path else out_dir / "forkwatch-report.md"
            json_out.parent.mkdir(parents=True, exist_ok=True)
            md_out.parent.mkdir(parents=True, exist_ok=True)
            json_text = report_json(report)
            md_text = render_markdown(report)
            _atomic_write(json_out, json_text)
            _atomic_write(md_out, md_text)

            exit_code = 0
            threshold = self.settings.get("fail_on_severity", "high")
            if any(severity_at_least(f["severity"], threshold) for f in reported):
                exit_code = 2
            if notify_errors:
                exit_code = 3
            elif scan_errors and not self.allow_partial:
                exit_code = 3
            return report, exit_code, str(json_out), str(md_out)
        finally:
            state.close()


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
