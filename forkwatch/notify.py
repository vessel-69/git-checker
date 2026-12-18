"""GitHub issue/comment and webhook notifications."""

from __future__ import annotations

import copy
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .github import GitHubClient, GitHubError, default_api_base, resolve_token
from .model import severity_at_least, sort_findings
from .report import build_summary, render_markdown

TRACKER_MARKER = "<!-- forkwatch:tracker -->"


class NotificationError(RuntimeError):
    pass


def _filtered_report(report: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    sub = copy.deepcopy(report)
    sub["findings"] = sort_findings(findings)
    old_summary = dict(report.get("summary", {}))
    new_summary = build_summary(sub["findings"])
    old_summary.update(new_summary)
    sub["summary"] = old_summary
    return sub


def notify_github(
    notify_cfg: dict[str, Any],
    config: dict[str, Any],
    state: Any,
    report: dict[str, Any],
    new_fps: set[str],
) -> str:
    gh = notify_cfg["github"]
    if not gh.get("enabled"):
        return "disabled"
    repo = gh.get("repo") or ""
    if not repo:
        for t in config["targets"]:
            if t["type"] == "github":
                repo = t["repo"]
                break
    if not repo:
        raise NotificationError("notify.github.repo is required when GitHub notifications are enabled")
    token = resolve_token(gh.get("token_env"))
    if not token:
        raise NotificationError("GitHub notifications need GITHUB_TOKEN, GH_TOKEN or `gh auth login`")
    api_base = gh.get("api_base") or default_api_base()
    client = GitHubClient(token=token, api_base=api_base, timeout=int(gh.get("timeout", 30)))
    min_sev = gh.get("min_severity", "low")
    selected = [f for f in report["findings"] if severity_at_least(f["severity"], min_sev)]
    mode = gh.get("mode", "issue")
    title = gh.get("title", "Fork Watch findings")
    labels = gh.get("labels") or []

    if mode == "comment":
        issue_number = int(gh.get("issue_number") or 0)
        if issue_number <= 0:
            raise NotificationError("notify.github.issue_number is required for mode='comment'")
        new_selected = [f for f in selected if f["fingerprint"] in new_fps]
        if not new_selected:
            return "comment skipped (no new findings)"
        sub = _filtered_report(report, new_selected)
        body = render_markdown(sub, max_findings=50, max_chars=60_000)
        client.create_comment(repo, issue_number, body)
        return f"comment posted on {repo}#{issue_number} ({len(new_selected)} new finding(s))"

    # mode == issue: upsert one tracking issue.
    issue_number = int(gh.get("issue_number") or 0)
    existing: dict[str, Any] | None = None
    if issue_number > 0:
        existing = client.get_issue(repo, issue_number)
    if existing is None:
        cached = state.get_meta(f"github_issue:{repo}")
        if cached and cached.isdigit():
            existing = client.get_issue(repo, int(cached))
    if existing is None:
        existing = client.find_issue(repo, title, TRACKER_MARKER)

    if not selected and not existing and not gh.get("post_when_clean", True):
        return "issue skipped (clean)"

    sub = _filtered_report(report, selected)
    body = render_markdown(sub, max_findings=100, max_chars=64_000, marker=TRACKER_MARKER)
    if existing:
        number = int(existing["number"])
        client.update_issue(repo, number, title=title, body=body)
        state.set_meta(f"github_issue:{repo}", str(number))
        return f"issue {repo}#{number} updated ({len(selected)} finding(s))"
    created = client.create_issue(repo, title=title, body=body, labels=labels)
    number = int(created["number"])
    state.set_meta(f"github_issue:{repo}", str(number))
    return f"issue {repo}#{number} created ({len(selected)} finding(s))"


def _detect_webhook_format(url: str, configured: str) -> str:
    if configured != "auto":
        return configured
    host = urllib.parse.urlparse(url).hostname or ""
    if host.endswith("slack.com"):
        return "slack"
    if host.endswith("discord.com") or host.endswith("discordapp.com"):
        return "discord"
    return "generic"


def _post_webhook(url: str, payload: dict[str, Any], timeout: int, retries: int = 3) -> None:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "forkwatch/1.0"}
    attempt = 0
    while True:
        attempt += 1
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    return
                raise NotificationError(f"webhook returned HTTP {resp.status}")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:300] if exc.fp else ""
            if attempt < retries and (exc.code >= 500 or exc.code == 429):
                time.sleep(2 ** (attempt - 1))
                continue
            raise NotificationError(f"webhook HTTP {exc.code}: {body}") from exc
        except urllib.error.URLError as exc:
            if attempt < retries:
                time.sleep(2 ** (attempt - 1))
                continue
            raise NotificationError(f"webhook request failed: {exc}") from exc


def notify_webhook(
    notify_cfg: dict[str, Any],
    report: dict[str, Any],
    new_fps: set[str],
) -> str:
    wh = notify_cfg["webhook"]
    if not wh.get("enabled"):
        return "disabled"
    url = ""
    if wh.get("url_env"):
        url = os.environ.get(str(wh["url_env"]), "")
    if not url and wh.get("url"):
        url = str(wh["url"])
    if not url:
        raise NotificationError(
            f"webhook URL not configured (set env {wh.get('url_env')!r} or notify.webhook.url)"
        )
    min_sev = wh.get("min_severity", "high")
    selected = [f for f in report["findings"] if severity_at_least(f["severity"], min_sev)]
    if wh.get("only_new", True):
        selected = [f for f in selected if f["fingerprint"] in new_fps]
    if not selected:
        return "webhook skipped (no matching new findings)"
    fmt = _detect_webhook_format(url, wh.get("format", "auto"))
    sub = _filtered_report(report, selected)
    if fmt == "discord":
        text = render_markdown(sub, max_findings=20, max_chars=1900)
        payload: dict[str, Any] = {"content": text, "allowed_mentions": {"parse": []}}
    elif fmt == "slack":
        text = render_markdown(sub, max_findings=50, max_chars=35_000)
        payload = {"text": text}
    else:
        text = render_markdown(sub, max_findings=50, max_chars=10_000)
        payload = {
            "event": "forkwatch.findings",
            "run_id": report["run_id"],
            "generated_at": report["generated_at"],
            "summary": sub["summary"],
            "targets": sub["targets"],
            "findings": sub["findings"],
            "text": text,
        }
    _post_webhook(url, payload, timeout=int(wh.get("timeout", 15)))
    return f"webhook sent ({fmt}, {len(selected)} finding(s))"
