"""Minimal GitHub REST client (stdlib urllib) for forks and issues."""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class GitHubError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, body: str = ""):
        super().__init__(message)
        self.status = status
        self.body = body


def resolve_token(preferred_env: str | None = None) -> str | None:
    if preferred_env and os.environ.get(preferred_env):
        return os.environ[preferred_env]
    for name in ("GITHUB_TOKEN", "GH_TOKEN", "FORKWATCH_GITHUB_TOKEN"):
        val = os.environ.get(name)
        if val:
            return val
    # Optional local convenience: reuse an existing gh CLI login if present.
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            tok = proc.stdout.decode().strip()
            if tok:
                return tok
    except Exception:
        pass
    return None


def default_api_base() -> str:
    return (os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")


class GitHubClient:
    def __init__(self, token: str | None = None, api_base: str | None = None, timeout: int = 30):
        self.token = token
        self.api_base = (api_base or default_api_base()).rstrip("/")
        self.timeout = timeout

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        body: dict[str, Any] | None = None,
        retries: int = 3,
        ok_statuses: tuple[int, ...] = (200, 201, 204, 304),
    ) -> tuple[int, dict[str, str], bytes]:
        url = path_or_url if path_or_url.startswith("http") else f"{self.api_base}{path_or_url}"
        data = None
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "forkwatch/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        attempt = 0
        while True:
            attempt += 1
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    if resp.status in ok_statuses:
                        return resp.status, hdrs, raw
                    if attempt < retries and resp.status >= 500:
                        time.sleep(2 ** (attempt - 1))
                        continue
                    raise GitHubError(
                        f"GitHub API {method} {url} returned HTTP {resp.status}",
                        status=resp.status,
                        body=raw.decode("utf-8", "replace")[:1000],
                    )
            except urllib.error.HTTPError as exc:
                raw = exc.read() if exc.fp else b""
                text = raw.decode("utf-8", "replace")
                hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
                status = exc.code
                retry_after = hdrs.get("retry-after")
                remaining = hdrs.get("x-ratelimit-remaining")
                if attempt < retries and (status >= 500 or status == 429 or (status == 403 and remaining == "0")):
                    if retry_after:
                        try:
                            delay = min(float(retry_after), 60.0)
                        except ValueError:
                            delay = 2 ** (attempt - 1)
                    elif status == 403 and remaining == "0":
                        reset = hdrs.get("x-ratelimit-reset")
                        try:
                            wait = max(0.0, float(reset) - time.time())
                        except (TypeError, ValueError):
                            wait = 30.0
                        if wait > 60:
                            raise GitHubError(
                                f"GitHub rate limit exhausted; resets in {int(wait)}s. "
                                f"Authenticate or raise the limit.",
                                status=status,
                                body=text,
                            ) from exc
                        delay = max(1.0, wait)
                    else:
                        delay = 2 ** (attempt - 1)
                    time.sleep(delay)
                    continue
                if status == 403 and remaining == "0":
                    reset = hdrs.get("x-ratelimit-reset")
                    hint = ""
                    if reset:
                        try:
                            hint = f" (resets in {max(0, int(float(reset) - time.time()))}s)"
                        except ValueError:
                            pass
                    raise GitHubError(
                        f"GitHub rate limit exhausted{hint}. Set GITHUB_TOKEN or run `gh auth login`.",
                        status=status,
                        body=text,
                    ) from exc
                raise GitHubError(
                    f"GitHub API {method} {url} failed: HTTP {status}: {text[:400]}",
                    status=status,
                    body=text,
                ) from exc
            except urllib.error.URLError as exc:
                if attempt < retries:
                    time.sleep(2 ** (attempt - 1))
                    continue
                raise GitHubError(f"GitHub API request failed: {exc}") from exc

    def get_json(self, path_or_url: str) -> Any:
        _status, _hdrs, raw = self.request("GET", path_or_url)
        if not raw:
            return None
        return json.loads(raw.decode("utf-8"))

    def get_repo(self, repo: str) -> dict[str, Any]:
        return self.get_json(f"/repos/{repo}")

    def list_forks(self, repo: str, max_forks: int = 0) -> tuple[list[dict[str, Any]], bool]:
        forks: list[dict[str, Any]] = []
        page = 1
        truncated = False
        while True:
            per_page = 100
            query = urllib.parse.urlencode({"per_page": per_page, "page": page, "sort": "newest"})
            batch = self.get_json(f"/repos/{repo}/forks?{query}")
            if not isinstance(batch, list):
                raise GitHubError(f"unexpected forks response for {repo}: {type(batch).__name__}")
            if not batch:
                break
            forks.extend(batch)
            if max_forks and len(forks) >= max_forks:
                if len(forks) > max_forks or len(batch) == per_page:
                    truncated = True
                forks = forks[:max_forks]
                break
            if len(batch) < per_page:
                break
            page += 1
        return forks, truncated

    # -- issues ------------------------------------------------------------
    def get_issue(self, repo: str, number: int) -> dict[str, Any] | None:
        try:
            status, _hdrs, raw = self.request("GET", f"/repos/{repo}/issues/{number}")
        except GitHubError as exc:
            if exc.status == 404:
                return None
            raise
        if status == 304 or not raw:
            return None
        return json.loads(raw.decode("utf-8"))

    def find_issue(self, repo: str, title: str, marker: str) -> dict[str, Any] | None:
        # Look through open issues; tracking issues are few in normal repos.
        for page in range(1, 6):
            batch = self.get_json(f"/repos/{repo}/issues?state=open&per_page=100&page={page}")
            if not isinstance(batch, list) or not batch:
                break
            for issue in batch:
                if issue.get("pull_request"):
                    continue
                body = issue.get("body") or ""
                if issue.get("title") == title or marker in body:
                    return issue
            if len(batch) < 100:
                break
        return None

    def create_issue(
        self,
        repo: str,
        *,
        title: str,
        body: str,
        labels: list[str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"title": title, "body": body}
        if labels:
            payload["labels"] = labels
        try:
            _status, _hdrs, raw = self.request("POST", f"/repos/{repo}/issues", body=payload)
        except GitHubError as exc:
            if exc.status == 422 and labels:
                payload.pop("labels", None)
                _status, _hdrs, raw = self.request("POST", f"/repos/{repo}/issues", body=payload)
            else:
                raise
        return json.loads(raw.decode("utf-8"))

    def update_issue(self, repo: str, number: int, *, title: str, body: str) -> dict[str, Any]:
        _status, _hdrs, raw = self.request(
            "PATCH", f"/repos/{repo}/issues/{number}", body={"title": title, "body": body}
        )
        return json.loads(raw.decode("utf-8")) if raw else {}

    def create_comment(self, repo: str, number: int, body: str) -> dict[str, Any]:
        _status, _hdrs, raw = self.request(
            "POST", f"/repos/{repo}/issues/{number}/comments", body={"body": body}
        )
        return json.loads(raw.decode("utf-8")) if raw else {}
