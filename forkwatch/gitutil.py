"""Small, dependency-free wrappers around the git CLI."""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path
from typing import Iterable


class GitError(RuntimeError):
    def __init__(self, message: str, args: list[str] | None = None, returncode: int | None = None):
        super().__init__(message)
        self.args_list = args or []
        self.returncode = returncode


def git_env_for_url(url: str, token: str | None) -> dict[str, str]:
    """Return an environment with an HTTP auth header only for GitHub HTTPS."""
    env = os.environ.copy()
    # Never leak prompts in automation.
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    if not token or not url.startswith(("https://", "http://")):
        return env
    # Restrict credentials to GitHub hosts (including enterprise wildcard is
    # opt-in by putting the token in the env for that run).
    host_ok = "github.com" in url or os.environ.get("FORKWATCH_TOKEN_ALL_HOSTS") == "1"
    if not host_ok:
        return env
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    count = int(env.get("GIT_CONFIG_COUNT", "0") or "0")
    env["GIT_CONFIG_COUNT"] = str(count + 1)
    env[f"GIT_CONFIG_KEY_{count}"] = "http.extraHeader"
    env[f"GIT_CONFIG_VALUE_{count}"] = f"Authorization: basic {basic}"
    return env


def run_git(
    args: list[str],
    cwd: str | os.PathLike[str] | None = None,
    *,
    env: dict[str, str] | None = None,
    timeout: int = 300,
    check: bool = True,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    cmd = ["git", "-c", "core.quotePath=false", *args]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git timed out after {timeout}s: {' '.join(args[:4])}", args=args) from exc
    except OSError as exc:
        raise GitError(f"failed to execute git: {exc}", args=args) from exc
    if check and proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        raise GitError(
            f"git exited {proc.returncode}: {stderr[:800] or 'no stderr'}",
            args=args,
            returncode=proc.returncode,
        )
    return proc


def git_text(
    args: list[str],
    cwd: str | os.PathLike[str] | None = None,
    **kwargs,
) -> str:
    proc = run_git(args, cwd, **kwargs)
    return proc.stdout.decode("utf-8", "replace")


def is_git_repo(path: str | os.PathLike[str], timeout: int = 30) -> bool:
    try:
        proc = run_git(["rev-parse", "--git-dir"], cwd=Path(path), timeout=timeout, check=False)
        return proc.returncode == 0
    except GitError:
        return False


def ensure_bare_cache(cache: Path) -> None:
    cache.mkdir(parents=True, exist_ok=True)
    if not (cache / "HEAD").exists():
        run_git(["init", "--bare", "--quiet", str(cache)], timeout=60)
    # Only one ref-update writer at a time for the upstream namespace, and no
    # background auto-gc while workers fetch.
    run_git(["config", "gc.auto", "0"], cwd=cache, timeout=30)
    run_git(["config", "fetch.writeCommitGraph", "false"], cwd=cache, timeout=30)


def ensure_remote(cache: Path, name: str, url: str, timeout: int = 60) -> None:
    proc = run_git(["remote", "get-url", name], cwd=cache, timeout=timeout, check=False)
    if proc.returncode == 0:
        current = proc.stdout.decode("utf-8", "replace").strip()
        if current != url:
            run_git(["remote", "set-url", name, url], cwd=cache, timeout=timeout)
    else:
        run_git(["remote", "add", name, url], cwd=cache, timeout=timeout)


def update_refs_delete(cache: Path, refs: Iterable[str], timeout: int = 60) -> None:
    refs = list(refs)
    if not refs:
        return
    payload = "".join(f"delete {ref}\n" for ref in refs).encode()
    run_git(["update-ref", "--stdin"], cwd=cache, timeout=timeout, input_bytes=payload)


def list_refs(cache: Path, prefix: str, timeout: int = 60) -> dict[str, str]:
    """Return {branch_name: sha} for refs under prefix (prefix ends with /)."""
    proc = run_git(
        ["for-each-ref", "--format=%(refname)%00%(objectname)", prefix],
        cwd=cache,
        timeout=timeout,
    )
    refs: dict[str, str] = {}
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if "\x00" not in line:
            continue
        refname, sha = line.split("\x00", 1)
        if refname.startswith(prefix):
            refs[refname[len(prefix):]] = sha
    return refs


def ref_exists(cache: Path, ref: str, timeout: int = 30) -> bool:
    return run_git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], cwd=cache, timeout=timeout, check=False).returncode == 0


def resolve_commit(cache: Path, rev: str, timeout: int = 30) -> str | None:
    proc = run_git(["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"], cwd=cache, timeout=timeout, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout.decode().strip()


def commit_exists(cache: Path, sha: str, timeout: int = 30) -> bool:
    return run_git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=cache, timeout=timeout, check=False).returncode == 0


def is_ancestor(cache: Path, older: str, newer: str, timeout: int = 60) -> bool:
    proc = run_git(["merge-base", "--is-ancestor", older, newer], cwd=cache, timeout=timeout, check=False)
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    stderr = proc.stderr.decode("utf-8", "replace").strip()
    raise GitError(f"git merge-base --is-ancestor failed: {stderr[:400]}", returncode=proc.returncode)


def rev_list(cache: Path, args: list[str], timeout: int = 120) -> list[str]:
    proc = run_git(["rev-list", *args], cwd=cache, timeout=timeout)
    return [line.strip() for line in proc.stdout.decode().splitlines() if line.strip()]


def rev_count(cache: Path, args: list[str], timeout: int = 120) -> int:
    proc = run_git(["rev-list", "--count", *args], cwd=cache, timeout=timeout)
    try:
        return int(proc.stdout.decode().strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        raise GitError("could not parse git rev-list --count output", args=args) from exc
