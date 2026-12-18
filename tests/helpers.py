import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def git(cwd, *args, env=None, check=True):
    full_env = os.environ.copy()
    full_env.setdefault("GIT_TERMINAL_PROMPT", "0")
    if env:
        full_env.update(env)
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=full_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode()}")
    return proc


def init_repo(path: Path, *, branch: str = "main") -> Path:
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", branch)
    git(path, "config", "user.name", "Dev")
    git(path, "config", "user.email", "dev@example.com")
    return path


def write_files(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = Path(repo) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def commit(
    repo: Path,
    files: dict[str, str] | None,
    message: str,
    *,
    author_email: str | None = None,
    committer_email: str | None = None,
    author_date: str | None = None,
    committer_date: str | None = None,
    allow_empty: bool = False,
) -> str:
    if files:
        write_files(repo, files)
        git(repo, "add", "-A")
    env = {}
    if author_email:
        env["GIT_AUTHOR_EMAIL"] = author_email
    if committer_email:
        env["GIT_COMMITTER_EMAIL"] = committer_email
    if author_date:
        env["GIT_AUTHOR_DATE"] = author_date
    if committer_date:
        env["GIT_COMMITTER_DATE"] = committer_date
    args = ["commit", "-q", "-m", message]
    if allow_empty:
        args.append("--allow-empty")
    git(repo, *args, env=env)
    return git(repo, "rev-parse", "HEAD").stdout.decode().strip()


def branch(repo: Path, name: str) -> None:
    git(repo, "checkout", "-q", "-b", name)


def checkout(repo: Path, name: str) -> None:
    git(repo, "checkout", "-q", name)


def clone(src: Path, dest: Path) -> Path:
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    git(dest.parent, "clone", "-q", str(src), str(dest))
    git(dest, "config", "user.name", "Forker")
    git(dest, "config", "user.email", "forker@example.com")
    return dest


class FakeGitHub:
    """Tiny in-process GitHub API + webhook server for offline e2e tests."""

    def __init__(self):
        self.repos = {}
        self.forks = {}
        self.issues = {}
        self.comments = []
        self.webhooks = []
        self.next_issue = 1
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, payload=None):
                raw = b"" if payload is None else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if raw:
                    self.wfile.write(raw)

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length).decode()) if length else {}

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                parts = [p for p in path.split("/") if p]
                if path.startswith("/repos/"):
                    repo = "/".join(parts[1:3])
                    rest = parts[3:]
                    if not rest:
                        info = outer.repos.get(repo)
                        if info is None:
                            return self._send(404, {"message": "Not Found"})
                        return self._send(200, info)
                    if rest == ["forks"]:
                        return self._send(200, outer.forks.get(repo, []))
                    if rest == ["issues"]:
                        return self._send(200, list(outer.issues.values()))
                    if len(rest) == 2 and rest[0] == "issues":
                        issue = outer.issues.get(int(rest[1]))
                        if issue is None:
                            return self._send(404, {"message": "Not Found"})
                        return self._send(200, issue)
                return self._send(404, {"message": "Not Found"})

            def do_POST(self):
                path = self.path.split("?", 1)[0]
                body = self._body()
                if path == "/webhook":
                    outer.webhooks.append(body)
                    return self._send(200, {"ok": True})
                parts = [p for p in path.split("/") if p]
                if len(parts) >= 4 and parts[0] == "repos" and parts[3] == "issues":
                    repo = "/".join(parts[1:3])
                    if len(parts) == 4:
                        num = outer.next_issue
                        outer.next_issue += 1
                        issue = {
                            "number": num,
                            "title": body.get("title", ""),
                            "body": body.get("body", ""),
                            "labels": [{"name": x} for x in body.get("labels", [])],
                            "state": "open",
                            "pull_request": None,
                        }
                        outer.issues[num] = issue
                        return self._send(201, issue)
                    if len(parts) == 6 and parts[5] == "comments":
                        num = int(parts[4])
                        outer.comments.append((num, body.get("body", "")))
                        return self._send(201, {"id": len(outer.comments)})
                return self._send(404, {"message": "Not Found"})

            def do_PATCH(self):
                path = self.path.split("?", 1)[0]
                body = self._body()
                parts = [p for p in path.split("/") if p]
                if len(parts) == 5 and parts[0] == "repos" and parts[3] == "issues":
                    num = int(parts[4])
                    issue = outer.issues.get(num)
                    if issue is None:
                        return self._send(404, {"message": "Not Found"})
                    issue["title"] = body.get("title", issue["title"])
                    issue["body"] = body.get("body", issue["body"])
                    return self._send(200, issue)
                return self._send(404, {"message": "Not Found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def add_repo(self, repo: str, upstream_path: Path, forks: list[tuple[str, Path]]):
        self.repos[repo] = {
            "full_name": repo,
            "default_branch": "main",
            "clone_url": str(upstream_path),
            "html_url": f"https://github.com/{repo}",
        }
        self.forks[repo] = [
            {
                "full_name": name,
                "default_branch": "main",
                "clone_url": str(path),
                "owner": {"login": name.split("/")[0]},
                "html_url": f"https://github.com/{name}",
            }
            for name, path in forks
        ]
