# ForkWatch

Automatic git/GitHub fork and commit-history checker and flagger.

It audits:

- **GitHub forks** of one or more repositories (every branch, or default branch only), comparing exact commit-graph history against all upstream branches.
- **Local git repositories**: branches vs a baseline ref, arbitrary commit ranges, and branch-history rewrites detected across scans.

It flags deterministic facts (exact commit/path/ancestry facts) separately from high-signal heuristic findings (secrets, risky code, GitHub Actions risk patterns), writes JSON + Markdown reports, can upsert a GitHub tracking issue or comment, sends webhooks, and returns CI-friendly exit codes.

## Accuracy contract

"100% automatic malicious-code detection" is not achievable by any static tool. ForkWatch is built to be accurate in a way you can defend:

1. **Deterministic checks are exact.** Commit SHA set membership, ancestry/merge-base checks (`git merge-base --is-ancestor`), non-fast-forward ref transitions across scans, changed paths, added-line numbers, author/committer metadata, and YAML structure are computed from git objects / ASTs, not guessed. Each finding carries `certainty: "exact"` and includes the exact commit, path, line, and evidence.
2. **Heuristics are labelled, never disguised as facts.** Secret regexes, `curl | bash` patterns, and workflow exploitability escalations are emitted with `certainty: "heuristic"`. They include the matched line and the rule that matched, so a human can verify. Use `--strict-exact` to report/exit only on deterministic findings.
3. **No silent skips.** Fork fetch failures, API errors, unparseable/oversized workflow YAML, oversized patches, truncated fork lists, missing old commit objects for rewrite checks, and notification failures are reported in `scan_errors` and produce exit code `3` (unless `allow_partial = true`). A "clean" result means every configured scope was scanned.
4. **No fabricated evidence.** Evidence is taken from the actual diff/workflow text. Secret matches are redacted in reports, issues, webhooks, and JSON by default; the full secret is never written to report files.
5. **Rewrite detection needs history.** A non-fast-forward update is detected by comparing ref snapshots stored in the state DB across scans. The first scan establishes the baseline; it cannot know a rewrite that happened before the state DB existed.

## Quick start

Requirements: Python 3.11+, `git`, `PyYAML` (`pip install pyyaml`), network access to GitHub (or a GitHub Enterprise API), and either `GITHUB_TOKEN`/`GH_TOKEN`, an authenticated `gh` CLI, or unauthenticated access for public repos (60 requests/hour).

```bash
cd /home/vessel/git-fork-checker

# 1. Optional editable install (otherwise run: python3 -m forkwatch ...)
python3 -m pip install -e .

# 2. Create a config and edit the targets
cp config.example.toml forkwatch.toml
$EDITOR forkwatch.toml

# 3. Validate, then scan
python3 -m forkwatch validate-config --config forkwatch.toml
python3 -m forkwatch scan --config forkwatch.toml
```

Outputs default to `<config dir>/reports/forkwatch-report.json` and `forkwatch-report.md`. State is kept in `<config dir>/.forkwatch/state.db` and `<config dir>/.forkwatch/cache/`.

To authenticate locally:

```bash
gh auth login
# or
export GITHUB_TOKEN=ghp_...
```

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Scan complete, no active reported finding at/above `fail_on_severity` |
| `1` | Config / CLI / startup error |
| `2` | Scan complete (or partial with `--allow-partial`), at least one reported finding at/above `fail_on_severity` |
| `3` | Scan or notification incomplete: results must not be treated as clean |

Notifications (GitHub issue + webhook) are sent before returning exit code `2`/`3`.

## Configuration (`forkwatch.toml`)

See `config.example.toml` for the commented template. Minimal example:

```toml
[settings]
state_db = ".forkwatch/state.db"
cache_dir = ".forkwatch/cache"
report_dir = "reports"
fail_on_severity = "high"
max_workers = 4
git_timeout = 300

[[targets]]
id = "org/repo"
type = "github"
repo = "org/repo"
scan_branches = "all"          # all | default
ignore_forks = ["dependabot/*"]

[[targets]]
id = "local-repo"
type = "local"
path = "/path/to/repo"
baseline = "origin/main"       # compare branches against this ref
branches = ["HEAD"]            # or ["*"] for all local branches
# range = "HEAD~50..HEAD"      # alternatively audit an exact commit range

[notify.github]
enabled = true
repo = "org/repo"              # where to create/update the tracking issue
mode = "issue"                 # issue (upsert one tracker) | comment
issue_number = 0               # required for comment mode
title = "Fork Watch findings"
labels = ["security"]
min_severity = "low"

[notify.webhook]
enabled = true
url_env = "FORKWATCH_WEBHOOK_URL"
format = "auto"                # auto|slack|discord|generic
min_severity = "high"
only_new = true
```

Notes:

- Relative paths (`state_db`, `cache_dir`, `report_dir`, local `path`) are resolved relative to the config file's directory.
- GitHub targets default to `GITHUB_API_URL` or `https://api.github.com`; override `api_base` per target (and `notify.github.api_base`) for GitHub Enterprise.
- `max_forks = 0` means all forks. If `max_forks > 0` truncates the list, the scan is marked partial and exits `3`.
- Components requiring extra token scope:
  - Private monitored repos / higher API limits: set `FORKWATCH_GITHUB_TOKEN` or `GITHUB_TOKEN` (optional `token_env` in `[settings]`).
  - Creating issues on a repo different from the Actions workflow repo: use a PAT with `issues: write` on that repo.
- For GitHub Enterprise HTTPS git fetches with a token, set `FORKWATCH_TOKEN_ALL_HOSTS=1` so the auth header is sent to the non-`github.com` host.
- Interval/state: keep `.forkwatch/` between runs (in CI use `actions/cache` as in `.github/workflows/forkwatch.yml`), otherwise rewrite detection and notification dedupe reset.

## What is flagged

### Deterministic (`certainty: "exact"`)

| Rule | Default severity | Meaning |
|---|---|---|
| `FORK_UNIQUE_COMMITS` | info | Fork branch has commits not reachable from any upstream branch (exact SHA set difference) |
| `FORK_HISTORY_REWRITE` | high | Ref snapshot changed without old head being an ancestor of new head (force-push/rewind/diverged rewrite); includes dropped commit count when old object is cached |
| `UPSTREAM_HISTORY_REWRITE` | high | Same, for upstream refs |
| `LOCAL_HISTORY_REWRITE` | high | Same, for local `refs/heads/*` across scans |
| `LOCAL_BRANCH_UNIQUE_COMMITS` | info | Local branch commits not in the configured baseline |
| `REF_UPDATE_UNVERIFIABLE` | medium | Ref changed but old commit object is not in the cache; ancestry cannot be verified (also marks scan incomplete) |
| `SENSITIVE_PATH_CHANGED` | high / medium | Fork-only (or in-range) commit changed a configured sensitive path (workflows, hooks, build/release files, lockfiles, package manager config, etc.) |
| `WF_PULL_REQUEST_TARGET` | medium | Workflow triggers on `pull_request_target` |
| `WF_PR_TARGET_HEAD_CHECKOUT` | high / critical | `pull_request_target` checks out PR head ref; escalated to critical when secrets are referenced or write permissions are present |
| `WF_UNTRUSTED_INTERPOLATION` | high | Untrusted event context (PR title/body/head.ref, issue title/body, comment body, etc.) interpolated into `run:` or `github-script` script |
| `WF_UNPINNED_ACTION` | high third-party / medium first-party (`actions/*`, `github/*`) | `uses:` not pinned to a 40-hex commit SHA |
| `WF_UNPINNED_DOCKER_IMAGE` | medium | `docker://` action not pinned by `@sha256:` digest |
| `WF_SELF_HOSTED_RUNNER` | high | Job targets a self-hosted runner |
| `WF_WRITE_ALL_PERMISSIONS` | high | `permissions: write-all` at workflow or job level |
| `WF_YAML_PARSE_ERROR` | low | Workflow YAML could not be parsed; structural audit falls back to heuristic regexes and the scan is marked incomplete |
| `WF_TOO_LARGE_TO_AUDIT` | medium | Workflow file exceeds `max_file_bytes`; audit incomplete (scan marked partial) |
| `PATCH_TOO_LARGE_TO_SCAN` | medium | Commit patch exceeds `max_patch_bytes`; added-line scan skipped (scan marked partial) |
| `COMMIT_AUTHOR_COMMITTER_MISMATCH` | low | Author/committer identities differ (GitHub noreply web-commit pattern excluded) |
| `COMMIT_TIMESTAMP_ANOMALY` | low | Committer date precedes author date, or timestamp is >24h in the future |

### Heuristic (`certainty: "heuristic"`)

| Rule | Default severity | Meaning |
|---|---|---|
| `SECRET_PRIVATE_KEY` / `SECRET_AWS_ACCESS_KEY` / `SECRET_GITHUB_TOKEN` / `SECRET_STRIPE_LIVE` | critical | Known credential formats added in a diff (documented example values suppressed) |
| `SECRET_SLACK_TOKEN` / `SECRET_GOOGLE_API_KEY` / `SECRET_NPM_TOKEN` / `SECRET_PYPI_TOKEN` / `SECRET_OPENAI_KEY` | high | Known credential formats added in a diff |
| `SECRET_GENERIC_HIGH_ENTROPY` | medium | High-entropy value assigned to a secret-like name (environment/placeholder expressions excluded) |
| `RISKY_REMOTE_PIPE_SHELL` | high | `curl`/`wget` piped directly into a shell/interpreter |
| `RISKY_SHELL_CURL_SUBST` | high | `sh -c "$(curl ...)"` / `eval <(wget ...)` |
| `RISKY_POWERSHELL_DOWNLOAD_EXEC` | high | PowerShell download-and-execute (`iwr | iex`) |
| `RISKY_BASE64_PIPE_SHELL` | high | Base64-decoded content piped to a shell / `eval(atob(...))` |
| `RISKY_SECRET_EXFIL` | high | Secret-like environment variable combined with a network exfil command |

Sensitive paths are rule-driven; extend them (defaults are kept) in config:

```toml
[checks]
sensitive_paths = [
  { pattern = "deploy/**", severity = "high", category = "deploy" },
  { pattern = "scripts/release/**", severity = "high", category = "release" },
]
```

Path matching supports `*` (non-`/`), `**` (any depth), `?`, and `[...]` classes.

## GitHub Actions automation

The workflow runs `python3 -m forkwatch`, so the `forkwatch/` package must be present in the repository where the workflow executes. Either vendor this project directory into that repository (copy `forkwatch/`, `pyproject.toml`, `.github/workflows/forkwatch.yml`, and `config.example.toml` to `forkwatch.toml` at the repo root), or add a step that installs the package from your internal Git/package source. Keep the config at the repo root so relative state/cache paths resolve to `.forkwatch/` as cached by the workflow.

Then copy `.github/workflows/forkwatch.yml` into the repository, copy `config.example.toml` to `forkwatch.toml`, and edit targets.

- Schedule: daily at `03:17 UTC` plus manual `workflow_dispatch` (optional target id and `strict_exact`).
- Permissions: `contents: read`, `issues: write` (for the tracking issue with `GITHUB_TOKEN`).
- Optional repo secrets:
  - `FORKWATCH_GITHUB_TOKEN`: PAT with `repo` read for private monitored repos and/or `issues: write` on a different tracking repo.
  - `FORKWATCH_WEBHOOK_URL`: Slack/Discord/generic webhook endpoint.
- State (`.forkwatch/`) is restored/saved with `actions/cache`; report files are uploaded as artifacts and the Markdown report is written to the job summary.
- The workflow fails on findings at/above `fail_on_severity` (exit `2`) or incomplete scans (exit `3`), which is the visible flag. Use `allow_partial = true` only if you accept partial scans as non-failing.

## Known limits (read before relying on a "clean" result)

- **Branches only.** Fork tags, PR metadata/comments, issues, and non-branch refs are not audited.
- **Fork-unique attribution.** Content/pattern checks run on commits not reachable from any upstream branch (or on the configured local range). If a change already exists upstream, it is not attributed to the fork; this is a fork/history checker, not a full repository security scanner.
- **Added lines only for patterns.** Secret/risky-code patterns scan added diff lines (and workflow files changed in range for structural rules). Secrets already present in context lines or binary files are not detected.
- **Heuristics can false-positive.** Documentation snippets, test fixtures, and legitimate scripts can match patterns. They are always labelled `heuristic` and include evidence. Use `--strict-exact` for deterministic-only results.
- **Rewrite detection starts at the first scan.** There is no pre-existing snapshot on a brand-new state DB; local branch reflogs are not parsed.
- **Workflow parsing.** Structural workflow checks require `PyYAML`. Unparseable/oversized workflows fall back to heuristic regexes and mark the scan partial (exit `3`) so nothing is silently skipped.
- **GitHub API limits.** Unauthenticated API access is limited (60 req/h) and may rate-limit; set a token. Fork listing pagination is subject to GitHub's API; `max_forks` truncation or any fetch failure marks the scan partial and exits `3`.
- **Delete/recreate.** Last-known branch heads are retained as tombstones so a branch deleted and later recreated with non-fast-forward history is still flagged. Findings for forks removed from the fork list are resolved only when the fork enumeration was complete.

## Usage details

```bash
# Limit to one target, skip notifications, choose outputs
python3 -m forkwatch scan --config forkwatch.toml \
  --target org/repo --no-notify \
  --json out/report.json --md out/report.md

# Deterministic findings only
python3 -m forkwatch scan --config forkwatch.toml --strict-exact

# Override failure threshold (e.g. railway any medium)
python3 -m forkwatch scan --config forkwatch.toml --fail-on medium
```

### Fork comparison model

- Upstream all branches are fetched blobless (`--filter=blob:none`) into a shared bare cache; fork branches are fetched separately. Shared commit/tree objects are negotiated by git, so only fork-unique objects are transferred.
- A fork commit is "unique" iff its SHA is not reachable from **any** upstream branch. This prevents false positives for forks that mirror an upstream non-default branch.
- Each fork branch is compared to the upstream branch of the same name when it exists, otherwise the upstream default branch, for ahead/behind counts.
- Non-merge commits are diffed against their parent. Merge commits use git's combined diff (`--cc`), so changes brought in by a normal merge are not misattributed to the fork, while evil-merge modifications are detected.
- Branch refs are re-fetched and deleted/replaced each run; prior ref heads are kept in SQLite to detect non-fast-forward rewrites.

### Security notes

- Secret evidence is redacted (`AKIA…MPLE`) in JSON, Markdown, issue bodies, and webhooks (`redact_secrets = true`, default). The full matched value is not stored in findings.
- Reports may contain sensitive paths, commit metadata, and redacted snippets from private repos; restrict artifact/issue visibility accordingly.
- HTTP auth headers for git are passed via `GIT_CONFIG_*` environment variables, not embedded in URLs/command-line arguments.
- Pin the GitHub Actions used by `.github/workflows/forkwatch.yml` to commit SHAs in production (this repo's template uses major-version tags for portability).

## Tests

```bash
cd /home/vessel/git-fork-checker
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

The suite covers glob/path rules, secret/risky patterns, workflow AST + parse-failure fallback, diff/combined-diff parsing (including evil merges and header-looking content lines), local full lifecycle (findings, resolution, force-push rewrite), a fake GitHub API end-to-end fork scan with issue upsert and force-push detection, webhook only-new behavior, and secret redaction.
