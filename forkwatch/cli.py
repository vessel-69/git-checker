"""Command-line interface for ForkWatch."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import ConfigError, load_config
from .engine import Scanner
from .report import brief_console_summary

CONFIG_TEMPLATE = '''# ForkWatch configuration
# Copy to forkwatch.toml (or .github/forkwatch.toml) and edit.

[settings]
state_db = ".forkwatch/state.db"
cache_dir = ".forkwatch/cache"
report_dir = "reports"
fail_on_severity = "high"       # none|info|low|medium|high|critical; exit 2 at/above
max_workers = 4
git_timeout = 300
scan_branches = "all"           # all|default (used by github targets unless overridden)
rewrite_event_ttl_days = 7      # keep non-fast-forward events active for this many days
strict_exact = false            # true = report/exit only on deterministic findings
allow_partial = false           # true = do not exit 3 when some forks/targets failed
redact_secrets = true
# token_env = "FORKWATCH_GITHUB_TOKEN"  # optional; falls back to GITHUB_TOKEN/GH_TOKEN/gh auth

[[targets]]
id = "org/repo"
type = "github"
repo = "org/repo"
# scan_branches = "all"
# max_forks = 0                 # 0 = all forks; >0 marks the scan partial if truncated
ignore_forks = []               # globs on owner/repo, e.g. ["dependabot/*"]
ignore_paths = []               # globs on repo-relative paths
# clone_url = "https://github.com/org/repo.git"  # optional override
# api_base = "https://api.github.com"            # optional (GitHub Enterprise)

# [[targets]]
# id = "local-work"
# type = "local"
# path = "/path/to/repo"
# baseline = "origin/main"      # compare local branches against this ref
# branches = ["HEAD"]           # or ["*"] for all local branches
# range = "HEAD~20..HEAD"       # optional: audit every commit in this exact range

[checks]
# Extend (not replace) the built-in sensitive path rules.
# sensitive_paths = [
#   { pattern = "deploy/**", severity = "high", category = "deploy" },
# ]

# [notify.github]
# enabled = true
# repo = "org/repo"             # defaults to first github target
# mode = "issue"                # issue (upsert tracker) | comment
# issue_number = 0              # required for comment; optional existing issue for issue mode
# title = "Fork Watch findings"
# labels = ["security"]
# post_when_clean = true
# min_severity = "low"

# [notify.webhook]
# enabled = true
# url_env = "FORKWATCH_WEBHOOK_URL"
# format = "auto"               # auto|slack|discord|generic
# min_severity = "high"
# only_new = true
# timeout = 15
'''


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="forkwatch",
        description="Automatic git/GitHub fork and commit-history checker and flagger.",
    )
    p.add_argument("--version", action="version", version=f"forkwatch {__version__}")
    sub = p.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Run a scan")
    scan.add_argument("--config", default="forkwatch.toml", help="Config file (TOML/JSON/YAML)")
    scan.add_argument("--target", action="append", default=None, help="Limit scan to target id (repeatable)")
    scan.add_argument("--fail-on", choices=["none", "info", "low", "medium", "high", "critical"], default=None,
                      help="Override settings.fail_on_severity")
    scan.add_argument("--strict-exact", action="store_true", default=None,
                      help="Only report deterministic findings (exact certainty)")
    scan.add_argument("--allow-partial", action="store_true", help="Do not exit 3 when some scopes failed")
    scan.add_argument("--no-notify", action="store_true", help="Skip GitHub issue/comment and webhook notifications")
    scan.add_argument("--output-dir", default=None, help="Directory for JSON/Markdown reports")
    scan.add_argument("--json", dest="json_path", default=None, help="Explicit JSON report path")
    scan.add_argument("--md", dest="md_path", default=None, help="Explicit Markdown report path")

    init = sub.add_parser("init-config", help="Write a documented example config")
    init.add_argument("path", nargs="?", default="forkwatch.toml", help="Destination path")

    val = sub.add_parser("validate-config", help="Validate a config file")
    val.add_argument("--config", default="forkwatch.toml", help="Config file (TOML/JSON/YAML)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in (None, "scan") and args.command is None:
        parser.print_help()
        return 1
    if args.command == "init-config":
        dest = Path(args.path).expanduser()
        if dest.exists():
            print(f"refusing to overwrite existing file: {dest}", file=sys.stderr)
            return 1
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(CONFIG_TEMPLATE, encoding="utf-8")
        print(f"wrote {dest}")
        return 0
    if args.command == "validate-config":
        try:
            cfg = load_config(args.config)
        except (ConfigError, OSError, ValueError) as exc:
            print(f"config error: {exc}", file=sys.stderr)
            return 1
        print(
            f"config OK: {len(cfg['targets'])} target(s), fail_on={cfg['settings']['fail_on_severity']}, "
            f"state_db={cfg['settings']['state_db']}, cache_dir={cfg['settings']['cache_dir']}"
        )
        return 0
    if args.command == "scan":
        try:
            cfg = load_config(args.config)
        except (ConfigError, OSError, ValueError) as exc:
            print(f"config error: {exc}", file=sys.stderr)
            return 1
        if args.fail_on:
            cfg["settings"]["fail_on_severity"] = args.fail_on
        scanner = Scanner(cfg, allow_partial=args.allow_partial)
        try:
            report, exit_code, json_out, md_out = scanner.run(
                target_filter=set(args.target) if args.target else None,
                strict_exact_override=True if args.strict_exact else None,
                no_notify=args.no_notify,
                json_path=args.json_path,
                md_path=args.md_path,
                output_dir=args.output_dir,
            )
        except (ConfigError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("interrupted", file=sys.stderr)
            return 130
        print(brief_console_summary(report))
        if report.get("notifications"):
            for name, status in report["notifications"].items():
                print(f"notify[{name}]: {status}")
        print(f"json: {json_out}")
        print(f"markdown: {md_out}")
        if report.get("scan_errors") and exit_code == 3:
            print(
                f"scan incomplete: {len(report['scan_errors'])} error(s); see JSON report scan_errors",
                file=sys.stderr,
            )
        return exit_code
    parser.print_help()
    return 1
