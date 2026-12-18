"""Configuration loading and validation (TOML via stdlib, YAML optional)."""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Any

try:  # PyYAML is optional, but required for workflow YAML auditing.
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None


VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
VALID_FAIL_THRESHOLDS = VALID_SEVERITIES | {"none"}

DEFAULT_SETTINGS: dict[str, Any] = {
    "state_db": ".forkwatch/state.db",
    "cache_dir": ".forkwatch/cache",
    "report_dir": "reports",
    "fail_on_severity": "high",
    "max_workers": 4,
    "git_timeout": 300,
    "rewrite_event_ttl_days": 7,
    "strict_exact": False,
    "ignore_forks": [],
    "ignore_paths": [],
    "max_forks": 0,
    "scan_branches": "all",
    "redact_secrets": True,
    "max_patch_bytes": 10_000_000,
    "allow_partial": False,
}

# Default sensitive path policy. Each entry is a deliberate review rule, not a
# claim that every edit is malicious. Path matching is exact; severity is policy.
DEFAULT_SENSITIVE_PATHS: list[dict[str, str]] = [
    {"pattern": ".github/workflows/**", "severity": "high", "category": "ci_workflow"},
    {"pattern": ".github/actions/**", "severity": "high", "category": "ci_action"},
    {"pattern": ".github/dependabot.yml", "severity": "medium", "category": "ci_config"},
    {"pattern": ".github/dependabot.yaml", "severity": "medium", "category": "ci_config"},
    {"pattern": ".github/CODEOWNERS", "severity": "medium", "category": "repo_policy"},
    {"pattern": ".gitmodules", "severity": "high", "category": "git_config"},
    {"pattern": ".gitattributes", "severity": "medium", "category": "git_config"},
    {"pattern": ".githooks/**", "severity": "high", "category": "git_hook"},
    {"pattern": ".husky/**", "severity": "high", "category": "git_hook"},
    {"pattern": ".npmrc", "severity": "high", "category": "package_manager_config"},
    {"pattern": ".pypirc", "severity": "high", "category": "package_manager_config"},
    {"pattern": "pip.conf", "severity": "high", "category": "package_manager_config"},
    {"pattern": "Makefile", "severity": "high", "category": "build_system"},
    {"pattern": "GNUmakefile", "severity": "high", "category": "build_system"},
    {"pattern": "Makefile.am", "severity": "medium", "category": "build_system"},
    {"pattern": "configure", "severity": "medium", "category": "build_system"},
    {"pattern": "configure.ac", "severity": "medium", "category": "build_system"},
    {"pattern": "CMakeLists.txt", "severity": "high", "category": "build_system"},
    {"pattern": "meson.build", "severity": "high", "category": "build_system"},
    {"pattern": "Jenkinsfile", "severity": "high", "category": "ci_config"},
    {"pattern": ".gitlab-ci.yml", "severity": "high", "category": "ci_config"},
    {"pattern": ".circleci/config.yml", "severity": "high", "category": "ci_config"},
    {"pattern": "azure-pipelines.yml", "severity": "high", "category": "ci_config"},
    {"pattern": "Dockerfile", "severity": "high", "category": "container_build"},
    {"pattern": "Dockerfile.*", "severity": "high", "category": "container_build"},
    {"pattern": "**/Dockerfile", "severity": "high", "category": "container_build"},
    {"pattern": "**/Dockerfile.*", "severity": "high", "category": "container_build"},
    {"pattern": "docker-compose.yml", "severity": "high", "category": "container_build"},
    {"pattern": "docker-compose.yaml", "severity": "high", "category": "container_build"},
    {"pattern": "compose.yml", "severity": "high", "category": "container_build"},
    {"pattern": "compose.yaml", "severity": "high", "category": "container_build"},
    {"pattern": "build.gradle", "severity": "high", "category": "build_system"},
    {"pattern": "build.gradle.kts", "severity": "high", "category": "build_system"},
    {"pattern": "settings.gradle", "severity": "high", "category": "build_system"},
    {"pattern": "settings.gradle.kts", "severity": "high", "category": "build_system"},
    {"pattern": "pom.xml", "severity": "high", "category": "build_system"},
    {"pattern": "setup.py", "severity": "high", "category": "build_system"},
    {"pattern": "setup.cfg", "severity": "high", "category": "build_system"},
    {"pattern": "pyproject.toml", "severity": "high", "category": "build_system"},
    {"pattern": "package.json", "severity": "high", "category": "build_system"},
    {"pattern": "package-lock.json", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "yarn.lock", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "pnpm-lock.yaml", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "poetry.lock", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "Cargo.lock", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "go.sum", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "Gemfile.lock", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "composer.lock", "severity": "medium", "category": "dependency_lock"},
    {"pattern": "requirements*.txt", "severity": "medium", "category": "dependencies"},
    {"pattern": "**/requirements*.txt", "severity": "medium", "category": "dependencies"},
    {"pattern": "install.sh", "severity": "high", "category": "install_script"},
    {"pattern": "build.sh", "severity": "high", "category": "build_script"},
    {"pattern": "release.sh", "severity": "high", "category": "release_script"},
    {"pattern": "bootstrap.sh", "severity": "high", "category": "build_script"},
]

DEFAULT_WORKFLOW: dict[str, Any] = {
    "enabled": True,
    "max_file_bytes": 2_000_000,
    "unpinned_third_party_severity": "high",
    "unpinned_first_party_severity": "medium",
}

DEFAULT_SECRETS: dict[str, Any] = {
    "enabled": True,
    "generic_entropy_threshold": 3.5,
    "generic_min_length": 20,
}

DEFAULT_RISKY_CODE: dict[str, Any] = {
    "enabled": True,
}

DEFAULT_NOTIFY: dict[str, Any] = {
    "github": {
        "enabled": False,
        "repo": "",
        "mode": "issue",
        "issue_number": 0,
        "title": "Fork Watch findings",
        "labels": [],
        "post_when_clean": True,
        "min_severity": "low",
    },
    "webhook": {
        "enabled": False,
        "url_env": "FORKWATCH_WEBHOOK_URL",
        "url": "",
        "format": "auto",
        "min_severity": "high",
        "only_new": True,
        "timeout": 15,
    },
}


class ConfigError(ValueError):
    pass


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _load_raw(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix in {".yml", ".yaml"}:
        if yaml is None:
            raise ConfigError("PyYAML is required to load YAML config files")
        try:
            data = yaml.safe_load(text)
        except Exception as exc:
            raise ConfigError(f"invalid YAML config: {exc}") from exc
    elif suffix == ".json":
        import json

        try:
            data = json.loads(text)
        except Exception as exc:
            raise ConfigError(f"invalid JSON config: {exc}") from exc
    else:
        try:
            data = tomllib.loads(text)
        except Exception as exc:
            raise ConfigError(f"invalid TOML config: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError("config root must be a mapping/object")
    return data


def _resolve(base_dir: Path, value: str) -> str:
    p = Path(value).expanduser()
    if not p.is_absolute():
        p = base_dir / p
    return str(p.resolve())


def _validate_glob_list(values: Any, field: str) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ConfigError(f"{field} must be a list of strings")
    return list(values)


def load_config(path: str | os.PathLike[str]) -> dict[str, Any]:
    cfg_path = Path(path).expanduser().resolve()
    if not cfg_path.exists():
        raise ConfigError(f"config file not found: {cfg_path}")
    raw = _load_raw(cfg_path)
    base_dir = cfg_path.parent

    settings = _deep_merge(DEFAULT_SETTINGS, raw.get("settings", {}) if isinstance(raw.get("settings"), dict) else {})
    if raw.get("settings") is not None and not isinstance(raw.get("settings"), dict):
        raise ConfigError("[settings] must be a table/object")

    settings["state_db"] = _resolve(base_dir, str(settings["state_db"]))
    settings["cache_dir"] = _resolve(base_dir, str(settings["cache_dir"]))
    settings["report_dir"] = _resolve(base_dir, str(settings["report_dir"]))
    if settings["fail_on_severity"] not in VALID_FAIL_THRESHOLDS:
        raise ConfigError(f"invalid fail_on_severity: {settings['fail_on_severity']}")
    if not isinstance(settings["max_workers"], int) or settings["max_workers"] < 1:
        raise ConfigError("max_workers must be an integer >= 1")
    if not isinstance(settings["git_timeout"], int) or settings["git_timeout"] < 1:
        raise ConfigError("git_timeout must be an integer >= 1")
    if settings["scan_branches"] not in {"all", "default"}:
        raise ConfigError("scan_branches must be 'all' or 'default'")
    settings["ignore_forks"] = _validate_glob_list(settings.get("ignore_forks"), "settings.ignore_forks")
    settings["ignore_paths"] = _validate_glob_list(settings.get("ignore_paths"), "settings.ignore_paths")

    checks_in = raw.get("checks", {}) if isinstance(raw.get("checks"), dict) else {}
    if raw.get("checks") is not None and not isinstance(raw.get("checks"), dict):
        raise ConfigError("[checks] must be a table/object")

    sensitive_extra = checks_in.get("sensitive_paths", [])
    if isinstance(sensitive_extra, dict):
        sensitive_extra = sensitive_extra.get("rules", [])
    if not isinstance(sensitive_extra, list):
        raise ConfigError("checks.sensitive_paths rules must be a list")
    sensitive_rules: list[dict[str, str]] = [dict(r) for r in DEFAULT_SENSITIVE_PATHS]
    for rule in sensitive_extra:
        if not isinstance(rule, dict) or "pattern" not in rule:
            raise ConfigError("each sensitive path rule needs a pattern")
        pattern = str(rule["pattern"])
        severity = str(rule.get("severity", "high"))
        if severity not in VALID_SEVERITIES:
            raise ConfigError(f"invalid severity in sensitive path rule {pattern!r}: {severity}")
        try:
            compile_glob(pattern)
        except re.error as exc:
            raise ConfigError(f"invalid sensitive path pattern {pattern!r}: {exc}") from exc
        sensitive_rules.append({
            "pattern": pattern,
            "severity": severity,
            "category": str(rule.get("category", "sensitive_path")),
        })
    for rule in sensitive_rules:
        compile_glob(rule["pattern"])

    workflow = _deep_merge(DEFAULT_WORKFLOW, checks_in.get("workflow", {}) if isinstance(checks_in.get("workflow"), dict) else {})
    if workflow["unpinned_third_party_severity"] not in VALID_SEVERITIES:
        raise ConfigError("invalid checks.workflow.unpinned_third_party_severity")
    if workflow["unpinned_first_party_severity"] not in VALID_SEVERITIES:
        raise ConfigError("invalid checks.workflow.unpinned_first_party_severity")

    secrets = _deep_merge(DEFAULT_SECRETS, checks_in.get("secrets", {}) if isinstance(checks_in.get("secrets"), dict) else {})
    risky = _deep_merge(DEFAULT_RISKY_CODE, checks_in.get("risky_code", {}) if isinstance(checks_in.get("risky_code"), dict) else {})

    checks = {
        "sensitive_paths": sensitive_rules,
        "workflow": workflow,
        "secrets": secrets,
        "risky_code": risky,
    }

    raw_targets = raw.get("targets", [])
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ConfigError("config must define at least one [[targets]] entry")
    targets: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, t in enumerate(raw_targets):
        if not isinstance(t, dict):
            raise ConfigError(f"targets[{idx}] must be a table/object")
        ttype = t.get("type")
        if ttype not in {"github", "local"}:
            raise ConfigError(f"targets[{idx}].type must be 'github' or 'local'")
        target = dict(t)
        if ttype == "github":
            repo = target.get("repo")
            if not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
                raise ConfigError(f"targets[{idx}].repo must be 'owner/repo'")
            target_id = str(target.get("id") or repo)
            target.setdefault("id", target_id)
            target.setdefault("scan_branches", settings["scan_branches"])
            if target["scan_branches"] not in {"all", "default"}:
                raise ConfigError(f"targets[{idx}].scan_branches must be 'all' or 'default'")
            target.setdefault("ignore_forks", [])
            target.setdefault("max_forks", settings["max_forks"])
            target["ignore_forks"] = _validate_glob_list(target.get("ignore_forks"), f"targets[{idx}].ignore_forks")
            target["ignore_paths"] = _validate_glob_list(target.get("ignore_paths"), f"targets[{idx}].ignore_paths")
            if target.get("api_base"):
                target["api_base"] = str(target["api_base"]).rstrip("/")
            if target.get("clone_url"):
                target["clone_url"] = str(target["clone_url"])
        else:
            if not target.get("path"):
                raise ConfigError(f"targets[{idx}].path is required for local target")
            target["path"] = _resolve(base_dir, str(target["path"]))
            target_id = str(target.get("id") or f"local:{target['path']}")
            target["id"] = target_id
            target.setdefault("branches", ["HEAD"])
            if isinstance(target["branches"], str):
                target["branches"] = [target["branches"]]
            if not isinstance(target["branches"], list):
                raise ConfigError(f"targets[{idx}].branches must be a list")
            target["ignore_paths"] = _validate_glob_list(target.get("ignore_paths"), f"targets[{idx}].ignore_paths")
            for key in ("baseline", "range"):
                if key in target and target[key] is not None and not isinstance(target[key], str):
                    raise ConfigError(f"targets[{idx}].{key} must be a string")
        if target_id in seen_ids:
            raise ConfigError(f"duplicate target id: {target_id}")
        seen_ids.add(target_id)
        targets.append(target)

    notify = _deep_merge(DEFAULT_NOTIFY, raw.get("notify", {}) if isinstance(raw.get("notify"), dict) else {})
    for section in ("github", "webhook"):
        if notify[section].get("min_severity") not in VALID_SEVERITIES:
            raise ConfigError(f"notify.{section}.min_severity is invalid")
    if notify["github"]["mode"] not in {"issue", "comment"}:
        raise ConfigError("notify.github.mode must be 'issue' or 'comment'")
    if notify["webhook"]["format"] not in {"auto", "slack", "discord", "generic"}:
        raise ConfigError("notify.webhook.format must be auto|slack|discord|generic")
    notify["github"]["labels"] = _validate_glob_list(notify["github"].get("labels"), "notify.github.labels")

    return {
        "path": str(cfg_path),
        "base_dir": str(base_dir),
        "settings": settings,
        "checks": checks,
        "targets": targets,
        "notify": notify,
    }


def compile_glob(pattern: str) -> re.Pattern[str]:
    """Translate a git-style glob (* and **) into an anchored regex.

    *  matches any characters except '/'
    ** matches any characters including '/'
    ?  matches one non-'/' character
    """
    i = 0
    out = ["^"]
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                i += 2
                if i < n and pattern[i] == "/":
                    out.append("(?:.*/)?")
                    i += 1
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in "!^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(ch))
            else:
                cls = pattern[i + 1 : j]
                if cls.startswith("!"):
                    cls = "^" + cls[1:]
                out.append("[" + cls + "]")
                i = j
        else:
            out.append(re.escape(ch))
        i += 1
    out.append("$")
    return re.compile("".join(out))


def match_any_glob(path: str, patterns: list[str]) -> bool:
    return any(compile_glob(p).match(path) for p in patterns)
