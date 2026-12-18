"""High-signal secret and risky-code pattern checks on ADDED diff lines."""

from __future__ import annotations

import math
import re
from typing import Any

SECRET_RULES: list[dict[str, str]] = [
    {
        "id": "SECRET_PRIVATE_KEY",
        "title": "Private key block added",
        "severity": "critical",
        "regex": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
    },
    {
        "id": "SECRET_AWS_ACCESS_KEY",
        "title": "AWS access key ID added",
        "severity": "critical",
        "regex": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    },
    {
        "id": "SECRET_GITHUB_TOKEN",
        "title": "GitHub token added",
        "severity": "critical",
        "regex": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82,})\b",
    },
    {
        "id": "SECRET_SLACK_TOKEN",
        "title": "Slack token added",
        "severity": "high",
        "regex": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    },
    {
        "id": "SECRET_STRIPE_LIVE",
        "title": "Stripe live secret key added",
        "severity": "critical",
        "regex": r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b",
    },
    {
        "id": "SECRET_GOOGLE_API_KEY",
        "title": "Google API key added",
        "severity": "high",
        "regex": r"\bAIza[0-9A-Za-z_-]{35}\b",
    },
    {
        "id": "SECRET_NPM_TOKEN",
        "title": "npm access token added",
        "severity": "high",
        "regex": r"\bnpm_[A-Za-z0-9]{36}\b",
    },
    {
        "id": "SECRET_PYPI_TOKEN",
        "title": "PyPI upload token added",
        "severity": "high",
        "regex": r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b",
    },
    {
        "id": "SECRET_OPENAI_KEY",
        "title": "OpenAI-style project key added",
        "severity": "high",
        "regex": r"\bsk-(?:proj-)[A-Za-z0-9_-]{20,}\b",
    },
]

GENERIC_SECRET_RE = re.compile(
    r"""(?ix)
    \b(?:secret|token|password|passwd|api[_-]?key|private[_-]?key|client[_-]?secret)\b
    \s*[:=]\s*
    ["']?([A-Za-z0-9+/=_.-]{20,})["']?
    """
)

RISKY_RULES: list[dict[str, str]] = [
    {
        "id": "RISKY_REMOTE_PIPE_SHELL",
        "title": "Remote content piped directly into an interpreter",
        "severity": "high",
        "regex": r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:env\s+\S+=\S+\s+)*(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby|pwsh|powershell)\b",
    },
    {
        "id": "RISKY_SHELL_CURL_SUBST",
        "title": "Interpreter invoked with curl/wget command substitution",
        "severity": "high",
        "regex": r"(?i)\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b|\b(?:eval|source)\s+<\(\s*(?:curl|wget)\b",
    },
    {
        "id": "RISKY_POWERSHELL_DOWNLOAD_EXEC",
        "title": "PowerShell download-and-execute pattern",
        "severity": "high",
        "regex": r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b|\biex\s*\(\s*(?:new-object\s+(?:system\.)?net\.webclient|iwr|irm)\b",
    },
    {
        "id": "RISKY_BASE64_PIPE_SHELL",
        "title": "Base64-decoded content piped into a shell",
        "severity": "high",
        "regex": r"(?i)\bbase64\b[^\n|]*(?:-d|--decode)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\b(?:eval|exec)\s*\(\s*(?:base64\.b64decode|atob|buffer\.from\([^)]*['\"]base64)",
    },
    {
        "id": "RISKY_SECRET_EXFIL",
        "title": "CI/cloud secret environment variable used with a network command",
        "severity": "high",
        "regex": r"(?ix)(?:GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|NPM_TOKEN|PYPI_TOKEN|DOCKER_PASSWORD|CI_JOB_TOKEN).*(?:curl|wget|\bnc\b|netcat|requests\.(?:post|get)|urllib)|(?:curl|wget|\bnc\b|netcat|requests\.(?:post|get)|urllib).*(?:GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|NPM_TOKEN|PYPI_TOKEN|DOCKER_PASSWORD|CI_JOB_TOKEN)",
    },
]

_COMPILED_SECRET_RULES = [(rule, re.compile(rule["regex"])) for rule in SECRET_RULES]
_COMPILED_RISKY_RULES = [(rule, re.compile(rule["regex"])) for rule in RISKY_RULES]

PLACEHOLDER_TOKENS = {
    "example",
    "placeholder",
    "changeme",
    "change_me",
    "your_",
    "your-",
    "dummy",
    "redacted",
    "replace_me",
    "replaceme",
    "todo",
    "none",
    "null",
    "false",
    "true",
}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


KNOWN_EXAMPLE_SECRETS = {
    "akiaiosfodnn7example",
    "akiai44qh8dhbexample",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
}


def is_known_secret_placeholder(value: str) -> bool:
    """Narrow filter for documentation/example tokens matched by high-signal
    secret regexes. Deliberately avoids short substrings that can occur by
    chance inside a real random token."""
    low = value.lower()
    if low in KNOWN_EXAMPLE_SECRETS:
        return True
    return bool(re.search(r"(?:example|placeholder|changeme|change_me|redacted|replace_?me|your[_-])", low))


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(tok in low for tok in PLACEHOLDER_TOKENS):
        return True
    if re.fullmatch(r"(?:\$\{.*\}|\{\{.*\}\}|<.*>|x+|\*+|-+|0+|\.+|_+)", low):
        return True
    if low.startswith(("$", "{{", "os.environ", "process.env", "getenv(", "env.")):
        return True
    return False


def redact_value(value: str, enabled: bool = True) -> str:
    if not enabled:
        return value
    if len(value) <= 8:
        return "***"
    if len(value) <= 12:
        return value[:2] + "***" + value[-2:]
    return value[:4] + "…" + value[-4:]


def _redact_line(line: str, values: list[str], enabled: bool) -> str:
    if not enabled:
        return line
    out = line
    for value in sorted(set(values), key=len, reverse=True):
        if value and value in out:
            out = out.replace(value, redact_value(value, enabled))
    return out


def _clip(text: str, limit: int = 500) -> str:
    text = text.rstrip("\r\n")
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def scan_added_lines(
    added_lines: list[dict[str, Any]],
    *,
    secret_config: dict[str, Any] | None = None,
    risky_config: dict[str, Any] | None = None,
    redact: bool = True,
) -> list[dict[str, Any]]:
    """Return pattern findings (heuristic certainty) for added diff lines.

    Each added_lines item: {"path": str, "line": int, "text": str}.
    Findings are plain dicts consumed by the caller, which adds repo/commit
    coordinates and fingerprints via model.make_finding.
    """
    secret_config = secret_config or {}
    risky_config = risky_config or {}
    secret_enabled = secret_config.get("enabled", True)
    risky_enabled = risky_config.get("enabled", True)
    entropy_threshold = float(secret_config.get("generic_entropy_threshold", 3.5))
    min_len = int(secret_config.get("generic_min_length", 20))

    out: list[dict[str, Any]] = []
    for item in added_lines:
        path = item["path"]
        line_no = item["line"]
        text = item["text"]
        secret_hits: list[tuple[dict[str, str], re.Match[str]]] = []
        all_secret_values: list[str] = []
        if secret_enabled:
            for rule, rx in _COMPILED_SECRET_RULES:
                for match in rx.finditer(text):
                    if is_known_secret_placeholder(match.group(0)):
                        continue
                    secret_hits.append((rule, match))
                    all_secret_values.append(match.group(0))
        generic_hit: tuple[re.Match[str], str] | None = None
        if secret_enabled and not secret_hits:
            # Avoid duplicating a known-token match with the generic rule.
            for m in GENERIC_SECRET_RE.finditer(text):
                value = m.group(1)
                if (
                    len(value) >= min_len
                    and not is_placeholder(value)
                    and shannon_entropy(value) >= entropy_threshold
                ):
                    generic_hit = (m, value)
                    all_secret_values.append(value)
                    break
        # Redact every secret value on the line in every finding's evidence,
        # including risky-code findings that happen to include the same line.
        evidence_line = _clip(_redact_line(text, all_secret_values, redact))
        for rule, match in secret_hits:
            out.append({
                "rule_id": rule["id"],
                "category": "secret",
                "certainty": "heuristic",
                "severity": rule["severity"],
                "title": rule["title"],
                "path": path,
                "line": line_no,
                "evidence": evidence_line,
                "details": {
                    "match_key": f"{rule['id']}:{match.start()}",
                    "pattern": rule["regex"],
                    "redacted": redact,
                },
            })
        if generic_hit is not None:
            m, value = generic_hit
            out.append({
                "rule_id": "SECRET_GENERIC_HIGH_ENTROPY",
                "category": "secret",
                "certainty": "heuristic",
                "severity": "medium",
                "title": "High-entropy value assigned to a secret-like name",
                "path": path,
                "line": line_no,
                "evidence": evidence_line,
                "details": {
                    "match_key": f"generic:{m.start(1)}",
                    "entropy": round(shannon_entropy(value), 2),
                    "redacted": redact,
                },
            })
        if risky_enabled:
            for rule, rx in _COMPILED_RISKY_RULES:
                m = rx.search(text)
                if not m:
                    continue
                out.append({
                    "rule_id": rule["id"],
                    "category": "risky_code",
                    "certainty": "heuristic",
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "path": path,
                    "line": line_no,
                    "evidence": evidence_line,
                    "details": {
                        "match_key": f"{rule['id']}:{m.start()}",
                        "pattern": rule["regex"],
                    },
                })
    return out
