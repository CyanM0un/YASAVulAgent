"""Bounded command execution helper with secret redaction."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool


_HIGH_CONFIDENCE_SECRET_PATTERNS = (
    re.compile(r"(sk-[A-Za-z0-9_-]{12,})"),
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{20,})"),
    re.compile(r"(github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(AIza[0-9A-Za-z_-]{35})"),
    re.compile(r"(xox[baprs]-[0-9A-Za-z-]{10,})"),
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)(authorization:[ \t]*bearer[ \t]+)([^\s'\"<>]{8,})")
_ASSIGNMENT_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(?P<key>(?:[A-Z0-9_]+_)?(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key))"
    r"(?P<sep>[ \t]*[:=][ \t]*)"
    r"(?P<quote>['\"]?)"
    r"(?P<val>[^\s'\"`$();,{}\[\]]{8,})"
    r"(?P=quote)"
)
_HOST_SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:api[_-]?key|secret|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|password|passwd|credential)$"
)
_NON_SECRET_VALUES = frozenset(
    {
        "true",
        "false",
        "yes",
        "no",
        "none",
        "null",
        "undefined",
        "disabled",
        "enabled",
        "localhost",
        "127.0.0.1",
        "redacted",
        "<redacted>",
        "[redacted]",
        "[redacted_key]",
        "changeme",
        "placeholder",
        "example",
        "test",
        "test123",
    }
)


def _host_env_secret_values() -> list[str]:
    values: set[str] = set()
    for key, raw in os.environ.items():
        if not _HOST_SECRET_ENV_KEY_RE.search(key):
            continue
        val = str(raw or "").strip()
        if len(val) < 8:
            continue
        if val.lower() in _NON_SECRET_VALUES:
            continue
        if val.startswith(("/", "unix:")):
            continue
        values.add(val)
    return sorted(values, key=len, reverse=True)


def _replace_assignment(match: re.Match[str]) -> str:
    val = match.group("val")
    low = val.lower()
    if low in _NON_SECRET_VALUES or (val.startswith("<") and val.endswith(">")):
        return match.group(0)
    quote = match.group("quote")
    return f"{match.group('key')}{match.group('sep')}{quote}[REDACTED]{quote}"


def redact_secrets(text: str, *, redact_generic_assignments: bool = True) -> str:
    masked = str(text or "")
    if not masked:
        return masked
    for env_secret in _host_env_secret_values():
        if env_secret in masked:
            masked = masked.replace(env_secret, "[REDACTED_KEY]")
    masked = _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", masked)
    for pattern in _HIGH_CONFIDENCE_SECRET_PATTERNS:
        masked = pattern.sub("[REDACTED_KEY]", masked)
    masked = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", masked)
    if redact_generic_assignments:
        masked = _ASSIGNMENT_SECRET_RE.sub(_replace_assignment, masked)
    return masked


def redact_value(value: Any, *, redact_generic_assignments: bool = True) -> Any:
    """Recursively redact secrets inside structured objects BEFORE JSON serialization."""
    if isinstance(value, str):
        return redact_secrets(value, redact_generic_assignments=redact_generic_assignments)
    if isinstance(value, dict):
        return {
            k: redact_value(v, redact_generic_assignments=redact_generic_assignments)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_value(item, redact_generic_assignments=redact_generic_assignments) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item, redact_generic_assignments=redact_generic_assignments) for item in value]
    return value


class ShellToolbox:
    """Run bounded subprocess commands with timeout and secret redaction."""

    def __init__(self, cwd: Path, *, timeout: int = 120, max_output_chars: int = 16_000) -> None:
        self.cwd = cwd.expanduser().resolve()
        self.timeout = max(5, int(timeout))
        self.max_output_chars = max(2_000, int(max_output_chars))

    def run(self, argv: list[str], *, timeout: int | None = None, cwd: Path | None = None) -> dict[str, Any]:
        effective_timeout = max(5, int(timeout or self.timeout))
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd or self.cwd),
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                check=False,
            )
            stdout = redact_secrets(proc.stdout or "")
            stderr = redact_secrets(proc.stderr or "")
            combined = stdout if not stderr else f"{stdout}\n--- stderr ---\n{stderr}".strip()
            return {
                "returncode": proc.returncode,
                "ok": proc.returncode == 0,
                "text": combined[: self.max_output_chars],
                "truncated": len(combined) > self.max_output_chars,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "returncode": -1,
                "ok": False,
                "error": f"command timed out after {effective_timeout}s",
                "text": redact_secrets(str(exc.stdout or "") + "\n" + str(exc.stderr or ""))[:4000],
            }
        except OSError as exc:
            return {"returncode": -1, "ok": False, "error": str(exc), "text": ""}

    def langchain_tools(self) -> list[StructuredTool]:
        def run_shell_command(command: str, timeout: int = 60) -> dict[str, Any]:
            return self.run(["bash", "-lc", command], timeout=min(self.timeout, max(5, int(timeout))))

        return [
            StructuredTool.from_function(
                func=run_shell_command,
                name="run_shell_command",
                description="Run a bounded shell command inside the working directory.",
            )
        ]
