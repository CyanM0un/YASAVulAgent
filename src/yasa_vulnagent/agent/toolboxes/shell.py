"""Bounded command execution helper with secret redaction."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool


_SECRET_PATTERNS = (
    re.compile(r"(sk-[A-Za-z0-9_-]{12,})"),
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?([^\s'\"]{6,})"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)([^\s]+)"),
)


def redact_secrets(text: str) -> str:
    masked = str(text or "")
    masked = _SECRET_PATTERNS[0].sub("[REDACTED_KEY]", masked)
    masked = _SECRET_PATTERNS[1].sub(r"\1=[REDACTED]", masked)
    masked = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", masked)
    return masked


def redact_value(value: Any) -> Any:
    """Recursively redact secrets inside structured objects BEFORE JSON serialization."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item) for item in value]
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
