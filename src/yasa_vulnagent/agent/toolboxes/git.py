"""Read-only Git history inspection tools."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool


class GitToolbox:
    def __init__(self, repository: Path, *, timeout: int = 30) -> None:
        self.repository = repository.expanduser().resolve()
        self.timeout = max(5, int(timeout))

    def _run(self, args: list[str]) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.repository), *args],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            return proc.returncode, (proc.stdout or proc.stderr or "").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return 1, str(exc)

    def head_revision(self) -> str:
        code, out = self._run(["rev-parse", "HEAD"])
        return out if code == 0 else ""

    def git_log(self, grep: str = "", path: str = "", limit: int = 30) -> dict[str, Any]:
        args = ["log", f"-n{max(1, min(100, int(limit)))}", "--pretty=format:%H|%ad|%s", "--date=short"]
        if grep.strip():
            args.extend(["--regexp-ignore-case", f"--grep={grep.strip()}"])
        if path.strip():
            args.extend(["--", path.strip()])
        code, out = self._run(args)
        if code != 0:
            return {"error": out or "git log failed"}
        commits = []
        for line in out.splitlines():
            parts = line.split("|", 2)
            if len(parts) == 3:
                commits.append({"sha": parts[0], "date": parts[1], "subject": parts[2]})
        return {"commits": commits, "count": len(commits)}

    def git_show_commit(self, sha: str, max_chars: int = 12_000) -> dict[str, Any]:
        clean = str(sha or "").strip()
        if not clean or clean.startswith("-"):
            return {"error": "invalid commit sha"}
        code, out = self._run(["show", "--stat", "--patch", clean])
        if code != 0:
            return {"error": out or f"git show failed for {clean}"}
        return {"sha": clean, "text": out[: max(500, min(20_000, int(max_chars)))]}

    def langchain_tools(self) -> list[StructuredTool]:
        return [
            StructuredTool.from_function(
                func=self.git_log,
                name="git_log",
                description="List recent Git commits, optionally filtered by keyword (grep) or file path.",
            ),
            StructuredTool.from_function(
                func=self.git_show_commit,
                name="git_show_commit",
                description="Inspect the diff and touched files of a specific Git commit SHA.",
            ),
        ]
