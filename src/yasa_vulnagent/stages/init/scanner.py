"""Deterministic repository scanner for prioritized docs and security-related Git history."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any


_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".yasa",
        ".yasa-vulnagent",
        ".codegraph",
        "dist",
        "build",
    }
)
_SECURITY_COMMIT_RE = re.compile(
    r"(?i)\b(cve-\d{4}-\d+|security|vuln|xss|csrf|sqli|ssrf|rce|idor|auth|bypass|inject|sanitiz|escap|traversal|privilege|token|secret)\b"
)


def _doc_priority(rel_path: str) -> tuple[int, str]:
    lower = rel_path.lower()
    name = Path(rel_path).name.lower()
    if name.startswith("security"):
        return (0, rel_path)
    if name.startswith("readme"):
        return (1 if "/" not in rel_path else 2, rel_path)
    if "dockerfile" in name or "docker-compose" in name or "compose.y" in name:
        return (3, rel_path)
    if ".env.example" in name or "settings" in name or "config" in name:
        return (4, rel_path)
    if lower.startswith(".github/workflows/"):
        return (5, rel_path)
    if lower.startswith("docs/") or name.endswith(".md") or name.endswith(".rst"):
        return (6, rel_path)
    return (9, rel_path)


def _within_repo(repo: Path, candidate: Path) -> Path | None:
    try:
        resolved = candidate.resolve()
    except OSError:
        return None
    if resolved != repo and repo not in resolved.parents:
        return None
    return resolved


def scan_candidate_documents(repository: Path, *, limit: int = 40) -> list[dict[str, Any]]:
    repo = repository.expanduser().resolve()
    candidates: list[tuple[tuple[int, str], dict[str, Any]]] = []
    for root, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _IGNORED_DIRS
            and _within_repo(repo, Path(root) / d) is not None
        )
        for fname in sorted(filenames):
            fpath = Path(root) / fname
            resolved = _within_repo(repo, fpath)
            if resolved is None or not resolved.is_file():
                continue
            rel = str(fpath.relative_to(repo))
            lower = rel.lower()
            is_doc = (
                lower.endswith((".md", ".rst", ".txt"))
                or "dockerfile" in fname.lower()
                or "compose" in fname.lower()
                or ".env.example" in fname.lower()
                or lower.startswith(".github/workflows/")
                or fname.lower() in {"pyproject.toml", "package.json", "go.mod", "cargo.toml", "pom.xml", "makefile"}
            )
            if not is_doc:
                continue
            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            if size <= 0 or size > 2_000_000:
                continue
            prio = _doc_priority(rel)
            candidates.append((prio, {"path": rel, "bytes": size, "priority": prio[0]}))
    candidates.sort(key=lambda item: item[0])
    return [item[1] for item in candidates[:limit]]


def scan_security_commits(repository: Path, *, limit: int = 25) -> list[dict[str, Any]]:
    repo = repository.expanduser().resolve()
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "log", "-n300", "--pretty=format:%H|%ad|%s", "--date=short"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    matches: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        sha, date, subject = parts
        if _SECURITY_COMMIT_RE.search(subject):
            matches.append({"sha": sha, "date": date, "subject": subject})
            if len(matches) >= limit:
                break
    return matches
