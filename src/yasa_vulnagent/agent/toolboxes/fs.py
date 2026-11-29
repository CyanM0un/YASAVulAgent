"""Shared bounded filesystem tools, ReadCache, and evidence reference normalization."""

from __future__ import annotations

import fnmatch
import os
import re
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool


_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".yasa",
        ".yasa-vulnagent",
        ".codegraph",
        "dist",
        "build",
    }
)
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_SCAN_FILES = 3_000
_REF_PATTERN = re.compile(r"^(?:source:)?([^:#]+?)(?::(\d+)(?:-(\d+))?)?$")


class ReadCache:
    """Thread-safe bounded LRU cache for file lines shared across sessions."""

    def __init__(self, max_bytes: int = 32 * 1024 * 1024) -> None:
        self.max_bytes = max(1024 * 1024, int(max_bytes))
        self._lock = threading.Lock()
        self._entries: OrderedDict[Path, tuple[list[str], int]] = OrderedDict()
        self._total_bytes = 0

    def read_lines(self, path: Path) -> list[str]:
        resolved = path.resolve()
        with self._lock:
            cached = self._entries.get(resolved)
            if cached is not None:
                self._entries.move_to_end(resolved)
                return cached[0]
        raw = resolved.read_bytes()
        if len(raw) > _MAX_FILE_BYTES:
            raw = raw[:_MAX_FILE_BYTES]
        lines = raw.decode("utf-8", errors="replace").splitlines()
        size = len(raw)
        with self._lock:
            self._entries[resolved] = (lines, size)
            self._entries.move_to_end(resolved)
            self._total_bytes += size
            while self._total_bytes > self.max_bytes and len(self._entries) > 1:
                _, (_, evicted) = self._entries.popitem(last=False)
                self._total_bytes -= evicted
        return lines


def normalize_evidence_ref(repository: Path, ref: str) -> tuple[str | None, str | None]:
    """Validate and normalize a source reference (tolerating single-line ``path:line``)."""
    text = str(ref or "").strip()
    if not text:
        return None, "empty evidence reference"
    match = _REF_PATTERN.match(text)
    if not match:
        return None, f"unparseable evidence reference: {text}"
    rel_raw, start_s, end_s = match.group(1).strip(), match.group(2), match.group(3)
    if Path(rel_raw).is_absolute():
        return None, f"path outside repository: {rel_raw}"
    rel_clean = rel_raw
    while rel_clean.startswith("./"):
        rel_clean = rel_clean[2:]
    repo = repository.resolve()
    target = (repo / rel_clean).resolve()
    if target != repo and repo not in target.parents:
        return None, f"path outside repository: {rel_raw}"
    if not target.is_file():
        return None, f"file does not exist: {rel_clean}"
    if start_s is None:
        return f"source:{rel_clean}:1-1", None
    start = int(start_s)
    end = int(end_s) if end_s is not None else start
    if start > end:
        start, end = end, start
    if start < 1:
        return None, f"line number must be >= 1: {text}"
    try:
        total_lines = max(1, len(target.read_bytes().splitlines()))
    except OSError as exc:
        return None, f"cannot read file {rel_clean}: {exc}"
    if start > total_lines:
        return None, f"line {start} exceeds {rel_clean} length ({total_lines})"
    end = min(end, total_lines)
    return f"source:{rel_clean}:{start}-{end}", None


def normalize_evidence_refs(
    repository: Path, refs: list[str]
) -> tuple[list[str], list[str]]:
    valid: list[str] = []
    errors: list[str] = []
    for ref in refs:
        normalized, err = normalize_evidence_ref(repository, ref)
        if normalized is not None and normalized not in valid:
            valid.append(normalized)
        elif err:
            errors.append(err)
    return valid, errors


class FsToolbox:
    """Safe, bounded repository exploration tools."""

    def __init__(
        self,
        repository: Path,
        *,
        scope_paths: list[str] | None = None,
        cache: ReadCache | None = None,
        max_output_chars: int = 16_000,
    ) -> None:
        self.repository = repository.expanduser().resolve()
        self.scope_prefixes = [p.strip().strip("/") for p in (scope_paths or []) if p.strip()]
        self.cache = cache or ReadCache()
        self.max_output_chars = max(2_000, int(max_output_chars))

    def _resolve(self, relative: str) -> Path | None:
        clean = str(relative or ".").strip().lstrip("/")
        candidate = (self.repository / clean).resolve()
        if candidate != self.repository and self.repository not in candidate.parents:
            return None
        return candidate

    def list_directory(self, path: str = ".", max_entries: int = 100) -> dict[str, Any]:
        target = self._resolve(path)
        if target is None or not target.is_dir():
            return {"error": f"directory not found: {path}"}
        dirs: list[str] = []
        files: list[str] = []
        for entry in sorted(target.iterdir(), key=lambda p: p.name):
            if entry.name in _IGNORED_DIRS:
                continue
            rel = str(entry.relative_to(self.repository))
            if entry.is_dir():
                dirs.append(rel + "/")
            elif entry.is_file():
                files.append(rel)
            if len(dirs) + len(files) >= max(1, min(300, int(max_entries))):
                break
        return {"path": path, "directories": dirs, "files": files, "count": len(dirs) + len(files)}

    def glob_files(self, pattern: str = "*", path: str = ".", limit: int = 120) -> dict[str, Any]:
        base = self._resolve(path)
        if base is None or not base.is_dir():
            return {"error": f"directory not found: {path}"}
        matches: list[str] = []
        scanned = 0
        cap = max(1, min(300, int(limit)))
        for root, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
            for fname in sorted(filenames):
                scanned += 1
                if scanned > _MAX_SCAN_FILES:
                    return {"pattern": pattern, "matches": matches, "truncated": True}
                rel = str((Path(root) / fname).relative_to(self.repository))
                if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(fname, pattern):
                    matches.append(rel)
                    if len(matches) >= cap:
                        return {"pattern": pattern, "matches": matches, "truncated": True}
        return {"pattern": pattern, "matches": matches, "truncated": False}

    def search_text(
        self,
        query: str,
        path: str = ".",
        is_regex: bool = False,
        limit: int = 40,
    ) -> dict[str, Any]:
        if not query or not query.strip():
            return {"error": "query must be non-empty"}
        base = self._resolve(path)
        if base is None or not base.exists():
            return {"error": f"path not found: {path}"}
        try:
            regex = re.compile(query if is_regex else re.escape(query), re.IGNORECASE)
        except re.error as exc:
            return {"error": f"invalid regex: {exc}"}

        hits: list[dict[str, Any]] = []
        cap = max(1, min(100, int(limit)))
        files = [base] if base.is_file() else self._iter_text_files(base)
        for fpath in files:
            try:
                lines = self.cache.read_lines(fpath)
            except OSError:
                continue
            rel = str(fpath.relative_to(self.repository))
            for lineno, line in enumerate(lines, 1):
                if regex.search(line):
                    hits.append({"path": rel, "line": lineno, "text": line.strip()[:220]})
                    if len(hits) >= cap:
                        return {"query": query, "hits": hits, "truncated": True}
        return {"query": query, "hits": hits, "truncated": False}

    def read_file(self, path: str, start_line: int = 1, end_line: int = 160) -> dict[str, Any]:
        target = self._resolve(path)
        if target is None or not target.is_file():
            return {"error": f"file not found: {path}"}
        try:
            lines = self.cache.read_lines(target)
        except OSError as exc:
            return {"error": f"cannot read file {path}: {exc}"}
        total = len(lines)
        s = max(1, int(start_line))
        e = min(total, max(s, int(end_line)))
        # Cap single read to 250 lines
        e = min(e, s + 249)
        rendered = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(s, e + 1))
        rel = str(target.relative_to(self.repository))
        return {
            "path": rel,
            "start_line": s,
            "end_line": e,
            "total_lines": total,
            "next_line": e + 1 if e < total else None,
            "text": rendered[: self.max_output_chars],
        }

    def _iter_text_files(self, base: Path) -> list[Path]:
        result: list[Path] = []
        for root, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
            for fname in sorted(filenames):
                fpath = Path(root) / fname
                try:
                    if fpath.stat().st_size > _MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                result.append(fpath)
                if len(result) >= _MAX_SCAN_FILES:
                    return result
        return result

    def langchain_tools(self) -> list[StructuredTool]:
        return [
            StructuredTool.from_function(
                func=self.list_directory,
                name="list_directory",
                description="List subdirectories and files under a repository path.",
            ),
            StructuredTool.from_function(
                func=self.glob_files,
                name="glob_files",
                description="Find repository files matching a glob pattern (e.g. '*.py', '**/urls.py').",
            ),
            StructuredTool.from_function(
                func=self.search_text,
                name="search_text",
                description="Search repository source files for a literal string or regex pattern.",
            ),
            StructuredTool.from_function(
                func=self.read_file,
                name="read_file",
                description="Read line-numbered source lines [start_line, end_line] from a repository file.",
            ),
        ]
