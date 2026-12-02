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
_REF_PREFIX_RE = r"(?:(?:source|sink|entry|caller|auth|auth-check|guard|config):)?"
_REF_WITH_LINES_PATTERN = re.compile(
    rf"^{_REF_PREFIX_RE}([^:#]+?):(\d+)(?:-(\d+))?(?:[\s,;].*)?$"
)
_REF_PATH_ONLY_PATTERN = re.compile(rf"^{_REF_PREFIX_RE}([^:#\s]+?)(?:\s+\(.*\))?$")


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
    match = _REF_WITH_LINES_PATTERN.match(text)
    if match:
        rel_raw, start_s, end_s = match.group(1).strip(), match.group(2), match.group(3)
    else:
        path_match = _REF_PATH_ONLY_PATTERN.match(text)
        if not path_match:
            return None, f"unparseable evidence reference: {text}"
        rel_raw, start_s, end_s = path_match.group(1).strip(), None, None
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
        # scope_paths is advisory (task partitioning hint); cross-module reads remain allowed for taint/auth tracing.
        self.cache = cache or ReadCache()
        self.max_output_chars = max(2_000, int(max_output_chars))

    def _within_repo(self, candidate: Path) -> Path | None:
        try:
            resolved = candidate.resolve()
        except OSError:
            return None
        if resolved != self.repository and self.repository not in resolved.parents:
            return None
        return resolved

    def _resolve(self, relative: str) -> Path | None:
        clean = str(relative or ".").strip().lstrip("/")
        return self._within_repo(self.repository / clean)

    def list_directory(self, path: str = ".", max_entries: int = 100) -> dict[str, Any]:
        target = self._resolve(path)
        if target is None or not target.is_dir():
            return {"error": f"directory not found: {path}"}
        dirs: list[str] = []
        files: list[str] = []
        for entry in sorted(target.iterdir(), key=lambda p: p.name):
            if entry.name in _IGNORED_DIRS:
                continue
            if self._within_repo(entry) is None:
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
            dirnames[:] = sorted(
                d for d in dirnames if d not in _IGNORED_DIRS and self._within_repo(Path(root) / d) is not None
            )
            for fname in sorted(filenames):
                fpath = Path(root) / fname
                if self._within_repo(fpath) is None:
                    continue
                scanned += 1
                if scanned > _MAX_SCAN_FILES:
                    return {"pattern": pattern, "matches": matches, "truncated": True}
                rel = str(fpath.relative_to(self.repository))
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
        if base.is_file():
            files, scan_truncated = [base], False
        else:
            files, scan_truncated = self._iter_text_files(base)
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
        return {"query": query, "hits": hits, "truncated": scan_truncated}

    def read_file(self, path: str, start_line: int = 1, end_line: int = 120) -> dict[str, Any]:
        target = self._resolve(path)
        if target is None or not target.is_file():
            return {"error": f"file not found: {path}"}
        try:
            lines = self.cache.read_lines(target)
        except OSError as exc:
            return {"error": f"cannot read file {path}: {exc}"}
        total = len(lines)
        if total == 0:
            rel = str(target.relative_to(self.repository))
            return {
                "path": rel,
                "start_line": 1,
                "end_line": 0,
                "total_lines": 0,
                "next_line": None,
                "truncated": False,
                "text": "",
            }
        s = min(total, max(1, int(start_line)))
        requested_end = min(total, max(s, int(end_line)), s + 149)
        rendered_lines: list[str] = []
        char_count = 0
        actual_end = s - 1
        truncated_by_chars = False
        for idx in range(s, requested_end + 1):
            entry = f"{idx}: {lines[idx - 1]}"
            added = len(entry) + (1 if rendered_lines else 0)
            if rendered_lines and char_count + added > self.max_output_chars:
                truncated_by_chars = True
                break
            if not rendered_lines and len(entry) > self.max_output_chars:
                rendered_lines.append(entry[: self.max_output_chars])
                actual_end = idx
                truncated_by_chars = True
                break
            rendered_lines.append(entry)
            char_count += added
            actual_end = idx
        rel = str(target.relative_to(self.repository))
        result: dict[str, Any] = {
            "path": rel,
            "start_line": s,
            "end_line": actual_end,
            "total_lines": total,
            "next_line": actual_end + 1 if actual_end < total else None,
            "truncated": truncated_by_chars or actual_end < requested_end,
            "text": "\n".join(rendered_lines),
        }
        if total > 500 and (actual_end - s + 1) >= 120:
            result["navigation_hint"] = (
                f"Large file ({total} lines). Prefer YASA code-graph tools "
                "(get_class_by_name, get_function, search_symbol) or narrow line ranges "
                "instead of paging through the whole file."
            )
        return result

    def _iter_text_files(self, base: Path) -> tuple[list[Path], bool]:
        result: list[Path] = []
        for root, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(
                d for d in dirnames if d not in _IGNORED_DIRS and self._within_repo(Path(root) / d) is not None
            )
            for fname in sorted(filenames):
                fpath = Path(root) / fname
                resolved = self._within_repo(fpath)
                if resolved is None or not resolved.is_file():
                    continue
                try:
                    if resolved.stat().st_size > _MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                result.append(fpath)
                if len(result) >= _MAX_SCAN_FILES:
                    return result, True
        return result, False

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
                description=(
                    "Search repository source files for a literal string or regex pattern "
                    "(for function definitions or callers, prefer YASA search_symbol / get_reference_by_function)."
                ),
            ),
            StructuredTool.from_function(
                func=self.read_file,
                name="read_file",
                description=(
                    "Read a targeted line-numbered slice [start_line, end_line] (max 150 lines) from a file. "
                    "For large files (>500 lines), call YASA get_function(file_path=..., detail_level='summary') first to locate exact line ranges."
                ),
            ),
        ]
