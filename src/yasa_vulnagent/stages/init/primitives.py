"""Deterministic zero-token security primitive pre-scanner for cross-cutting audit tracks."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any


_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "third_party",
        "external",
        "__pycache__",
        ".yasa",
        ".yasa-vulnagent",
        ".codegraph",
        "dist",
        "build",
        "target",
        "test",
        "tests",
        "spec",
        "__tests__",
    }
)
_SCANNABLE_EXTS = frozenset(
    {
        ".java",
        ".kt",
        ".php",
        ".phtml",
        ".py",
        ".go",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".rb",
        ".cs",
        ".rs",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".vm",
        ".ftl",
        ".twig",
        ".blade.php",
        ".html",
        ".htm",
        ".xml",
        ".yml",
        ".yaml",
        ".conf",
        ".ini",
    }
)
_MAX_FILE_BYTES = 512 * 1024
_MAX_SCAN_FILES = 3_000
_MAX_SAMPLES_PER_FAMILY = 20

_PRIMITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "outbound_http_ssrf",
        re.compile(
            r"\b(?:curl_exec|curl_init|file_get_contents\s*\(\s*['\"]?https?|HttpClient|HttpURLConnection|"
            r"URL\s*\(|RestTemplate|WebClient|requests\.(?:get|post|request)|urllib\.request|http\.Get|"
            r"http\.NewRequest|fetch\s*\(|axios\.|GuzzleHttp|fopen\s*\(\s*\$)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "dynamic_sql_query",
        re.compile(
            r"(?:\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,80}(?:\+|\.\s*\$|\$\{|\{\s*\$|%s)|"
            r"\b(?:whereRaw|selectRaw|orderByRaw|createNativeQuery|QueryBuilder|rawQuery)\s*\(|"
            r"\bLIKE\b[^\n]{0,60}(?:\$|%|\+))",
            re.IGNORECASE,
        ),
    ),
    (
        "weak_randomness",
        re.compile(
            r"\b(?:mt_rand|lcg_value|uniqid|array_rand|str_shuffle|Math\.random|new\s+Random\s*\(|"
            r"java\.util\.Random|random\.random|random\.randint|rand\.Intn)\b"
        ),
    ),
    (
        "response_headers_csp",
        re.compile(
            r"(?:Content-Security-Policy|X-Frame-Options|frame-ancestors|Access-Control-Allow-Origin|"
            r"Access-Control-Allow-Credentials|SameSite|Strict-Transport-Security)",
            re.IGNORECASE,
        ),
    ),
    (
        "session_auth_lifecycle",
        re.compile(
            r"\b(?:session_destroy|session_regenerate_id|regenerateID|invalidate\s*\(\)|setcookie|"
            r"HttpSession|logoutAction|removeAccess|Cookie\(|FilterRegistration|GuiceFilter|"
            r"ResourceServlet|addFilter|addServlet)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "path_archive_ops",
        re.compile(
            r"\b(?:ZipArchive|ZipInputStream|TarArchive|extractTo|realpath|Paths\.get|Path\.of|"
            r"file_get_contents|file_put_contents|move_uploaded_file|shutil\.unpack_archive|"
            r"os\.path\.join|include_once|require_once)\b"
        ),
    ),
    (
        "html_template_sinks",
        re.compile(
            r"(?:\{!!\s*|(?:\|\s*raw\b)|dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|"
            r"<\?=\s*\$|echo\s+\$|VelocityEngine|MarkupSafe|mark_safe)"
        ),
    ),
)


def _within_repo(repo: Path, candidate: Path) -> Path | None:
    try:
        resolved = candidate.resolve()
    except OSError:
        return None
    if resolved != repo and repo not in resolved.parents:
        return None
    return resolved


def scan_security_primitives(
    repository: Path,
    *,
    max_samples_per_family: int = _MAX_SAMPLES_PER_FAMILY,
) -> dict[str, Any]:
    """Deterministically index cross-cutting security primitives with zero LLM tokens."""
    repo = repository.expanduser().resolve()
    families: dict[str, dict[str, Any]] = {
        name: {"hit_count": 0, "files": [], "samples": []}
        for name, _ in _PRIMITIVE_PATTERNS
    }
    seen_files_per_family: dict[str, set[str]] = {name: set() for name, _ in _PRIMITIVE_PATTERNS}
    files_scanned = 0
    truncated = False

    for root, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in _IGNORED_DIRS
            and _within_repo(repo, Path(root) / d) is not None
        )
        for fname in sorted(filenames):
            fpath = Path(root) / fname
            resolved = _within_repo(repo, fpath)
            if resolved is None or not resolved.is_file():
                continue
            ext = Path(fname).suffix.lower()
            if ext not in _SCANNABLE_EXTS:
                continue
            try:
                size = resolved.stat().st_size
            except OSError:
                continue
            if size <= 0 or size > _MAX_FILE_BYTES:
                continue
            files_scanned += 1
            if files_scanned > _MAX_SCAN_FILES:
                truncated = True
                break
            try:
                text = resolved.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(fpath.relative_to(repo)).replace("\\", "/")
            lines = text.splitlines()
            for family, pattern in _PRIMITIVE_PATTERNS:
                if not pattern.search(text):
                    continue
                bucket = families[family]
                for lineno, line in enumerate(lines, 1):
                    if not pattern.search(line):
                        continue
                    bucket["hit_count"] += 1
                    if rel not in seen_files_per_family[family]:
                        seen_files_per_family[family].add(rel)
                        if len(bucket["files"]) < max_samples_per_family:
                            bucket["files"].append(rel)
                    if len(bucket["samples"]) < max_samples_per_family:
                        bucket["samples"].append(
                            {"path": rel, "line": lineno, "snippet": line.strip()[:160]}
                        )
                    # Cap hits sampled per file per family so one noisy file never swamps the index
                    if sum(1 for s in bucket["samples"] if s["path"] == rel) >= 3:
                        break
        if truncated:
            break

    for family in families:
        families[family]["file_count"] = len(seen_files_per_family[family])

    header_hits = families["response_headers_csp"]["hit_count"]
    return {
        "files_scanned": files_scanned,
        "truncated": truncated,
        "has_security_headers": header_hits > 0,
        "families": families,
    }


def compact_primitives_summary(primitives: dict[str, Any], *, max_files_per_family: int = 8) -> dict[str, Any]:
    """Return a prompt-sized summary of deterministic security primitives."""
    families_in = primitives.get("families") if isinstance(primitives, dict) else {}
    summary: dict[str, Any] = {}
    if isinstance(families_in, dict):
        for name, info in families_in.items():
            if not isinstance(info, dict):
                continue
            summary[name] = {
                "hit_count": int(info.get("hit_count") or 0),
                "file_count": int(info.get("file_count") or 0),
                "top_files": list(info.get("files") or [])[:max_files_per_family],
                "samples": list(info.get("samples") or [])[:6],
            }
    return {
        "files_scanned": int(primitives.get("files_scanned") or 0) if isinstance(primitives, dict) else 0,
        "has_security_headers": bool(primitives.get("has_security_headers")) if isinstance(primitives, dict) else False,
        "families": summary,
    }
