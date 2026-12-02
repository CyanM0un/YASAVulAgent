"""Deterministic repository scanner for prioritized docs and security-related Git history."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any


_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "third_party",
        "__pycache__",
        ".yasa",
        ".yasa-vulnagent",
        ".codegraph",
        "dist",
        "build",
        "target",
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
                or fname.lower()
                in {
                    "pyproject.toml",
                    "package.json",
                    "composer.json",
                    "go.mod",
                    "cargo.toml",
                    "pom.xml",
                    "build.gradle",
                    "build.gradle.kts",
                    "settings.gradle",
                    "makefile",
                }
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


_SOURCE_EXT_LANG = {
    ".java": "java",
    ".kt": "kotlin",
    ".php": "php",
    ".py": "python",
    ".go": "go",
    ".js": "javascript",
    ".ts": "typescript",
    ".rb": "ruby",
    ".rs": "rust",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
}
_MANIFEST_NAMES = frozenset(
    {
        "composer.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "pyproject.toml",
        "requirements.txt",
        "go.mod",
        "package.json",
        "cargo.toml",
        "gemfile",
    }
)
_ARCH_DIR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "entrypoints",
        re.compile(
            r"(^|/)(controllers?|resources?|handlers?|endpoints?|api|routes?|routers?|servlets?|views?|broker|web)(/|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "auth_security",
        re.compile(
            r"(^|/)(polic(y|ies)|auth|middleware|security|guards?|filters?|acl|permissions?)(/|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "persistence_sinks",
        re.compile(
            r"(^|/)(storage|database|persistence|dao|repositories?|models?|templates?)(/|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "async_jobs",
        re.compile(
            r"(^|/)(jobs?|console/commands?|commands?|workers?|cron|tasks?|scheduler|events?|broadcast(ing)?|notifications?|listeners?|channels?|sockets?|mail)(/|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "overrides_custom",
        re.compile(r"(^|/)(overrides?|patches|forks?|extensions?|plugins?)(/|$)", re.IGNORECASE),
    ),
)


def _extract_runtime_hints(repo: Path, manifests: list[str]) -> dict[str, Any]:
    hints: dict[str, Any] = {}
    if "composer.json" in manifests:
        try:
            data = json.loads((repo / "composer.json").read_text(encoding="utf-8"))
            if isinstance(data, dict):
                req = data.get("require")
                if isinstance(req, dict):
                    php_ver = req.get("php")
                    if php_ver is not None and not isinstance(php_ver, (dict, list)):
                        hints["php_constraint"] = str(php_ver)
                    exts = sorted(str(k) for k in req if str(k).startswith("ext-"))[:20]
                    if exts:
                        hints["php_extensions"] = exts
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
        if (repo / "vendor" / "autoload.php").is_file():
            hints["php_autoloader"] = "vendor/autoload.php"
            hints["vendor_committed"] = True
        else:
            hints["vendor_committed"] = False

    if "pom.xml" in manifests:
        try:
            text = (repo / "pom.xml").read_text(encoding="utf-8", errors="ignore")[:20000]
            m = re.search(r"<(?:java\.version|maven\.compiler\.release|maven\.compiler\.source)>([^<]+)<", text)
            if m:
                hints["java_version"] = m.group(1).strip()
        except OSError:
            pass

    for gradle_name in ("build.gradle", "build.gradle.kts"):
        if gradle_name in manifests and "java_version" not in hints:
            try:
                text = (repo / gradle_name).read_text(encoding="utf-8", errors="ignore")[:20000]
                m = re.search(
                    r"(?:JavaLanguageVersion\.of\(\s*(\d+)\s*\)|sourceCompatibility\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?([0-9_.]+)['\"]?)",
                    text,
                )
                if m:
                    hints["java_version"] = (m.group(1) or m.group(2) or "").strip()
            except OSError:
                pass

    db_hints: list[str] = []
    for mrel in manifests[:6]:
        try:
            text = (repo / mrel).read_text(encoding="utf-8", errors="ignore")[:20000].lower()
        except OSError:
            continue
        for db_key, marker in (
            ("mysql", "mysql"),
            ("postgres", "postgres"),
            ("sqlite", "sqlite"),
            ("h2", "com.h2database"),
            ("redis", "redis"),
        ):
            if marker in text and db_key not in db_hints:
                db_hints.append(db_key)
    if db_hints:
        hints["databases"] = db_hints

    if "go.mod" in manifests:
        try:
            text = (repo / "go.mod").read_text(encoding="utf-8", errors="ignore")[:4000]
            m = re.search(r"^go\s+(\S+)", text, flags=re.MULTILINE)
            if m:
                hints["go_version"] = m.group(1).strip()
        except OSError:
            pass

    if "pyproject.toml" in manifests:
        try:
            text = (repo / "pyproject.toml").read_text(encoding="utf-8", errors="ignore")[:8000]
            m = re.search(r'requires-python\s*=\s*["\']([^"\']+)["\']', text)
            if m:
                hints["python_constraint"] = m.group(1).strip()
        except OSError:
            pass

    if "package.json" in manifests:
        try:
            data = json.loads((repo / "package.json").read_text(encoding="utf-8"))
            if isinstance(data, dict):
                engines = data.get("engines")
                if isinstance(engines, dict):
                    node_ver = engines.get("node")
                    if node_ver is not None and not isinstance(node_ver, (dict, list)):
                        hints["node_constraint"] = str(node_ver)
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass

    return hints


def scan_repo_profile(repository: Path) -> dict[str, Any]:
    """Deterministically build a compact (~1KB) runtime & architecture profile for downstream stages."""
    repo = repository.expanduser().resolve()
    lang_counts: Counter[str] = Counter()
    manifests: list[str] = []
    dockerfiles: list[str] = []
    compose_files: list[str] = []
    arch_dirs: dict[str, list[str]] = {name: [] for name, _ in _ARCH_DIR_PATTERNS}

    for root, dirnames, filenames in os.walk(repo):
        rel_root = Path(root).relative_to(repo)
        rel_root_str = "" if str(rel_root) == "." else str(rel_root).replace("\\", "/")

        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _IGNORED_DIRS
            and _within_repo(repo, Path(root) / d) is not None
        )
        if rel_root_str and len(rel_root.parts) <= 8:
            for bucket, pattern in _ARCH_DIR_PATTERNS:
                if len(arch_dirs[bucket]) < 8 and pattern.search(rel_root_str):
                    arch_dirs[bucket].append(rel_root_str)

        depth = 0 if not rel_root_str else len(rel_root.parts)
        for fname in sorted(filenames):
            fpath = Path(root) / fname
            if _within_repo(repo, fpath) is None:
                continue
            rel = f"{rel_root_str}/{fname}" if rel_root_str else fname
            lower = fname.lower()
            ext = Path(fname).suffix.lower()
            if ext in _SOURCE_EXT_LANG:
                lang_counts[_SOURCE_EXT_LANG[ext]] += 1
            if depth <= 2 and lower in _MANIFEST_NAMES:
                manifests.append(rel)
            if depth <= 3 and ("dockerfile" in lower):
                dockerfiles.append(rel)
            if depth <= 3 and ("docker-compose" in lower or lower in {"compose.yml", "compose.yaml"}):
                compose_files.append(rel)

    top_langs = dict(lang_counts.most_common(6))
    arch_clean = {k: v for k, v in arch_dirs.items() if v}
    return {
        "total_files": sum(lang_counts.values()),
        "languages": top_langs,
        "manifests": sorted(manifests)[:12],
        "dockerfiles": sorted(dockerfiles)[:6],
        "compose_files": sorted(compose_files)[:6],
        "runtime_hints": _extract_runtime_hints(repo, manifests),
        "architecture_dirs": arch_clean,
    }
