"""Cross-project language/toolchain build recipe playbook for EnvironmentAgent."""

from __future__ import annotations

import json
import logging
import re
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ...agent.artifacts import atomic_write_json
from ...agent.toolboxes.shell import redact_secrets
from ..common import normalize_limitations

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]


logger = logging.getLogger(__name__)

_MAX_RECIPES_PER_LANGUAGE = 10
_FROM_LINE_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE)


def infer_language_and_build_tool(repo_profile: dict[str, Any] | None) -> tuple[str, str]:
    """Infer primary (language, build_tool) pair from deterministic repo_profile."""
    profile = repo_profile if isinstance(repo_profile, dict) else {}
    langs = profile.get("languages") if isinstance(profile.get("languages"), dict) else {}
    manifests = [str(m).lower() for m in (profile.get("manifests") or [])]

    primary_lang = ""
    if langs:
        primary_lang = str(max(langs.items(), key=lambda kv: int(kv[1] or 0))[0]).strip().lower()

    build_tool = ""
    if any(m.endswith(("build.gradle", "build.gradle.kts")) for m in manifests):
        build_tool = "gradle"
        primary_lang = primary_lang or "java"
    elif any(m.endswith("pom.xml") for m in manifests):
        build_tool = "maven"
        primary_lang = primary_lang or "java"
    elif any(m.endswith("composer.json") for m in manifests):
        build_tool = "composer"
        primary_lang = primary_lang or "php"
    elif any(m.endswith("go.mod") for m in manifests):
        build_tool = "go"
        primary_lang = primary_lang or "go"
    elif any(m.endswith(("pyproject.toml", "requirements.txt")) for m in manifests):
        build_tool = "pip"
        primary_lang = primary_lang or "python"
    elif any(m.endswith("package.json") for m in manifests):
        build_tool = "npm"
        primary_lang = primary_lang or "javascript"
    elif any(m.endswith("cargo.toml") for m in manifests):
        build_tool = "cargo"
        primary_lang = primary_lang or "rust"

    return primary_lang or "generic", build_tool or "generic"


def _extract_base_images(dockerfile_content: str) -> list[str]:
    images: list[str] = []
    for line in (dockerfile_content or "").splitlines():
        m = _FROM_LINE_RE.match(line)
        if not m:
            continue
        img = m.group(1).strip()
        if not img or img.lower() == "scratch":
            continue
        if img.lower().startswith("yasa-validate-"):
            continue
        if img not in images:
            images.append(img)
    return images[:4]


class BuildRecipeStore:
    """Persist and query sanitized cross-project build recipes indexed by (language, build_tool)."""

    def __init__(self, base_dir: Path) -> None:
        self.root = base_dir.expanduser().resolve() / "recipes"
        self.index_path = self.root / "index.json"
        self.lock_path = self.root / ".recipes.lock"

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.root.mkdir(parents=True, exist_ok=True)
        with self.lock_path.open("a+", encoding="utf-8") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _load_index_unlocked(self) -> dict[str, list[dict[str, Any]]]:
        if not self.index_path.is_file():
            return {}
        try:
            raw = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        out: dict[str, list[dict[str, Any]]] = {}
        for k, v in raw.items():
            if isinstance(v, list):
                out[str(k)] = [item for item in v if isinstance(item, dict)]
        return out

    def _write_language_markdown_unlocked(self, language: str, records: list[dict[str, Any]]) -> None:
        lines = [
            f"# Successful Validation Build Recipes — {language}",
            "",
            "> Auto-recorded sanitized host environment recipes for reference across repositories.",
            "",
        ]
        for rec in records:
            lines.append(
                f"## {rec.get('source_repo', 'unknown')} ({rec.get('build_tool', 'generic')}) — {rec.get('recorded_at', '')}"
            )
            if rec.get("base_images"):
                lines.append("- **Working Base Images**: " + ", ".join(f"`{i}`" for i in rec["base_images"]))
            if rec.get("build_arg_keys"):
                lines.append("- **Build-Arg Keys**: " + ", ".join(f"`{k}`" for k in rec["build_arg_keys"]))
            if rec.get("smoke_command"):
                lines.append(f"- **Smoke Command**: `{rec['smoke_command']}`")
            if rec.get("limitations"):
                lines.append("- **Caveats**: " + "; ".join(rec["limitations"]))
            if rec.get("runtime_notes"):
                lines.append(f"- **Notes**: {rec['runtime_notes']}")
            if rec.get("dockerfile_excerpt"):
                lines.append("```dockerfile")
                lines.append(rec["dockerfile_excerpt"])
                lines.append("```")
            lines.append("")
        md_path = self.root / f"{re.sub(r'[^a-z0-9_-]+', '_', language.lower()) or 'generic'}.md"
        md_path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8")

    def record_recipe(
        self,
        *,
        language: str,
        build_tool: str,
        source_repo: str,
        dockerfile_content: str,
        smoke_command: str = "",
        runtime_notes: str = "",
        limitations: list[str] | None = None,
        build_arg_keys: list[str] | None = None,
    ) -> dict[str, Any] | None:
        clean_df = redact_secrets(str(dockerfile_content or "").strip())
        if not clean_df:
            return None
        lang = str(language or "generic").strip().lower() or "generic"
        tool = str(build_tool or "generic").strip().lower() or "generic"
        entry: dict[str, Any] = {
            "language": lang,
            "build_tool": tool,
            "source_repo": str(source_repo or "unknown").strip()[:80],
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "base_images": _extract_base_images(clean_df),
            "build_arg_keys": sorted({str(k).strip() for k in (build_arg_keys or []) if str(k).strip()})[:12],
            "smoke_command": redact_secrets(str(smoke_command or "").strip())[:300],
            "runtime_notes": redact_secrets(str(runtime_notes or "").strip())[:800],
            "limitations": normalize_limitations(limitations),
            "dockerfile_excerpt": clean_df[:1800],
        }
        with self._locked():
            index = self._load_index_unlocked()
            bucket = index.get(lang, [])
            # Deduplicate by (source_repo, build_tool) keeping the newest
            bucket = [
                r
                for r in bucket
                if not (r.get("source_repo") == entry["source_repo"] and r.get("build_tool") == tool)
            ]
            bucket.insert(0, entry)
            bucket = bucket[:_MAX_RECIPES_PER_LANGUAGE]
            index[lang] = bucket
            atomic_write_json(self.index_path, index)
            self._write_language_markdown_unlocked(lang, bucket)
        logger.info(
            "validate.recipes saved language=%s build_tool=%s source_repo=%s base_images=%s",
            lang,
            tool,
            entry["source_repo"],
            entry["base_images"],
        )
        return entry

    def lookup_reference_recipes(
        self,
        *,
        language: str,
        build_tool: str = "",
        exclude_repo: str = "",
        limit: int = 2,
    ) -> list[dict[str, Any]]:
        lang = str(language or "generic").strip().lower() or "generic"
        tool = str(build_tool or "").strip().lower()
        excl = str(exclude_repo or "").strip().lower()
        if not self.index_path.is_file():
            return []
        with self._locked():
            index = self._load_index_unlocked()
        records = list(index.get(lang) or [])
        if excl:
            other = [r for r in records if str(r.get("source_repo") or "").strip().lower() != excl]
            if other:
                records = other
        # Prefer matching build_tool first, then recency
        records.sort(
            key=lambda r: (
                0 if (tool and str(r.get("build_tool") or "").lower() == tool) else 1,
                str(r.get("recorded_at") or ""),
            ),
        )
        # Keep matching build_tool newest-first cleanly
        exact_tool = [r for r in records if tool and str(r.get("build_tool") or "").lower() == tool]
        rest = [r for r in records if r not in exact_tool]
        exact_tool.sort(key=lambda r: str(r.get("recorded_at") or ""), reverse=True)
        rest.sort(key=lambda r: str(r.get("recorded_at") or ""), reverse=True)
        return [*exact_tool, *rest][: max(1, int(limit))]
