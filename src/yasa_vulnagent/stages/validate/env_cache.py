"""Cross-run two-tier Docker environment cache (hot image + warm Dockerfile/smoke recipe)."""

from __future__ import annotations

import hashlib
import json
import logging
import platform
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ...agent.artifacts import atomic_write_json
from .docker_env import git_head


logger = logging.getLogger(__name__)

_MANIFEST_LOCK_FILES = (
    "composer.json",
    "composer.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "requirements.txt",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(ts: str) -> datetime:
    try:
        return datetime.fromisoformat(str(ts or "").replace("Z", "+00:00"))
    except ValueError:
        return datetime.fromtimestamp(0, tz=timezone.utc)


def _is_git_dirty(repository: Path) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repository), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return False


def compute_env_fingerprint(
    repository: Path,
    *,
    build_args: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic fingerprint binding repo commit, dependency manifests, build args, and arch."""
    repo = repository.expanduser().resolve()
    repo_slug = re.sub(r"[^a-z0-9-]+", "-", repo.name.lower()).strip("-")[:32] or "repo"
    commit = git_head(repo)
    dirty = _is_git_dirty(repo) if commit else False

    manifest_hasher = hashlib.sha256()
    found_manifests: list[str] = []
    for rel in _MANIFEST_LOCK_FILES:
        fpath = repo / rel
        if fpath.is_file():
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            found_manifests.append(rel)
            manifest_hasher.update(rel.encode("utf-8"))
            manifest_hasher.update(b"\0")
            manifest_hasher.update(raw)
            manifest_hasher.update(b"\0")
    manifest_lock_hash = manifest_hasher.hexdigest()[:24] if found_manifests else ""

    args_payload = json.dumps(
        sorted((str(k).strip(), str(v).strip()) for k, v in (build_args or {}).items() if str(k).strip()),
        ensure_ascii=False,
    )
    build_args_hash = hashlib.sha256(args_payload.encode("utf-8")).hexdigest()[:16]
    arch = platform.machine().lower() or "unknown"

    key_components: dict[str, Any] = {
        "repo_slug": repo_slug,
        "repo_commit": commit,
        "manifest_lock_hash": manifest_lock_hash,
        "build_args_hash": build_args_hash,
        "arch": arch,
    }
    # For non-git directories, include resolved path so unrelated temp folders never collide
    if not commit:
        key_components["repo_path"] = str(repo)

    env_key = hashlib.sha256(
        json.dumps(key_components, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:24]
    return {
        "env_key": env_key,
        "repo_slug": repo_slug,
        "repo_commit": commit,
        "dirty": dirty,
        "has_manifests": bool(found_manifests),
        "manifests": found_manifests,
        "manifest_lock_hash": manifest_lock_hash,
        "build_args_hash": build_args_hash,
        "arch": arch,
        "cacheable": (not dirty) and (bool(commit) or bool(found_manifests)),
    }


class EnvCacheStore:
    """Persistent cross-run index of validated Docker images (hot) and Dockerfile/smoke recipes (warm)."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir.expanduser().resolve()
        self.index_file = self.cache_dir / "index.json"
        self.recipes_dir = self.cache_dir / "recipes"

    def _load_index(self) -> dict[str, Any]:
        if not self.index_file.is_file():
            return {"version": 1, "entries": {}}
        try:
            data = json.loads(self.index_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"version": 1, "entries": {}}
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            return {"version": 1, "entries": {}}
        return data

    def _save_index(self, data: dict[str, Any]) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.index_file, data, sort_keys=True)

    def dockerfile_path(self, env_key: str) -> Path:
        return self.recipes_dir / env_key / "Dockerfile"

    def recipe_path(self, env_key: str) -> Path:
        return self.recipes_dir / env_key / "recipe.md"

    def lookup(self, fingerprint: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        """Return (entry, match_kind) where match_kind is 'exact', 'manifest_recipe', or ''."""
        data = self._load_index()
        entries: dict[str, Any] = data["entries"]
        env_key = str(fingerprint.get("env_key") or "")
        if env_key and isinstance(entries.get(env_key), dict):
            return dict(entries[env_key]), "exact"

        # Warm recipe fallback: same repo_slug + manifest_lock_hash + arch + build_args_hash
        manifest_hash = str(fingerprint.get("manifest_lock_hash") or "")
        if not manifest_hash:
            return None, ""
        repo_slug = str(fingerprint.get("repo_slug") or "")
        arch = str(fingerprint.get("arch") or "")
        args_hash = str(fingerprint.get("build_args_hash") or "")
        candidates = [
            dict(entry)
            for entry in entries.values()
            if isinstance(entry, dict)
            and entry.get("repo_slug") == repo_slug
            and entry.get("manifest_lock_hash") == manifest_hash
            and entry.get("arch") == arch
            and entry.get("build_args_hash") == args_hash
            and entry.get("env_key")
            and self.dockerfile_path(str(entry["env_key"])).is_file()
        ]
        if not candidates:
            return None, ""
        candidates.sort(key=lambda e: str(e.get("last_used_at") or ""), reverse=True)
        return candidates[0], "manifest_recipe"

    def save(
        self,
        fingerprint: dict[str, Any],
        *,
        image_tag: str,
        image_id: str,
        size_bytes: int = 0,
        size_human: str = "",
        dockerfile_content: str = "",
        smoke_command: str = "",
        smoke_summary: str = "",
        runtime_recipe: str = "",
        limitations: list[str] | None = None,
    ) -> dict[str, Any] | None:
        if not fingerprint.get("cacheable"):
            logger.info(
                "validate.env_cache skip_save reason=%s repo=%s",
                "dirty_worktree" if fingerprint.get("dirty") else "non_cacheable",
                fingerprint.get("repo_slug", ""),
            )
            return None
        env_key = str(fingerprint["env_key"])
        rdir = self.recipes_dir / env_key
        rdir.mkdir(parents=True, exist_ok=True)
        df_path = self.dockerfile_path(env_key)
        if dockerfile_content.strip():
            df_path.write_text(dockerfile_content, encoding="utf-8")
        if runtime_recipe.strip():
            self.recipe_path(env_key).write_text(runtime_recipe.strip() + "\n", encoding="utf-8")

        data = self._load_index()
        prev = data["entries"].get(env_key) if isinstance(data["entries"].get(env_key), dict) else {}
        now = _utc_now()
        clean_limits = [str(x).strip()[:300] for x in (limitations or []) if str(x).strip()][:10]
        entry = {
            "env_key": env_key,
            "repo_slug": fingerprint.get("repo_slug", ""),
            "repo_commit": fingerprint.get("repo_commit", ""),
            "manifest_lock_hash": fingerprint.get("manifest_lock_hash", ""),
            "build_args_hash": fingerprint.get("build_args_hash", ""),
            "arch": fingerprint.get("arch", ""),
            "image_tag": image_tag,
            "image_id": image_id,
            "size_bytes": int(size_bytes or 0),
            "size_human": size_human,
            "smoke_command": smoke_command[:4000],
            "smoke_summary": smoke_summary[:1500],
            "limitations": clean_limits,
            "quality": "degraded" if clean_limits else "full",
            "dockerfile_saved": df_path.is_file(),
            "created_at": str(prev.get("created_at") or now),
            "last_used_at": now,
            "hit_count": int(prev.get("hit_count") or 0),
        }
        data["entries"][env_key] = entry
        self._save_index(data)
        return entry

    def touch(self, env_key: str) -> None:
        data = self._load_index()
        entry = data["entries"].get(env_key)
        if not isinstance(entry, dict):
            return
        entry["last_used_at"] = _utc_now()
        entry["hit_count"] = int(entry.get("hit_count") or 0) + 1
        self._save_index(data)

    def load_recipe_text(self, env_key: str) -> str:
        rpath = self.recipe_path(env_key)
        if not rpath.is_file():
            return ""
        try:
            return rpath.read_text(encoding="utf-8").strip()[:3000]
        except OSError:
            return ""

    def prune(
        self,
        docker: Any | None = None,
        *,
        max_images: int = 10,
        ttl_days: int = 30,
        dry_run: bool = False,
        protect_keys: set[str] | None = None,
    ) -> dict[str, Any]:
        """Evict LRU/expired cached Docker images while keeping lightweight Dockerfile recipes."""
        data = self._load_index()
        entries: dict[str, Any] = data["entries"]
        protected = set(protect_keys or set())
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=max(1, int(ttl_days))) if ttl_days > 0 else None

        active_images = [
            (key, entry)
            for key, entry in entries.items()
            if isinstance(entry, dict) and (entry.get("image_tag") or entry.get("image_id"))
        ]
        active_images.sort(key=lambda kv: str(kv[1].get("last_used_at") or ""), reverse=True)

        evict: list[tuple[str, dict[str, Any], str]] = []
        kept = 0
        for key, entry in active_images:
            if key in protected:
                kept += 1
                continue
            expired = cutoff is not None and _parse_iso(str(entry.get("last_used_at") or "")) < cutoff
            over_cap = max_images >= 0 and kept >= max_images
            if expired:
                evict.append((key, entry, "ttl_expired"))
            elif over_cap:
                evict.append((key, entry, "lru_limit"))
            else:
                kept += 1

        candidates: list[dict[str, Any]] = []
        removed: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        remove_fn = getattr(docker, "remove_image", None) if docker is not None else None

        for key, entry, reason in evict:
            ref = str(entry.get("image_tag") or entry.get("image_id") or "")
            item = {
                "env_key": key,
                "repo_slug": entry.get("repo_slug", ""),
                "ref": ref,
                "image_id": entry.get("image_id", ""),
                "reason": reason,
            }
            candidates.append(item)
            if dry_run:
                continue
            ok = True
            if callable(remove_fn) and ref:
                res = remove_fn(ref)
                ok = bool(res.get("ok"))
                if not ok:
                    err_txt = str(res.get("error") or res.get("text") or "")
                    # Treat already-missing image as cleaned
                    if "no such image" in err_txt.lower():
                        ok = True
                    else:
                        failed.append({**item, "error": err_txt[:300]})
            if ok:
                entry["image_tag"] = ""
                entry["image_id"] = ""
                removed.append(item)

        if not dry_run and removed:
            self._save_index(data)

        return {
            "status": "complete" if not failed else "partial",
            "dry_run": dry_run,
            "candidates": candidates,
            "removed": removed,
            "failed": failed,
        }
