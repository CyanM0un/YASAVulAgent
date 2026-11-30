"""Cross-run two-tier Docker environment cache (hot image + warm Dockerfile/smoke recipe)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import re
import subprocess
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from ...agent.artifacts import atomic_write_json
from .docker_env import git_head

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]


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
_SOURCE_HASH_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "vendor",
        "node_modules",
        "__pycache__",
        ".yasa",
        ".yasa-vulnagent",
        ".codegraph",
        "dist",
        "build",
        "target",
    }
)
_MAX_SOURCE_HASH_FILES = 4_000
_MAX_SOURCE_HASH_BYTES = 32 * 1024 * 1024


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(ts: str) -> datetime:
    try:
        return datetime.fromisoformat(str(ts or "").replace("Z", "+00:00"))
    except ValueError:
        return datetime.fromtimestamp(0, tz=timezone.utc)


def image_id_matches(live_id: str | None, expected_id: str | None) -> bool:
    live = str(live_id or "").strip().lower().removeprefix("sha256:")
    exp = str(expected_id or "").strip().lower().removeprefix("sha256:")
    if not live or not exp:
        return False
    return live == exp or live.startswith(exp) or exp.startswith(live)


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


def _hash_non_git_source_tree(repo: Path) -> str:
    """Compute a deterministic content fingerprint for non-git repositories."""
    hasher = hashlib.sha256()
    files_seen = 0
    bytes_hashed = 0
    for root, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in _SOURCE_HASH_IGNORED_DIRS)
        rel_root = Path(root).relative_to(repo)
        for fname in sorted(filenames):
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            files_seen += 1
            if files_seen > _MAX_SOURCE_HASH_FILES:
                hasher.update(b"__TRUNCATED__")
                return hasher.hexdigest()[:24]
            rel = str((rel_root / fname) if str(rel_root) != "." else Path(fname)).replace("\\", "/")
            try:
                st = fpath.stat()
            except OSError:
                continue
            hasher.update(rel.encode("utf-8"))
            hasher.update(b"\0")
            hasher.update(str(st.st_size).encode("ascii"))
            hasher.update(b"\0")
            if st.st_size <= 512 * 1024 and bytes_hashed + st.st_size <= _MAX_SOURCE_HASH_BYTES:
                try:
                    raw = fpath.read_bytes()
                    hasher.update(hashlib.sha256(raw).digest())
                    bytes_hashed += len(raw)
                except OSError:
                    hasher.update(str(st.st_mtime_ns).encode("ascii"))
            else:
                hasher.update(str(st.st_mtime_ns).encode("ascii"))
            hasher.update(b"\0")
    return hasher.hexdigest()[:24]


def compute_env_fingerprint(
    repository: Path,
    *,
    build_args: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Compute a deterministic fingerprint binding repo commit/tree, manifests, build args, and arch."""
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

    source_tree_hash = "" if commit else _hash_non_git_source_tree(repo)
    key_components: dict[str, Any] = {
        "repo_slug": repo_slug,
        "repo_commit": commit,
        "manifest_lock_hash": manifest_lock_hash,
        "build_args_hash": build_args_hash,
        "arch": arch,
    }
    # For non-git directories, include resolved path + source_tree_hash so edits invalidate hot cache
    if not commit:
        key_components["repo_path"] = str(repo)
        key_components["source_tree_hash"] = source_tree_hash

    env_key = hashlib.sha256(
        json.dumps(key_components, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:24]
    return {
        "env_key": env_key,
        "repo_slug": repo_slug,
        "repo_commit": commit,
        "dirty": dirty,
        "source_tree_hash": source_tree_hash,
        "has_manifests": bool(found_manifests),
        "manifests": found_manifests,
        "manifest_lock_hash": manifest_lock_hash,
        "build_args_hash": build_args_hash,
        "arch": arch,
        "cacheable": (not dirty) and (bool(commit) or bool(found_manifests)),
    }


def _normalize_limitations(items: list[str] | None) -> list[str]:
    cleaned: list[str] = []
    for raw in items or []:
        text = str(raw or "").strip()[:300]
        if text and text not in cleaned:
            cleaned.append(text)
        if len(cleaned) >= 10:
            break
    return cleaned


class EnvCacheStore:
    """Persistent cross-run index of validated Docker images (hot) and Dockerfile/smoke recipes (warm)."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir.expanduser().resolve()
        self.index_file = self.cache_dir / "index.json"
        self.lock_file = self.cache_dir / ".index.lock"
        self.recipes_dir = self.cache_dir / "recipes"

    @contextmanager
    def _index_lock(self, *, shared: bool = False) -> Iterator[None]:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        if fcntl is None:
            yield
            return
        with self.lock_file.open("a+b") as lock_fh:
            mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
            fcntl.flock(lock_fh.fileno(), mode)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _load_index_unlocked(self) -> dict[str, Any]:
        if not self.index_file.is_file():
            return {"version": 1, "entries": {}}
        try:
            data = json.loads(self.index_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"version": 1, "entries": {}}
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            return {"version": 1, "entries": {}}
        return data

    def _save_index_unlocked(self, data: dict[str, Any]) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.index_file, data, sort_keys=True)

    def dockerfile_path(self, env_key: str) -> Path:
        return self.recipes_dir / env_key / "Dockerfile"

    def recipe_path(self, env_key: str) -> Path:
        return self.recipes_dir / env_key / "recipe.md"

    def lookup(self, fingerprint: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        """Return (entry, match_kind) where match_kind is 'exact', 'manifest_recipe', or ''.

        Dirty git worktrees NEVER return 'exact' (hot image) so uncommitted source edits are
        never validated against stale code; they may still match a warm 'manifest_recipe' to
        deterministically rebuild from the current working tree.
        """
        with self._index_lock(shared=True):
            data = self._load_index_unlocked()
        entries: dict[str, Any] = data["entries"]
        env_key = str(fingerprint.get("env_key") or "")
        allow_hot = bool(fingerprint.get("cacheable")) and not bool(fingerprint.get("dirty"))
        if allow_hot and env_key and isinstance(entries.get(env_key), dict):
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

        clean_limits = _normalize_limitations(limitations)
        with self._index_lock(shared=False):
            data = self._load_index_unlocked()
            prev = data["entries"].get(env_key) if isinstance(data["entries"].get(env_key), dict) else {}
            now = _utc_now()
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
            self._save_index_unlocked(data)
        return entry

    def touch(self, env_key: str) -> None:
        with self._index_lock(shared=False):
            data = self._load_index_unlocked()
            entry = data["entries"].get(env_key)
            if not isinstance(entry, dict):
                return
            entry["last_used_at"] = _utc_now()
            entry["hit_count"] = int(entry.get("hit_count") or 0) + 1
            self._save_index_unlocked(data)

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
        """Evict LRU/expired cached Docker images safely (ID-verified) while keeping Dockerfile recipes."""
        with self._index_lock(shared=True):
            data = self._load_index_unlocked()
        entries: dict[str, Any] = data["entries"]
        protected = set(protect_keys or set())
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=max(1, int(ttl_days))) if ttl_days > 0 else None

        active_images = [
            (key, dict(entry))
            for key, entry in entries.items()
            if isinstance(entry, dict) and (entry.get("image_tag") or entry.get("image_id"))
        ]
        active_images.sort(key=lambda kv: str(kv[1].get("last_used_at") or ""), reverse=True)

        kept_entries: list[tuple[str, dict[str, Any]]] = []
        evict: list[tuple[str, dict[str, Any], str]] = []
        for key, entry in active_images:
            if key in protected:
                kept_entries.append((key, entry))
                continue
            expired = cutoff is not None and _parse_iso(str(entry.get("last_used_at") or "")) < cutoff
            over_cap = max_images >= 0 and len(kept_entries) >= max_images
            if expired:
                evict.append((key, entry, "ttl_expired"))
            elif over_cap:
                evict.append((key, entry, "lru_limit"))
            else:
                kept_entries.append((key, entry))

        protected_tags = {
            str(e.get("image_tag") or "").strip()
            for _, e in kept_entries
            if str(e.get("image_tag") or "").strip()
        }
        protected_ids = [
            str(e.get("image_id") or "").strip()
            for _, e in kept_entries
            if str(e.get("image_id") or "").strip()
        ]

        def _is_protected_id(img_id: str) -> bool:
            return any(image_id_matches(img_id, pid) for pid in protected_ids)

        inspect_fn = getattr(docker, "inspect_image_id", None) if docker is not None else None
        remove_fn = getattr(docker, "remove_image", None) if docker is not None else None

        candidates: list[dict[str, Any]] = []
        removed: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        removed_key_snapshots: dict[str, tuple[str, str]] = {}
        seen_removed_refs: set[str] = set()

        for key, entry, reason in evict:
            tag = str(entry.get("image_tag") or "").strip()
            expected_id = str(entry.get("image_id") or "").strip()
            ref_display = tag or expected_id
            item = {
                "env_key": key,
                "repo_slug": entry.get("repo_slug", ""),
                "ref": ref_display,
                "image_id": expected_id,
                "reason": reason,
            }
            candidates.append(item)
            if dry_run:
                continue

            # Choose a safe removal target that cannot delete any protected/newer image
            delete_target = ""
            if expected_id and _is_protected_id(expected_id):
                delete_target = ""  # Same underlying image is still referenced by a kept entry
            elif tag and tag not in protected_tags:
                if callable(inspect_fn):
                    live_id = inspect_fn(tag)
                    if live_id is None:
                        delete_target = ""  # Already removed
                    elif expected_id and not image_id_matches(live_id, expected_id):
                        # Tag now points to a newer/different image; never remove by tag
                        delete_target = expected_id if (expected_id and not _is_protected_id(expected_id)) else ""
                    elif _is_protected_id(live_id):
                        delete_target = ""
                    else:
                        delete_target = tag
                else:
                    delete_target = expected_id or tag
            elif expected_id and not _is_protected_id(expected_id):
                delete_target = expected_id

            ok = True
            if callable(remove_fn) and delete_target and delete_target not in seen_removed_refs:
                res = remove_fn(delete_target)
                ok = bool(res.get("ok"))
                if ok:
                    seen_removed_refs.add(delete_target)
                else:
                    err_txt = str(res.get("error") or res.get("text") or "")
                    if "no such image" in err_txt.lower():
                        ok = True
                    else:
                        failed.append({**item, "error": err_txt[:300]})
            if ok:
                removed.append(item)
                removed_key_snapshots[key] = (tag, expected_id)

        if not dry_run and removed_key_snapshots:
            with self._index_lock(shared=False):
                fresh = self._load_index_unlocked()
                fresh_entries = fresh["entries"]
                changed = False
                for key, (old_tag, old_id) in removed_key_snapshots.items():
                    cur = fresh_entries.get(key)
                    if (
                        isinstance(cur, dict)
                        and str(cur.get("image_tag") or "").strip() == old_tag
                        and str(cur.get("image_id") or "").strip() == old_id
                    ):
                        cur["image_tag"] = ""
                        cur["image_id"] = ""
                        changed = True
                if changed:
                    self._save_index_unlocked(fresh)

        return {
            "status": "complete" if not failed else "partial",
            "dry_run": dry_run,
            "candidates": candidates,
            "removed": removed,
            "failed": failed,
        }


def _finalize_cached_env_state(
    *,
    workspace: Any,
    cache_hit: str,
    env_key: str,
    image_tag: str,
    image_id: str,
    size_bytes: int,
    size_human: str,
    repo_commit: str,
    attempts: int,
    smoke_cmd: str,
    smoke_res: dict[str, Any],
    smoke_summary: str,
    limitations: list[str],
    cached_recipe: str,
) -> dict[str, Any]:
    receipt = workspace.record_execution(
        stage="validate.env",
        image_tag=image_tag,
        command=smoke_cmd,
        returncode=int(smoke_res.get("returncode", 0)),
        ok=True,
        output=str(smoke_res.get("text", "")),
    )
    if cached_recipe:
        workspace.save_note(
            stage="validate.env",
            scope="environment",
            key="cached-runtime-recipe",
            content=cached_recipe,
            session_id="validate-env-cache",
        )
    env_state: dict[str, Any] = {
        "ready": True,
        "cache_hit": cache_hit,
        "env_key": env_key,
        "image_tag": image_tag,
        "image_id": image_id,
        "size_bytes": int(size_bytes or 0),
        "size_human": size_human,
        "cleanup_command": f"docker rmi {image_tag}",
        "repo_commit": repo_commit,
        "attempts": attempts,
        "last_build_ok": True,
        "smoke_ok": True,
        "smoke_exec_id": receipt["exec_id"],
        "smoke_summary": smoke_summary,
        "limitations": limitations,
        "superseded_images_removed": [],
    }
    workspace.set_kv("environment_state", env_state)
    return env_state


def resolve_cached_environment(
    *,
    cache_store: EnvCacheStore,
    fingerprint: dict[str, Any],
    cache_mode: str,
    repository: Path,
    run_id: str,
    env_dir: Path,
    image_tag: str,
    current_commit: str,
    docker: Any,
    workspace: Any,
    build_timeout: int,
    max_images: int,
    ttl_days: int,
    call_build: Callable[..., dict[str, Any]],
    call_run: Callable[..., dict[str, Any]],
) -> dict[str, Any] | None:
    """Attempt Layer 1 (hot image) then Layer 2 (warm Dockerfile recipe) with Verify-on-Load."""
    cached_entry, match_kind = cache_store.lookup(fingerprint)
    if cached_entry is not None:
        cached_key = str(cached_entry.get("env_key") or "")
        cached_limits = _normalize_limitations(cached_entry.get("limitations"))
        smoke_cmd = str(cached_entry.get("smoke_command") or "").strip() or "true"
        cached_recipe = cache_store.load_recipe_text(cached_key)
        inspect_fn = getattr(docker, "inspect_image_id", None)

        # Layer 1: Hot Docker image (only on exact clean match)
        cached_tag = str(cached_entry.get("image_tag") or "").strip()
        cached_id = str(cached_entry.get("image_id") or "").strip()
        live_id = (
            inspect_fn(cached_tag)
            if (match_kind == "exact" and cached_tag and callable(inspect_fn))
            else None
        )
        if match_kind == "exact" and cached_tag and cached_id and live_id and image_id_matches(live_id, cached_id):
            smoke_res = call_run(docker, cached_tag, smoke_cmd, timeout=60, run_id=run_id)
            if smoke_res.get("ok"):
                cache_store.touch(cached_key)
                hot_state = _finalize_cached_env_state(
                    workspace=workspace,
                    cache_hit="hot_image",
                    env_key=cached_key,
                    image_tag=cached_tag,
                    image_id=cached_id,
                    size_bytes=int(cached_entry.get("size_bytes") or 0),
                    size_human=str(cached_entry.get("size_human") or ""),
                    repo_commit=current_commit,
                    attempts=0,
                    smoke_cmd=smoke_cmd,
                    smoke_res=smoke_res,
                    smoke_summary=str(cached_entry.get("smoke_summary") or "Verified cached image via smoke"),
                    limitations=cached_limits,
                    cached_recipe=cached_recipe,
                )
                logger.info(
                    "validate.env_cache hit=hot_image key=%s tag=%s quality=%s",
                    cached_key[:12],
                    cached_tag,
                    cached_entry.get("quality", "full"),
                )
                return hot_state

        # Layer 2: Warm Dockerfile recipe deterministic rebuild + Verify-on-Load
        df_cached = cache_store.dockerfile_path(cached_key)
        if cache_mode == "auto" and df_cached.is_file():
            df_text = df_cached.read_text(encoding="utf-8")
            df_copy = env_dir / "Dockerfile"
            df_copy.write_text(df_text, encoding="utf-8")
            labels = {
                "yasa.run_id": run_id,
                "yasa.repo": repository.name,
                "yasa.env_cache": "true",
                "yasa.env_key": str(fingerprint["env_key"]),
            }
            build_res = call_build(
                docker,
                df_copy,
                repository,
                image_tag,
                timeout=build_timeout,
                labels=labels,
            )
            if build_res.get("ok"):
                inspect_info_fn = getattr(docker, "inspect_image_info", None)
                info = inspect_info_fn(image_tag) if callable(inspect_info_fn) else {}
                rebuilt_id = str(
                    build_res.get("image_id")
                    or info.get("image_id")
                    or (inspect_fn(image_tag) if callable(inspect_fn) else "")
                    or ""
                )
                smoke_res = call_run(docker, image_tag, smoke_cmd, timeout=60, run_id=run_id)
                if smoke_res.get("ok"):
                    warm_state = _finalize_cached_env_state(
                        workspace=workspace,
                        cache_hit="warm_recipe",
                        env_key=str(fingerprint["env_key"]),
                        image_tag=image_tag,
                        image_id=rebuilt_id,
                        size_bytes=int(build_res.get("size_bytes") or info.get("size_bytes") or 0),
                        size_human=str(build_res.get("size_human") or info.get("size_human") or ""),
                        repo_commit=current_commit,
                        attempts=1,
                        smoke_cmd=smoke_cmd,
                        smoke_res=smoke_res,
                        smoke_summary=str(
                            cached_entry.get("smoke_summary") or "Rebuilt from cached recipe and verified"
                        ),
                        limitations=cached_limits,
                        cached_recipe=cached_recipe,
                    )
                    saved = cache_store.save(
                        fingerprint,
                        image_tag=image_tag,
                        image_id=rebuilt_id,
                        size_bytes=warm_state["size_bytes"],
                        size_human=warm_state["size_human"],
                        dockerfile_content=df_text,
                        smoke_command=smoke_cmd,
                        smoke_summary=warm_state["smoke_summary"],
                        runtime_recipe=cached_recipe,
                        limitations=cached_limits,
                    )
                    if saved is not None:
                        cache_store.prune(
                            docker,
                            max_images=max_images,
                            ttl_days=ttl_days,
                            protect_keys={saved["env_key"]},
                        )
                    logger.info(
                        "validate.env_cache hit=warm_recipe key=%s source_key=%s tag=%s",
                        str(fingerprint["env_key"])[:12],
                        cached_key[:12],
                        image_tag,
                    )
                    return warm_state

    if cache_mode == "reuse":
        miss_state = {
            "ready": False,
            "reason": "env_cache_miss",
            "env_key": str(fingerprint["env_key"]),
        }
        workspace.set_kv("environment_state", miss_state)
        return miss_state
    return None
