"""Stage 4 (validate): long-lived EnvAgent + PoCAgent + isolated ValidationVerifier."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
import time
from importlib.resources import files
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool
from langgraph.runtime import Runtime

from ...agent.artifacts import ToolResultStore, atomic_write_json
from ...agent.model import build_chat_model
from ...agent.runtime import run_coroutine
from ...agent.session import AgentSession
from ...agent.toolboxes import FsToolbox, MemoryToolbox, ReadCache
from ...agent.usage import UsageRecorder
from ...agent.workspace import WorkspaceStore
from ...config import load_settings
from ...observability import start_run_logging, trace_node
from ...storage import finalize_run_state, load_state, mark_failed, save_state, utc_now
from ...workflow.state import RunContext, RunState, compute_overall_status
from ..common import record_stage
from ..init.scanner import scan_repo_profile
from .docker_env import DockerRuntime, git_head
from .env_cache import EnvCacheStore, compute_env_fingerprint


logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MAX_VALIDATE_FINDINGS = 10
_VALID_BLOCKER_KINDS = frozenset(
    {"environment_limited", "orchestration_timeout", "harness_error", "threat_model_mismatch", "other"}
)


def _normalize_limitations(items: list[str] | None) -> list[str]:
    cleaned: list[str] = []
    for raw in items or []:
        text = str(raw or "").strip()[:300]
        if text and text not in cleaned:
            cleaned.append(text)
        if len(cleaned) >= 10:
            break
    return cleaned


def _has_reusable_verdict(finding: dict[str, Any], image_id: str) -> bool:
    """Return True if finding already has a valid terminal verdict for this content_hash & image_id."""
    if finding.get("validation_status") not in {"confirmed", "rejected"}:
        return False
    val = finding.get("validation") or {}
    if not isinstance(val, dict):
        return False
    cur_hash = str(finding.get("content_hash") or "")
    stored_hash = str(val.get("verified_content_hash") or val.get("finding_content_hash") or "")
    if cur_hash and stored_hash != cur_hash:
        return False
    stored_img = str(val.get("image_id") or "")
    if image_id and stored_img and stored_img != image_id:
        return False
    return True


def _has_reusable_poc(finding: dict[str, Any], image_id: str) -> bool:
    """Return True if finding already has a valid persisted PoC receipt for this content_hash & image_id."""
    if _has_reusable_verdict(finding, image_id):
        return True
    val = finding.get("validation") or {}
    if not isinstance(val, dict):
        return False
    if str(val.get("poc_outcome") or "").strip().lower() not in {"reproduced", "not_reproduced"}:
        return False
    exec_ids = [str(e).strip() for e in (val.get("exec_ids") or []) if str(e).strip()]
    if not exec_ids:
        return False
    cur_hash = str(finding.get("content_hash") or "")
    stored_hash = str(val.get("finding_content_hash") or "")
    if cur_hash and stored_hash != cur_hash:
        return False
    stored_img = str(val.get("image_id") or "")
    if image_id and stored_img != image_id:
        return False
    return True


def _find_shared_exec_refs(
    workspace: WorkspaceStore,
    finding_id: str,
    exec_ids: list[str],
) -> dict[str, list[str]]:
    """Detect whether any exec_id is already referenced by another finding in this workspace."""
    wanted = {str(e).strip() for e in exec_ids if str(e).strip()}
    if not wanted:
        return {}
    shared: dict[str, list[str]] = {}
    for other in workspace.list_findings():
        oid = str(other.get("finding_id") or "")
        if not oid or oid == finding_id:
            continue
        other_val = other.get("validation") or {}
        if not isinstance(other_val, dict):
            continue
        other_execs = {str(e).strip() for e in (other_val.get("exec_ids") or []) if str(e).strip()}
        overlap = sorted(wanted & other_execs)
        for eid in overlap:
            shared.setdefault(eid, []).append(oid)
    return shared


def _load_prompt(name: str) -> str:
    return files("yasa_vulnagent.stages.validate.prompts").joinpath(name).read_text(encoding="utf-8")


def _workspace_path(state: RunState) -> Path:
    return Path(state["stages_dir"]).parent / "workspace.sqlite"


def _audit_completed_or_partial(state: RunState) -> bool:
    recs = [item for item in state.get("stages", []) if item.get("name") == "audit"]
    return bool(recs and recs[-1].get("status") in {"complete", "partial"})


def _diversity_order_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order findings by (status, severity) while round-robining across (file_path, cwe_id) buckets."""
    ordered: list[dict[str, Any]] = []
    for status_tier in ("confirmed", "needs_validation"):
        tier = [f for f in findings if f.get("status") == status_tier]
        tier.sort(
            key=lambda f: (
                _SEVERITY_ORDER.get(str(f.get("severity", "medium")).lower(), 3),
                f["finding_id"],
            )
        )
        buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
        bucket_order: list[tuple[str, str]] = []
        for item in tier:
            bkey = (
                str(item.get("file_path") or "").strip(),
                str(item.get("cwe_id") or "").upper().strip(),
            )
            if bkey not in buckets:
                buckets[bkey] = []
                bucket_order.append(bkey)
            buckets[bkey].append(item)
        while bucket_order:
            next_order: list[tuple[str, str]] = []
            for bkey in bucket_order:
                ordered.append(buckets[bkey].pop(0))
                if buckets[bkey]:
                    next_order.append(bkey)
            bucket_order = next_order
    return ordered


def _select_findings(
    workspace: WorkspaceStore,
    explicit_ids: list[str] | None = None,
    *,
    max_findings: int = _MAX_VALIDATE_FINDINGS,
    unvalidated_only: bool = False,
) -> tuple[list[dict[str, Any]], int, list[str]]:
    if explicit_ids:
        found: list[dict[str, Any]] = []
        missing: list[str] = []
        for fid in explicit_ids:
            item = workspace.get_finding(fid)
            if item is None or item["status"] not in {"confirmed", "needs_validation"}:
                missing.append(fid)
            else:
                found.append(item)
        return found, len(found), missing
    eligible = workspace.list_findings(statuses=("confirmed", "needs_validation"))
    if unvalidated_only:
        eligible = [
            f for f in eligible if f.get("validation_status") not in {"confirmed", "rejected"}
        ]
    ordered = _diversity_order_findings(eligible)
    cap = max(1, int(max_findings))
    return ordered[:cap], len(ordered), []


def _unique_image_tag(repository: Path, run_id: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", repository.name.lower()).strip("-")[:20] or "repo"
    short_run = re.sub(r"[^a-z0-9]+", "", run_id.lower())[-8:] or "run"
    return f"yasa-validate-{slug}-{short_run}:latest"


def _call_build_image(
    docker: Any,
    dockerfile: Path,
    context_dir: Path,
    image_tag: str,
    *,
    timeout: int,
    labels: dict[str, str],
) -> dict[str, Any]:
    try:
        params = inspect.signature(docker.build_image).parameters
        if "labels" in params:
            return docker.build_image(dockerfile, context_dir, image_tag, timeout=timeout, labels=labels)
    except (TypeError, ValueError):
        pass
    return docker.build_image(dockerfile, context_dir, image_tag, timeout=timeout)


def _call_run_in_container(
    docker: Any,
    image_tag: str,
    command: str,
    *,
    timeout: int,
    run_id: str,
) -> dict[str, Any]:
    try:
        params = inspect.signature(docker.run_in_container).parameters
        if "run_id" in params:
            return docker.run_in_container(image_tag, command, timeout=timeout, run_id=run_id)
    except (TypeError, ValueError):
        pass
    return docker.run_in_container(image_tag, command, timeout=timeout)


def _apply_image_cleanup(
    *,
    docker: Any,
    env_state: dict[str, Any],
    cleanup_mode: str,
    status: str,
    deferred_count: int,
    run_file: str,
    workspace: WorkspaceStore,
) -> None:
    image_tag = str(env_state.get("image_tag") or "").strip()
    image_id = str(env_state.get("image_id") or "").strip()
    if not image_tag or not image_id:
        return
    env_state["cleanup_policy"] = cleanup_mode
    env_state["cleanup_command"] = f"docker rmi {image_tag}"
    size_label = str(env_state.get("size_human") or "unknown")

    should_remove = cleanup_mode == "always" or (
        cleanup_mode == "on_complete" and status == "complete" and deferred_count == 0
    )
    remove_fn = getattr(docker, "remove_image", None)
    if should_remove and callable(remove_fn):
        res = remove_fn(image_tag)
        if res.get("ok"):
            env_state["cleaned_up"] = True
            logger.info(
                "validate.docker image cleaned up policy=%s tag=%s id=%s size=%s",
                cleanup_mode,
                image_tag,
                image_id[:19],
                size_label,
            )
        else:
            env_state["cleaned_up"] = False
            logger.warning(
                "validate.docker image cleanup failed tag=%s error=%s",
                image_tag,
                res.get("error") or res.get("text", "")[:200],
            )
    else:
        env_state["cleaned_up"] = False
        hint = (
            f"yasa-vulnagent cleanup --run-file {run_file}"
            if run_file
            else f"docker rmi {image_tag}"
        )
        logger.info(
            "validate.docker image retained policy=%s tag=%s id=%s size=%s cleanup='docker rmi %s' or '%s'",
            cleanup_mode,
            image_tag,
            image_id[:19],
            size_label,
            image_tag,
            hint,
        )
    workspace.set_kv("environment_state", env_state)


@trace_node("workflow.validate")
def run_stage(
    state: RunState,
    runtime: Runtime[RunContext] | None = None,
) -> dict[str, object]:
    context = runtime.context if runtime is not None else RunContext(settings=load_settings())
    settings = context.settings
    started_at = utc_now()
    artifact_dir = Path(state["stages_dir"]) / "validate"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    repository = Path(state["repository"]).expanduser().resolve()
    run_id = str(state.get("run_id") or "run")

    running = record_stage(
        "validate",
        state,
        status="running",
        message="validate stage is running.",
        started_at=started_at,
    )
    working_state: RunState = {**state, **running}

    usage = context.usage or UsageRecorder(
        settings.usage_price_table,
        max_tokens=settings.budget.max_total_tokens,
        max_cost=settings.budget.max_total_cost,
    )

    workspace = WorkspaceStore(_workspace_path(working_state))
    try:
        explicit_ids = list(working_state.get("validation_finding_ids") or [])
        rerun = bool(working_state.get("validation_rerun"))
        unvalidated_only = bool(working_state.get("validation_unvalidated_only"))
        env_mode = str(working_state.get("validation_environment_mode") or "auto")
        env_cache_mode = str(
            working_state.get("validation_env_cache_mode") or settings.docker.env_cache_mode or "auto"
        )

        # Validate selection BEFORE mutating anything on --rerun
        selected, total_eligible, missing_ids = _select_findings(
            workspace,
            explicit_ids or None,
            max_findings=settings.docker.max_validate_findings,
            unvalidated_only=unvalidated_only,
        )
        if missing_ids:
            status = "blocked"
            message = f"requested finding IDs are missing or ineligible: {', '.join(missing_ids)}"
            validation_file = artifact_dir / "validation.json"
            atomic_write_json(
                validation_file,
                {"status": status, "reason": "invalid_finding_ids", "missing_ids": missing_ids, "findings": []},
            )
            usage.write(artifact_dir / "usage.json", stage_prefix="validate", merge_existing=True)
            upd = record_stage(
                "validate",
                working_state,
                status=status,
                message=message,
                started_at=started_at,
                details={"validation_file": str(validation_file), "stop_reason": "invalid_finding_ids"},
            )
            return {**upd, "validation": {"status": status, "validation_file": str(validation_file)}}

        if not selected:
            upstream_ok = _audit_completed_or_partial(working_state)
            status = "complete" if upstream_ok else "blocked"
            reason = "no_eligible_findings" if upstream_ok else "audit_missing"
            message = (
                "no confirmed or needs_validation findings to validate"
                if upstream_ok
                else "validate requires a completed or partial audit stage"
            )
            validation_file = artifact_dir / "validation.json"
            atomic_write_json(
                validation_file,
                {"status": status, "reason": reason, "total_eligible": 0, "deferred_count": 0, "findings": []},
            )
            usage.write(artifact_dir / "usage.json", stage_prefix="validate", merge_existing=True)
            upd = record_stage(
                "validate",
                working_state,
                status=status,
                message=message,
                started_at=started_at,
                details={"validation_file": str(validation_file), "stop_reason": reason},
            )
            return {**upd, "validation": {"status": status, "validation_file": str(validation_file)}}

        if rerun:
            for item in selected:
                workspace.update_validation(finding_id=item["finding_id"], validation_status="not_run", payload={})

        status, message, env_state, sessions_snap, docker = run_coroutine(
            _run_validate_async(
                repository=repository,
                run_id=run_id,
                artifact_dir=artifact_dir,
                selected=selected,
                env_mode=env_mode,
                env_cache_mode=env_cache_mode,
                rerun=rerun,
                context=context,
                workspace=workspace,
                usage=usage,
            )
        )
        updated_findings = [workspace.get_finding(f["finding_id"]) or f for f in selected]
        deferred_count = max(0, total_eligible - len(selected))
        _apply_image_cleanup(
            docker=docker,
            env_state=env_state,
            cleanup_mode=settings.docker.docker_cleanup,
            status=status,
            deferred_count=deferred_count,
            run_file=str(working_state.get("run_file") or ""),
            workspace=workspace,
        )
        poc_recorded = sum(1 for f in updated_findings if bool((f.get("validation") or {}).get("poc_outcome")))
        counts = {
            "total_eligible": total_eligible,
            "selected": len(updated_findings),
            "deferred_count": deferred_count,
            "poc_recorded": poc_recorded,
            "poc_missing": max(0, len(updated_findings) - poc_recorded),
            "confirmed": sum(1 for f in updated_findings if f["validation_status"] == "confirmed"),
            "rejected": sum(1 for f in updated_findings if f["validation_status"] == "rejected"),
            "inconclusive": sum(
                1 for f in updated_findings if f["validation_status"] not in {"confirmed", "rejected"}
            ),
        }
        validation_file = artifact_dir / "validation.json"
        atomic_write_json(
            validation_file,
            {
                "status": status,
                "message": message,
                "environment": env_state,
                "counts": counts,
                "findings": updated_findings,
                "sessions": sessions_snap,
                "usage": usage.snapshot("validate")["totals"],
            },
        )
        usage.write(artifact_dir / "usage.json", stage_prefix="validate", merge_existing=True)

        stage_update = record_stage(
            "validate",
            working_state,
            status=status,
            message=message,
            started_at=started_at,
            details={
                "validation_file": str(validation_file),
                "environment": env_state,
                "counts": counts,
                "sessions": sessions_snap,
                "usage": usage.snapshot("validate")["totals"],
            },
        )
        return {
            **stage_update,
            "environment": env_state,
            "validation": {
                "status": status,
                "validation_file": str(validation_file),
                "counts": counts,
            },
        }
    finally:
        workspace.close()


async def _prepare_environment(
    *,
    repository: Path,
    run_id: str,
    artifact_dir: Path,
    env_mode: str,
    env_cache_mode: str = "auto",
    context: RunContext,
    workspace: WorkspaceStore,
    usage: UsageRecorder,
    docker: DockerRuntime,
    model: Any,
    deadline: float,
    read_cache: ReadCache,
    tool_store: ToolResultStore,
    semaphore: asyncio.Semaphore,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    settings = context.settings
    current_commit = git_head(repository)
    existing = workspace.get_kv("environment_state")

    if env_mode != "build" and isinstance(existing, dict) and existing.get("ready") and existing.get("image_tag"):
        tag = str(existing["image_tag"])
        inspect_fn = getattr(docker, "inspect_image_id", None)
        live_image_id = inspect_fn(tag) if callable(inspect_fn) else existing.get("image_id", "mock")
        stored_commit = str(existing.get("repo_commit", ""))
        commit_ok = (not current_commit) or (not stored_commit) or (stored_commit == current_commit)
        stored_id = str(existing.get("image_id", ""))
        id_ok = live_image_id is not None and (not stored_id or live_image_id == stored_id)
        if id_ok and commit_ok:
            return existing, None
        if env_mode == "reuse":
            env_state = {
                "ready": False,
                "reason": "reuse_image_unavailable_or_stale",
                "image_tag": tag,
                "expected_commit": current_commit,
                "stored_commit": stored_commit,
            }
            workspace.set_kv("environment_state", env_state)
            return env_state, None

    if env_mode == "reuse":
        env_state = {"ready": False, "reason": "reuse_image_unavailable"}
        workspace.set_kv("environment_state", env_state)
        return env_state, None

    preflight = docker.preflight()
    if not preflight.get("available"):
        env_state = {"ready": False, "reason": "docker_unavailable", "preflight": preflight}
        workspace.set_kv("environment_state", env_state)
        return env_state, None

    clean_cache_mode = (env_cache_mode or settings.docker.env_cache_mode or "auto").strip().lower()
    cache_dir_raw = str(settings.docker.env_cache_dir or "").strip()
    cache_store = EnvCacheStore(Path(cache_dir_raw)) if (clean_cache_mode != "off" and cache_dir_raw) else None
    fingerprint = (
        compute_env_fingerprint(repository, build_args=settings.docker.build_args_dict)
        if cache_store is not None
        else None
    )

    env_dir = artifact_dir / "environment"
    env_dir.mkdir(parents=True, exist_ok=True)
    image_tag = _unique_image_tag(repository, run_id)

    # Cross-run 2-tier cache lookup (Layer 1: hot Docker image; Layer 2: warm Dockerfile recipe)
    if (
        env_mode != "build"
        and cache_store is not None
        and fingerprint is not None
        and clean_cache_mode in {"auto", "reuse"}
    ):
        cached_entry, match_kind = cache_store.lookup(fingerprint)
        if cached_entry is not None:
            cached_key = str(cached_entry.get("env_key") or "")
            cached_limits = _normalize_limitations(cached_entry.get("limitations"))
            smoke_cmd = str(cached_entry.get("smoke_command") or "").strip() or "true"
            cached_recipe = cache_store.load_recipe_text(cached_key)

            # Layer 1: Hot Docker image with Verify-on-Load
            cached_tag = str(cached_entry.get("image_tag") or "").strip()
            cached_id = str(cached_entry.get("image_id") or "").strip()
            inspect_fn = getattr(docker, "inspect_image_id", None)
            live_id = inspect_fn(cached_tag) if (match_kind == "exact" and cached_tag and callable(inspect_fn)) else None
            if match_kind == "exact" and cached_tag and cached_id and live_id and _image_id_matches(live_id, cached_id):
                smoke_res = _call_run_in_container(docker, cached_tag, smoke_cmd, timeout=60, run_id=run_id)
                if smoke_res.get("ok"):
                    receipt = workspace.record_execution(
                        stage="validate.env",
                        image_tag=cached_tag,
                        command=smoke_cmd,
                        returncode=int(smoke_res.get("returncode", 0)),
                        ok=True,
                        output=str(smoke_res.get("text", "")),
                    )
                    cache_store.touch(cached_key)
                    if cached_recipe:
                        workspace.save_note(
                            stage="validate.env",
                            scope="environment",
                            key="cached-runtime-recipe",
                            content=cached_recipe,
                            session_id="validate-env-cache",
                        )
                    hot_state: dict[str, Any] = {
                        "ready": True,
                        "cache_hit": "hot_image",
                        "env_key": cached_key,
                        "image_tag": cached_tag,
                        "image_id": cached_id,
                        "size_bytes": int(cached_entry.get("size_bytes") or 0),
                        "size_human": str(cached_entry.get("size_human") or ""),
                        "cleanup_command": f"docker rmi {cached_tag}",
                        "repo_commit": current_commit,
                        "attempts": 0,
                        "last_build_ok": True,
                        "smoke_ok": True,
                        "smoke_exec_id": receipt["exec_id"],
                        "smoke_summary": str(cached_entry.get("smoke_summary") or "Verified cached image via smoke"),
                        "limitations": cached_limits,
                        "superseded_images_removed": [],
                    }
                    workspace.set_kv("environment_state", hot_state)
                    logger.info(
                        "validate.env_cache hit=hot_image key=%s tag=%s quality=%s",
                        cached_key[:12],
                        cached_tag,
                        cached_entry.get("quality", "full"),
                    )
                    return hot_state, None

            # Layer 2: Warm Dockerfile recipe deterministic rebuild + Verify-on-Load
            df_cached = cache_store.dockerfile_path(cached_key)
            if clean_cache_mode == "auto" and df_cached.is_file():
                df_text = df_cached.read_text(encoding="utf-8")
                df_copy = env_dir / "Dockerfile"
                df_copy.write_text(df_text, encoding="utf-8")
                labels = {
                    "yasa.run_id": run_id,
                    "yasa.repo": repository.name,
                    "yasa.env_cache": "true",
                    "yasa.env_key": fingerprint["env_key"],
                }
                build_res = _call_build_image(
                    docker,
                    df_copy,
                    repository,
                    image_tag,
                    timeout=settings.docker.docker_build_timeout,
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
                    smoke_res = _call_run_in_container(docker, image_tag, smoke_cmd, timeout=60, run_id=run_id)
                    if smoke_res.get("ok"):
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
                        warm_state: dict[str, Any] = {
                            "ready": True,
                            "cache_hit": "warm_recipe",
                            "env_key": fingerprint["env_key"],
                            "image_tag": image_tag,
                            "image_id": rebuilt_id,
                            "size_bytes": int(build_res.get("size_bytes") or info.get("size_bytes") or 0),
                            "size_human": str(build_res.get("size_human") or info.get("size_human") or ""),
                            "cleanup_command": f"docker rmi {image_tag}",
                            "repo_commit": current_commit,
                            "attempts": 1,
                            "last_build_ok": True,
                            "smoke_ok": True,
                            "smoke_exec_id": receipt["exec_id"],
                            "smoke_summary": str(cached_entry.get("smoke_summary") or "Rebuilt from cached recipe and verified"),
                            "limitations": cached_limits,
                            "superseded_images_removed": [],
                        }
                        cache_store.save(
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
                        cache_store.prune(
                            docker,
                            max_images=settings.docker.env_cache_max_images,
                            ttl_days=settings.docker.env_cache_ttl_days,
                            protect_keys={fingerprint["env_key"]},
                        )
                        workspace.set_kv("environment_state", warm_state)
                        logger.info(
                            "validate.env_cache hit=warm_recipe key=%s source_key=%s tag=%s",
                            fingerprint["env_key"][:12],
                            cached_key[:12],
                            image_tag,
                        )
                        return warm_state, None

        if clean_cache_mode == "reuse":
            miss_state = {
                "ready": False,
                "reason": "env_cache_miss",
                "env_key": fingerprint["env_key"],
            }
            workspace.set_kv("environment_state", miss_state)
            return miss_state, None

    env_result: dict[str, Any] = {
        "ready": False,
        "image_tag": image_tag,
        "image_id": "",
        "size_bytes": 0,
        "size_human": "",
        "cleanup_command": f"docker rmi {image_tag}",
        "repo_commit": current_commit,
        "attempts": 0,
        "last_build_ok": False,
        "smoke_ok": False,
        "smoke_exec_id": "",
        "limitations": [],
        "superseded_images_removed": [],
    }

    max_build_attempts = max(1, int(settings.docker.env_max_build_attempts))
    last_dockerfile_text = [""]
    last_smoke_command = [""]

    def build_docker_image(dockerfile_content: str) -> dict[str, Any]:
        if env_result["attempts"] >= max_build_attempts:
            return {"ok": False, "error": f"maximum {max_build_attempts} docker build attempts reached"}
        previous_image_id = str(env_result.get("image_id") or "")
        env_result["attempts"] += 1
        df_path = env_dir / "Dockerfile"
        df_path.write_text(dockerfile_content, encoding="utf-8")
        last_dockerfile_text[0] = dockerfile_content
        labels = {"yasa.run_id": run_id, "yasa.repo": repository.name}
        if fingerprint is not None:
            labels["yasa.env_cache"] = "true"
            labels["yasa.env_key"] = str(fingerprint["env_key"])
        res = _call_build_image(
            docker,
            df_path,
            repository,
            image_tag,
            timeout=settings.docker.docker_build_timeout,
            labels=labels,
        )
        env_result["last_build_ok"] = bool(res.get("ok"))
        env_result["smoke_ok"] = False
        if res.get("ok"):
            inspect_info_fn = getattr(docker, "inspect_image_info", None)
            inspect_fn = getattr(docker, "inspect_image_id", None)
            info = inspect_info_fn(image_tag) if callable(inspect_info_fn) else {}
            new_image_id = str(
                res.get("image_id")
                or info.get("image_id")
                or (inspect_fn(image_tag) if callable(inspect_fn) else "")
                or ""
            )
            env_result["image_id"] = new_image_id
            env_result["size_bytes"] = int(res.get("size_bytes") or info.get("size_bytes") or 0)
            env_result["size_human"] = str(res.get("size_human") or info.get("size_human") or "")
            if previous_image_id and new_image_id and previous_image_id != new_image_id:
                remove_fn = getattr(docker, "remove_image", None)
                if callable(remove_fn):
                    rm_res = remove_fn(previous_image_id)
                    if rm_res.get("ok"):
                        env_result["superseded_images_removed"].append(previous_image_id)
        return res

    def run_in_container(command: str, timeout: int = 60) -> dict[str, Any]:
        if not env_result.get("last_build_ok"):
            return {"ok": False, "error": "build_docker_image must succeed before running container commands"}
        res = _call_run_in_container(docker, image_tag, command, timeout=timeout, run_id=run_id)
        receipt = workspace.record_execution(
            stage="validate.env",
            image_tag=image_tag,
            command=command,
            returncode=int(res.get("returncode", -1)),
            ok=bool(res.get("ok")),
            output=str(res.get("text", "")),
        )
        if res.get("ok"):
            env_result["smoke_ok"] = True
            env_result["smoke_exec_id"] = receipt["exec_id"]
            last_smoke_command[0] = command
        return {**res, "exec_id": receipt["exec_id"]}

    def record_environment_ready(
        smoke_summary: str,
        limitations: list[str] | None = None,
    ) -> dict[str, Any]:
        if not env_result.get("last_build_ok"):
            return {"error": "cannot mark environment ready: build_docker_image has not succeeded"}
        if not env_result.get("smoke_ok"):
            return {"error": "cannot mark environment ready: run_in_container smoke test must succeed first"}
        env_result["ready"] = True
        env_result["smoke_summary"] = smoke_summary.strip()
        env_result["limitations"] = _normalize_limitations(limitations)
        return {
            "status": "ready",
            "image_tag": image_tag,
            "image_id": env_result["image_id"],
            "limitations": env_result["limitations"],
        }

    def finish_environment(reason: str) -> dict[str, Any]:
        env_result["ready"] = False
        env_result["reason"] = reason.strip()
        return {"status": "blocked", "reason": reason.strip()}

    env_tools = [
        *FsToolbox(repository, cache=read_cache).langchain_tools(),
        *MemoryToolbox(workspace, stage="validate.env", session_id="validate-env").langchain_tools(),
        StructuredTool.from_function(
            func=build_docker_image,
            name="build_docker_image",
            description=f"Write Dockerfile content and build the validation Docker image (max {max_build_attempts} attempts).",
        ),
        StructuredTool.from_function(
            func=run_in_container,
            name="run_in_container",
            description="Run a smoke-test command inside the built validation image (required before marking ready).",
        ),
        StructuredTool.from_function(
            func=record_environment_ready,
            name="record_environment_ready",
            description=(
                "Mark the validation Docker image ready after both build and smoke test succeed. "
                "Optionally pass `limitations` (list of concrete runtime/DB/migration caveats)."
            ),
        ),
        StructuredTool.from_function(
            func=finish_environment,
            name="finish_environment",
            description="Stop environment setup when blocked by unrecoverable registry/dependency issues.",
        ),
    ]

    session = AgentSession(
        session_id="validate-env",
        name="Environment Agent",
        role="validate_env",
        stage="validate.env",
        model=model,
        system_prompt=_load_prompt("env_agent.md"),
        tools=env_tools,
        context_tokens=settings.agent.context_tokens,
        compaction_trigger=settings.agent.compaction_trigger,
        compaction_target=settings.agent.compaction_target,
        tool_result_tokens=settings.agent.tool_result_tokens,
        max_retries=settings.agent.max_retries,
        request_timeout=settings.llm.request_timeout,
        usage=usage,
        tool_store=tool_store,
        model_semaphore=semaphore,
        transcript_dir=artifact_dir / "sessions",
        stop_tools=("record_environment_ready", "finish_environment"),
    )
    overview = str(workspace.get_kv("overview_markdown", "") or "")
    repo_profile = workspace.get_kv("repo_profile")
    if not isinstance(repo_profile, dict) or not repo_profile:
        repo_profile = scan_repo_profile(repository)
        workspace.set_kv("repo_profile", repo_profile)
    prompt = json.dumps(
        {
            "repository": str(repository),
            "image_tag": image_tag,
            "preflight": preflight,
            "repo_profile": repo_profile,
            "overview_excerpt": overview[:3000],
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    turn_result = await session.run_turn(
        prompt,
        task_id="validate-env",
        stage_label="validate.env",
        deadline=deadline,
        max_rounds=max(8, int(settings.docker.env_max_rounds)),
        max_model_calls=max(12, int(settings.docker.env_max_model_calls)),
        finalize_on_exhaustion=True,
    )
    # Post-build smoke warm continuation: if the image built cleanly but ran out of rounds
    # before a smoke command succeeded, grant a short continuation on the same session.
    smoke_cont_rounds = max(0, int(settings.docker.env_smoke_continuation_rounds))
    if (
        smoke_cont_rounds > 0
        and not env_result.get("ready")
        and not env_result.get("reason")
        and env_result.get("last_build_ok")
        and not env_result.get("smoke_ok")
        and env_result.get("image_id")
        and time.monotonic() < deadline - 30
        and not usage.exceeded()
    ):
        logger.info(
            "validate.env smoke_continuation image_tag=%s prev_stop=%s extra_rounds=%s",
            image_tag,
            turn_result.stop_reason,
            smoke_cont_rounds,
        )
        turn_result = await session.run_turn(
            (
                f"Docker image '{image_tag}' is ALREADY built and ready for smoke testing. "
                "Do NOT rebuild unless a missing runtime dependency strictly requires it. "
                "Fix the smoke command (for PHP/Composer apps, require 'vendor/autoload.php' before loading app classes), "
                "run `run_in_container` until it exits 0, and immediately call `record_environment_ready`."
            ),
            task_id="validate-env-smoke",
            stage_label="validate.env",
            deadline=deadline,
            max_rounds=smoke_cont_rounds,
            max_model_calls=smoke_cont_rounds + 4,
            finalize_on_exhaustion=True,
        )
    if (
        not env_result.get("ready")
        and not env_result.get("reason")
        and env_result.get("last_build_ok")
        and env_result.get("smoke_ok")
        and env_result.get("image_id")
    ):
        env_result["ready"] = True
        env_result["auto_finalized"] = True
        summary = (turn_result.content or "").strip()
        env_result["smoke_summary"] = (
            summary[:1000]
            if summary
            else f"Auto-finalized after successful build and smoke execution {env_result.get('smoke_exec_id', '')}"
        )
        logger.info(
            "validate.env auto_finalized image_tag=%s image_id=%s smoke_exec_id=%s stop_reason=%s",
            image_tag,
            str(env_result.get("image_id", ""))[:19],
            env_result.get("smoke_exec_id", ""),
            turn_result.stop_reason,
        )
    elif not env_result.get("ready") and not env_result.get("reason"):
        env_result["reason"] = (
            f"env_agent_stopped:{turn_result.stop_reason}"
            f" (build_ok={bool(env_result.get('last_build_ok'))}, smoke_ok={bool(env_result.get('smoke_ok'))})"
        )
    snap = session.snapshot()
    workspace.upsert_session(snap)
    if (
        env_result.get("ready")
        and cache_store is not None
        and fingerprint is not None
        and clean_cache_mode in {"auto", "refresh"}
    ):
        env_notes = workspace.list_notes(stage="validate.env", limit=3)
        recipe_text = "\n\n".join(str(n.get("content") or "") for n in env_notes if n.get("content"))[:3000]
        saved_cache = cache_store.save(
            fingerprint,
            image_tag=str(env_result.get("image_tag") or ""),
            image_id=str(env_result.get("image_id") or ""),
            size_bytes=int(env_result.get("size_bytes") or 0),
            size_human=str(env_result.get("size_human") or ""),
            dockerfile_content=last_dockerfile_text[0],
            smoke_command=last_smoke_command[0],
            smoke_summary=str(env_result.get("smoke_summary") or ""),
            runtime_recipe=recipe_text,
            limitations=env_result.get("limitations"),
        )
        if saved_cache is not None:
            env_result["env_key"] = saved_cache["env_key"]
            cache_store.prune(
                docker,
                max_images=settings.docker.env_cache_max_images,
                ttl_days=settings.docker.env_cache_ttl_days,
                protect_keys={saved_cache["env_key"]},
            )
    workspace.set_kv("environment_state", env_result)
    return env_result, snap


async def _run_validate_async(
    *,
    repository: Path,
    run_id: str,
    artifact_dir: Path,
    selected: list[dict[str, Any]],
    env_mode: str,
    env_cache_mode: str = "auto",
    rerun: bool = False,
    context: RunContext,
    workspace: WorkspaceStore,
    usage: UsageRecorder,
) -> tuple[str, str, dict[str, Any], list[dict[str, Any]], Any]:
    settings = context.settings
    model = build_chat_model(
        context,
        stage_label="validate",
        timeout=settings.llm.request_timeout,
        error_cls=RuntimeError,
    )
    docker = context.docker or DockerRuntime(
        docker_bin=settings.docker.docker_bin,
        mirror=settings.docker.docker_mirror,
        memory=settings.docker.docker_memory,
        cpus=settings.docker.docker_cpus,
        command_timeout=settings.infra.command_timeout,
        build_timeout=settings.docker.docker_build_timeout,
        build_args=settings.docker.build_args_dict,
    )

    read_cache = ReadCache()
    tool_store = ToolResultStore(artifact_dir / "tool-results")
    semaphore = asyncio.Semaphore(settings.agent.max_concurrency)
    total_timeout = settings.stage_timeout_for("validate")
    overall_deadline = time.monotonic() + total_timeout
    verify_reserve = min(total_timeout * 0.25, 450.0) if total_timeout >= 300 else total_timeout * 0.25
    if total_timeout >= 1200:
        verify_reserve = max(verify_reserve, 300.0)
    sessions_snap: list[dict[str, Any]] = []
    allowed_ids = {f["finding_id"] for f in selected}

    # 1. Long-lived EnvironmentAgent
    env_state, env_snap = await _prepare_environment(
        repository=repository,
        run_id=run_id,
        artifact_dir=artifact_dir,
        env_mode=env_mode,
        env_cache_mode=env_cache_mode,
        context=context,
        workspace=workspace,
        usage=usage,
        docker=docker,
        model=model,
        deadline=overall_deadline,
        read_cache=read_cache,
        tool_store=tool_store,
        semaphore=semaphore,
    )
    if env_snap:
        sessions_snap.append(env_snap)
    if not env_state.get("ready"):
        return (
            "blocked",
            f"validation blocked: environment unavailable ({env_state.get('reason', 'unknown')})",
            env_state,
            sessions_snap,
            docker,
        )

    image_tag = str(env_state["image_tag"])
    image_id = str(env_state.get("image_id") or "")
    env_limitations = _normalize_limitations(env_state.get("limitations"))
    poc_deadline = max(time.monotonic() + 30.0, overall_deadline - verify_reserve)

    # 2. Checkpointed PoCAgent (skip findings that already have valid PoCs for same content_hash & image_id)
    fresh_selected = [workspace.get_finding(f["finding_id"]) or f for f in selected]
    if rerun:
        poc_skipped: list[dict[str, Any]] = []
        poc_pending = list(fresh_selected)
    else:
        poc_skipped = [f for f in fresh_selected if _has_reusable_poc(f, image_id)]
        skipped_poc_ids = {f["finding_id"] for f in poc_skipped}
        poc_pending = [f for f in fresh_selected if f["finding_id"] not in skipped_poc_ids]

    recorded_poc_execs: list[str] = []
    poc_recorded_ids: set[str] = {f["finding_id"] for f in poc_skipped}
    if poc_skipped:
        logger.info(
            "validate.poc checkpoint_reused count=%s/%s image_id=%s skipped=%s",
            len(poc_skipped),
            len(selected),
            image_id[:19] if image_id else "-",
            ",".join(f["finding_id"] for f in poc_skipped),
        )

    if poc_pending:
        pending_poc_ids = {f["finding_id"] for f in poc_pending}

        def get_poc_finding_detail(finding_id: str) -> dict[str, Any]:
            fid = finding_id.strip()
            if fid not in allowed_ids:
                return {"error": f"finding_id {fid!r} is not assigned to this validation run"}
            return workspace.get_finding(fid) or {"error": f"unknown finding_id: {fid}"}

        def run_in_container(command: str, timeout: int = 90) -> dict[str, Any]:
            res = _call_run_in_container(docker, image_tag, command, timeout=timeout, run_id=run_id)
            receipt = workspace.record_execution(
                stage="validate.poc",
                image_tag=image_tag,
                command=command,
                returncode=int(res.get("returncode", -1)),
                ok=bool(res.get("ok")),
                output=str(res.get("text", "")),
            )
            recorded_poc_execs.append(receipt["exec_id"])
            return {**res, "exec_id": receipt["exec_id"]}

        def record_poc_result(
            finding_id: str,
            outcome: str,
            summary: str,
            exec_ids: list[str] | None = None,
            poc_command: str = "",
            raw_output: str = "",
            blocker_kind: str = "",
        ) -> dict[str, Any]:
            fid = finding_id.strip()
            if fid not in allowed_ids:
                return {"error": f"finding_id {fid!r} is not assigned to this validation run"}
            clean = outcome.strip().lower()
            if clean not in {"reproduced", "not_reproduced", "inconclusive"}:
                return {
                    "error": f"invalid outcome {outcome!r}; use reproduced, not_reproduced, or inconclusive"
                }
            clean_summary = summary.strip()
            if clean == "inconclusive" and len(clean_summary) < 20:
                return {
                    "error": (
                        "inconclusive outcome requires a concrete summary (>= 20 chars) explaining why "
                        "dynamic reproduction could not be completed or proved"
                    )
                }
            requested_execs = [str(e).strip() for e in (exec_ids or []) if str(e).strip()]
            trusted_execs = workspace.get_executions(requested_execs) if requested_execs else []
            if clean in {"reproduced", "not_reproduced"} and not trusted_execs:
                return {
                    "error": (
                        "cannot record reproduced/not_reproduced without explicitly passing at least one "
                        "verified exec_id returned by run_in_container"
                    ),
                    "recent_exec_ids": recorded_poc_execs[-5:],
                }
            clean_blocker = blocker_kind.strip().lower()
            if clean_blocker and clean_blocker not in _VALID_BLOCKER_KINDS:
                clean_blocker = "other"
            finding = workspace.get_finding(fid) or {}
            payload: dict[str, Any] = {
                "finding_content_hash": finding.get("content_hash", ""),
                "image_tag": image_tag,
                "image_id": image_id,
                "poc_outcome": clean,
                "exec_ids": [e["exec_id"] for e in trusted_execs],
                "trusted_executions": trusted_execs,
                "poc_command": (trusted_execs[-1]["command"] if trusted_execs else poc_command)[:4000],
                "raw_output": (trusted_execs[-1]["output"] if trusted_execs else raw_output)[:8000],
                "poc_summary": clean_summary[:2000],
            }
            if clean_blocker:
                payload["blocker_kind"] = clean_blocker
            updated = workspace.update_validation(
                finding_id=fid,
                validation_status="pending_verify",
                payload=payload,
            )
            if not updated.get("error"):
                poc_recorded_ids.add(fid)
            shared_refs = _find_shared_exec_refs(workspace, fid, payload["exec_ids"])
            result: dict[str, Any] = {
                **updated,
                "recorded_count": len(poc_recorded_ids),
                "remaining_finding_ids": [f["finding_id"] for f in poc_pending if f["finding_id"] not in poc_recorded_ids],
            }
            if shared_refs:
                result["shared_exec_warning"] = (
                    "one or more exec_ids are already attached to another finding; ensure each independent "
                    "finding has its own dedicated PoC execution"
                )
            return result

        def poc_agent_finish(summary: str) -> dict[str, Any]:
            missing = [f["finding_id"] for f in poc_pending if f["finding_id"] not in poc_recorded_ids]
            if missing:
                return {
                    "error": (
                        "cannot finish PoC stage yet: you must call record_poc_result for every assigned finding "
                        "(with verified exec_ids for reproduced/not_reproduced, or a concrete blocker summary for inconclusive)"
                    ),
                    "missing_finding_ids": missing,
                    "recorded_count": len(poc_recorded_ids & pending_poc_ids),
                    "total_count": len(poc_pending),
                }
            return {"status": "finished", "summary": summary.strip(), "recorded_count": len(poc_recorded_ids)}

        poc_tools = [
            *FsToolbox(repository, cache=read_cache).langchain_tools(),
            *MemoryToolbox(workspace, stage="validate.poc", session_id="validate-poc").langchain_tools(),
            StructuredTool.from_function(func=get_poc_finding_detail, name="get_finding_detail", description="Inspect an assigned finding's details."),
            StructuredTool.from_function(func=run_in_container, name="run_in_container", description="Run a self-contained PoC command inside a fresh ephemeral validation Docker container (no state persists across calls); returns a trusted exec_id."),
            StructuredTool.from_function(func=record_poc_result, name="record_poc_result", description="Attach trusted exec_ids from run_in_container and record PoC outcome for an assigned finding."),
            StructuredTool.from_function(func=poc_agent_finish, name="agent_finish", description="Finish PoC execution only after record_poc_result has been called for all assigned findings."),
        ]
        poc_session = AgentSession(
            session_id="validate-poc",
            name="PoC Execution Agent",
            role="validate_poc",
            stage="validate.poc",
            model=model,
            system_prompt=_load_prompt("poc_agent.md"),
            tools=poc_tools,
            context_tokens=settings.agent.context_tokens,
            compaction_trigger=settings.agent.compaction_trigger,
            compaction_target=settings.agent.compaction_target,
            tool_result_tokens=settings.agent.tool_result_tokens,
            max_retries=settings.agent.max_retries,
            request_timeout=settings.llm.request_timeout,
            usage=usage,
            tool_store=tool_store,
            model_semaphore=semaphore,
            transcript_dir=artifact_dir / "sessions",
            stop_tools=("agent_finish",),
            require_stop_tool=True,
        )
        env_notes = workspace.list_notes(stage="validate.env", limit=3)
        runtime_recipe = "\n\n".join(str(n.get("content") or "") for n in env_notes if n.get("content"))[:3000]
        poc_prompt = json.dumps(
            {
                "image_tag": image_tag,
                "smoke_summary": str(env_state.get("smoke_summary") or "")[:1500],
                "environment_limitations": env_limitations,
                "runtime_recipe": runtime_recipe,
                "findings": [
                    {
                        "finding_id": f["finding_id"],
                        "title": f["title"],
                        "cwe_id": f["cwe_id"],
                        "location": f"{f['file_path']}:{f['line_start']}-{f['line_end']}",
                        **({"repro_hint": f["repro_hint"]} if f.get("repro_hint") else {}),
                    }
                    for f in poc_pending
                ],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        await poc_session.run_turn(
            poc_prompt,
            task_id="validate-poc",
            stage_label="validate.poc",
            deadline=poc_deadline,
            max_rounds=max(20, len(poc_pending) * 8),
            max_model_calls=max(28, len(poc_pending) * 10),
            finalize_on_exhaustion=True,
        )
        # Warm continuation turns on the same cached session if any findings were skipped
        for cont_idx in range(1, 3):
            missing_poc = [f["finding_id"] for f in poc_pending if f["finding_id"] not in poc_recorded_ids]
            if not missing_poc or (poc_deadline - time.monotonic()) <= 60.0:
                break
            logger.info(
                "validate.poc warm_continuation attempt=%s/2 recorded=%s/%s missing=%s",
                cont_idx,
                len(poc_recorded_ids & pending_poc_ids),
                len(poc_pending),
                ",".join(missing_poc),
            )
            cont_prompt = json.dumps(
                {
                    "action": "continue_missing_pocs",
                    "recorded_count": len(poc_recorded_ids & pending_poc_ids),
                    "total_count": len(poc_pending),
                    "missing_finding_ids": missing_poc,
                    "instruction": (
                        "Validate the remaining findings depth-first, one at a time: run a minimal container PoC "
                        "via run_in_container and immediately call record_poc_result with the returned exec_ids "
                        "(or record outcome='inconclusive' with a concrete reason if genuinely non-executable), "
                        "then call agent_finish."
                    ),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
            await poc_session.run_turn(
                cont_prompt,
                task_id=f"validate-poc-cont-{cont_idx}",
                stage_label="validate.poc",
                deadline=poc_deadline,
                max_rounds=max(12, len(missing_poc) * 5),
                max_model_calls=max(16, len(missing_poc) * 6),
                finalize_on_exhaustion=True,
            )
        poc_snap = poc_session.snapshot()
        workspace.upsert_session(poc_snap)
        sessions_snap.append(poc_snap)

    # 3. Checkpointed, batched & context-isolated ValidationVerifiers (+ residual pass)
    fresh_after_poc = [workspace.get_finding(f["finding_id"]) or f for f in selected]
    if rerun:
        ver_skipped: list[dict[str, Any]] = []
        ver_pending = list(fresh_after_poc)
    else:
        ver_skipped = [f for f in fresh_after_poc if _has_reusable_verdict(f, image_id)]
        skipped_ver_ids = {f["finding_id"] for f in ver_skipped}
        ver_pending = [f for f in fresh_after_poc if f["finding_id"] not in skipped_ver_ids]

    ver_recorded_ids: set[str] = {f["finding_id"] for f in ver_skipped}
    if ver_skipped:
        logger.info(
            "validate.verify checkpoint_reused count=%s/%s skipped=%s",
            len(ver_skipped),
            len(selected),
            ",".join(f["finding_id"] for f in ver_skipped),
        )

    batch_size = max(1, int(settings.docker.verifier_batch_size))
    batches = [ver_pending[i : i + batch_size] for i in range(0, len(ver_pending), batch_size)]

    async def _run_verifier_batch(
        batch_idx: int,
        batch_findings: list[dict[str, Any]],
        *,
        is_residual: bool = False,
        single_batch: bool = False,
    ) -> dict[str, Any]:
        batch_allowed = {f["finding_id"] for f in batch_findings}
        if is_residual:
            sid = "validate-verifier-residual"
            vname = "Validation Verifier (Residual)"
        elif single_batch:
            sid = "validate-verifier"
            vname = "Validation Verifier"
        else:
            sid = f"validate-verifier-{batch_idx}"
            vname = f"Validation Verifier #{batch_idx}"

        def get_ver_finding_detail(finding_id: str) -> dict[str, Any]:
            fid = finding_id.strip()
            if fid not in batch_allowed:
                return {"error": f"finding_id {fid!r} is not assigned to this verifier batch"}
            detail = workspace.get_finding(fid)
            if detail is None:
                return {"error": f"unknown finding_id: {fid}"}
            val_data = detail.get("validation") or {}
            if isinstance(val_data, dict):
                shared = _find_shared_exec_refs(workspace, fid, list(val_data.get("exec_ids") or []))
                if shared:
                    detail = {**detail, "shared_exec_refs": shared}
            return detail

        def submit_validation_verdict(
            finding_id: str,
            verdict: str,
            rationale: str,
            blocker_kind: str = "",
        ) -> dict[str, Any]:
            fid = finding_id.strip()
            if fid not in batch_allowed:
                return {"error": f"finding_id {fid!r} is not assigned to this verifier"}
            clean = verdict.strip().lower()
            if clean not in {"confirmed", "rejected", "inconclusive"}:
                return {"error": f"invalid verdict {verdict!r}; use confirmed, rejected, or inconclusive"}
            current = workspace.get_finding(fid)
            if current is None:
                return {"error": f"unknown finding_id: {fid}"}
            val_data = dict(current.get("validation") or {})
            trusted_ids = list(val_data.get("exec_ids") or [])
            trusted_rows = workspace.get_executions(trusted_ids)
            if clean in {"confirmed", "rejected"} and not trusted_rows:
                return {
                    "error": (
                        f"cannot set terminal verdict {clean!r} without trusted container execution receipts; "
                        "use 'inconclusive' instead"
                    )
                }
            shared_refs = _find_shared_exec_refs(workspace, fid, trusted_ids)
            all_nonzero = bool(trusted_rows) and not any(bool(r.get("ok")) for r in trusted_rows)
            clean_blocker = blocker_kind.strip().lower()
            if clean_blocker and clean_blocker not in _VALID_BLOCKER_KINDS:
                clean_blocker = "other"
            payload: dict[str, Any] = {
                **val_data,
                "verdict": clean,
                "verifier_rationale": rationale[:3000],
                "verified_content_hash": current.get("content_hash", ""),
                "image_id": str(val_data.get("image_id") or image_id),
            }
            if clean_blocker:
                payload["blocker_kind"] = clean_blocker
            if shared_refs:
                payload["shared_exec_refs"] = shared_refs
            if all_nonzero:
                payload["has_nonzero_receipts"] = True
            updated = workspace.update_validation(finding_id=fid, validation_status=clean, payload=payload)
            if not updated.get("error"):
                ver_recorded_ids.add(fid)
            resp: dict[str, Any] = {**updated}
            warnings: list[str] = []
            if clean == "confirmed" and all_nonzero:
                warnings.append(
                    "all referenced exec_ids exited non-zero (ok=False); verify the exit failure did not invalidate the exploit proof"
                )
            if shared_refs:
                warnings.append(
                    f"exec_ids overlap with other findings ({shared_refs}); verify this finding is independent rather than a duplicate"
                )
            if warnings:
                resp["warnings"] = warnings
            return resp

        def ver_agent_finish(summary: str) -> dict[str, Any]:
            missing = [f["finding_id"] for f in batch_findings if f["finding_id"] not in ver_recorded_ids]
            if missing:
                return {
                    "error": "cannot finish verification yet: submit_validation_verdict is missing for assigned findings",
                    "missing_finding_ids": missing,
                }
            return {"status": "finished", "summary": summary.strip()}

        ver_tools = [
            *FsToolbox(repository, cache=read_cache).langchain_tools(),
            StructuredTool.from_function(func=get_ver_finding_detail, name="get_finding_detail", description="Inspect an assigned finding and its trusted container execution receipts."),
            StructuredTool.from_function(func=submit_validation_verdict, name="submit_validation_verdict", description="Submit the independent final validation verdict (confirmed, rejected, inconclusive) with optional blocker_kind."),
            StructuredTool.from_function(func=ver_agent_finish, name="agent_finish", description="Finish verification once all assigned findings have verdicts."),
        ]
        ver_session = AgentSession(
            session_id=sid,
            name=vname,
            role="validate_verifier",
            stage="validate.verify",
            model=model,
            system_prompt=_load_prompt("verifier.md"),
            tools=ver_tools,
            context_tokens=settings.agent.context_tokens,
            compaction_trigger=settings.agent.compaction_trigger,
            compaction_target=settings.agent.compaction_target,
            tool_result_tokens=settings.agent.tool_result_tokens,
            max_retries=settings.agent.max_retries,
            request_timeout=settings.llm.request_timeout,
            usage=usage,
            tool_store=tool_store,
            model_semaphore=semaphore,
            transcript_dir=artifact_dir / "sessions",
            stop_tools=("agent_finish",),
            require_stop_tool=True,
        )
        ver_prompt = json.dumps(
            {
                "finding_ids": [f["finding_id"] for f in batch_findings],
                "environment_limitations": env_limitations,
                "smoke_summary": str(env_state.get("smoke_summary") or "")[:1000],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        await ver_session.run_turn(
            ver_prompt,
            task_id=sid,
            stage_label="validate.verify",
            deadline=overall_deadline,
            max_rounds=max(12, len(batch_findings) * 6),
            max_model_calls=max(16, len(batch_findings) * 8),
            finalize_on_exhaustion=True,
        )
        snap = ver_session.snapshot()
        workspace.upsert_session(snap)
        return snap

    if batches:
        single = len(batches) == 1
        batch_snaps = await asyncio.gather(
            *[
                _run_verifier_batch(idx, batch, single_batch=single)
                for idx, batch in enumerate(batches, start=1)
            ]
        )
        sessions_snap.extend(batch_snaps)

        # Residual verification pass for any finding that did not receive a verdict
        residual_findings = [f for f in ver_pending if f["finding_id"] not in ver_recorded_ids]
        if (
            residual_findings
            and (overall_deadline - time.monotonic()) > 30.0
            and not usage.exceeded()
        ):
            logger.info(
                "validate.verify residual_pass remaining=%s ids=%s",
                len(residual_findings),
                ",".join(f["finding_id"] for f in residual_findings),
            )
            res_snap = await _run_verifier_batch(
                len(batches) + 1,
                residual_findings,
                is_residual=True,
            )
            sessions_snap.append(res_snap)

    terminal = sum(
        1
        for f in selected
        if (workspace.get_finding(f["finding_id"]) or {}).get("validation_status") in {"confirmed", "rejected"}
    )
    status = "complete" if terminal == len(selected) else "partial"
    return status, f"validate {status}: {terminal}/{len(selected)} terminal", env_state, sessions_snap, docker


def _overall_status(state: RunState) -> str:
    return compute_overall_status(state)


def run_environment(
    run_file: Path,
    *,
    rebuild: bool = False,
    env_cache: str | None = None,
) -> RunState:
    """Standalone CLI helper for `yasa-vulnagent environment`."""
    resolved = run_file.expanduser().resolve()
    state = load_state(resolved)
    settings = load_settings()
    session = start_run_logging(resolved)
    try:
        repository = Path(state["repository"]).expanduser().resolve()
        artifact_dir = Path(state["stages_dir"]) / "validate"
        artifact_dir.mkdir(parents=True, exist_ok=True)
        usage = UsageRecorder(settings.usage_price_table)
        ctx = RunContext(settings=settings, progress=session.progress, usage=usage)
        model = build_chat_model(
            ctx, stage_label="validate.env", timeout=settings.llm.request_timeout, error_cls=RuntimeError
        )
        docker = DockerRuntime(
            docker_bin=settings.docker.docker_bin,
            mirror=settings.docker.docker_mirror,
            memory=settings.docker.docker_memory,
            cpus=settings.docker.docker_cpus,
            command_timeout=settings.infra.command_timeout,
            build_timeout=settings.docker.docker_build_timeout,
            build_args=settings.docker.build_args_dict,
        )
        workspace = WorkspaceStore(_workspace_path(state))
        try:
            cache_mode = env_cache or ("refresh" if rebuild else settings.docker.env_cache_mode)
            env_state, _ = run_coroutine(
                _prepare_environment(
                    repository=repository,
                    run_id=str(state.get("run_id") or "run"),
                    artifact_dir=artifact_dir,
                    env_mode="build" if rebuild else "auto",
                    env_cache_mode=cache_mode,
                    context=ctx,
                    workspace=workspace,
                    usage=usage,
                    docker=docker,
                    model=model,
                    deadline=time.monotonic() + settings.stage_timeout_for("validate"),
                    read_cache=ReadCache(),
                    tool_store=ToolResultStore(artifact_dir / "tool-results"),
                    semaphore=asyncio.Semaphore(settings.agent.max_concurrency),
                )
            )
            if env_state.get("image_tag") and env_state.get("image_id"):
                logger.info(
                    "validate.docker image retained tag=%s id=%s size=%s cleanup='docker rmi %s' or 'yasa-vulnagent cleanup --run-file %s'",
                    env_state["image_tag"],
                    str(env_state["image_id"])[:19],
                    env_state.get("size_human") or "unknown",
                    env_state["image_tag"],
                    resolved,
                )
            merged: RunState = {**state, "environment": env_state}
            save_state(merged)
            return merged
        finally:
            workspace.close()
    except Exception as error:
        mark_failed(state, error)
        raise
    finally:
        session.close()


def run_validate(
    run_file: Path,
    *,
    findings: list[str] | None = None,
    environment: str = "auto",
    env_cache: str | None = None,
    rerun: bool = False,
    unvalidated_only: bool = False,
) -> RunState:
    """Standalone CLI helper for `yasa-vulnagent validate`."""
    resolved = run_file.expanduser().resolve()
    state = load_state(resolved)
    state = {
        **state,
        "validation_finding_ids": list(findings or []),
        "validation_environment_mode": environment,
        "validation_env_cache_mode": env_cache or str(state.get("validation_env_cache_mode") or ""),
        "validation_rerun": bool(rerun),
        "validation_unvalidated_only": bool(unvalidated_only),
    }
    session = start_run_logging(resolved)
    try:
        settings = load_settings()
        usage = UsageRecorder(
            settings.usage_price_table,
            max_tokens=settings.budget.max_total_tokens,
            max_cost=settings.budget.max_total_cost,
        )
        update = run_stage(
            state,
            runtime=Runtime(context=RunContext(settings=settings, progress=session.progress, usage=usage)),
        )
        return finalize_run_state(state, update, usage=usage)
    except Exception as error:
        mark_failed(state, error)
        raise
    finally:
        session.close()


def _image_id_matches(live_id: str | None, expected_id: str | None) -> bool:
    live = str(live_id or "").strip().lower().removeprefix("sha256:")
    exp = str(expected_id or "").strip().lower().removeprefix("sha256:")
    if not live or not exp:
        return False
    return live == exp or live.startswith(exp) or exp.startswith(live)


def run_cleanup(
    run_file: Path | None = None,
    *,
    all_managed: bool = False,
    env_cache: bool = False,
    dry_run: bool = False,
    docker_override: Any | None = None,
) -> dict[str, Any]:
    """Safely inspect or remove Docker validation images created by YASAVulAgent."""
    if run_file is None and not all_managed and not env_cache:
        raise ValueError("specify --run-file <run.json>, --all, or --env-cache")

    settings = load_settings()
    docker = docker_override or DockerRuntime(
        docker_bin=settings.docker.docker_bin,
        mirror=settings.docker.docker_mirror,
        memory=settings.docker.docker_memory,
        cpus=settings.docker.docker_cpus,
        command_timeout=settings.infra.command_timeout,
    )
    preflight = docker.preflight()
    if not preflight.get("available"):
        return {
            "status": "blocked",
            "error": preflight.get("error") or "docker unavailable",
            "candidates": [],
            "removed": [],
            "failed": [],
        }

    if env_cache:
        cache_store = EnvCacheStore(Path(settings.docker.env_cache_dir))
        return cache_store.prune(
            docker,
            max_images=settings.docker.env_cache_max_images,
            ttl_days=settings.docker.env_cache_ttl_days,
            dry_run=dry_run,
        )

    resolved_run: Path | None = None
    state: RunState | None = None
    run_id = ""
    if run_file is not None:
        resolved_run = run_file.expanduser().resolve()
        state = load_state(resolved_run)
        run_id = str(state.get("run_id") or "").strip()
        if not run_id:
            raise ValueError(f"run file is missing a non-empty run_id: {resolved_run}")

    candidates: list[dict[str, Any]] = []
    seen_refs: set[str] = set()

    if run_file is not None and state is not None:
        for item in docker.list_managed_images(run_id=run_id):
            ref = str(item.get("ref") or "")
            if ref and ref not in seen_refs:
                seen_refs.add(ref)
                candidates.append(item)
        env = state.get("environment") or {}
        env_tag = str(env.get("image_tag") or "").strip()
        stored_id = str(env.get("image_id") or "").strip()
        if env_tag and stored_id and env_tag not in seen_refs:
            live_id = docker.inspect_image_id(env_tag)
            if live_id and _image_id_matches(live_id, stored_id):
                info = docker.inspect_image_info(env_tag) if hasattr(docker, "inspect_image_info") else {}
                seen_refs.add(env_tag)
                candidates.append(
                    {
                        "tag": env_tag,
                        "ref": env_tag,
                        "image_id": live_id,
                        "size": str(info.get("size_human") or env.get("size_human") or ""),
                    }
                )
    else:
        for item in docker.list_managed_images():
            ref = str(item.get("ref") or "")
            if ref and ref not in seen_refs:
                seen_refs.add(ref)
                candidates.append(item)

    if dry_run:
        return {
            "status": "complete",
            "dry_run": True,
            "candidates": candidates,
            "removed": [],
            "failed": [],
        }

    removed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for item in candidates:
        ref = str(item["ref"])
        expected_id = str(item.get("image_id") or "").strip()
        if expected_id and ":" in ref and not ref.startswith("sha256:"):
            live_id = docker.inspect_image_id(ref)
            if not _image_id_matches(live_id, expected_id):
                failed.append(
                    {
                        **item,
                        "error": f"image_id mismatch before removal (expected={expected_id}, live={live_id})",
                    }
                )
                continue
        res = docker.remove_image(ref)
        if res.get("ok"):
            removed.append(item)
        else:
            failed.append({**item, "error": res.get("error") or res.get("text", "")[:300]})

    if resolved_run is not None and state is not None and removed and not failed:
        env_updated = {**(state.get("environment") or {}), "cleaned_up": True}
        save_state({**state, "environment": env_updated})
        ws_path = _workspace_path(state)
        if ws_path.is_file():
            with WorkspaceStore(ws_path) as ws:
                existing_env = ws.get_kv("environment_state")
                if isinstance(existing_env, dict):
                    ws.set_kv("environment_state", {**existing_env, "cleaned_up": True})

    status = "complete" if not failed else "partial"
    return {
        "status": status,
        "dry_run": False,
        "candidates": candidates,
        "removed": removed,
        "failed": failed,
    }
