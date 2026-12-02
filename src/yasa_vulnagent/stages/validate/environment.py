"""Docker validation environment preparation, standalone CLI helpers, and image cleanup."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool

from ...agent.artifacts import ToolResultStore
from ...agent.model import build_chat_model
from ...agent.runtime import run_coroutine
from ...agent.session import AgentSession
from ...agent.toolboxes import FsToolbox, MemoryToolbox, ReadCache
from ...agent.usage import UsageRecorder
from ...agent.workspace import WorkspaceStore
from ...config import load_settings
from ...observability import start_run_logging
from ...storage import load_state, mark_failed, save_state
from ...workflow.state import RunContext, RunState
from ..common import load_stage_prompt, normalize_limitations, workspace_path
from ..init.scanner import scan_repo_profile
from .docker_env import DockerRuntime, git_head
from .env_cache import (
    EnvCacheStore,
    compute_env_fingerprint,
    image_id_matches,
    resolve_cached_environment,
)
from .recipes import BuildRecipeStore, infer_language_and_build_tool


logger = logging.getLogger(__name__)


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

    is_shared_cache = (
        str(env_state.get("cache_hit") or "").strip().lower() == "hot_image"
        or bool(str(env_state.get("env_key") or "").strip())
    )
    should_remove = (
        not is_shared_cache
        and (
            cleanup_mode == "always"
            or (cleanup_mode == "on_complete" and status == "complete" and deferred_count == 0)
        )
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
    clean_cache_mode = (env_cache_mode or settings.docker.env_cache_mode or "auto").strip().lower()
    force_rebuild = (env_mode == "build") or (clean_cache_mode == "refresh")

    if (
        not force_rebuild
        and isinstance(existing, dict)
        and existing.get("ready")
        and existing.get("image_tag")
    ):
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

    if env_mode == "reuse" and not force_rebuild:
        env_state = {"ready": False, "reason": "reuse_image_unavailable"}
        workspace.set_kv("environment_state", env_state)
        return env_state, None

    preflight = docker.preflight()
    if not preflight.get("available"):
        env_state = {"ready": False, "reason": "docker_unavailable", "preflight": preflight}
        workspace.set_kv("environment_state", env_state)
        return env_state, None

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
        not force_rebuild
        and cache_store is not None
        and fingerprint is not None
        and clean_cache_mode in {"auto", "reuse"}
    ):
        cached_state = resolve_cached_environment(
            cache_store=cache_store,
            fingerprint=fingerprint,
            cache_mode=clean_cache_mode,
            repository=repository,
            run_id=run_id,
            env_dir=env_dir,
            image_tag=image_tag,
            current_commit=current_commit,
            docker=docker,
            workspace=workspace,
            build_timeout=settings.docker.docker_build_timeout,
            max_images=settings.docker.env_cache_max_images,
            ttl_days=settings.docker.env_cache_ttl_days,
            call_build=_call_build_image,
            call_run=_call_run_in_container,
        )
        if cached_state is not None:
            return cached_state, None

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
        "has_valid_image": False,
        "last_good_image_id": "",
        "smoke_ok": False,
        "smoke_exec_id": "",
        "limitations": [],
        "superseded_images_removed": [],
    }

    max_build_attempts = max(1, int(settings.docker.env_max_build_attempts))
    last_dockerfile_text = [""]
    last_good_dockerfile_text = [""]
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
        if res.get("ok"):
            env_result["smoke_ok"] = False
            env_result["has_valid_image"] = True
            last_good_dockerfile_text[0] = dockerfile_content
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
            if new_image_id:
                env_result["last_good_image_id"] = new_image_id
            env_result["size_bytes"] = int(res.get("size_bytes") or info.get("size_bytes") or 0)
            env_result["size_human"] = str(res.get("size_human") or info.get("size_human") or "")
            if previous_image_id and new_image_id and previous_image_id != new_image_id:
                remove_fn = getattr(docker, "remove_image", None)
                if callable(remove_fn):
                    rm_res = remove_fn(previous_image_id)
                    if rm_res.get("ok"):
                        env_result["superseded_images_removed"].append(previous_image_id)
        elif env_result.get("has_valid_image"):
            # Preserve the previously built usable image and its Dockerfile on disk
            if last_good_dockerfile_text[0]:
                df_path.write_text(last_good_dockerfile_text[0], encoding="utf-8")
                last_dockerfile_text[0] = last_good_dockerfile_text[0]
        return res

    def run_in_container(command: str, timeout: int = 60) -> dict[str, Any]:
        if not (env_result.get("last_build_ok") or env_result.get("has_valid_image")):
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
        sidecar_services: list[dict[str, Any]] | None = None,
        startup_command: str = "",
    ) -> dict[str, Any]:
        if not (env_result.get("last_build_ok") or env_result.get("has_valid_image")):
            return {"error": "cannot mark environment ready: build_docker_image has not succeeded"}
        if not env_result.get("smoke_ok"):
            return {"error": "cannot mark environment ready: run_in_container smoke test must succeed first"}
        env_result["ready"] = True
        env_result["last_build_ok"] = True
        env_result["smoke_summary"] = smoke_summary.strip()
        env_result["limitations"] = normalize_limitations(limitations)
        clean_sidecars: list[dict[str, Any]] = []
        for svc in (sidecar_services or [])[:3]:
            if isinstance(svc, dict) and str(svc.get("image") or "").strip():
                clean_sidecars.append(
                    {
                        "name": str(svc.get("name") or "service").strip()[:32],
                        "image": str(svc.get("image") or "").strip()[:160],
                        "env": dict(svc.get("env") or {}) if isinstance(svc.get("env"), dict) else {},
                        "command": str(svc.get("command") or "").strip()[:400],
                    }
                )
        if clean_sidecars:
            env_result["sidecar_services"] = clean_sidecars
        if startup_command and startup_command.strip():
            env_result["startup_command"] = startup_command.strip()[:600]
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

    probe_attempts = [0]
    max_probe_attempts = 4

    def probe_local_image(image_ref: str, command: str, timeout: int = 30) -> dict[str, Any]:
        """Run a fast read-only probe inside an existing local image without consuming build budget."""
        if probe_attempts[0] >= max_probe_attempts:
            return {"ok": False, "error": f"maximum {max_probe_attempts} local image probe attempts reached"}
        ref = str(image_ref or "").strip()
        if not ref:
            return {"ok": False, "error": "image_ref is required"}
        inspect_fn = getattr(docker, "inspect_image_id", None)
        if callable(inspect_fn) and not inspect_fn(ref):
            return {"ok": False, "error": f"image {ref!r} is not present locally; do not use probe to pull"}
        probe_attempts[0] += 1
        return _call_run_in_container(
            docker,
            ref,
            command,
            timeout=max(10, min(60, int(timeout))),
            run_id=run_id,
        )

    env_tools = [
        *FsToolbox(repository, cache=read_cache).langchain_tools(),
        *MemoryToolbox(workspace, stage="validate.env", session_id="validate-env").langchain_tools(),
        StructuredTool.from_function(
            func=probe_local_image,
            name="probe_local_image",
            description=(
                "Inspect an already-present local Docker image (e.g., check installed runtimes/tools) "
                "WITHOUT consuming build_docker_image attempts (max 4 probes)."
            ),
        ),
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
                "Optionally pass `limitations`, `sidecar_services` (e.g. local mysql/postgres/redis), "
                "and `startup_command` for persistent container PoC execution."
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
        system_prompt=load_stage_prompt("validate", "env_agent.md"),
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

    recipe_dir_raw = str(settings.docker.recipe_dir or settings.docker.env_cache_dir or "").strip()
    recipe_store = BuildRecipeStore(Path(recipe_dir_raw)) if recipe_dir_raw else None
    primary_lang, primary_build_tool = infer_language_and_build_tool(repo_profile)
    reference_recipes = (
        recipe_store.lookup_reference_recipes(
            language=primary_lang,
            build_tool=primary_build_tool,
            exclude_repo=repository.name,
            limit=2,
        )
        if recipe_store is not None
        else []
    )
    prompt_payload: dict[str, Any] = {
        "repository": str(repository),
        "image_tag": image_tag,
        "preflight": preflight,
        "repo_profile": repo_profile,
        "overview_excerpt": overview[:3000],
    }
    if reference_recipes:
        prompt_payload["reference_build_recipes"] = reference_recipes
    prompt = json.dumps(
        prompt_payload,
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
    smoke_cont_rounds = max(0, int(settings.docker.env_smoke_continuation_rounds))
    if (
        smoke_cont_rounds > 0
        and not env_result.get("ready")
        and not env_result.get("reason")
        and (env_result.get("last_build_ok") or env_result.get("has_valid_image"))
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
                "Fix the smoke command (using any bootstrap/autoloader from repo_profile.runtime_hints if applicable), "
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
        and (env_result.get("last_build_ok") or env_result.get("has_valid_image"))
        and env_result.get("smoke_ok")
        and env_result.get("image_id")
    ):
        env_result["ready"] = True
        env_result["last_build_ok"] = True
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
    if env_result.get("ready") and recipe_store is not None and last_dockerfile_text[0]:
        env_notes = workspace.list_notes(stage="validate.env", limit=2)
        notes_text = "\n".join(str(n.get("content") or "") for n in env_notes if n.get("content"))[:800]
        try:
            recipe_store.record_recipe(
                language=primary_lang,
                build_tool=primary_build_tool,
                source_repo=repository.name,
                dockerfile_content=last_dockerfile_text[0],
                smoke_command=last_smoke_command[0],
                runtime_notes=notes_text,
                limitations=env_result.get("limitations"),
                build_arg_keys=sorted(settings.docker.build_args_dict.keys()),
            )
        except OSError as exc:
            logger.warning("validate.recipes save failed: %s", exc)
    workspace.set_kv("environment_state", env_result)
    return env_result, snap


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
        usage = UsageRecorder(
            settings.usage_price_table,
            max_tokens=settings.budget.max_total_tokens,
            max_cost=settings.budget.max_total_cost,
        )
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
        workspace = WorkspaceStore(workspace_path(state))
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
        try:
            mark_failed(load_state(resolved), error)
        except (OSError, TypeError, ValueError):
            mark_failed(state, error)
        raise
    finally:
        session.close()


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
            if live_id and image_id_matches(live_id, stored_id):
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
            if not image_id_matches(live_id, expected_id):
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
        ws_path = workspace_path(state)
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
