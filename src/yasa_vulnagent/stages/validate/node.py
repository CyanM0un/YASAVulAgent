"""Stage 4 (validate): long-lived EnvAgent + PoCAgent + isolated ValidationVerifier."""

from __future__ import annotations

import asyncio
import json
import logging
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
from ...storage import load_state, mark_failed, utc_now
from ...workflow.state import RunContext, RunState
from ..common import record_stage
from .docker_env import DockerRuntime


logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MAX_VALIDATE_FINDINGS = 10


def _load_prompt(name: str) -> str:
    return files("yasa_vulnagent.stages.validate.prompts").joinpath(name).read_text(encoding="utf-8")


def _workspace_path(state: RunState) -> Path:
    return Path(state["stages_dir"]).parent / "workspace.sqlite"


def _select_findings(
    workspace: WorkspaceStore,
    explicit_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    if explicit_ids:
        selected = [workspace.get_finding(fid) for fid in explicit_ids]
        return [f for f in selected if f is not None]
    eligible = workspace.list_findings(statuses=("confirmed", "needs_validation"))
    eligible.sort(
        key=lambda f: (
            0 if f["status"] == "confirmed" else 1,
            _SEVERITY_ORDER.get(str(f.get("severity", "medium")).lower(), 3),
            f["finding_id"],
        )
    )
    return eligible[:_MAX_VALIDATE_FINDINGS]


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
        env_mode = str(working_state.get("validation_environment_mode") or "auto")
        if rerun:
            for item in workspace.list_findings():
                workspace.update_validation(finding_id=item["finding_id"], validation_status="not_run", payload={})

        selected = _select_findings(workspace, explicit_ids or None)
        if not selected:
            status = "blocked"
            message = "no confirmed or needs_validation findings available to validate"
            validation_file = artifact_dir / "validation.json"
            atomic_write_json(validation_file, {"status": status, "reason": "no_findings", "findings": []})
            usage.write(artifact_dir / "usage.json", stage_prefix="validate")
            upd = record_stage(
                "validate",
                working_state,
                status=status,
                message=message,
                started_at=started_at,
                details={"validation_file": str(validation_file), "stop_reason": "no_findings"},
            )
            return {**upd, "validation": {"status": status, "validation_file": str(validation_file)}}

        status, message, env_state, sessions_snap = run_coroutine(
            _run_validate_async(
                repository=repository,
                artifact_dir=artifact_dir,
                selected=selected,
                env_mode=env_mode,
                context=context,
                workspace=workspace,
                usage=usage,
            )
        )
        updated_findings = [
            workspace.get_finding(f["finding_id"]) or f for f in selected
        ]
        counts = {
            "selected": len(updated_findings),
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
        usage.write(artifact_dir / "usage.json", stage_prefix="validate")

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
    artifact_dir: Path,
    env_mode: str,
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
    existing = workspace.get_kv("environment_state")
    if env_mode != "build" and isinstance(existing, dict) and existing.get("ready") and existing.get("image_tag"):
        return existing, None

    preflight = docker.preflight()
    if not preflight.get("available"):
        env_state = {"ready": False, "reason": "docker_unavailable", "preflight": preflight}
        workspace.set_kv("environment_state", env_state)
        return env_state, None

    env_dir = artifact_dir / "environment"
    env_dir.mkdir(parents=True, exist_ok=True)
    image_tag = f"yasa-validate-{repository.name.lower().replace('_', '-')[:24]}:latest"
    env_result: dict[str, Any] = {"ready": False, "image_tag": image_tag, "attempts": 0}

    def build_docker_image(dockerfile_content: str) -> dict[str, Any]:
        if env_result["attempts"] >= 3:
            return {"ok": False, "error": "maximum 3 docker build attempts reached"}
        env_result["attempts"] += 1
        df_path = env_dir / "Dockerfile"
        df_path.write_text(dockerfile_content, encoding="utf-8")
        res = docker.build_image(df_path, repository, image_tag, timeout=min(600, settings.infra.command_timeout * 2))
        env_result["last_build_ok"] = bool(res.get("ok"))
        return res

    def run_in_container(command: str, timeout: int = 60) -> dict[str, Any]:
        if not env_result.get("last_build_ok"):
            return {"ok": False, "error": "build_docker_image must succeed before running container commands"}
        return docker.run_in_container(image_tag, command, timeout=timeout)

    def record_environment_ready(smoke_summary: str) -> dict[str, Any]:
        env_result["ready"] = True
        env_result["smoke_summary"] = smoke_summary.strip()
        return {"status": "ready", "image_tag": image_tag}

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
            description="Write Dockerfile content and build the validation Docker image (max 3 attempts).",
        ),
        StructuredTool.from_function(
            func=run_in_container,
            name="run_in_container",
            description="Run a smoke-test command inside the built validation image.",
        ),
        StructuredTool.from_function(
            func=record_environment_ready,
            name="record_environment_ready",
            description="Mark the validation Docker image as built and smoke-tested.",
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
    prompt = json.dumps(
        {
            "repository": str(repository),
            "image_tag": image_tag,
            "preflight": preflight,
            "overview_excerpt": overview[:3000],
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    await session.run_turn(
        prompt,
        task_id="validate-env",
        stage_label="validate.env",
        deadline=deadline,
        max_rounds=16,
        max_model_calls=24,
        finalize_on_exhaustion=True,
    )
    snap = session.snapshot()
    workspace.upsert_session(snap)
    workspace.set_kv("environment_state", env_result)
    return env_result, snap


async def _run_validate_async(
    *,
    repository: Path,
    artifact_dir: Path,
    selected: list[dict[str, Any]],
    env_mode: str,
    context: RunContext,
    workspace: WorkspaceStore,
    usage: UsageRecorder,
) -> tuple[str, str, dict[str, Any], list[dict[str, Any]]]:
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
    )

    read_cache = ReadCache()
    tool_store = ToolResultStore(artifact_dir / "tool-results")
    semaphore = asyncio.Semaphore(settings.agent.max_concurrency)
    deadline = time.monotonic() + settings.stage_timeout_for("validate")
    sessions_snap: list[dict[str, Any]] = []

    # 1. Long-lived EnvironmentAgent
    env_state, env_snap = await _prepare_environment(
        repository=repository,
        artifact_dir=artifact_dir,
        env_mode=env_mode,
        context=context,
        workspace=workspace,
        usage=usage,
        docker=docker,
        model=model,
        deadline=deadline,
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
        )

    image_tag = str(env_state["image_tag"])

    # 2. Long-lived PoCAgent (reuses container knowledge across all selected findings)
    def get_finding_detail(finding_id: str) -> dict[str, Any]:
        return workspace.get_finding(finding_id.strip()) or {"error": f"unknown finding_id: {finding_id}"}

    def run_in_container(command: str, timeout: int = 90) -> dict[str, Any]:
        return docker.run_in_container(image_tag, command, timeout=timeout)

    def record_poc_result(
        finding_id: str,
        outcome: str,
        poc_command: str,
        raw_output: str,
        summary: str,
    ) -> dict[str, Any]:
        clean = outcome.strip().lower()
        if clean not in {"reproduced", "not_reproduced", "inconclusive"}:
            clean = "inconclusive"
        return workspace.update_validation(
            finding_id=finding_id.strip(),
            validation_status="pending_verify",
            payload={
                "poc_outcome": clean,
                "poc_command": poc_command[:4000],
                "raw_output": raw_output[:8000],
                "poc_summary": summary[:2000],
            },
        )

    def agent_finish(summary: str) -> dict[str, Any]:
        return {"status": "finished", "summary": summary.strip()}

    poc_tools = [
        *FsToolbox(repository, cache=read_cache).langchain_tools(),
        *MemoryToolbox(workspace, stage="validate.poc", session_id="validate-poc").langchain_tools(),
        StructuredTool.from_function(func=get_finding_detail, name="get_finding_detail", description="Inspect a finding's details."),
        StructuredTool.from_function(func=run_in_container, name="run_in_container", description="Run a PoC command inside the validation Docker container."),
        StructuredTool.from_function(func=record_poc_result, name="record_poc_result", description="Record the PoC command, raw output, and observed outcome for a finding."),
        StructuredTool.from_function(func=agent_finish, name="agent_finish", description="Finish PoC execution for all assigned findings."),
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
    )
    poc_prompt = json.dumps(
        {
            "image_tag": image_tag,
            "findings": [
                {
                    "finding_id": f["finding_id"],
                    "title": f["title"],
                    "cwe_id": f["cwe_id"],
                    "location": f"{f['file_path']}:{f['line_start']}-{f['line_end']}",
                }
                for f in selected
            ],
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    await poc_session.run_turn(
        poc_prompt,
        task_id="validate-poc",
        stage_label="validate.poc",
        deadline=deadline,
        max_rounds=max(16, len(selected) * 6),
        max_model_calls=max(24, len(selected) * 8),
        finalize_on_exhaustion=True,
    )
    poc_snap = poc_session.snapshot()
    workspace.upsert_session(poc_snap)
    sessions_snap.append(poc_snap)

    # 3. Fresh, context-isolated ValidationVerifier
    def submit_validation_verdict(finding_id: str, verdict: str, rationale: str) -> dict[str, Any]:
        clean = verdict.strip().lower()
        if clean not in {"confirmed", "rejected", "inconclusive"}:
            return {"error": f"invalid verdict {verdict!r}; use confirmed, rejected, or inconclusive"}
        current = workspace.get_finding(finding_id.strip())
        if current is None:
            return {"error": f"unknown finding_id: {finding_id}"}
        payload = {**(current.get("validation") or {}), "verdict": clean, "verifier_rationale": rationale[:3000]}
        return workspace.update_validation(
            finding_id=finding_id.strip(),
            validation_status=clean,
            payload=payload,
        )

    ver_tools = [
        *FsToolbox(repository, cache=read_cache).langchain_tools(),
        StructuredTool.from_function(func=get_finding_detail, name="get_finding_detail", description="Inspect a finding and its recorded PoC output."),
        StructuredTool.from_function(func=submit_validation_verdict, name="submit_validation_verdict", description="Submit the independent final validation verdict (confirmed, rejected, inconclusive)."),
        StructuredTool.from_function(func=agent_finish, name="agent_finish", description="Finish verification once all findings have verdicts."),
    ]
    ver_session = AgentSession(
        session_id="validate-verifier",
        name="Validation Verifier",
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
    )
    ver_prompt = json.dumps(
        {"finding_ids": [f["finding_id"] for f in selected]},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    await ver_session.run_turn(
        ver_prompt,
        task_id="validate-verifier",
        stage_label="validate.verify",
        deadline=deadline,
        max_rounds=max(12, len(selected) * 4),
        max_model_calls=max(16, len(selected) * 6),
        finalize_on_exhaustion=True,
    )
    ver_snap = ver_session.snapshot()
    workspace.upsert_session(ver_snap)
    sessions_snap.append(ver_snap)

    terminal = sum(
        1
        for f in selected
        if (workspace.get_finding(f["finding_id"]) or {}).get("validation_status") in {"confirmed", "rejected"}
    )
    status = "complete" if terminal == len(selected) else "partial"
    return status, f"validate {status}: {terminal}/{len(selected)} terminal", env_state, sessions_snap


def run_environment(run_file: Path, *, rebuild: bool = False) -> RunState:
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
        model = build_chat_model(ctx, stage_label="validate.env", timeout=settings.llm.request_timeout, error_cls=RuntimeError)
        docker = DockerRuntime(
            docker_bin=settings.docker.docker_bin,
            mirror=settings.docker.docker_mirror,
            memory=settings.docker.docker_memory,
            cpus=settings.docker.docker_cpus,
            command_timeout=settings.infra.command_timeout,
        )
        workspace = WorkspaceStore(_workspace_path(state))
        try:
            env_state, _ = run_coroutine(
                _prepare_environment(
                    repository=repository,
                    artifact_dir=artifact_dir,
                    env_mode="build" if rebuild else "auto",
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
            return {**state, "environment": env_state}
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
    rerun: bool = False,
) -> RunState:
    """Standalone CLI helper for `yasa-vulnagent validate`."""
    resolved = run_file.expanduser().resolve()
    state = load_state(resolved)
    state = {
        **state,
        "validation_finding_ids": list(findings or []),
        "validation_environment_mode": environment,
        "validation_rerun": bool(rerun),
    }
    session = start_run_logging(resolved)
    try:
        update = run_stage(
            state,
            runtime=Runtime(context=RunContext(settings=load_settings(), progress=session.progress)),
        )
        return {**state, **update}
    except Exception as error:
        mark_failed(state, error)
        raise
    finally:
        session.close()
