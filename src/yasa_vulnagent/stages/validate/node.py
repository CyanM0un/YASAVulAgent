"""Stage 4 (validate): long-lived EnvAgent + PoCAgent + isolated ValidationVerifier."""

from __future__ import annotations

import asyncio
import json
import logging
import time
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
from ...storage import finalize_run_state, load_state, mark_failed, utc_now
from ...workflow.state import RunContext, RunState
from ..common import load_stage_prompt, normalize_limitations as _normalize_limitations, record_stage, workspace_path as _workspace_path
from .docker_env import DockerRuntime
from .environment import (
    _apply_image_cleanup,
    _call_run_in_container,
    _prepare_environment,
    run_cleanup,
    run_environment,
)


logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2, "": 3}
_MAX_VALIDATE_FINDINGS = 10
_VALID_BLOCKER_KINDS = frozenset(
    {"environment_limited", "orchestration_timeout", "harness_error", "threat_model_mismatch", "other"}
)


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
                _CONFIDENCE_ORDER.get(str(f.get("static_confidence", "")).lower(), 3),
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
        session_network = ""
        session_containers: list[str] = []
        persistent_target_name = ""

        sidecars = env_state.get("sidecar_services") if isinstance(env_state.get("sidecar_services"), list) else []
        startup_cmd = str(env_state.get("startup_command") or "").strip()
        use_persistent = (
            bool(settings.docker.allow_sidecar)
            and bool(sidecars or startup_cmd)
            and callable(getattr(docker, "create_internal_network", None))
            and callable(getattr(docker, "start_container", None))
            and callable(getattr(docker, "exec_in_container", None))
        )
        if use_persistent:
            net_name = f"yasa-net-{run_id[-8:]}-{int(time.time()) % 10000}"
            net_res = docker.create_internal_network(net_name, run_id=run_id)
            if net_res.get("ok"):
                session_network = net_name
                all_started = True
                for idx, svc in enumerate(sidecars):
                    svc_alias = str(svc.get("name") or f"svc{idx + 1}").strip()
                    cname = f"yasa-svc-{svc_alias}-{run_id[-6:]}"
                    sres = docker.start_container(
                        cname,
                        str(svc["image"]),
                        network=session_network,
                        command=str(svc.get("command") or ""),
                        env=svc.get("env") if isinstance(svc.get("env"), dict) else None,
                        aliases=[svc_alias],
                        run_id=run_id,
                    )
                    if sres.get("ok"):
                        session_containers.append(cname)
                    else:
                        logger.warning("validate.sidecar start failed name=%s err=%s", svc_alias, sres.get("text", "")[:200])
                        all_started = False
                        break
                if all_started:
                    tname = f"yasa-target-{run_id[-8:]}"
                    tres = docker.start_container(
                        tname,
                        image_tag,
                        network=session_network,
                        command=startup_cmd or "sleep infinity",
                        aliases=["target", "app"],
                        run_id=run_id,
                    )
                    if tres.get("ok"):
                        session_containers.append(tname)
                        persistent_target_name = tname
                        logger.info(
                            "validate.poc persistent_session network=%s target=%s sidecars=%s",
                            session_network,
                            persistent_target_name,
                            len(sidecars),
                        )
                    else:
                        logger.warning("validate.target persistent start failed: %s", tres.get("text", "")[:200])
                if not persistent_target_name and callable(getattr(docker, "teardown_session", None)):
                    docker.teardown_session(containers=session_containers, network=session_network)
                    session_containers.clear()
                    session_network = ""

        def get_poc_finding_detail(finding_id: str) -> dict[str, Any]:
            fid = finding_id.strip()
            if fid not in allowed_ids:
                return {"error": f"finding_id {fid!r} is not assigned to this validation run"}
            return workspace.get_finding(fid) or {"error": f"unknown finding_id: {fid}"}

        def run_in_container(command: str, timeout: int = 90) -> dict[str, Any]:
            if persistent_target_name:
                res = docker.exec_in_container(persistent_target_name, command, timeout=timeout)
            else:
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
            system_prompt=load_stage_prompt("validate", "poc_agent.md"),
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
        try:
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
        finally:
            if (session_containers or session_network) and callable(getattr(docker, "teardown_session", None)):
                docker.teardown_session(containers=session_containers, network=session_network)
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
            system_prompt=load_stage_prompt("validate", "verifier.md"),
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
        error_text = ""
        try:
            await ver_session.run_turn(
                ver_prompt,
                task_id=sid,
                stage_label="validate.verify",
                deadline=overall_deadline,
                max_rounds=max(12, len(batch_findings) * 6),
                max_model_calls=max(16, len(batch_findings) * 8),
                finalize_on_exhaustion=True,
            )
        except Exception as exc:
            error_text = str(exc)
            ver_session.status = "failed"
            logger.warning("validate verifier %s failed: %s", sid, exc)
        snap = ver_session.snapshot()
        if error_text:
            snap["error"] = error_text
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
        try:
            mark_failed(load_state(resolved), error)
        except (OSError, TypeError, ValueError):
            mark_failed(state, error)
        raise
    finally:
        session.close()
