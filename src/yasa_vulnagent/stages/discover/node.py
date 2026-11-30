"""Stage 2 (discover): long-lived DiscoverRootAgent + 2-4 subsystem DiscoverWorkers."""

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
from ...agent.session import AgentCoordinator, AgentSession
from ...agent.toolboxes import (
    FsToolbox,
    MemoryToolbox,
    ReadCache,
    YasaMcpManager,
    YasaToolbox,
    normalize_evidence_refs,
)
from ...agent.usage import UsageRecorder
from ...agent.workspace import WorkspaceStore
from ...config import load_settings
from ...observability import trace_node
from ...storage import utc_now
from ...workflow.state import RunContext, RunState
from ..common import record_stage
from ..init.scanner import scan_repo_profile


logger = logging.getLogger(__name__)


def _load_prompt(name: str) -> str:
    return files("yasa_vulnagent.stages.discover.prompts").joinpath(name).read_text(
        encoding="utf-8"
    )


def _workspace_path(state: RunState) -> Path:
    return Path(state["stages_dir"]).parent / "workspace.sqlite"


@trace_node("workflow.discover")
def run_stage(
    state: RunState,
    runtime: Runtime[RunContext] | None = None,
) -> dict[str, object]:
    context = runtime.context if runtime is not None else RunContext(settings=load_settings())
    settings = context.settings
    started_at = utc_now()
    artifact_dir = Path(state["stages_dir"]) / "discover"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    repository = Path(state["repository"]).expanduser().resolve()

    running = record_stage(
        "discover",
        state,
        status="running",
        message="discover stage is running.",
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
        status, message, summary, agents_snap = run_coroutine(
            _run_discover_async(
                repository=repository,
                artifact_dir=artifact_dir,
                context=context,
                workspace=workspace,
                usage=usage,
            )
        )
        entries = workspace.list_entries()
        coverage = workspace.list_coverage(stage="discover")
        entries_file = artifact_dir / "entries.json"
        atomic_write_json(entries_file, {"entries": entries, "coverage": coverage, "summary": summary})
        usage.write(artifact_dir / "usage.json", stage_prefix="discover", merge_existing=True)

        details = {
            "entries_file": str(entries_file),
            "entry_count": len(entries),
            "coverage_count": len(coverage),
            "summary": summary,
            "sessions": agents_snap,
            "usage": usage.snapshot("discover")["totals"],
        }
        stage_update = record_stage(
            "discover",
            working_state,
            status=status,
            message=message,
            started_at=started_at,
            details=details,
        )
        return {
            **stage_update,
            "discover": {
                "status": status,
                "entries_file": str(entries_file),
                "entry_count": len(entries),
            },
        }
    finally:
        workspace.close()


async def _run_discover_async(
    *,
    repository: Path,
    artifact_dir: Path,
    context: RunContext,
    workspace: WorkspaceStore,
    usage: UsageRecorder,
) -> tuple[str, str, str, list[dict[str, Any]]]:
    settings = context.settings
    model = build_chat_model(
        context,
        stage_label="discover",
        timeout=settings.llm.request_timeout,
        error_cls=RuntimeError,
    )

    read_cache = ReadCache()
    tool_store = ToolResultStore(artifact_dir / "tool-results")
    semaphore = asyncio.Semaphore(settings.agent.max_concurrency)
    deadline = time.monotonic() + settings.stage_timeout_for("discover")
    transcript_dir = artifact_dir / "sessions"
    finished: dict[str, Any] = {}

    def _entry_tools(session_id: str, *, include_finish_stage: bool) -> list[StructuredTool]:
        def record_entry(
            path: str,
            line_start: int,
            line_end: int,
            name: str,
            input_origin: str,
            registration: str,
            activation: str,
            input_binding: str,
            trust_boundary: str,
            evidence_refs: list[str] | None = None,
            status: str = "confirmed",
            entry_kind: str = "",
            entity: str = "",
            auth_gate: str = "",
            parent_entry_id: str = "",
        ) -> dict[str, Any]:
            raw_refs = list(evidence_refs or [f"{path}:{line_start}-{line_end}"])
            valid_refs, errors = normalize_evidence_refs(repository, raw_refs)
            if not valid_refs:
                return {"error": f"invalid evidence_refs: {'; '.join(errors)}"}
            saved = workspace.record_entry(
                path=path.strip().lstrip("./"),
                line_start=max(1, int(line_start)),
                line_end=max(1, int(line_end)),
                name=name.strip(),
                input_origin=input_origin[:1500],
                registration=registration[:1500],
                activation=activation[:1500],
                input_binding=input_binding[:1500],
                trust_boundary=trust_boundary[:1500],
                evidence_refs=valid_refs,
                status=status if status in {"confirmed", "candidate", "not_applicable"} else "confirmed",
                entry_kind=entry_kind,
                entity=entity,
                auth_gate=auth_gate,
                parent_entry_id=parent_entry_id,
                session_id=session_id,
            )
            return {**saved, "warnings": errors} if errors else saved

        def list_entries(path_prefix: str = "", entry_kind: str = "") -> dict[str, Any]:
            items = workspace.list_entries(path_prefix=path_prefix, entry_kind=entry_kind)
            compact = [
                {
                    "entry_id": e["entry_id"],
                    "entry_kind": e["entry_kind"],
                    "entity": e["entity"],
                    "path": e["path"],
                    "lines": f"{e['line_start']}-{e['line_end']}",
                    "name": e["name"],
                    "auth_gate": e["auth_gate"][:120],
                    "trust_boundary": e["trust_boundary"][:160],
                }
                for e in items
            ]
            return {"count": len(compact), "entries": compact}

        tools = [
            StructuredTool.from_function(
                func=record_entry,
                name="record_entry",
                description="Validate and persist one discovered external attack-surface entry point.",
            ),
            StructuredTool.from_function(
                func=list_entries,
                name="list_entries",
                description="List discovered entries currently recorded in the workspace.",
            ),
        ]
        if include_finish_stage:
            def finish_discover(summary: str) -> dict[str, Any]:
                finished["summary"] = summary.strip()
                return {"status": "ok", "entry_count": len(workspace.list_entries())}

            tools.append(
                StructuredTool.from_function(
                    func=finish_discover,
                    name="finish_discover",
                    description="Finalize the discover stage after subagents finish and coverage is verified.",
                )
            )
        else:
            def agent_finish(summary: str) -> dict[str, Any]:
                return {"status": "finished", "summary": summary.strip()}

            tools.append(
                StructuredTool.from_function(
                    func=agent_finish,
                    name="agent_finish",
                    description="Finish this worker's current discovery assignment with a concise summary.",
                )
            )
        return tools

    coordinator = AgentCoordinator(
        stage="discover",
        deadline=deadline,
        max_subagents=max(2, min(6, settings.agent.max_concurrency + 2)),
        max_worker_rounds=36,
        max_worker_calls=64,
        workspace=workspace,
    )

    mcp_cm = (
        YasaMcpManager(settings, repository)
        if context.yasa_mcp is None
        else _NullAsyncContext(context.yasa_mcp)
    )
    async with mcp_cm as mcp:
        mcp_session = getattr(mcp, "session", mcp)
        yasa_tools = YasaToolbox(mcp_session, repository).langchain_tools()

        def build_worker(
            session_id: str,
            name: str,
            role: str,
            scope_paths: list[str],
            meta: dict[str, Any] | None = None,
        ) -> AgentSession:
            worker_tools = [
                *FsToolbox(repository, scope_paths=scope_paths, cache=read_cache).langchain_tools(),
                *yasa_tools,
                *MemoryToolbox(workspace, stage="discover", session_id=session_id).langchain_tools(),
                *_entry_tools(session_id, include_finish_stage=False),
            ]
            return AgentSession(
                session_id=session_id,
                name=name,
                role=role,
                stage="discover.worker",
                model=model,
                system_prompt=_load_prompt("worker.md"),
                tools=worker_tools,
                context_tokens=settings.agent.context_tokens,
                compaction_trigger=settings.agent.compaction_trigger,
                compaction_target=settings.agent.compaction_target,
                tool_result_tokens=settings.agent.tool_result_tokens,
                max_retries=settings.agent.max_retries,
                request_timeout=settings.llm.request_timeout,
                usage=usage,
                tool_store=tool_store,
                model_semaphore=semaphore,
                transcript_dir=transcript_dir,
                parent_session_id="discover-root",
                stop_tools=("agent_finish",),
            )

        coordinator.set_subagent_builder(build_worker)

        root_tools = [
            *FsToolbox(repository, cache=read_cache).langchain_tools(),
            *yasa_tools,
            *MemoryToolbox(workspace, stage="discover", session_id="discover-root").langchain_tools(),
            *coordinator.root_tools(),
            *_entry_tools("discover-root", include_finish_stage=True),
        ]
        root_session = AgentSession(
            session_id="discover-root",
            name="Discover Root Agent",
            role="discover_root",
            stage="discover.root",
            model=model,
            system_prompt=_load_prompt("root.md"),
            tools=root_tools,
            context_tokens=settings.agent.context_tokens,
            compaction_trigger=settings.agent.compaction_trigger,
            compaction_target=settings.agent.compaction_target,
            tool_result_tokens=settings.agent.tool_result_tokens,
            max_retries=settings.agent.max_retries,
            request_timeout=settings.llm.request_timeout,
            usage=usage,
            tool_store=tool_store,
            model_semaphore=semaphore,
            transcript_dir=transcript_dir,
            stop_tools=("finish_discover",),
        )
        coordinator.register_session(root_session)

        overview = str(workspace.get_kv("overview_markdown", "") or "")
        repo_profile = workspace.get_kv("repo_profile")
        if not isinstance(repo_profile, dict) or not repo_profile:
            repo_profile = scan_repo_profile(repository)
            workspace.set_kv("repo_profile", repo_profile)
        top_listing = FsToolbox(repository, cache=read_cache).list_directory(".", max_entries=60)
        prompt = json.dumps(
            {
                "repository": str(repository),
                "repo_profile": repo_profile,
                "top_level": top_listing,
                "overview_excerpt": overview[:6000],
                "existing_entries": len(workspace.list_entries()),
                "instruction": (
                    "Map all four attack-surface quadrants (HTTP/AJAX/RPC including split dispatcher sub-actions, "
                    "realtime events/broadcast/notifications, background jobs/commands/consumers, and second-order "
                    "persisted sinks) by spawning 2-4 broad subsystem DiscoverWorkers, waiting for them, recording "
                    "structured coverage/gaps, and calling finish_discover."
                ),
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )

        result = await root_session.run_turn(
            prompt,
            task_id="discover-root",
            stage_label="discover.root",
            deadline=deadline,
            max_rounds=24,
            max_model_calls=40,
            finalize_on_exhaustion=True,
        )
        await coordinator.wait()
        workspace.upsert_session(root_session.snapshot())

    summary = finished.get("summary") or result.content.strip() or "discover completed"
    agents = coordinator.list_agents()
    entries = workspace.list_entries()
    coverage = workspace.list_coverage(stage="discover")
    failed_workers = [a["session_id"] for a in agents if a.get("status") == "failed" or a.get("error")]
    total_tool_calls = sum(int(a.get("tool_calls", 0)) for a in agents)
    gaps: list[str] = []
    if result.stop_reason != "finish_tool":
        gaps.append(f"discover root did not call finish_discover (stop_reason={result.stop_reason})")
    if failed_workers:
        gaps.append(f"failed workers: {', '.join(failed_workers)}")
    if total_tool_calls == 0:
        gaps.append("no tools were executed during discover")
    if not entries and not coverage:
        gaps.append("no entries and no coverage records were recorded")
    status = "complete" if not gaps else "partial"
    return (
        status,
        f"discover {status} ({len(entries)} entries, {len(coverage)} coverage)",
        summary if not gaps else f"{summary}\nGaps: {'; '.join(gaps)}",
        agents,
    )


class _NullAsyncContext:
    def __init__(self, value: Any) -> None:
        self.session = value

    async def __aenter__(self) -> "_NullAsyncContext":
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None
