"""Stage 1 (init): deterministic YASA/CWE/scan + single long-lived InitAgent."""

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
from ...agent.toolboxes import FsToolbox, GitToolbox, MemoryToolbox, ReadCache, normalize_evidence_refs
from ...agent.usage import UsageRecorder
from ...agent.workspace import WorkspaceStore
from ...config import load_settings
from ...observability import trace_node
from ...storage import utc_now
from ...workflow.state import RunContext, RunState
from ..common import load_stage_prompt, record_stage, workspace_path
from .cwe.node import run as run_cwe
from .primitives import compact_primitives_summary, scan_security_primitives
from .scanner import scan_candidate_documents, scan_repo_profile, scan_security_commits
from .yasa.node import run as run_yasa


logger = logging.getLogger(__name__)


@trace_node("workflow.init")
def run_stage(
    state: RunState,
    runtime: Runtime[RunContext] | None = None,
) -> dict[str, object]:
    context = runtime.context if runtime is not None else RunContext(settings=load_settings())
    settings = context.settings
    started_at = utc_now()
    artifact_dir = Path(state["stages_dir"]) / "init"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    repository = Path(state["repository"]).expanduser().resolve()

    running = record_stage(
        "init",
        state,
        status="running",
        message="init stage is running.",
        started_at=started_at,
    )
    working_state: RunState = {**state, **running}

    # 1. Deterministic checks: YASA + CWE + fast doc/git candidate scan
    if not context.skip_yasa_init:
        working_state = {**working_state, **run_yasa(working_state)}
    working_state = {**working_state, **run_cwe(working_state)}

    candidate_docs = scan_candidate_documents(repository, limit=40)
    candidate_commits = scan_security_commits(repository, limit=25)
    repo_profile = scan_repo_profile(repository)
    security_primitives = scan_security_primitives(repository)
    atomic_write_json(artifact_dir / "candidates.json", {
        "repo_profile": repo_profile,
        "documents": candidate_docs,
        "security_commits": candidate_commits,
    })
    atomic_write_json(artifact_dir / "primitives.json", security_primitives)

    usage = context.usage or UsageRecorder(
        settings.usage_price_table,
        max_tokens=settings.budget.max_total_tokens,
        max_cost=settings.budget.max_total_cost,
    )

    workspace = WorkspaceStore(workspace_path(working_state))
    try:
        workspace.set_kv("repo_profile", repo_profile)
        workspace.set_kv("security_primitives", compact_primitives_summary(security_primitives))
        overview_md, status, message, session_snap = run_coroutine(
            _run_init_agent(
                repository=repository,
                artifact_dir=artifact_dir,
                candidate_docs=candidate_docs,
                candidate_commits=candidate_commits,
                context=context,
                workspace=workspace,
                usage=usage,
            )
        )
        overview_file = artifact_dir / "overview.md"
        overview_file.write_text(overview_md, encoding="utf-8")
        workspace.set_kv("overview_markdown", overview_md)

        docs = workspace.list_documents()
        patches = workspace.list_security_history()
        usage.write(artifact_dir / "usage.json", stage_prefix="init")

        details = {
            "checks": working_state.get("init_checks", {}),
            "overview_file": str(overview_file),
            "document_notes": len(docs),
            "security_patches": len(patches),
            "session": session_snap,
            "usage": usage.snapshot("init")["totals"],
        }
        stage_update = record_stage(
            "init",
            working_state,
            status=status,
            message=message,
            started_at=started_at,
            details=details,
        )
        return {
            **stage_update,
            "init_checks": working_state.get("init_checks", {}),
            "documents": {"overview_file": str(overview_file), "count": len(docs), "status": status},
            "security_history": {"count": len(patches), "status": status},
        }
    finally:
        workspace.close()


async def _run_init_agent(
    *,
    repository: Path,
    artifact_dir: Path,
    candidate_docs: list[dict[str, Any]],
    candidate_commits: list[dict[str, Any]],
    context: RunContext,
    workspace: WorkspaceStore,
    usage: UsageRecorder,
) -> tuple[str, str, str, dict[str, Any]]:
    settings = context.settings
    try:
        model = build_chat_model(
            context,
            stage_label="init",
            timeout=settings.llm.request_timeout,
            error_cls=RuntimeError,
        )
    except Exception as exc:
        fallback = _deterministic_overview(repository, candidate_docs, candidate_commits, str(exc))
        return fallback, "partial", f"init completed deterministically (model unavailable: {exc})", {}

    read_cache = ReadCache()
    fs_tools = FsToolbox(repository, cache=read_cache).langchain_tools()
    git_tools = GitToolbox(repository).langchain_tools()
    mem_tools = MemoryToolbox(workspace, stage="init", session_id="init-root").langchain_tools()

    finished: dict[str, Any] = {}

    def save_document_note(
        path: str,
        category: str,
        summary: str,
        evidence_refs: list[str] | None = None,
    ) -> dict[str, Any]:
        valid_refs, errors = normalize_evidence_refs(repository, list(evidence_refs or [path]))
        saved = workspace.save_document(
            path=path.strip(),
            category=category.strip() or "documentation",
            summary=summary[:3000],
            evidence_refs=valid_refs,
        )
        return {**saved, "warnings": errors} if errors else saved

    def record_security_patch(
        commit_sha: str,
        subject: str,
        category: str,
        summary: str,
        files_touched: list[str] | None = None,
    ) -> dict[str, Any]:
        return workspace.save_security_patch(
            commit_sha=commit_sha.strip(),
            subject=subject[:300],
            category=category.strip() or "security_fix",
            summary=summary[:2000],
            files=list(files_touched or []),
        )

    def finish_init(
        overview_markdown: str,
        tech_stack: str = "",
        auth_summary: str = "",
        key_risks: list[str] | None = None,
    ) -> dict[str, Any]:
        finished["overview_markdown"] = overview_markdown.strip()
        finished["tech_stack"] = str(tech_stack or "").strip()
        finished["auth_summary"] = str(auth_summary or "").strip()
        finished["key_risks"] = [str(r).strip() for r in (key_risks or []) if str(r).strip()][:15]
        workspace.set_kv(
            "init_brief",
            {
                "tech_stack": finished["tech_stack"],
                "auth_summary": finished["auth_summary"],
                "key_risks": finished["key_risks"],
            },
        )
        return {"status": "ok", "overview_chars": len(finished["overview_markdown"])}

    stage_tools = [
        *fs_tools,
        *git_tools,
        *mem_tools,
        StructuredTool.from_function(
            func=save_document_note,
            name="save_document_note",
            description="Persist a concise reading note for an important project document.",
        ),
        StructuredTool.from_function(
            func=record_security_patch,
            name="record_security_patch",
            description="Persist a significant historical security commit / patch pattern.",
        ),
        StructuredTool.from_function(
            func=finish_init,
            name="finish_init",
            description="Complete the init stage with the final structured Markdown repository overview.",
        ),
    ]

    session = AgentSession(
        session_id="init-root",
        name="Init Root Agent",
        role="init_root",
        stage="init",
        model=model,
        system_prompt=load_stage_prompt("init", "init_agent.md"),
        tools=stage_tools,
        context_tokens=settings.agent.context_tokens,
        compaction_trigger=settings.agent.compaction_trigger,
        compaction_target=settings.agent.compaction_target,
        tool_result_tokens=settings.agent.tool_result_tokens,
        max_retries=settings.agent.max_retries,
        request_timeout=settings.llm.request_timeout,
        usage=usage,
        tool_store=ToolResultStore(artifact_dir / "tool-results"),
        model_semaphore=asyncio.Semaphore(settings.agent.max_concurrency),
        transcript_dir=artifact_dir / "sessions",
        stop_tools=("finish_init",),
    )

    user_prompt = json.dumps(
        {
            "repository": str(repository),
            "candidate_documents": candidate_docs[:30],
            "security_commit_candidates": candidate_commits[:20],
            "instruction": (
                "Inspect the highest-value docs and security commits, record notes incrementally, "
                "and call finish_init with a comprehensive Markdown overview."
            ),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )

    deadline = time.monotonic() + settings.stage_timeout_for("init")
    result = await session.run_turn(
        user_prompt,
        task_id="init-root",
        stage_label="init",
        deadline=deadline,
        max_rounds=24,
        max_model_calls=40,
        finalize_on_exhaustion=True,
    )
    snap = session.snapshot()
    workspace.upsert_session(snap)

    overview_structured = bool(finished.get("overview_markdown"))
    overview = finished.get("overview_markdown") or result.content.strip()
    gaps: list[str] = []
    if not overview:
        overview = _deterministic_overview(repository, candidate_docs, candidate_commits, "no agent overview")
        gaps.append("agent produced no overview; fell back to deterministic summary")
        return overview, "partial", "init finished with fallback overview", {**snap, "gaps": gaps, "overview_source": "fallback"}
    if not overview_structured:
        gaps.append("finish_init tool was not called; overview is free-text output")
    if result.tool_calls == 0:
        gaps.append("init agent made zero tool calls")
    status = (
        "complete"
        if (result.stop_reason == "finish_tool" and overview_structured and result.tool_calls > 0)
        else "partial"
    )
    return (
        overview,
        status,
        f"init {status} ({len(workspace.list_documents())} doc notes)",
        {**snap, "gaps": gaps, "overview_source": "finish_init" if overview_structured else "free_text"},
    )


def _deterministic_overview(
    repository: Path,
    docs: list[dict[str, Any]],
    commits: list[dict[str, Any]],
    note: str,
) -> str:
    doc_lines = "\n".join(f"- `{d['path']}` ({d['bytes']} bytes)" for d in docs[:15]) or "- (none)"
    commit_lines = "\n".join(f"- `{c['sha'][:10]}` {c['date']} {c['subject']}" for c in commits[:10]) or "- (none)"
    return (
        f"# Repository Overview: {repository.name}\n\n"
        f"> Fallback overview ({note})\n\n"
        f"## Key Candidate Documents\n{doc_lines}\n\n"
        f"## Security-Related Commits\n{commit_lines}\n"
    )
