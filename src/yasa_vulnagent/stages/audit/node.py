"""Stage 3 (audit): AuditRootAgent + long-lived Specialists + context-isolated Verifiers."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict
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
)
from ...agent.usage import UsageRecorder
from ...agent.workspace import WorkspaceStore
from ...config import load_settings
from ...observability import trace_node
from ...storage import utc_now
from ...workflow.state import RunContext, RunState
from ..common import record_stage
from ..init.scanner import scan_repo_profile
from .report_md import render_audit_markdown
from .tools import specialist_tools, verifier_tools


logger = logging.getLogger(__name__)


def _load_prompt(name: str) -> str:
    return files("yasa_vulnagent.stages.audit.prompts").joinpath(name).read_text(encoding="utf-8")


_AUTO_MANDATORY_ENTRY_KINDS = frozenset({"dispatcher_action", "event_broadcast", "second_order_sink"})


def _build_specialist_assignment_dossier(
    workspace: WorkspaceStore,
    *,
    scope_paths: list[str] | None = None,
    assigned_entry_ids: list[str] | None = None,
    assigned_gaps: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Pre-package discover entries, entity authz matrix, and gaps to push into a specialist's prompt."""
    clean_scopes = [str(p or "").strip().lstrip("./").rstrip("/") for p in (scope_paths or []) if str(p or "").strip()]
    explicit_ids = [str(eid).strip() for eid in (assigned_entry_ids or []) if str(eid).strip()]
    explicit_gaps = [str(g).strip() for g in (assigned_gaps or []) if str(g).strip()]

    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    if explicit_ids:
        for item in workspace.get_entries_by_ids(explicit_ids[:40]):
            if item["entry_id"] not in seen_ids:
                seen_ids.add(item["entry_id"])
                entries.append(item)
    if clean_scopes:
        for item in workspace.list_entries(status="confirmed"):
            eid = item["entry_id"]
            if eid in seen_ids:
                continue
            epath = str(item.get("path") or "").lstrip("./")
            if any(epath == sp or epath.startswith(sp + "/") for sp in clean_scopes):
                seen_ids.add(eid)
                entries.append(item)

    # Mandatory entries enforced by specialist's agent_finish consumption gate:
    # all explicitly assigned entry_ids, plus auto-matched high-risk kinds (dispatcher/event/second-order).
    mandatory_ids: list[str] = []
    explicit_set = set(explicit_ids)
    for item in entries:
        eid = item["entry_id"]
        if eid in explicit_set or str(item.get("entry_kind") or "") in _AUTO_MANDATORY_ENTRY_KINDS:
            mandatory_ids.append(eid)
            if len(mandatory_ids) >= 25:
                break

    compact_entries = [
        {
            "entry_id": e["entry_id"],
            "entry_kind": e.get("entry_kind", "http"),
            "entity": e.get("entity", ""),
            "location": f"{e['path']}:{e['line_start']}-{e['line_end']}",
            "name": e["name"],
            "auth_gate": str(e.get("auth_gate") or "")[:180],
            "trust_boundary": str(e.get("trust_boundary") or "")[:200],
            **({"parent_entry_id": e["parent_entry_id"]} if e.get("parent_entry_id") else {}),
        }
        for e in entries[:35]
    ]

    # Pre-render sibling authz matrix for entities covered by assigned entries
    entities_seen: list[str] = []
    for e in entries:
        ent = str(e.get("entity") or "").strip()
        if ent and ent not in entities_seen:
            entities_seen.append(ent)
        if len(entities_seen) >= 6:
            break
    authz_matrix: dict[str, list[dict[str, Any]]] = {}
    for ent in entities_seen:
        mat = workspace.summarize_entity_authz_matrix(entity=ent)
        if ent in mat:
            authz_matrix[ent] = [
                {
                    "entry_id": row["entry_id"],
                    "entry_kind": row["entry_kind"],
                    "name": row["name"],
                    "location": row["location"],
                    "auth_gate": str(row.get("auth_gate") or "")[:140],
                }
                for row in mat[ent][:20]
            ]

    # Collect matching discover gaps
    all_gaps = workspace.list_coverage(stage="discover", status="gap")
    matched_gaps: list[dict[str, str]] = []
    seen_gap_targets: set[str] = set()
    for g in all_gaps:
        target = str(g.get("target") or "").strip()
        if not target or target in seen_gap_targets:
            continue
        match_explicit = any(eg.lower() in target.lower() for eg in explicit_gaps)
        match_scope = any(
            sp.lower() in target.lower() or target.lower().startswith(sp.lower())
            for sp in clean_scopes
        )
        if match_explicit or match_scope:
            seen_gap_targets.add(target)
            matched_gaps.append({"target": target, "summary": str(g.get("summary") or "")[:260]})
    for eg in explicit_gaps:
        if not any(eg.lower() in t.lower() for t in seen_gap_targets):
            matched_gaps.append({"target": eg, "summary": "explicitly assigned discover gap"})

    if not compact_entries and not authz_matrix and not matched_gaps:
        return "", mandatory_ids

    dossier = {
        "assigned_entries_count": len(entries),
        "mandatory_entry_ids": mandatory_ids,
        "assigned_entries": compact_entries,
        "pre_rendered_entity_authz_matrix": authz_matrix,
        "assigned_discover_gaps": matched_gaps[:12],
    }
    block = (
        "\n\n[PRE-LOADED DISCOVER DOSSIER — USE DIRECTLY BEFORE RE-READING ROUTING/CONTROLLERS]\n"
        + json.dumps(dossier, ensure_ascii=False, separators=(",", ":"))
    )
    return block, mandatory_ids


def _workspace_path(state: RunState) -> Path:
    return Path(state["stages_dir"]).parent / "workspace.sqlite"


@trace_node("workflow.audit")
def run_stage(
    state: RunState,
    runtime: Runtime[RunContext] | None = None,
) -> dict[str, object]:
    context = runtime.context if runtime is not None else RunContext(settings=load_settings())
    settings = context.settings
    started_at = utc_now()
    artifact_dir = Path(state["stages_dir"]) / "audit"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    repository = Path(state["repository"]).expanduser().resolve()

    running = record_stage(
        "audit",
        state,
        status="running",
        message="audit stage is running.",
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
        audit_mode = str(working_state.get("audit_mode") or settings.audit_mode)
        locked_mode = workspace.get_kv("audit_mode")
        if locked_mode and str(locked_mode) != audit_mode:
            raise ValueError(
                f"audit mode cannot be changed after audit started (locked={locked_mode}, requested={audit_mode})"
            )
        workspace.set_kv("audit_mode", audit_mode)

        status, summary, sessions_snap = run_coroutine(
            _run_audit_async(
                repository=repository,
                artifact_dir=artifact_dir,
                audit_mode=audit_mode,
                context=context,
                workspace=workspace,
                usage=usage,
            )
        )
        findings = workspace.list_findings()
        usage_snap = usage.snapshot("audit")
        audit_file = artifact_dir / "audit.json"
        report_file = artifact_dir / "report.md"

        counts = {
            "total": len(findings),
            "confirmed": sum(1 for f in findings if f["status"] == "confirmed"),
            "needs_validation": sum(1 for f in findings if f["status"] == "needs_validation"),
            "rejected": sum(1 for f in findings if f["status"] == "rejected"),
            "candidate": sum(1 for f in findings if f["status"] == "candidate"),
        }
        atomic_write_json(
            audit_file,
            {
                "status": status,
                "summary": summary,
                "counts": counts,
                "findings": findings,
                "sessions": sessions_snap,
                "usage": usage_snap["totals"],
            },
        )
        report_file.write_text(
            render_audit_markdown(
                findings=findings,
                summary=summary,
                usage_totals=usage_snap["totals"],
                sessions=sessions_snap,
            ),
            encoding="utf-8",
        )
        usage.write(artifact_dir / "usage.json", stage_prefix="audit", merge_existing=True)

        message = (
            f"audit {status}: {counts['total']} findings "
            f"({counts['confirmed']} confirmed, {counts['needs_validation']} needs_validation, {counts['rejected']} rejected)"
        )
        stage_update = record_stage(
            "audit",
            working_state,
            status=status,
            message=message,
            started_at=started_at,
            details={
                "audit_file": str(audit_file),
                "report_file": str(report_file),
                "counts": counts,
                "sessions": sessions_snap,
                "usage": usage_snap["totals"],
            },
        )
        return {
            **stage_update,
            "audit": {
                "status": status,
                "audit_file": str(audit_file),
                "report_file": str(report_file),
                "counts": counts,
            },
        }
    finally:
        workspace.close()


async def _run_audit_async(
    *,
    repository: Path,
    artifact_dir: Path,
    audit_mode: str,
    context: RunContext,
    workspace: WorkspaceStore,
    usage: UsageRecorder,
) -> tuple[str, str, list[dict[str, Any]]]:
    settings = context.settings
    model = build_chat_model(
        context,
        stage_label="audit",
        timeout=settings.llm.request_timeout,
        error_cls=RuntimeError,
    )

    read_cache = ReadCache()
    tool_store = ToolResultStore(artifact_dir / "tool-results")
    semaphore = asyncio.Semaphore(settings.agent.max_concurrency)
    total_timeout = settings.stage_timeout_for("audit")
    overall_deadline = time.monotonic() + total_timeout
    # Reserve 25% of audit budget (at least 180s when total >= 600s) for independent Phase B verification
    verify_reserve = min(total_timeout * 0.25, 600.0) if total_timeout >= 300 else total_timeout * 0.25
    phase_a_deadline = overall_deadline - verify_reserve
    transcript_dir = artifact_dir / "sessions"

    finished_phase_a: dict[str, Any] = {}
    coordinator = AgentCoordinator(
        stage="audit",
        deadline=phase_a_deadline,
        max_subagents=max(3, min(6, settings.agent.max_concurrency + 2)),
        max_worker_rounds=45,
        max_worker_calls=80,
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

        # --- Phase A: AuditRootAgent + 3-6 Long-Lived AuditSpecialists ---
        def build_specialist(
            session_id: str,
            name: str,
            role: str,
            scope_paths: list[str],
            meta: dict[str, Any] | None = None,
        ) -> AgentSession:
            mandatory_ids = list((meta or {}).get("mandatory_entry_ids") or [])
            tools = [
                *FsToolbox(repository, scope_paths=scope_paths, cache=read_cache).langchain_tools(),
                *yasa_tools,
                *MemoryToolbox(workspace, stage="audit", session_id=session_id).langchain_tools(),
                *specialist_tools(
                    workspace,
                    repository,
                    session_id=session_id,
                    mandatory_entry_ids=mandatory_ids or None,
                ),
            ]
            return AgentSession(
                session_id=session_id,
                name=name,
                role=role,
                stage="audit.specialist",
                model=model,
                system_prompt=_load_prompt("specialist.md"),
                tools=tools,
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
                parent_session_id="audit-root",
                stop_tools=("agent_finish",),
            )

        coordinator.set_subagent_builder(build_specialist)

        async def audit_spawn_subagent(
            name: str,
            role: str,
            task_prompt: str,
            scope_paths: list[str] | None = None,
            assigned_entry_ids: list[str] | None = None,
            assigned_gaps: list[str] | None = None,
        ) -> dict[str, Any]:
            dossier_block, mandatory_ids = _build_specialist_assignment_dossier(
                workspace,
                scope_paths=scope_paths,
                assigned_entry_ids=assigned_entry_ids,
                assigned_gaps=assigned_gaps,
            )
            enriched_prompt = f"{task_prompt}{dossier_block}" if dossier_block else task_prompt
            res = await coordinator.spawn(
                name=name,
                role=role,
                task_prompt=enriched_prompt,
                scope_paths=scope_paths,
                meta={"mandatory_entry_ids": mandatory_ids},
            )
            if not res.get("error"):
                res["pushed_mandatory_entries"] = len(mandatory_ids)
            return res

        coord_tools = [t for t in coordinator.root_tools() if t.name != "spawn_subagent"]
        coord_tools.insert(
            0,
            StructuredTool.from_function(
                coroutine=audit_spawn_subagent,
                name="spawn_subagent",
                description=(
                    "Spawn a long-lived AuditSpecialist with optional scope_paths, assigned_entry_ids, "
                    "and assigned_gaps. Matching discover entries, pre-rendered entity_authz_matrix, and "
                    "discover_gaps are automatically pushed into the specialist's initial prompt."
                ),
            ),
        )

        root_tools = [
            *FsToolbox(repository, cache=read_cache).langchain_tools(),
            *yasa_tools,
            *MemoryToolbox(workspace, stage="audit", session_id="audit-root").langchain_tools(),
            *coord_tools,
            *specialist_tools(
                workspace,
                repository,
                session_id="audit-root",
                include_finish_phase=True,
                finished_sink=finished_phase_a,
            ),
        ]
        root_session = AgentSession(
            session_id="audit-root",
            name="Audit Root Agent",
            role="audit_root",
            stage="audit.root",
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
            stop_tools=("finish_audit_phase",),
        )
        coordinator.register_session(root_session)

        overview = str(workspace.get_kv("overview_markdown", "") or "")
        repo_profile = workspace.get_kv("repo_profile")
        if not isinstance(repo_profile, dict) or not repo_profile:
            repo_profile = scan_repo_profile(repository)
            workspace.set_kv("repo_profile", repo_profile)
        entries = workspace.list_entries(status="confirmed") if audit_mode in {"combined", "discover"} else []
        history = workspace.list_security_history() if audit_mode in {"combined", "history"} else []
        entry_groups = _summarize_entries_by_module(entries)
        entry_kind_counts = _summarize_entry_kinds(entries)
        fat_dispatchers = _summarize_fat_dispatchers(entries)
        discover_gaps = [
            {"target": g["target"], "summary": str(g.get("summary") or "")[:240]}
            for g in workspace.list_coverage(stage="discover", status="gap")[:20]
        ]
        authz_matrix = workspace.summarize_entity_authz_matrix()
        entity_authz_summary = [
            {
                "entity": ent,
                "entries": len(rows),
                "distinct_auth_gates": len({r["auth_gate"] for r in rows if r.get("auth_gate")}),
            }
            for ent, rows in sorted(authz_matrix.items(), key=lambda kv: len(kv[1]), reverse=True)[:15]
        ]
        root_prompt = json.dumps(
            {
                "repository": str(repository),
                "audit_mode": audit_mode,
                "repo_profile": repo_profile,
                "overview_excerpt": overview[:4000],
                "entry_count": len(entries),
                "entry_kind_counts": entry_kind_counts,
                "entry_modules": entry_groups,
                "fat_dispatchers": fat_dispatchers,
                "entity_authz_summary": entity_authz_summary,
                "discover_gaps": discover_gaps,
                "security_history": [
                    {"sha": h["commit_sha"][:10], "category": h["category"], "subject": h["subject"]}
                    for h in history[:12]
                ],
                "instruction": (
                    f"Audit mode is '{audit_mode}'. Orchestrate static vulnerability auditing by spawning "
                    "3-6 non-overlapping domain AuditSpecialists covering confirmed entries (including fat "
                    "dispatchers, realtime/event/job entries, and discover_gaps), waiting for them, verifying "
                    "entry-level coverage and findings, and calling finish_audit_phase."
                ),
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        phase_a_result = await root_session.run_turn(
            root_prompt,
            task_id="audit-root",
            stage_label="audit.root",
            deadline=phase_a_deadline,
            max_rounds=24,
            max_model_calls=40,
            finalize_on_exhaustion=True,
        )
        await coordinator.wait()
        workspace.upsert_session(root_session.snapshot())

        # --- Phase B: Independent, Context-Isolated Long-Lived Verifiers ---
        candidates = workspace.list_findings(statuses=("candidate",))
        verifier_snaps: list[dict[str, Any]] = []
        if candidates and time.monotonic() < overall_deadline and not usage.exceeded():
            buckets = _bucket_findings(
                candidates,
                max_buckets=max(1, min(3, settings.agent.max_concurrency)),
            )

            async def _run_verifier_bucket(bucket_idx: int, bucket_findings: list[dict[str, Any]]) -> dict[str, Any]:
                vid = f"audit-verifier-{bucket_idx + 1}"
                assigned_ids = {f["finding_id"] for f in bucket_findings}
                v_tools = [
                    *FsToolbox(repository, cache=read_cache).langchain_tools(),
                    *yasa_tools,
                    *verifier_tools(workspace, allowed_finding_ids=assigned_ids),
                ]
                v_session = AgentSession(
                    session_id=vid,
                    name=f"Audit Verifier #{bucket_idx + 1}",
                    role="audit_verifier",
                    stage="audit.verify",
                    model=model,
                    system_prompt=_load_prompt("verifier.md"),
                    tools=v_tools,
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
                    stop_tools=("agent_finish",),
                )
                v_prompt = json.dumps(
                    {
                        "repository": str(repository),
                        "assigned_findings": [
                            {
                                "finding_id": f["finding_id"],
                                "title": f["title"],
                                "cwe_id": f["cwe_id"],
                                "severity": f["severity"],
                                "location": f"{f['file_path']}:{f['line_start']}-{f['line_end']}",
                            }
                            for f in bucket_findings
                        ],
                        "instruction": (
                            "Independently verify every assigned finding by inspecting source code and "
                            "searching for counterevidence. Call submit_static_verdict for each one, then agent_finish."
                        ),
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                await v_session.run_turn(
                    v_prompt,
                    task_id=vid,
                    stage_label="audit.verify",
                    deadline=overall_deadline,
                    max_rounds=max(16, len(bucket_findings) * 6),
                    max_model_calls=max(24, len(bucket_findings) * 8),
                    finalize_on_exhaustion=True,
                )
                snap = v_session.snapshot()
                workspace.upsert_session(snap)
                return snap

            verifier_snaps = list(
                await asyncio.gather(
                    *(_run_verifier_bucket(idx, grp) for idx, grp in enumerate(buckets))
                )
            )
            # Residual pass: if any candidates survived (e.g., round/call cap in one bucket),
            # run one focused cleanup verifier while time and budget allow.
            residual_candidates = workspace.list_findings(statuses=("candidate",))
            if residual_candidates and time.monotonic() < overall_deadline - 15 and not usage.exceeded():
                logger.info(
                    "audit.verify residual_pass remaining=%s ids=%s",
                    len(residual_candidates),
                    ",".join(f["finding_id"] for f in residual_candidates),
                )
                residual_snap = await _run_verifier_bucket(len(buckets), residual_candidates)
                verifier_snaps.append(residual_snap)

    all_sessions = [*coordinator.list_agents(), *verifier_snaps]
    remaining_unverified = workspace.list_findings(statuses=("candidate",))
    all_findings = workspace.list_findings()
    audit_coverage = workspace.list_coverage(stage="audit")
    failed_sessions = [s["session_id"] for s in all_sessions if s.get("status") == "failed" or s.get("error")]
    total_tool_calls = sum(int(s.get("tool_calls", 0)) for s in all_sessions)
    gaps: list[str] = []
    if phase_a_result.stop_reason != "finish_tool":
        gaps.append(f"audit root did not call finish_audit_phase (stop_reason={phase_a_result.stop_reason})")
    if failed_sessions:
        gaps.append(f"failed sessions: {', '.join(failed_sessions)}")
    if total_tool_calls == 0:
        gaps.append("no tools were executed during audit")
    if (entries or history) and not audit_coverage and not all_findings:
        gaps.append("no coverage or findings were recorded for non-empty audit inputs")
    if remaining_unverified:
        gaps.append(f"{len(remaining_unverified)} candidate findings remain unverified")
    audit_gap_records = [
        c for c in audit_coverage if str(c.get("status") or "").strip().lower() == "gap"
    ]
    if audit_gap_records:
        gaps.append(f"{len(audit_gap_records)} audit coverage gaps remain")
    if usage.exceeded():
        gaps.append(f"budget exceeded: {usage.exceeded()}")

    status = "complete" if not gaps else "partial"
    base_summary = finished_phase_a.get("summary") or phase_a_result.content.strip() or f"audit {status}"
    summary = base_summary if not gaps else f"{base_summary}\nGaps: {'; '.join(gaps)}"
    return status, summary, all_sessions


def _summarize_entries_by_module(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in entries:
        parts = Path(entry["path"]).parts
        module = "/".join(parts[:2]) if len(parts) >= 2 else (parts[0] if parts else ".")
        grouped[module].append(entry)
    return [
        {
            "module": mod,
            "entry_count": len(items),
            "kinds": sorted({str(i.get("entry_kind") or "http") for i in items}),
            "sample_entries": [f"{i['entry_id']} {i['path']}:{i['line_start']} ({i['name']})" for i in items[:6]],
        }
        for mod, items in sorted(grouped.items())
    ]


def _summarize_entry_kinds(entries: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        kind = str(entry.get("entry_kind") or "http")
        counts[kind] = counts.get(kind, 0) + 1
    return dict(sorted(counts.items()))


def _summarize_fat_dispatchers(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    child_counts: dict[str, int] = defaultdict(int)
    for entry in entries:
        parent = str(entry.get("parent_entry_id") or "")
        if parent:
            child_counts[parent] += 1
    out: list[dict[str, Any]] = []
    for entry in entries:
        span = int(entry.get("line_end") or 0) - int(entry.get("line_start") or 0)
        children = child_counts.get(entry["entry_id"], 0)
        if children > 0 or span >= 200 or "sub-action" in str(entry.get("name") or "").lower():
            out.append(
                {
                    "entry_id": entry["entry_id"],
                    "location": f"{entry['path']}:{entry['line_start']}-{entry['line_end']}",
                    "name": entry["name"][:120],
                    "split_subactions": children,
                }
            )
    return out[:12]


def _bucket_findings(findings: list[dict[str, Any]], *, max_buckets: int) -> list[list[dict[str, Any]]]:
    by_module: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        parts = Path(f["file_path"]).parts
        mod = "/".join(parts[:2]) if len(parts) >= 2 else (parts[0] if parts else ".")
        by_module[mod].append(f)
    buckets: list[list[dict[str, Any]]] = [[] for _ in range(max(1, min(max_buckets, len(by_module))))]
    for mod, items in sorted(by_module.items(), key=lambda kv: len(kv[1]), reverse=True):
        target = min(buckets, key=len)
        target.extend(items)
    return [b for b in buckets if b]


class _NullAsyncContext:
    def __init__(self, value: Any) -> None:
        self.session = value

    async def __aenter__(self) -> "_NullAsyncContext":
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None
