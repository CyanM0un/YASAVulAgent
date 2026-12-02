"""Stage 3 (audit): SQLite-driven bounded batch specialists + context-isolated verifiers."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from langgraph.runtime import Runtime

from ...agent.artifacts import ToolResultStore, atomic_write_json
from ...agent.model import build_chat_model
from ...agent.runtime import run_coroutine
from ...agent.session import AgentSession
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
from ..common import NullAsyncContext, load_stage_prompt, record_stage, workspace_path
from ..init.primitives import compact_primitives_summary, scan_security_primitives
from ..init.scanner import scan_repo_profile
from .dedup import plan_verifier_chunks
from .report_md import render_audit_markdown
from .tools import covered_audit_targets, specialist_tools, verifier_tools


logger = logging.getLogger(__name__)

_DEFAULT_BATCH_SIZE = 10
_CLI_BATCH_SIZE = 20
_GAP_BATCH_SIZE = 4
_VERIFIER_MAX_FINDINGS = 4


def _is_cli_only_entry(entry: dict[str, Any]) -> bool:
    """Identify local-only CLI scripts that should be packed into compact low-budget batches."""
    if str(entry.get("entry_kind") or "").strip().lower() != "job_command":
        return False
    auth_gate = str(entry.get("auth_gate") or "").lower()
    origin = str(entry.get("input_origin") or "").lower()
    path = str(entry.get("path") or "").lower()
    if any(marker in auth_gate or marker in origin for marker in ("cli only", "local cli", "php_sapi", "stdin/argv")):
        return True
    if path.startswith(("cli/", "bin/")) and not any(
        net in origin for net in ("http", "webhook", "email", "mail", "queue", "socket", "mqtt")
    ):
        return True
    return False


def _plan_audit_batches(
    workspace: WorkspaceStore,
    *,
    audit_mode: str,
    repo_profile: dict[str, Any] | None = None,
    security_primitives: dict[str, Any] | None = None,
    batch_size: int = _DEFAULT_BATCH_SIZE,
) -> list[dict[str, Any]]:
    """Build deterministic, risk-tiered, bounded Phase A audit work batches directly from SQLite."""
    cap = max(1, int(batch_size))
    batches: list[dict[str, Any]] = []
    entries = workspace.list_entries(status="confirmed") if audit_mode in {"combined", "discover"} else []
    history = workspace.list_security_history() if audit_mode in {"combined", "history"} else []
    covered = covered_audit_targets(workspace)

    # 1. Risk-tiered entry batches: separate network/persisted entries from local-only CLI scripts.
    pending_entries = [e for e in entries if e["entry_id"] not in covered]
    primary_entries = [e for e in pending_entries if not _is_cli_only_entry(e)]
    cli_entries = [e for e in pending_entries if _is_cli_only_entry(e)]

    by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in primary_entries:
        by_path[item["path"]].append(item)

    small_by_mod: dict[str, list[dict[str, Any]]] = defaultdict(list)
    raw_entry_groups: list[tuple[str, list[dict[str, Any]]]] = []
    for path in sorted(by_path):
        items = sorted(by_path[path], key=lambda e: (int(e.get("line_start") or 0), e["entry_id"]))
        if len(items) > cap:
            total_chunks = (len(items) + cap - 1) // cap
            for idx in range(total_chunks):
                chunk = items[idx * cap : (idx + 1) * cap]
                raw_entry_groups.append((f"{Path(path).name} [{idx + 1}/{total_chunks}]", chunk))
        else:
            parts = Path(path).parts
            mod = "/".join(parts[:2]) if len(parts) >= 2 else (parts[0] if parts else ".")
            small_by_mod[mod].extend(items)

    for mod in sorted(small_by_mod):
        items = small_by_mod[mod]
        total_chunks = (len(items) + cap - 1) // cap
        for idx in range(total_chunks):
            chunk = items[idx * cap : (idx + 1) * cap]
            label = mod if total_chunks == 1 else f"{mod} [{idx + 1}/{total_chunks}]"
            raw_entry_groups.append((label, chunk))

    for label, chunk in raw_entry_groups:
        entities = list(dict.fromkeys(str(e.get("entity") or "").strip() for e in chunk if str(e.get("entity") or "").strip()))
        authz_matrix: dict[str, list[dict[str, Any]]] = {}
        for ent in entities[:4]:
            mat = workspace.summarize_entity_authz_matrix(entity=ent)
            if ent in mat:
                authz_matrix[ent] = [
                    {
                        "entry_id": r["entry_id"],
                        "entry_kind": r["entry_kind"],
                        "name": r["name"],
                        "location": r["location"],
                        "auth_gate": str(r.get("auth_gate") or "")[:120],
                    }
                    for r in mat[ent][:20]
                ]
        batches.append(
            {
                "kind": "entries",
                "name": label,
                "scope_paths": list(dict.fromkeys(e["path"] for e in chunk)),
                "mandatory_entry_ids": [e["entry_id"] for e in chunk],
                "entries": [
                    {
                        "entry_id": e["entry_id"],
                        "entry_kind": e.get("entry_kind", "http"),
                        "entity": e.get("entity", ""),
                        "location": f"{e['path']}:{e['line_start']}-{e['line_end']}",
                        "name": e["name"],
                        "auth_gate": str(e.get("auth_gate") or "")[:140],
                        "trust_boundary": str(e.get("trust_boundary") or "")[:160],
                        **({"parent_entry_id": e["parent_entry_id"]} if e.get("parent_entry_id") else {}),
                    }
                    for e in chunk
                ],
                "authz_matrix": authz_matrix,
            }
        )

    # 1b. Pack low-exposure local-only CLI entries into at most 2 compact batches instead of per-file sessions.
    if cli_entries:
        cli_sorted = sorted(cli_entries, key=lambda e: (e["path"], int(e.get("line_start") or 0)))
        cli_cap = max(_CLI_BATCH_SIZE, (len(cli_sorted) + 1) // 2)
        for idx in range(0, len(cli_sorted), cli_cap):
            chunk = cli_sorted[idx : idx + cli_cap]
            part_no = idx // cli_cap + 1
            batches.append(
                {
                    "kind": "cli_internal",
                    "name": f"cli-internal [{part_no}]",
                    "scope_paths": list(dict.fromkeys(e["path"] for e in chunk)),
                    "mandatory_entry_ids": [e["entry_id"] for e in chunk],
                    "entries": [
                        {
                            "entry_id": e["entry_id"],
                            "entry_kind": e.get("entry_kind", "job_command"),
                            "entity": e.get("entity", ""),
                            "location": f"{e['path']}:{e['line_start']}-{e['line_end']}",
                            "name": e["name"],
                            "auth_gate": str(e.get("auth_gate") or "")[:140],
                            "trust_boundary": str(e.get("trust_boundary") or "")[:160],
                        }
                        for e in chunk
                    ],
                    "authz_matrix": {},
                }
            )

    # 2. Discover-gap batches: every unread high-risk discover gap becomes an explicit Phase A work item.
    if audit_mode in {"combined", "discover"}:
        covered_low = [t.lower() for t in covered if t] + [
            str(f.get("file_path") or "").strip().lower()
            for f in workspace.list_findings()
            if str(f.get("file_path") or "").strip()
        ]
        pending_gaps: list[dict[str, str]] = []
        for g in workspace.list_coverage(stage="discover", status="gap"):
            target = str(g.get("target") or "").strip()
            if not target:
                continue
            low = target.lower()
            if any(m and (m in low or low in m) for m in covered_low):
                continue
            pending_gaps.append({"target": target, "summary": str(g.get("summary") or "")[:240]})
        for idx in range(0, len(pending_gaps), _GAP_BATCH_SIZE):
            chunk = pending_gaps[idx : idx + _GAP_BATCH_SIZE]
            batches.append(
                {
                    "kind": "gaps",
                    "name": f"discover-gaps [{idx // _GAP_BATCH_SIZE + 1}]",
                    "scope_paths": [],
                    "mandatory_entry_ids": [],
                    "gaps": chunk,
                }
            )

    # 3. Track B: Cross-cutting security mechanisms + shared sinks / history passes.
    total_files = int((repo_profile or {}).get("total_files") or 0)
    needs_shared_sinks = (
        audit_mode == "history"
        or bool(history)
        or len(entries) > cap
        or total_files >= 10
        or not batches
    )
    prim = security_primitives if isinstance(security_primitives, dict) else {}
    prim_families = prim.get("families") if isinstance(prim.get("families"), dict) else {}
    if needs_shared_sinks:
        batches.append(
            {
                "kind": "shared_sinks",
                "name": "shared-sinks-and-boundaries",
                "scope_paths": [],
                "mandatory_entry_ids": [],
                "security_history": [
                    {"sha": h["commit_sha"][:10], "category": h["category"], "subject": h["subject"]}
                    for h in history[:15]
                ],
                "primitives_focus": {
                    k: prim_families[k]
                    for k in ("outbound_http_ssrf", "dynamic_sql_query", "path_archive_ops", "html_template_sinks")
                    if k in prim_families
                },
            }
        )
    if prim_families and (total_files >= 10 or len(entries) > cap):
        batches.append(
            {
                "kind": "crosscutting",
                "name": "crosscutting-headers-auth-crypto",
                "scope_paths": [],
                "mandatory_entry_ids": [],
                "has_security_headers": bool(prim.get("has_security_headers")),
                "primitives_focus": {
                    k: prim_families[k]
                    for k in ("response_headers_csp", "session_auth_lifecycle", "weak_randomness")
                    if k in prim_families
                },
            }
        )

    seen_ids: set[str] = set()
    for idx, batch in enumerate(batches, 1):
        kind = str(batch.get("kind") or "batch")
        if kind in {"entries", "cli_internal"}:
            seed = "|".join(sorted(batch.get("mandatory_entry_ids") or [])) or str(batch.get("name") or idx)
        elif kind == "gaps":
            seed = "|".join(sorted(str(g.get("target") or "") for g in (batch.get("gaps") or []))) or str(idx)
        else:
            seed = f"{kind}:{batch.get('name') or idx}"
        digest = hashlib.sha256(f"{kind}:{seed}".encode("utf-8")).hexdigest()[:8]
        candidate_id = f"audit-{kind}-{digest}"
        while candidate_id in seen_ids:
            digest = hashlib.sha256(f"{candidate_id}:{idx}".encode("utf-8")).hexdigest()[:8]
            candidate_id = f"audit-{kind}-{digest}"
        seen_ids.add(candidate_id)
        batch["batch_id"] = candidate_id
    return batches


def _build_batch_prompt(
    batch: dict[str, Any],
    *,
    repository: Path,
    audit_mode: str,
    overview_excerpt: str,
    security_brief: str = "",
) -> str:
    payload: dict[str, Any] = {
        "repository": str(repository),
        "audit_mode": audit_mode,
        "batch_id": batch["batch_id"],
        "batch_kind": batch["kind"],
        "batch_name": batch["name"],
        "overview_excerpt": overview_excerpt,
    }
    if security_brief:
        payload["security_brief"] = security_brief
    if batch["kind"] == "entries":
        payload["assigned_entries"] = batch["entries"]
        payload["mandatory_entry_ids"] = batch["mandatory_entry_ids"]
        if batch.get("authz_matrix"):
            payload["entity_authz_matrix"] = batch["authz_matrix"]
        payload["instruction"] = (
            "Audit every entry in assigned_entries. Reuse verified global facts from security_brief without "
            "re-reading core auth/config files unnecessarily. Prefer YASA get_function(detail_level='full') / "
            "get_reference_by_function / get_call_graph so you read complete function bodies rather than stopping "
            "mid-function. Close every mandatory_entry_id with record_finding(entry_id=...) or "
            "record_coverage(target=<entry_id>, status='complete', ...), then call agent_finish."
        )
    elif batch["kind"] == "cli_internal":
        payload["assigned_entries"] = batch["entries"]
        payload["mandatory_entry_ids"] = batch["mandatory_entry_ids"]
        payload["instruction"] = (
            "These entries are local CLI/internal maintenance scripts. Quickly verify whether any of them can be "
            "reached over the network or consume untrusted external data (e.g., emails, logs, DB records, webhooks) "
            "into dangerous sinks (command/SQL/path/HTML injection). Record real findings, close all mandatory_entry_ids "
            "concisely via record_coverage, and call agent_finish without wasting rounds on purely local admin flags."
        )
    elif batch["kind"] == "gaps":
        payload["assigned_discover_gaps"] = batch["gaps"]
        payload["instruction"] = (
            "These files/surfaces were left unread by discover. Enumerate their handlers via YASA "
            "get_function(file_path=..., detail_level='summary') + full function reads, record every source-verified "
            "finding via record_finding, mark each gap closed via record_coverage(target=..., status='complete', ...), then call agent_finish."
        )
    elif batch["kind"] == "crosscutting":
        payload["has_security_headers"] = bool(batch.get("has_security_headers"))
        if batch.get("primitives_focus"):
            payload["security_primitives"] = batch["primitives_focus"]
        payload["instruction"] = (
            "Perform a repository-wide cross-cutting security audit covering: "
            "(1) global HTTP security headers (CSP, X-Frame-Options/frame-ancestors clickjacking, CORS), "
            "(2) authentication & session lifecycle (logout invalidation, session ID rotation, cookie flags, anonymous/user-switching state leaks), "
            "(3) weak randomness / non-CSPRNG token, cookie, or salt generation (mt_rand, uniqid, Math.random, java.util.Random). "
            "Verify every claim against actual source code, record findings via record_finding, record_coverage, and call agent_finish."
        )
    else:
        if batch.get("security_history"):
            payload["security_history"] = batch["security_history"]
        if batch.get("primitives_focus"):
            payload["security_primitives"] = batch["primitives_focus"]
        payload["instruction"] = (
            "Perform a cross-cutting sink-to-source & boundary audit across shared helpers, framework/filter/servlet "
            "URL-routing & path-parameter parsing consistency, outbound HTTP/URL/host validators (SSRF), archive/file "
            "extractors, dynamic SQL/ORM query builders, template/HTML output sinks, custom overrides, and "
            "security_history regression areas. Use YASA search_symbol / get_reference_by_function / get_call_graph "
            "to trace sinks back to callers, record findings via record_finding, record_coverage, and call agent_finish."
        )
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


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

    workspace = WorkspaceStore(workspace_path(working_state))
    try:
        audit_mode = str(working_state.get("audit_mode") or settings.audit_mode)
        locked_mode = workspace.get_kv("audit_mode")
        if locked_mode and str(locked_mode) != audit_mode:
            raise ValueError(
                f"audit mode cannot be changed after audit started (locked={locked_mode}, requested={audit_mode})"
            )
        workspace.set_kv("audit_mode", audit_mode)

        audit_file = artifact_dir / "audit.json"
        report_file = artifact_dir / "report.md"

        def _persist_audit_artifacts(
            stage_status: str,
            stage_summary: str,
            stage_sessions: list[dict[str, Any]],
        ) -> tuple[dict[str, int], dict[str, Any]]:
            findings = workspace.list_findings()
            usage_snap = usage.snapshot("audit")
            counts = {
                "total": len(findings),
                "confirmed": sum(1 for f in findings if f["status"] == "confirmed"),
                "needs_validation": sum(1 for f in findings if f["status"] == "needs_validation"),
                "hardening": sum(1 for f in findings if f["status"] == "hardening"),
                "duplicate": sum(1 for f in findings if f["status"] == "duplicate"),
                "rejected": sum(1 for f in findings if f["status"] == "rejected"),
                "candidate": sum(1 for f in findings if f["status"] == "candidate"),
            }
            atomic_write_json(
                audit_file,
                {
                    "status": stage_status,
                    "summary": stage_summary,
                    "counts": counts,
                    "findings": findings,
                    "sessions": stage_sessions,
                    "usage": usage_snap["totals"],
                },
            )
            report_file.write_text(
                render_audit_markdown(
                    findings=findings,
                    summary=stage_summary,
                    usage_totals=usage_snap["totals"],
                    sessions=stage_sessions,
                ),
                encoding="utf-8",
            )
            usage.write(artifact_dir / "usage.json", stage_prefix="audit", merge_existing=True)
            return counts, usage_snap

        discover_records = [item for item in working_state.get("stages", []) if item.get("name") == "discover"]
        discover_partial = bool(discover_records and discover_records[-1].get("status") == "partial")

        try:
            status, summary, sessions_snap = run_coroutine(
                _run_audit_async(
                    repository=repository,
                    artifact_dir=artifact_dir,
                    audit_mode=audit_mode,
                    discover_partial=discover_partial,
                    context=context,
                    workspace=workspace,
                    usage=usage,
                )
            )
        except Exception as exc:
            try:
                _persist_audit_artifacts(
                    "failed",
                    f"audit failed before completion: {exc}",
                    [s for s in workspace.list_sessions() if str(s.get("stage") or "").startswith("audit")],
                )
            except Exception:
                logger.exception("failed to persist partial audit artifacts after crash")
            raise

        counts, usage_snap = _persist_audit_artifacts(status, summary, sessions_snap)

        coverage_status = "full" if status == "complete" else "partial"
        if counts["confirmed"] > 0:
            evidence_tier = "statically_confirmed"
        elif counts["needs_validation"] > 0:
            evidence_tier = "needs_validation"
        else:
            evidence_tier = "candidate_only"
        message = (
            f"audit {status}: {counts['total']} findings "
            f"({counts['confirmed']} confirmed, {counts['needs_validation']} needs_validation, "
            f"{counts['hardening']} hardening, {counts['duplicate']} duplicate, {counts['rejected']} rejected)"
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
                "coverage_status": coverage_status,
                "evidence_tier": evidence_tier,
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
                "coverage_status": coverage_status,
                "evidence_tier": evidence_tier,
            },
        }
    finally:
        workspace.close()


async def _run_audit_async(
    *,
    repository: Path,
    artifact_dir: Path,
    audit_mode: str,
    discover_partial: bool = False,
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
    model_semaphore = asyncio.Semaphore(settings.agent.max_concurrency)
    batch_semaphore = asyncio.Semaphore(settings.agent.max_concurrency)
    total_timeout = settings.stage_timeout_for("audit")
    overall_deadline = time.monotonic() + total_timeout
    verify_reserve = min(total_timeout * 0.25, 600.0) if total_timeout >= 300 else total_timeout * 0.25
    phase_a_deadline = overall_deadline - verify_reserve
    transcript_dir = artifact_dir / "sessions"

    overview = str(workspace.get_kv("overview_markdown", "") or "")
    overview_excerpt = overview[:2500]
    security_brief = str(workspace.get_kv("security_brief", "") or "")[:3500]
    repo_profile = workspace.get_kv("repo_profile")
    if not isinstance(repo_profile, dict) or not repo_profile:
        repo_profile = scan_repo_profile(repository)
        workspace.set_kv("repo_profile", repo_profile)
    security_primitives = workspace.get_kv("security_primitives")
    if not isinstance(security_primitives, dict) or not security_primitives:
        if repository.is_dir():
            security_primitives = compact_primitives_summary(scan_security_primitives(repository))
            workspace.set_kv("security_primitives", security_primitives)
        else:
            security_primitives = {}

    entries = workspace.list_entries(status="confirmed") if audit_mode in {"combined", "discover"} else []
    history = workspace.list_security_history() if audit_mode in {"combined", "history"} else []
    batches = _plan_audit_batches(
        workspace,
        audit_mode=audit_mode,
        repo_profile=repo_profile,
        security_primitives=security_primitives,
    )
    logger.info("audit.queue planned=%s mode=%s entries=%s", len(batches), audit_mode, len(entries))

    specialist_snaps: list[dict[str, Any]] = []
    skipped_batches: list[str] = []

    mcp_cm = (
        YasaMcpManager(settings, repository)
        if context.yasa_mcp is None
        else NullAsyncContext(context.yasa_mcp)
    )
    async with mcp_cm as mcp:
        mcp_session = getattr(mcp, "session", mcp)
        yasa_tools = YasaToolbox(mcp_session, repository).langchain_tools()

        # --- Phase A: Bounded-Batch AuditSpecialists Driven by SQLite Queue ---
        async def _run_batch(batch: dict[str, Any]) -> dict[str, Any]:
            bid = batch["batch_id"]
            mandatory_ids = list(batch.get("mandatory_entry_ids") or [])
            async with batch_semaphore:
                if time.monotonic() >= phase_a_deadline or usage.exceeded():
                    skipped_batches.append(f"{bid}:{batch['name']}")
                    for eid in mandatory_ids:
                        workspace.record_coverage(
                            stage="audit",
                            target=eid,
                            status="gap",
                            summary="skipped because Phase A budget/deadline was reached",
                            session_id=bid,
                        )
                    return {
                        "session_id": bid,
                        "parent_session_id": "",
                        "name": batch["name"],
                        "role": "audit_specialist",
                        "stage": "audit.specialist",
                        "status": "skipped",
                        "turns": 0,
                        "rounds": 0,
                        "tool_calls": 0,
                        "compactions": 0,
                    }

                tools = [
                    *yasa_tools,
                    *FsToolbox(repository, scope_paths=batch.get("scope_paths"), cache=read_cache).langchain_tools(),
                    *MemoryToolbox(workspace, stage="audit", session_id=bid).langchain_tools(),
                    *specialist_tools(
                        workspace,
                        repository,
                        session_id=bid,
                        mandatory_entry_ids=mandatory_ids or None,
                    ),
                ]
                session = AgentSession(
                    session_id=bid,
                    name=batch["name"],
                    role="audit_specialist",
                    stage="audit.specialist",
                    model=model,
                    system_prompt=load_stage_prompt("audit", "specialist.md"),
                    tools=tools,
                    context_tokens=settings.agent.context_tokens,
                    compaction_trigger=settings.agent.compaction_trigger,
                    compaction_target=settings.agent.compaction_target,
                    tool_result_tokens=settings.agent.tool_result_tokens,
                    max_retries=settings.agent.max_retries,
                    request_timeout=settings.llm.request_timeout,
                    usage=usage,
                    tool_store=tool_store,
                    model_semaphore=model_semaphore,
                    transcript_dir=transcript_dir,
                    stop_tools=("agent_finish",),
                    compaction_hint=lambda mids=mandatory_ids: workspace.summarize_progress(
                        stage="audit", mandatory_ids=mids or None
                    ),
                )
                if batch["kind"] == "entries":
                    max_rounds = max(20 if len(mandatory_ids) >= 3 else 16, len(mandatory_ids) * 3)
                elif batch["kind"] == "cli_internal":
                    max_rounds = 14
                elif batch["kind"] == "gaps":
                    max_rounds = 24
                elif batch["kind"] == "crosscutting":
                    max_rounds = 24
                else:
                    max_rounds = 28

                prompt = _build_batch_prompt(
                    batch,
                    repository=repository,
                    audit_mode=audit_mode,
                    overview_excerpt=overview_excerpt,
                    security_brief=security_brief,
                )
                error_text = ""
                try:
                    await session.run_turn(
                        prompt,
                        task_id=bid,
                        stage_label="audit.specialist",
                        deadline=phase_a_deadline,
                        max_rounds=max_rounds,
                        max_model_calls=max_rounds + 12,
                        finalize_on_exhaustion=True,
                    )
                except Exception as exc:
                    error_text = str(exc)
                    session.status = "failed"
                    logger.warning("audit batch %s (%s) failed: %s", bid, batch["name"], exc)

                # Record any still-uncovered batch entries as explicit audit gaps.
                if mandatory_ids:
                    covered_now = covered_audit_targets(workspace)
                    for eid in mandatory_ids:
                        if eid not in covered_now:
                            workspace.record_coverage(
                                stage="audit",
                                target=eid,
                                status="gap",
                                summary=f"not closed before batch {bid} ended (status={session.status})",
                                session_id=bid,
                            )

                snap = session.snapshot()
                if error_text:
                    snap["error"] = error_text
                workspace.upsert_session(snap)
                return snap

        if batches:
            specialist_snaps = list(await asyncio.gather(*(_run_batch(b) for b in batches)))

        # --- Phase B: Clustered Stateless Micro-Verifiers ---
        candidates = workspace.list_findings(statuses=("candidate",))
        verifier_snaps: list[dict[str, Any]] = []
        if candidates and time.monotonic() < overall_deadline and not usage.exceeded():
            buckets = plan_verifier_chunks(
                candidates,
                max_per_session=_VERIFIER_MAX_FINDINGS,
            )

            async def _run_verifier_bucket(bucket_idx: int, bucket_findings: list[dict[str, Any]]) -> dict[str, Any]:
                f_seed = "|".join(sorted(f["finding_id"] for f in bucket_findings))
                v_hash = hashlib.sha256(f_seed.encode("utf-8")).hexdigest()[:8]
                vid = f"audit-verifier-{bucket_idx + 1}-{v_hash}"
                async with batch_semaphore:
                    if time.monotonic() >= overall_deadline or usage.exceeded():
                        return {
                            "session_id": vid,
                            "parent_session_id": "",
                            "name": f"Audit Verifier #{bucket_idx + 1}",
                            "role": "audit_verifier",
                            "stage": "audit.verify",
                            "status": "skipped",
                            "turns": 0,
                            "rounds": 0,
                            "tool_calls": 0,
                            "compactions": 0,
                        }
                    assigned_ids = {f["finding_id"] for f in bucket_findings}
                    v_tools = [
                        *yasa_tools,
                        *FsToolbox(repository, cache=read_cache).langchain_tools(),
                        *verifier_tools(workspace, allowed_finding_ids=assigned_ids),
                    ]
                    v_session = AgentSession(
                        session_id=vid,
                        name=f"Audit Verifier #{bucket_idx + 1}",
                        role="audit_verifier",
                        stage="audit.verify",
                        model=model,
                        system_prompt=load_stage_prompt("audit", "verifier.md"),
                        tools=v_tools,
                        context_tokens=settings.agent.context_tokens,
                        compaction_trigger=settings.agent.compaction_trigger,
                        compaction_target=settings.agent.compaction_target,
                        tool_result_tokens=settings.agent.tool_result_tokens,
                        max_retries=settings.agent.max_retries,
                        request_timeout=settings.llm.request_timeout,
                        usage=usage,
                        tool_store=tool_store,
                        model_semaphore=model_semaphore,
                        transcript_dir=transcript_dir,
                        stop_tools=("agent_finish",),
                    )
                    v_payload: dict[str, Any] = {
                        "repository": str(repository),
                        "assigned_findings": [
                            {
                                "finding_id": f["finding_id"],
                                "title": f["title"],
                                "cwe_id": f["cwe_id"],
                                "category": f["category"],
                                "severity": f["severity"],
                                "location": f"{f['file_path']}:{f['line_start']}-{f['line_end']}",
                            }
                            for f in bucket_findings
                        ],
                        "instruction": (
                            "Independently verify and deduplicate every assigned finding by inspecting complete "
                            "source functions and checking for counterevidence. Mark redundant root-cause copies "
                            "with verdict='duplicate' and duplicate_of=<primary_id>. Call submit_static_verdict "
                            "for each finding, then agent_finish."
                        ),
                    }
                    if security_brief:
                        v_payload["security_brief"] = security_brief
                    v_prompt = json.dumps(v_payload, ensure_ascii=False, separators=(",", ":"))
                    error_text = ""
                    try:
                        await v_session.run_turn(
                            v_prompt,
                            task_id=vid,
                            stage_label="audit.verify",
                            deadline=overall_deadline,
                            max_rounds=max(12, len(bucket_findings) * 5),
                            max_model_calls=max(16, len(bucket_findings) * 7),
                            finalize_on_exhaustion=True,
                        )
                    except Exception as exc:
                        error_text = str(exc)
                        v_session.status = "failed"
                        logger.warning("audit verifier %s failed: %s", vid, exc)
                    snap = v_session.snapshot()
                    if error_text:
                        snap["error"] = error_text
                    workspace.upsert_session(snap)
                    return snap

            verifier_snaps = list(
                await asyncio.gather(
                    *(_run_verifier_bucket(idx, grp) for idx, grp in enumerate(buckets))
                )
            )
            residual_candidates = workspace.list_findings(statuses=("candidate",))
            if residual_candidates and time.monotonic() < overall_deadline - 15 and not usage.exceeded():
                logger.info(
                    "audit.verify residual_pass remaining=%s ids=%s",
                    len(residual_candidates),
                    ",".join(f["finding_id"] for f in residual_candidates),
                )
                residual_chunks = plan_verifier_chunks(
                    residual_candidates,
                    max_per_session=_VERIFIER_MAX_FINDINGS,
                )
                residual_snaps = list(
                    await asyncio.gather(
                        *(
                            _run_verifier_bucket(len(buckets) + idx, grp)
                            for idx, grp in enumerate(residual_chunks)
                        )
                    )
                )
                verifier_snaps.extend(residual_snaps)

    all_sessions = [*specialist_snaps, *verifier_snaps]
    remaining_unverified = workspace.list_findings(statuses=("candidate",))
    all_findings = workspace.list_findings()
    audit_coverage = workspace.list_coverage(stage="audit")
    failed_sessions = [s["session_id"] for s in all_sessions if s.get("status") == "failed" or s.get("error")]
    partial_sessions = [s["session_id"] for s in all_sessions if s.get("status") == "partial"]
    total_tool_calls = sum(int(s.get("tool_calls", 0)) for s in all_sessions)
    gaps: list[str] = []
    if discover_partial:
        gaps.append("upstream discover stage was partial")
    if failed_sessions:
        gaps.append(f"failed sessions: {', '.join(failed_sessions)}")
    if partial_sessions:
        gaps.append(f"partial sessions (budget/round limit): {', '.join(partial_sessions)}")
    if skipped_batches:
        gaps.append(f"{len(skipped_batches)} batches skipped due to budget/deadline")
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
    base_summary = (
        f"Audited {len(batches)} bounded batch(es) ({audit_mode} mode); "
        f"{len(all_findings)} findings recorded."
    )
    summary = base_summary if not gaps else f"{base_summary}\nGaps: {'; '.join(gaps)}"
    return status, summary, all_sessions
