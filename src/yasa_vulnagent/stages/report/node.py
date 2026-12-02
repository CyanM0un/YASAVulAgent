"""Stage 5 (report): long-lived ReportAgent + context-isolated ReportReviewer."""

from __future__ import annotations

import asyncio
import hashlib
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
from ...agent.toolboxes import redact_secrets
from ...agent.usage import UsageRecorder
from ...agent.workspace import WorkspaceStore
from ...config import load_settings
from ...observability import start_run_logging, trace_node
from ...storage import finalize_run_state, load_state, mark_failed, save_state, utc_now
from ...workflow.state import RunContext, RunState
from ..common import load_stage_prompt, record_stage, workspace_path
from . import cvss as cvss_calc
from . import routes as route_scanner


logger = logging.getLogger(__name__)


def _body_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _latest_validate_stage(state: RunState) -> dict[str, Any] | None:
    recs = [item for item in state.get("stages", []) if item.get("name") == "validate"]
    return recs[-1] if recs else None


def _is_eligible_for_report(finding: dict[str, Any]) -> bool:
    return (
        finding.get("status") in {"confirmed", "needs_validation"}
        and finding.get("validation_status") == "confirmed"
    )


def _select_confirmed(
    workspace: WorkspaceStore, explicit_ids: list[str] | None = None
) -> tuple[list[dict[str, Any]], list[str]]:
    if explicit_ids:
        selected: list[dict[str, Any]] = []
        missing: list[str] = []
        for fid in explicit_ids:
            item = workspace.get_finding(fid)
            if item is None or not _is_eligible_for_report(item):
                missing.append(fid)
            else:
                selected.append(item)
        return selected, missing
    items = [f for f in workspace.list_findings(validation_status="confirmed") if _is_eligible_for_report(f)]
    return items, []


def _is_advisory_approved(adv: dict[str, Any]) -> bool:
    body = str(adv.get("body_markdown") or "").strip()
    if not body:
        return False
    if adv.get("cvss_score") is None:
        return False
    if not bool(adv.get("review_approved")):
        return False
    current_hash = str(adv.get("body_sha256") or "")
    approved_hash = str(adv.get("approved_body_sha256") or "")
    return bool(current_hash and current_hash == approved_hash)


def _clear_markdown_dir(directory: Path) -> None:
    if not directory.is_dir():
        return
    for item in directory.glob("*.md"):
        try:
            item.unlink()
        except OSError:
            pass


def _render_static_fallback_markdown(
    *,
    repository: Path,
    findings: list[dict[str, Any]],
    hardening: list[dict[str, Any]],
    coverage_status: str,
    validate_reason: str,
) -> str:
    """Render a clearly watermarked static audit fallback report when dynamic validation is blocked."""
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(
        findings,
        key=lambda f: (
            0 if f.get("status") == "confirmed" else 1,
            severity_rank.get(str(f.get("severity", "medium")).lower(), 3),
            str(f.get("finding_id") or ""),
        ),
    )
    lines = [
        f"# Static Audit Fallback Report — {repository.name}",
        "",
        "> **IMPORTANT — STATIC EVIDENCE ONLY (NOT DYNAMICALLY VALIDATED)**",
        f"> Dynamic validation did not complete (`{validate_reason or 'validate_blocked'}`).",
        "> `submissions/` is intentionally empty; findings below are source-level audit evidence only.",
        f"> Audit Coverage Status: `{coverage_status}` | Static Eligible Findings: **{len(ordered)}** | Hardening: **{len(hardening)}**",
        "",
    ]
    for item in ordered:
        lines.append(
            f"## [{str(item.get('severity', 'medium')).upper()}] {item.get('title', '')} (`{item.get('finding_id', '')}` / `{item.get('cwe_id', '')}`)"
        )
        lines.append(
            f"- **Static Status**: `{item.get('status', '')}` (confidence: `{item.get('static_confidence', '-')}`) | **Category**: `{item.get('category', '')}`"
        )
        lines.append(
            f"- **Location**: `{item.get('file_path', '')}:{item.get('line_start', 0)}-{item.get('line_end', 0)}`"
        )
        lines.append(f"- **Description**: {item.get('description', '')}")
        if item.get("static_rationale"):
            lines.append(f"- **Verifier Rationale**: {item['static_rationale']}")
        if item.get("counterevidence"):
            lines.append(f"- **Counterevidence**: {item['counterevidence']}")
        lines.append("")
    if hardening:
        lines.append("## Hardening / Low-Impact Notes")
        for item in hardening:
            lines.append(
                f"- `{item.get('finding_id', '')}` [{item.get('cwe_id', '')}] "
                f"`{item.get('file_path', '')}:{item.get('line_start', 0)}` — {item.get('title', '')}"
            )
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def _audit_coverage_status(state: RunState) -> str:
    audit_meta = state.get("audit") if isinstance(state.get("audit"), dict) else {}
    if audit_meta and audit_meta.get("coverage_status"):
        return str(audit_meta["coverage_status"])
    recs = [item for item in state.get("stages", []) if item.get("name") == "audit"]
    if not recs:
        return "unknown"
    return "full" if recs[-1].get("status") == "complete" else "partial"


@trace_node("workflow.report")
def run_stage(
    state: RunState,
    runtime: Runtime[RunContext] | None = None,
) -> dict[str, object]:
    context = runtime.context if runtime is not None else RunContext(settings=load_settings())
    settings = context.settings
    started_at = utc_now()
    artifact_dir = Path(state["stages_dir"]) / "report"
    submissions_dir = artifact_dir / "submissions"
    drafts_dir = artifact_dir / "drafts"
    submissions_dir.mkdir(parents=True, exist_ok=True)
    drafts_dir.mkdir(parents=True, exist_ok=True)
    repository = Path(state["repository"]).expanduser().resolve()

    running = record_stage(
        "report",
        state,
        status="running",
        message="report stage is running.",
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
        explicit_ids = list(working_state.get("report_finding_ids") or [])
        rerun = bool(working_state.get("report_rerun"))

        # Validate finding selection BEFORE clearing anything on --rerun
        confirmed, missing_ids = _select_confirmed(workspace, explicit_ids or None)
        if missing_ids:
            status = "blocked"
            message = f"requested finding IDs are missing or not confirmed: {', '.join(missing_ids)}"
            report_file = artifact_dir / "report.json"
            atomic_write_json(
                report_file,
                {"status": status, "stop_reason": "invalid_finding_ids", "missing_ids": missing_ids, "items": []},
            )
            usage.write(artifact_dir / "usage.json", stage_prefix="report", merge_existing=True)
            upd = record_stage(
                "report",
                working_state,
                status=status,
                message=message,
                started_at=started_at,
                details={"report_file": str(report_file), "stop_reason": "invalid_finding_ids"},
            )
            return {**upd, "report": {"status": status, "report_file": str(report_file)}}

        if not confirmed:
            latest_val = _latest_validate_stage(working_state)
            val_status = str(latest_val.get("status") or "") if latest_val else ""
            validate_complete = val_status == "complete"
            static_eligible = [
                f
                for f in workspace.list_findings(statuses=("confirmed", "needs_validation"))
                if f.get("validation_status") != "rejected"
            ]
            hardening_items = workspace.list_findings(statuses=("hardening",))
            coverage_status = _audit_coverage_status(working_state)

            if not validate_complete and settings.report_allow_static and static_eligible:
                _clear_markdown_dir(submissions_dir)
                val_reason = (
                    str(latest_val.get("message") or f"validate_{val_status or 'blocked'}")
                    if latest_val
                    else "validate_not_run"
                )
                static_report_file = artifact_dir / "static-audit-report.md"
                static_report_file.write_text(
                    _render_static_fallback_markdown(
                        repository=repository,
                        findings=static_eligible,
                        hardening=hardening_items,
                        coverage_status=coverage_status,
                        validate_reason=val_reason[:240],
                    ),
                    encoding="utf-8",
                )
                statically_confirmed_count = sum(1 for f in static_eligible if f.get("status") == "confirmed")
                needs_validation_count = sum(1 for f in static_eligible if f.get("status") == "needs_validation")
                evidence_tier = (
                    "statically_confirmed" if statically_confirmed_count > 0 else "needs_validation"
                )
                status = "partial"
                reason = (
                    "static_fallback_validate_partial"
                    if val_status == "partial"
                    else "static_fallback_validate_blocked"
                )
                message = (
                    f"report partial (static fallback): {len(static_eligible)} statically audited finding(s) "
                    "exported to static-audit-report.md; submissions/ kept empty pending dynamic validation"
                )
                report_file = artifact_dir / "report.json"
                atomic_write_json(
                    report_file,
                    {
                        "status": status,
                        "report_mode": "static_fallback",
                        "evidence_tier": evidence_tier,
                        "coverage_status": coverage_status,
                        "stop_reason": reason,
                        "static_report_file": str(static_report_file),
                        "static_finding_count": len(static_eligible),
                        "statically_confirmed_count": statically_confirmed_count,
                        "needs_validation_count": needs_validation_count,
                        "hardening_count": len(hardening_items),
                        "items": [],
                    },
                )
                usage.write(artifact_dir / "usage.json", stage_prefix="report", merge_existing=True)
                upd = record_stage(
                    "report",
                    working_state,
                    status=status,
                    message=message,
                    started_at=started_at,
                    details={
                        "report_file": str(report_file),
                        "static_report_file": str(static_report_file),
                        "report_mode": "static_fallback",
                        "evidence_tier": evidence_tier,
                        "coverage_status": coverage_status,
                        "stop_reason": reason,
                    },
                )
                return {
                    **upd,
                    "report": {
                        "status": status,
                        "report_file": str(report_file),
                        "static_report_file": str(static_report_file),
                        "report_mode": "static_fallback",
                        "evidence_tier": evidence_tier,
                        "coverage_status": coverage_status,
                    },
                }

            if validate_complete or (val_status == "partial" and not static_eligible):
                status = "complete"
                reason = "no_confirmed_findings"
                message = "no confirmed findings to report"
            elif val_status == "partial":
                status = "partial"
                reason = "validate_partial_no_confirmed_findings"
                message = "validate completed partially with no dynamically confirmed findings"
            else:
                status = "blocked"
                reason = "report_input"
                message = "report requires completed validation results"
            report_file = artifact_dir / "report.json"
            atomic_write_json(
                report_file,
                {
                    "status": status,
                    "report_mode": "dynamic",
                    "evidence_tier": "none",
                    "coverage_status": coverage_status,
                    "stop_reason": reason,
                    "items": [],
                },
            )
            usage.write(artifact_dir / "usage.json", stage_prefix="report", merge_existing=True)
            upd = record_stage(
                "report",
                working_state,
                status=status,
                message=message,
                started_at=started_at,
                details={
                    "report_file": str(report_file),
                    "stop_reason": reason,
                    "coverage_status": coverage_status,
                },
            )
            return {**upd, "report": {"status": status, "report_file": str(report_file)}}

        if rerun:
            _clear_markdown_dir(submissions_dir)
            _clear_markdown_dir(drafts_dir)
            for item in confirmed:
                workspace.update_advisory(finding_id=item["finding_id"], advisory={})

        route_scan = route_scanner.scan(repository)
        primary_candidate = (route_scan.get("candidates") or [None])[0]
        if isinstance(primary_candidate, dict):
            normalized_route, _ = route_scanner.normalize_route(
                primary_candidate,
                route_scan,
                language=settings.report_language,
            )
            selected_route = route_scanner.selection(
                normalized_route,
                route_scan,
                language=settings.report_language,
            )
        else:
            selected_route = route_scanner.selection(
                dict(route_scan.get("default_route") or {}),
                route_scan,
                language=settings.report_language,
            )
        workspace.set_kv("disclosure_route", selected_route)

        status, sessions_snap = run_coroutine(
            _run_report_async(
                artifact_dir=artifact_dir,
                confirmed=confirmed,
                route_scan=route_scan,
                selected_route=selected_route,
                context=context,
                workspace=workspace,
                usage=usage,
            )
        )

        # Export cleanly: only approved + hash-bound advisories land in submissions/; unapproved go to drafts/
        _clear_markdown_dir(submissions_dir)
        _clear_markdown_dir(drafts_dir)
        exported_items: list[dict[str, Any]] = []
        route_label = (
            f"{selected_route.get('kind', 'unknown')} "
            f"[status={selected_route.get('status', 'default')}] "
            f"({selected_route.get('submission_url') or selected_route.get('recipient') or 'local'})"
        )
        summary_lines = [
            f"# Vulnerability Report Summary ({repository.name})",
            "",
            f"- **Disclosure Route**: `{route_label}`",
            f"- **Total Confirmed Findings**: {len(confirmed)}",
            "",
        ]
        for item in confirmed:
            fresh = workspace.get_finding(item["finding_id"]) or item
            adv = fresh.get("advisory") or {}
            body = redact_secrets(str(adv.get("body_markdown") or "")).strip()
            approved = _is_advisory_approved(adv)
            sub_path = submissions_dir / f"{fresh['finding_id']}.md"
            draft_path = drafts_dir / f"{fresh['finding_id']}.md"
            if body and approved:
                sub_path.write_text(body + "\n", encoding="utf-8")
            elif body:
                draft_path.write_text(body + "\n", encoding="utf-8")
            exported_items.append(
                {
                    "finding_id": fresh["finding_id"],
                    "title": adv.get("title") or fresh["title"],
                    "cwe_id": fresh["cwe_id"],
                    "cvss_vector": adv.get("cvss_vector", ""),
                    "cvss_score": adv.get("cvss_score"),
                    "severity": adv.get("severity") or fresh["severity"],
                    "approved": approved,
                    "body_sha256": adv.get("body_sha256", ""),
                    "review_notes": adv.get("review_notes", ""),
                    "submission_file": str(sub_path) if (body and approved) else "",
                    "draft_file": str(draft_path) if (body and not approved) else "",
                }
            )
            summary_lines.append(
                f"- **{fresh['finding_id']}** [{adv.get('severity') or fresh['severity']}] "
                f"{adv.get('title') or fresh['title']} (CVSS: {adv.get('cvss_score', 'n/a')}, approved={approved})"
            )

        summary_file = artifact_dir / "summary.md"
        summary_file.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
        report_file = artifact_dir / "report.json"
        atomic_write_json(
            report_file,
            {
                "status": status,
                "route": selected_route,
                "route_candidates": route_scan.get("candidates", [])[:10],
                "items": exported_items,
                "sessions": sessions_snap,
                "usage": usage.snapshot("report")["totals"],
            },
        )
        usage.write(artifact_dir / "usage.json", stage_prefix="report", merge_existing=True)

        approved_cnt = sum(1 for i in exported_items if i["approved"])
        message = f"report {status}: {approved_cnt}/{len(exported_items)} advisories approved"
        stage_update = record_stage(
            "report",
            working_state,
            status=status,
            message=message,
            started_at=started_at,
            details={
                "report_file": str(report_file),
                "summary_file": str(summary_file),
                "approved": approved_cnt,
                "total": len(exported_items),
                "sessions": sessions_snap,
                "usage": usage.snapshot("report")["totals"],
            },
        )
        return {
            **stage_update,
            "report": {
                "status": status,
                "report_file": str(report_file),
                "summary_file": str(summary_file),
                "approved": approved_cnt,
            },
        }
    finally:
        workspace.close()


async def _run_report_async(
    *,
    artifact_dir: Path,
    confirmed: list[dict[str, Any]],
    route_scan: dict[str, Any],
    selected_route: dict[str, Any],
    context: RunContext,
    workspace: WorkspaceStore,
    usage: UsageRecorder,
) -> tuple[str, list[dict[str, Any]]]:
    settings = context.settings
    model = build_chat_model(
        context,
        stage_label="report",
        timeout=settings.llm.request_timeout,
        error_cls=RuntimeError,
    )
    tool_store = ToolResultStore(artifact_dir / "tool-results")
    semaphore = asyncio.Semaphore(settings.agent.max_concurrency)
    deadline = time.monotonic() + settings.stage_timeout_for("report")
    allowed_ids = {f["finding_id"] for f in confirmed}

    def get_finding_detail(finding_id: str) -> dict[str, Any]:
        fid = finding_id.strip()
        if fid not in allowed_ids:
            return {"error": f"finding_id {fid!r} is not assigned to this report run"}
        return workspace.get_finding(fid) or {"error": f"unknown finding_id: {fid}"}

    def calculate_cvss(vector: str, version: str = "3.1") -> dict[str, Any]:
        score = cvss_calc.base_score(version.strip(), vector.strip())
        if score is None:
            return {"error": f"invalid CVSS {version} vector: {vector}"}
        return {"version": version, "vector": vector.strip(), "score": score, "severity": cvss_calc.severity(score)}

    def save_advisory_draft(
        finding_id: str,
        title: str,
        cvss_vector: str,
        body_markdown: str,
        cvss_version: str = "3.1",
    ) -> dict[str, Any]:
        fid = finding_id.strip()
        if fid not in allowed_ids:
            return {"error": f"finding_id {fid!r} is not assigned to this report run"}
        score = cvss_calc.base_score(cvss_version.strip(), cvss_vector.strip())
        if score is None:
            return {"error": f"invalid CVSS {cvss_version} vector {cvss_vector!r}; call calculate_cvss first"}
        clean_body = redact_secrets(body_markdown.strip())
        if len(clean_body) < 40 or "#" not in clean_body:
            return {
                "error": (
                    "advisory body_markdown must be structured Markdown with headings and concrete evidence "
                    "(at least 40 characters)"
                )
            }
        finding = workspace.get_finding(fid) or {}
        body_hash = _body_sha256(clean_body)
        advisory = {
            "title": title.strip()[:200] or str(finding.get("title", "")),
            "cvss_version": cvss_version.strip(),
            "cvss_vector": cvss_vector.strip(),
            "cvss_score": score,
            "severity": cvss_calc.severity(score),
            "body_markdown": clean_body,
            "body_sha256": body_hash,
            "finding_content_hash": finding.get("content_hash", ""),
            "review_approved": False,
            "approved_body_sha256": "",
            "review_notes": "",
        }
        saved = workspace.update_advisory(finding_id=fid, advisory=advisory)
        return {**saved, "cvss_score": score, "severity": advisory["severity"], "body_sha256": body_hash}

    def agent_finish(summary: str) -> dict[str, Any]:
        return {"status": "finished", "summary": summary.strip()}

    # 1. Long-lived ReportAgent
    reporter_tools = [
        StructuredTool.from_function(func=get_finding_detail, name="get_finding_detail", description="Inspect full evidence for an assigned confirmed finding."),
        StructuredTool.from_function(func=calculate_cvss, name="calculate_cvss", description="Validate a CVSS 3.1 or 4.0 vector and compute base score + severity."),
        StructuredTool.from_function(func=save_advisory_draft, name="save_advisory_draft", description="Save a validated, structured Markdown advisory draft for an assigned finding."),
        StructuredTool.from_function(func=agent_finish, name="agent_finish", description="Finish drafting advisories."),
    ]
    reporter = AgentSession(
        session_id="report-author",
        name="Report Agent",
        role="report_author",
        stage="report.draft",
        model=model,
        system_prompt=load_stage_prompt("report", "reporter.md"),
        tools=reporter_tools,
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
    author_prompt = json.dumps(
        {
            "language": settings.report_language,
            "route": selected_route,
            "route_candidates": route_scan.get("candidates", [])[:5],
            "finding_ids": [f["finding_id"] for f in confirmed],
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    await reporter.run_turn(
        author_prompt,
        task_id="report-author",
        stage_label="report.draft",
        deadline=deadline,
        max_rounds=max(12, len(confirmed) * 4),
        max_model_calls=max(16, len(confirmed) * 6),
        finalize_on_exhaustion=True,
    )

    # 2. Fresh, context-isolated ReportReviewer
    revisions_needed: list[dict[str, str]] = []

    def submit_advisory_review(finding_id: str, approved: bool, notes: str = "") -> dict[str, Any]:
        fid = finding_id.strip()
        if fid not in allowed_ids:
            return {"error": f"finding_id {fid!r} is not assigned to this reviewer"}
        current = workspace.get_finding(fid)
        if current is None:
            return {"error": f"unknown finding_id: {fid}"}
        adv = dict(current.get("advisory") or {})
        body = str(adv.get("body_markdown") or "").strip()
        body_hash = str(adv.get("body_sha256") or "")
        if approved:
            if not body or not body_hash:
                return {"error": "cannot approve: no valid advisory draft has been saved for this finding"}
            if adv.get("cvss_score") is None:
                return {"error": "cannot approve: advisory is missing a valid computed CVSS score"}
            adv["review_approved"] = True
            adv["approved_body_sha256"] = body_hash
        else:
            adv["review_approved"] = False
            adv["approved_body_sha256"] = ""
            revisions_needed.append({"finding_id": fid, "notes": notes.strip()[:2000]})
        adv["review_notes"] = notes.strip()[:2000]
        return workspace.update_advisory(finding_id=fid, advisory=adv)

    reviewer_tools = [
        StructuredTool.from_function(func=get_finding_detail, name="get_finding_detail", description="Inspect an assigned finding's evidence and drafted advisory."),
        StructuredTool.from_function(func=calculate_cvss, name="calculate_cvss", description="Independently recalculate CVSS score from vector."),
        StructuredTool.from_function(func=submit_advisory_review, name="submit_advisory_review", description="Approve (bound to draft hash) or request revision for a drafted advisory."),
        StructuredTool.from_function(func=agent_finish, name="agent_finish", description="Finish reviewing all drafted advisories."),
    ]
    reviewer = AgentSession(
        session_id="report-reviewer",
        name="Report Reviewer",
        role="report_reviewer",
        stage="report.review",
        model=model,
        system_prompt=load_stage_prompt("report", "reviewer.md"),
        tools=reviewer_tools,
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
    review_prompt = json.dumps({"finding_ids": [f["finding_id"] for f in confirmed]}, separators=(",", ":"))
    await reviewer.run_turn(
        review_prompt,
        task_id="report-reviewer",
        stage_label="report.review",
        deadline=deadline,
        max_rounds=max(10, len(confirmed) * 3),
        max_model_calls=max(14, len(confirmed) * 5),
        finalize_on_exhaustion=True,
    )

    if revisions_needed and time.monotonic() < deadline and not usage.exceeded():
        await reporter.run_turn(
            json.dumps(
                {
                    "instruction": "Revise the following rejected drafts to address all review notes, then call agent_finish.",
                    "revisions": revisions_needed,
                },
                ensure_ascii=False,
                separators=(",", ":"),
            ),
            task_id="report-author-revise",
            stage_label="report.draft",
            deadline=deadline,
            max_rounds=max(8, len(revisions_needed) * 3),
            max_model_calls=max(10, len(revisions_needed) * 4),
            finalize_on_exhaustion=True,
        )
        recheck_ids = [r["finding_id"] for r in revisions_needed]
        revisions_needed.clear()
        await reviewer.run_turn(
            json.dumps({"instruction": "Re-verify revised advisories and submit_advisory_review.", "finding_ids": recheck_ids}),
            task_id="report-reviewer-recheck",
            stage_label="report.review",
            deadline=deadline,
            max_rounds=max(6, len(recheck_ids) * 2),
            max_model_calls=max(8, len(recheck_ids) * 3),
            finalize_on_exhaustion=True,
        )

    snaps = [reporter.snapshot(), reviewer.snapshot()]
    for s in snaps:
        workspace.upsert_session(s)
    approved = sum(
        1
        for f in confirmed
        if _is_advisory_approved((workspace.get_finding(f["finding_id"]) or {}).get("advisory") or {})
    )
    status = "complete" if approved == len(confirmed) else "partial"
    return status, snaps


def run_report(
    run_file: Path,
    *,
    findings: list[str] | None = None,
    rerun: bool = False,
) -> RunState:
    """Standalone CLI helper for `yasa-vulnagent report`."""
    resolved = run_file.expanduser().resolve()
    state = load_state(resolved)
    state = {
        **state,
        "report_finding_ids": list(findings or []),
        "report_rerun": bool(rerun),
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
