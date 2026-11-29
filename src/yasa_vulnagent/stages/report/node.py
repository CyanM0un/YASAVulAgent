"""Stage 5 (report): long-lived ReportAgent + context-isolated ReportReviewer."""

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
from ...agent.toolboxes import redact_secrets
from ...agent.usage import UsageRecorder
from ...agent.workspace import WorkspaceStore
from ...config import load_settings
from ...observability import start_run_logging, trace_node
from ...storage import load_state, mark_failed, utc_now
from ...workflow.state import RunContext, RunState
from ..common import record_stage
from . import cvss as cvss_calc
from . import routes as route_scanner


logger = logging.getLogger(__name__)


def _load_prompt(name: str) -> str:
    return files("yasa_vulnagent.stages.report.prompts").joinpath(name).read_text(encoding="utf-8")


def _workspace_path(state: RunState) -> Path:
    return Path(state["stages_dir"]).parent / "workspace.sqlite"


def _select_confirmed(workspace: WorkspaceStore, explicit_ids: list[str] | None = None) -> list[dict[str, Any]]:
    if explicit_ids:
        items = [workspace.get_finding(fid) for fid in explicit_ids]
        return [f for f in items if f is not None and f["validation_status"] == "confirmed"]
    return workspace.list_findings(validation_status="confirmed")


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
    submissions_dir.mkdir(parents=True, exist_ok=True)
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

    workspace = WorkspaceStore(_workspace_path(working_state))
    try:
        explicit_ids = list(working_state.get("report_finding_ids") or [])
        if working_state.get("report_rerun"):
            for item in workspace.list_findings():
                workspace.update_advisory(finding_id=item["finding_id"], advisory={})

        confirmed = _select_confirmed(workspace, explicit_ids or None)
        if not confirmed:
            status = "blocked"
            message = "no confirmed validation results available for reporting"
            report_file = artifact_dir / "report.json"
            atomic_write_json(report_file, {"status": status, "stop_reason": "report_input", "items": []})
            usage.write(artifact_dir / "usage.json", stage_prefix="report")
            upd = record_stage(
                "report",
                working_state,
                status=status,
                message=message,
                started_at=started_at,
                details={"report_file": str(report_file), "stop_reason": "report_input"},
            )
            return {**upd, "report": {"status": status, "report_file": str(report_file)}}

        route_scan = route_scanner.scan(repository)
        selected_route = dict(route_scan.get("default_route") or {})
        candidates = route_scan.get("candidates") or []
        if candidates:
            selected_route = {**selected_route, **candidates[0]}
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

        exported_items: list[dict[str, Any]] = []
        summary_lines = [
            f"# Vulnerability Report Summary ({repository.name})",
            "",
            f"- **Disclosure Route**: `{selected_route.get('kind', 'unknown')}` ({selected_route.get('submission_url') or selected_route.get('recipient') or 'local'})",
            f"- **Total Confirmed Findings**: {len(confirmed)}",
            "",
        ]
        for item in confirmed:
            fresh = workspace.get_finding(item["finding_id"]) or item
            adv = fresh.get("advisory") or {}
            body = redact_secrets(str(adv.get("body_markdown") or ""))
            sub_path = submissions_dir / f"{fresh['finding_id']}.md"
            if body:
                sub_path.write_text(body + "\n", encoding="utf-8")
            exported_items.append(
                {
                    "finding_id": fresh["finding_id"],
                    "title": adv.get("title") or fresh["title"],
                    "cwe_id": fresh["cwe_id"],
                    "cvss_vector": adv.get("cvss_vector", ""),
                    "cvss_score": adv.get("cvss_score"),
                    "severity": adv.get("severity") or fresh["severity"],
                    "approved": bool(adv.get("review_approved")),
                    "review_notes": adv.get("review_notes", ""),
                    "submission_file": str(sub_path) if body else "",
                }
            )
            summary_lines.append(
                f"- **{fresh['finding_id']}** [{adv.get('severity') or fresh['severity']}] "
                f"{adv.get('title') or fresh['title']} (CVSS: {adv.get('cvss_score', 'n/a')}, approved={bool(adv.get('review_approved'))})"
            )

        summary_file = artifact_dir / "summary.md"
        summary_file.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
        report_file = artifact_dir / "report.json"
        atomic_write_json(
            report_file,
            {
                "status": status,
                "route": selected_route,
                "items": exported_items,
                "sessions": sessions_snap,
                "usage": usage.snapshot("report")["totals"],
            },
        )
        usage.write(artifact_dir / "usage.json", stage_prefix="report")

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

    def get_finding_detail(finding_id: str) -> dict[str, Any]:
        return workspace.get_finding(finding_id.strip()) or {"error": f"unknown finding_id: {finding_id}"}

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
        score = cvss_calc.base_score(cvss_version.strip(), cvss_vector.strip())
        sev = cvss_calc.severity(score) if score is not None else "medium"
        advisory = {
            "title": title.strip()[:200],
            "cvss_version": cvss_version.strip(),
            "cvss_vector": cvss_vector.strip(),
            "cvss_score": score,
            "severity": sev,
            "body_markdown": redact_secrets(body_markdown.strip()),
            "review_approved": False,
            "review_notes": "",
        }
        return workspace.update_advisory(finding_id=finding_id.strip(), advisory=advisory)

    def agent_finish(summary: str) -> dict[str, Any]:
        return {"status": "finished", "summary": summary.strip()}

    # 1. Long-lived ReportAgent
    reporter_tools = [
        StructuredTool.from_function(func=get_finding_detail, name="get_finding_detail", description="Inspect full evidence for a confirmed finding."),
        StructuredTool.from_function(func=calculate_cvss, name="calculate_cvss", description="Validate a CVSS 3.1 or 4.0 vector and compute base score + severity."),
        StructuredTool.from_function(func=save_advisory_draft, name="save_advisory_draft", description="Save a five-section local advisory draft for a finding."),
        StructuredTool.from_function(func=agent_finish, name="agent_finish", description="Finish drafting advisories."),
    ]
    reporter = AgentSession(
        session_id="report-author",
        name="Report Agent",
        role="report_author",
        stage="report.draft",
        model=model,
        system_prompt=_load_prompt("reporter.md"),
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
        current = workspace.get_finding(finding_id.strip())
        if current is None:
            return {"error": f"unknown finding_id: {finding_id}"}
        adv = dict(current.get("advisory") or {})
        adv["review_approved"] = bool(approved)
        adv["review_notes"] = notes.strip()[:2000]
        if not approved:
            revisions_needed.append({"finding_id": finding_id.strip(), "notes": adv["review_notes"]})
        return workspace.update_advisory(finding_id=finding_id.strip(), advisory=adv)

    reviewer_tools = [
        StructuredTool.from_function(func=get_finding_detail, name="get_finding_detail", description="Inspect a finding's evidence and drafted advisory."),
        StructuredTool.from_function(func=calculate_cvss, name="calculate_cvss", description="Independently recalculate CVSS score from vector."),
        StructuredTool.from_function(func=submit_advisory_review, name="submit_advisory_review", description="Approve or request revision for a drafted advisory."),
        StructuredTool.from_function(func=agent_finish, name="agent_finish", description="Finish reviewing all drafted advisories."),
    ]
    reviewer = AgentSession(
        session_id="report-reviewer",
        name="Report Reviewer",
        role="report_reviewer",
        stage="report.review",
        model=model,
        system_prompt=_load_prompt("reviewer.md"),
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

    # Optional warm-session revision round (reusing reporter & reviewer cache!) if any draft was rejected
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
        if bool(((workspace.get_finding(f["finding_id"]) or {}).get("advisory") or {}).get("review_approved"))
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
