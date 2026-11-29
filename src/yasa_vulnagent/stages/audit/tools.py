"""Incremental audit & independent verification tools backed by WorkspaceStore."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool

from ...agent.toolboxes import normalize_evidence_refs
from ...agent.workspace import WorkspaceStore
from .categories import load_category_manifest


@lru_cache(maxsize=1)
def _raw_category_details() -> dict[str, Any]:
    path = files("yasa_vulnagent.stages.audit").joinpath("category_details.json")
    return json.loads(path.read_text(encoding="utf-8"))


def catalog_tools() -> list[StructuredTool]:
    manifest = load_category_manifest()
    details_map = _raw_category_details()
    titles = {cat.id: cat.title for cat in manifest.categories}

    def get_category_catalog() -> dict[str, Any]:
        return {
            "categories": [
                {"id": cat.id, "title": cat.title, "required": cat.required}
                for cat in manifest.categories
            ]
        }

    def get_category_details(categories: list[str] | None = None, category: str = "") -> dict[str, Any]:
        requested: list[str] = []
        if category and category.strip():
            requested.append(category.strip())
        for item in categories or []:
            val = str(item or "").strip()
            if val and val not in requested:
                requested.append(val)
        if not requested:
            return {"error": "specify at least one category id", "available": sorted(details_map)}
        found: dict[str, Any] = {}
        unknown: list[str] = []
        for item in requested:
            detail = details_map.get(item)
            if detail is None:
                unknown.append(item)
            else:
                found[item] = {"title": titles.get(item, item), **(detail if isinstance(detail, dict) else {})}
        out: dict[str, Any] = {"categories": found}
        if unknown:
            out["unknown"] = unknown
        return out

    return [
        StructuredTool.from_function(
            func=get_category_catalog,
            name="get_category_catalog",
            description="List all audit vulnerability category IDs and titles.",
        ),
        StructuredTool.from_function(
            func=get_category_details,
            name="get_category_details",
            description="Fetch detailed CWE IDs and check items for one or more audit category IDs.",
        ),
    ]


def specialist_tools(
    workspace: WorkspaceStore,
    repository: Path,
    *,
    session_id: str,
    include_finish_phase: bool = False,
    finished_sink: dict[str, Any] | None = None,
) -> list[StructuredTool]:
    def list_entries(path_prefix: str = "") -> dict[str, Any]:
        items = workspace.list_entries(status="confirmed", path_prefix=path_prefix)
        return {
            "count": len(items),
            "entries": [
                {
                    "entry_id": e["entry_id"],
                    "path": e["path"],
                    "lines": f"{e['line_start']}-{e['line_end']}",
                    "name": e["name"],
                    "input_origin": e["input_origin"][:160],
                    "trust_boundary": e["trust_boundary"][:160],
                }
                for e in items
            ],
        }

    def record_finding(
        title: str,
        cwe_id: str,
        category: str,
        severity: str,
        file_path: str,
        line_start: int,
        line_end: int,
        source_sink: list[str],
        description: str,
        evidence_refs: list[str] | None = None,
        entry_id: str = "",
    ) -> dict[str, Any]:
        raw_refs = list(evidence_refs or [f"{file_path}:{line_start}-{line_end}"])
        valid_refs, errors = normalize_evidence_refs(repository, raw_refs)
        if not valid_refs:
            return {"error": f"invalid evidence_refs: {'; '.join(errors)}"}
        sev = severity.strip().lower()
        if sev not in {"critical", "high", "medium", "low", "info"}:
            sev = "medium"
        saved = workspace.record_finding(
            title=title.strip()[:200],
            cwe_id=cwe_id.strip(),
            category=category.strip(),
            severity=sev,
            file_path=file_path.strip().lstrip("./"),
            line_start=max(1, int(line_start)),
            line_end=max(1, int(line_end)),
            source_sink=[str(s)[:300] for s in (source_sink or [])[:12]],
            evidence_refs=valid_refs,
            description=description[:4000],
            entry_id=entry_id.strip(),
            session_id=session_id,
        )
        return {**saved, "warnings": errors} if errors else saved

    def list_findings(status: str = "") -> dict[str, Any]:
        statuses = (status.strip(),) if status.strip() else None
        items = workspace.list_findings(statuses=statuses)
        return {
            "count": len(items),
            "findings": [
                {
                    "finding_id": f["finding_id"],
                    "title": f["title"],
                    "cwe_id": f["cwe_id"],
                    "severity": f["severity"],
                    "location": f"{f['file_path']}:{f['line_start']}-{f['line_end']}",
                    "status": f["status"],
                }
                for f in items
            ],
        }

    tools: list[StructuredTool] = [
        *catalog_tools(),
        StructuredTool.from_function(
            func=list_entries,
            name="list_entries",
            description="List discovered attack-surface entries, optionally filtered by path_prefix.",
        ),
        StructuredTool.from_function(
            func=record_finding,
            name="record_finding",
            description="Record one source-verified candidate vulnerability finding into the workspace.",
        ),
        StructuredTool.from_function(
            func=list_findings,
            name="list_findings",
            description="List candidate/verified findings currently stored in the workspace.",
        ),
    ]

    if include_finish_phase:
        def finish_audit_phase(summary: str) -> dict[str, Any]:
            if finished_sink is not None:
                finished_sink["summary"] = summary.strip()
            return {"status": "ok", "candidate_findings": len(workspace.list_findings())}

        tools.append(
            StructuredTool.from_function(
                func=finish_audit_phase,
                name="finish_audit_phase",
                description="Finish Audit Phase A after specialists complete and hand off to independent verification.",
            )
        )
    else:
        def agent_finish(summary: str) -> dict[str, Any]:
            return {"status": "finished", "summary": summary.strip()}

        tools.append(
            StructuredTool.from_function(
                func=agent_finish,
                name="agent_finish",
                description="Finish this specialist's current audit assignment.",
            )
        )
    return tools


def verifier_tools(
    workspace: WorkspaceStore,
    *,
    allowed_finding_ids: set[str] | None = None,
) -> list[StructuredTool]:
    def get_finding_detail(finding_id: str) -> dict[str, Any]:
        fid = finding_id.strip()
        if allowed_finding_ids is not None and fid not in allowed_finding_ids:
            return {"error": f"finding_id {fid!r} is not assigned to this verifier"}
        finding = workspace.get_finding(fid)
        if finding is None:
            return {"error": f"unknown finding_id: {fid}"}
        return finding

    def submit_static_verdict(
        finding_id: str,
        verdict: str,
        confidence: str,
        rationale: str,
        counterevidence: str = "",
        needs_dynamic_validation: bool = False,
    ) -> dict[str, Any]:
        fid = finding_id.strip()
        if allowed_finding_ids is not None and fid not in allowed_finding_ids:
            return {"error": f"finding_id {fid!r} is not assigned to this verifier"}
        return workspace.submit_static_verdict(
            finding_id=fid,
            verdict=verdict.strip().lower(),
            confidence=confidence.strip().lower() or "medium",
            rationale=rationale[:3000],
            counterevidence=counterevidence[:2000],
            needs_dynamic_validation=bool(needs_dynamic_validation),
        )

    def agent_finish(summary: str) -> dict[str, Any]:
        return {"status": "finished", "summary": summary.strip()}

    return [
        StructuredTool.from_function(
            func=get_finding_detail,
            name="get_finding_detail",
            description="Read the complete stored details of one candidate finding.",
        ),
        StructuredTool.from_function(
            func=submit_static_verdict,
            name="submit_static_verdict",
            description=(
                "Submit an independent static verification verdict (confirmed, needs_validation, "
                "or rejected) with rationale and counterevidence for a finding."
            ),
        ),
        StructuredTool.from_function(
            func=agent_finish,
            name="agent_finish",
            description="Complete this verification batch after submitting verdicts for all assigned findings.",
        ),
    ]
