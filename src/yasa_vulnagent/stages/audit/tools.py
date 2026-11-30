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


_THIRD_PARTY_PATH_PREFIXES = ("vendor/", "node_modules/", "third_party/", "external/")
_TERMINAL_AUDIT_COVERAGE_STATUSES = frozenset({"complete", "reviewed", "audited_safe"})


def specialist_tools(
    workspace: WorkspaceStore,
    repository: Path,
    *,
    session_id: str,
    include_finish_phase: bool = False,
    finished_sink: dict[str, Any] | None = None,
    mandatory_entry_ids: list[str] | None = None,
) -> list[StructuredTool]:
    def list_entries(
        path_prefix: str = "",
        entry_kind: str = "",
        entity: str = "",
        unaudited_only: bool = False,
    ) -> dict[str, Any]:
        items = workspace.list_entries(
            status="confirmed",
            path_prefix=path_prefix,
            entry_kind=entry_kind,
            entity=entity,
        )
        audited_targets = {
            str(c.get("target") or "")
            for c in workspace.list_coverage(stage="audit")
            if c.get("status") in {"complete", "reviewed", "done"}
        }
        out_entries: list[dict[str, Any]] = []
        for e in items:
            is_audited = e["entry_id"] in audited_targets
            if unaudited_only and is_audited:
                continue
            out_entries.append(
                {
                    "entry_id": e["entry_id"],
                    "entry_kind": e["entry_kind"],
                    "entity": e["entity"],
                    "parent_entry_id": e["parent_entry_id"],
                    "path": e["path"],
                    "lines": f"{e['line_start']}-{e['line_end']}",
                    "name": e["name"],
                    "auth_gate": e["auth_gate"][:140],
                    "input_origin": e["input_origin"][:160],
                    "trust_boundary": e["trust_boundary"][:160],
                    "audited": is_audited,
                }
            )
        return {"count": len(out_entries), "entries": out_entries}

    def get_entry_detail(entry_ids: list[str]) -> dict[str, Any]:
        clean = [str(eid).strip() for eid in (entry_ids or []) if str(eid).strip()][:15]
        if not clean:
            return {"error": "provide at least one entry_id (max 15 per call)"}
        found = workspace.get_entries_by_ids(clean)
        found_ids = {e["entry_id"] for e in found}
        missing = [eid for eid in clean if eid not in found_ids]
        out: dict[str, Any] = {"count": len(found), "entries": found}
        if missing:
            out["missing"] = missing
        return out

    def get_entity_authz_matrix(entity: str = "") -> dict[str, Any]:
        matrix = workspace.summarize_entity_authz_matrix(entity=entity)
        return {
            "entity_count": len(matrix),
            "entities": matrix,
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
        repro_hint: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_file = file_path.strip().lstrip("./").replace("\\", "/")
        if any(clean_file.lower().startswith(prefix) for prefix in _THIRD_PARTY_PATH_PREFIXES):
            return {
                "error": (
                    f"primary file_path {clean_file!r} is inside a third-party dependency directory; "
                    "attribute the finding to the first-party caller, configuration, or overrides/ file "
                    "(you may still cite vendor paths in evidence_refs)"
                )
            }
        raw_refs = list(evidence_refs or [f"{clean_file}:{line_start}-{line_end}"])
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
            file_path=clean_file,
            line_start=max(1, int(line_start)),
            line_end=max(1, int(line_end)),
            source_sink=[str(s)[:300] for s in (source_sink or [])[:12]],
            evidence_refs=valid_refs,
            description=description[:4000],
            entry_id=entry_id.strip(),
            repro_hint=repro_hint,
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
            description=(
                "List discovered attack-surface entries (thin index), optionally filtered by "
                "path_prefix, entry_kind, entity, or unaudited_only."
            ),
        ),
        StructuredTool.from_function(
            func=get_entry_detail,
            name="get_entry_detail",
            description=(
                "Fetch full verified 5-field discover details (registration, activation, input_binding, "
                "input_origin, trust_boundary, evidence_refs) for up to 15 entry_ids."
            ),
        ),
        StructuredTool.from_function(
            func=get_entity_authz_matrix,
            name="get_entity_authz_matrix",
            description=(
                "Return confirmed entries grouped by business entity with auth_gate and trust_boundary "
                "to spot sibling authorization inconsistencies."
            ),
        ),
        StructuredTool.from_function(
            func=record_finding,
            name="record_finding",
            description=(
                "Record one source-verified candidate vulnerability finding into the workspace "
                "(optionally with structured repro_hint for dynamic validation)."
            ),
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
        required_entries = [str(eid).strip() for eid in (mandatory_entry_ids or []) if str(eid).strip()]
        finish_nudges = [0]

        def agent_finish(summary: str) -> dict[str, Any]:
            if required_entries:
                audited_targets = {
                    str(c.get("target") or "").strip()
                    for c in workspace.list_coverage(stage="audit")
                    if str(c.get("status") or "").strip().lower() in _TERMINAL_AUDIT_COVERAGE_STATUSES
                }
                finding_entries = {
                    str(f.get("entry_id") or "").strip()
                    for f in workspace.list_findings()
                    if f.get("entry_id")
                }
                covered = audited_targets | finding_entries
                missing = [eid for eid in required_entries if eid not in covered]
                if missing and finish_nudges[0] < 2:
                    finish_nudges[0] += 1
                    return {
                        "error": (
                            "cannot finish yet: assigned high-priority discover entries have not been "
                            "audited; inspect each and either call record_finding(entry_id=...) or "
                            "record_coverage(target=<entry_id>, status='complete', summary='<verified line-level verdict>')"
                        ),
                        "missing_entry_ids": missing[:15],
                        "remaining_count": len(missing),
                    }
                if missing:
                    for eid in missing:
                        workspace.record_coverage(
                            stage="audit",
                            target=eid,
                            status="gap",
                            summary="assigned high-priority entry not audited before specialist finish",
                            session_id=session_id,
                        )
                    return {
                        "status": "finished",
                        "summary": summary.strip(),
                        "uncovered_entry_ids": missing[:20],
                    }
            return {"status": "finished", "summary": summary.strip()}

        tools.append(
            StructuredTool.from_function(
                func=agent_finish,
                name="agent_finish",
                description="Finish this specialist's current audit assignment after covering assigned high-priority entries.",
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
        if allowed_finding_ids:
            missing: list[str] = []
            for fid in sorted(allowed_finding_ids):
                item = workspace.get_finding(fid)
                if item is not None and item.get("status") == "candidate":
                    missing.append(fid)
            if missing:
                return {
                    "error": (
                        f"cannot finish verification: {len(missing)} assigned finding(s) still have "
                        "status='candidate'; call submit_static_verdict for every missing_finding_id first"
                    ),
                    "missing_finding_ids": missing,
                }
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
