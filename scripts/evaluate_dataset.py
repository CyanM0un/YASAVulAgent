#!/usr/bin/env python3
"""Evaluate YASAVulAgent run outputs against datasets/ground_truth/*.json.

Reads findings from workspace.sqlite (preferred) or stages/audit/audit.json and
stages/validate/validation.json, performs multi-signal matching against Ground Truth CVEs,
supports Open-World triage (Extra Verified TP / Duplicate / Confirmed FP), and writes
structured JSON + Markdown benchmark reports with per-language and per-vuln-group metrics.

Usage:
    # Evaluate a single project run directory
    .venv/bin/python scripts/evaluate_dataset.py --project halo --run-dir datasets/runs/halo/<run-id>

    # Evaluate a batch directory layout: <runs-root>/<project_id>/ (latest run inside or direct run dir)
    .venv/bin/python scripts/evaluate_dataset.py --runs-root datasets/runs --subset quick \
        --triage datasets/triage/run-01.json --out-dir datasets/runs/eval-01
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from dataset_common import (  # noqa: E402
    REGISTRY_PATH,
    classify_cwe,
    normalize_rel_path,
)
from fetch_dataset import select_projects  # noqa: E402

DEFAULT_LINE_TOLERANCE = 35
DEFAULT_MAX_VALIDATE_FINDINGS = 10
_GENERIC_FUNCTION_NAMES = frozenset({
    "ajax", "handle", "index", "run", "boot", "view", "search",
    "update", "save", "create", "delete", "edit", "show", "store",
    "get", "post", "execute", "process", "init", "main", "action",
})


def _parse_json_col(raw: Any, default: Any) -> Any:
    if isinstance(raw, (list, dict)):
        return raw
    if not raw:
        return default
    try:
        return json.loads(str(raw))
    except json.JSONDecodeError:
        return default


def load_run_findings(run_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load findings and usage totals from a YASAVulAgent run directory."""
    findings: list[dict[str, Any]] = []
    ws_path = run_dir / "workspace.sqlite"
    audit_json = run_dir / "stages" / "audit" / "audit.json"
    validate_json = run_dir / "stages" / "validate" / "validation.json"

    if ws_path.is_file():
        conn = sqlite3.connect(str(ws_path))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT * FROM findings ORDER BY finding_id").fetchall()
            for r in rows:
                val_obj = _parse_json_col(r["validation_json"], {}) if "validation_json" in r.keys() else {}
                findings.append({
                    "finding_id": r["finding_id"],
                    "title": r["title"],
                    "cwe_id": r["cwe_id"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "file_path": r["file_path"],
                    "line_start": int(r["line_start"] or 0),
                    "line_end": int(r["line_end"] or 0),
                    "source_sink": _parse_json_col(r["source_sink_json"], []),
                    "evidence_refs": _parse_json_col(r["evidence_json"], []),
                    "description": r["description"],
                    "status": r["status"],
                    "validation_status": r["validation_status"],
                    "blocker_kind": str(val_obj.get("blocker_kind") or "") if isinstance(val_obj, dict) else "",
                })
        finally:
            conn.close()
    elif audit_json.is_file():
        data = json.loads(audit_json.read_text(encoding="utf-8"))
        for f in data.get("findings") or []:
            findings.append({
                "finding_id": f.get("finding_id") or f.get("id") or "",
                "title": f.get("title") or "",
                "cwe_id": f.get("cwe_id") or (f.get("cwe_ids")[0] if f.get("cwe_ids") else ""),
                "category": f.get("category") or "",
                "severity": f.get("severity") or "",
                "file_path": f.get("file_path") or "",
                "line_start": int(f.get("line_start") or 0),
                "line_end": int(f.get("line_end") or 0),
                "source_sink": f.get("source_sink") or [],
                "evidence_refs": f.get("evidence_refs") or [],
                "description": f.get("description") or "",
                "status": f.get("status") or "candidate",
                "validation_status": f.get("validation_status") or "not_run",
            })
        # Overlay validation_status from validation.json if present
        if validate_json.is_file():
            vdata = json.loads(validate_json.read_text(encoding="utf-8"))
            by_id = {f["finding_id"]: f for f in findings}
            for vf in vdata.get("findings") or []:
                fid = vf.get("finding_id") or vf.get("id")
                disp = vf.get("validation_status") or vf.get("disposition")
                if fid in by_id:
                    if disp:
                        by_id[fid]["validation_status"] = disp
                    vpayload = vf.get("validation") if isinstance(vf.get("validation"), dict) else {}
                    bk = str(vpayload.get("blocker_kind") or vf.get("blocker_kind") or "")
                    if bk:
                        by_id[fid]["blocker_kind"] = bk

    usage_summary: dict[str, Any] = {"tokens": 0, "cost_usd": 0.0, "stages": {}}
    stages_dir = run_dir / "stages"
    if stages_dir.is_dir():
        for stage_name in ("init", "discover", "audit", "validate", "report"):
            ufile = stages_dir / stage_name / "usage.json"
            if not ufile.is_file():
                continue
            try:
                udata = json.loads(ufile.read_text(encoding="utf-8"))
                totals = udata.get("totals") if isinstance(udata, dict) else None
                if isinstance(totals, dict):
                    tok = int(totals.get("total_tokens") or 0)
                    cost = float(totals.get("cost_usd") or totals.get("total_cost") or 0.0)
                    usage_summary["tokens"] += tok
                    usage_summary["cost_usd"] += cost
                    usage_summary["stages"][stage_name] = {"tokens": tok, "cost_usd": cost}
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                pass
    usage_summary["cost_usd"] = round(usage_summary["cost_usd"], 6)
    return findings, usage_summary


_EVIDENCE_LOC_RE = re.compile(
    r"^(?:source:)?([^:\s]+?\.(?:java|kt|php|py|go|js|ts|tsx|jsx|rb|rs|c|cc|cpp|h|hpp|cs|xml|yml|yaml|json|twig|jsp|html|blade\.php))(?::(\d+)(?:-(\d+))?)?",
    re.IGNORECASE,
)


def _extract_location_evidences(finding: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract bound (path, line_start, line_end, is_primary) evidence records from a finding."""
    evidences: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int, bool]] = set()

    def _add(raw_path: str, line_start: int = 0, line_end: int = 0, *, is_primary: bool = False) -> None:
        norm = normalize_rel_path(raw_path)
        if not norm:
            return
        start = max(0, int(line_start or 0))
        end = max(start, int(line_end or start)) if start > 0 else 0
        key = (norm, start, end, is_primary)
        if key not in seen:
            seen.add(key)
            evidences.append(
                {"path": norm, "line_start": start, "line_end": end, "is_primary": is_primary}
            )

    if finding.get("file_path"):
        _add(
            str(finding["file_path"]),
            int(finding.get("line_start") or 0),
            int(finding.get("line_end") or 0),
            is_primary=True,
        )

    for item in list(finding.get("evidence_refs") or []) + list(finding.get("source_sink") or []):
        text = str(item or "").strip()
        m = _EVIDENCE_LOC_RE.match(text)
        if m:
            start = int(m.group(2)) if m.group(2) else 0
            end = int(m.group(3)) if m.group(3) else start
            _add(m.group(1), start, end, is_primary=False)

    return evidences


def _extract_paths_from_finding(finding: dict[str, Any]) -> set[str]:
    return {ev["path"] for ev in _extract_location_evidences(finding)}


def _single_path_matches(finding_path: str, gt_path: str) -> bool:
    gt_norm = normalize_rel_path(gt_path)
    if not finding_path or not gt_norm:
        return False
    return (
        finding_path == gt_norm
        or finding_path.endswith("/" + gt_norm)
        or gt_norm.endswith("/" + finding_path)
    )


def _path_matches(finding_paths: set[str], gt_path: str) -> bool:
    return any(_single_path_matches(fp, gt_path) for fp in finding_paths)


def _line_or_symbol_matches(
    finding: dict[str, Any],
    loc: dict[str, Any],
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    *,
    matched_line_coords: list[tuple[int, int]] | None = None,
) -> bool:
    # 1. Check line overlap with tolerance using ONLY line coordinates bound to this file
    if matched_line_coords is None:
        f_start = int(finding.get("line_start") or 0)
        f_end = max(f_start, int(finding.get("line_end") or f_start)) if f_start > 0 else 0
        coords = [(f_start, f_end)] if f_start > 0 else []
    else:
        coords = [(s, e) for s, e in matched_line_coords if s > 0]

    line_ranges = [
        rng for rng in (loc.get("line_ranges") or [])
        if isinstance(rng, list) and len(rng) == 2
    ]
    has_line_coords = bool(line_ranges) and bool(coords)
    if has_line_coords:
        for f_start, f_end in coords:
            for rng in line_ranges:
                r_start, r_end = int(rng[0]), int(rng[1])
                if f_start <= r_end + line_tolerance and f_end >= r_start - line_tolerance:
                    return True

    # 2. Check distinctive function/symbol mention with boundary matching.
    # Generic dispatcher/controller names (e.g., 'ajax', 'handle') must NOT match
    # route strings like '/conversation/ajax' or override a distant line mismatch.
    blob = " ".join([
        str(finding.get("title") or ""),
        str(finding.get("description") or ""),
        " ".join(str(x) for x in finding.get("source_sink") or []),
    ])
    for fn in loc.get("functions") or []:
        fn_clean = str(fn or "").strip()
        if not fn_clean:
            continue
        if fn_clean.lower() in _GENERIC_FUNCTION_NAMES:
            if has_line_coords:
                continue  # Distant lines inside a fat dispatcher cannot match on a generic name
            if re.search(rf"(?:->|::|@){re.escape(fn_clean)}\b|\b{re.escape(fn_clean)}\s*\(", blob, re.IGNORECASE):
                return True
        else:
            if re.search(rf"\b{re.escape(fn_clean)}\b", blob, re.IGNORECASE):
                return True

    # 3. If Ground Truth provides neither line ranges nor function names, file match suffices
    if not line_ranges and not (loc.get("functions") or []):
        return True
    return False


def _type_compatible(finding: dict[str, Any], cve: dict[str, Any]) -> tuple[bool, bool]:
    """Return (exact_cwe_or_category_match, same_vuln_group)."""
    f_cwe = str(finding.get("cwe_id") or "").upper().strip()
    gt_cwes = {str(c).upper().strip() for c in cve.get("cwe_ids") or []}
    if f_cwe and f_cwe in gt_cwes:
        return True, True
    f_cat = str(finding.get("category") or "").strip()
    if f_cat and f_cat == cve.get("yasa_category"):
        return True, True
    _, f_group = classify_cwe([f_cwe] if f_cwe else [], title=str(finding.get("title") or ""))
    if f_group == cve.get("vuln_group"):
        return False, True
    return False, False


_ADJACENT_AUTHZ_CWES = frozenset({"CWE-284", "CWE-285", "CWE-862", "CWE-863"})


def _adjacent_authz_match(finding: dict[str, Any], cve: dict[str, Any]) -> bool:
    f_cwe = str(finding.get("cwe_id") or "").upper().strip()
    if f_cwe not in _ADJACENT_AUTHZ_CWES:
        return False
    gt_cwes = {str(c).upper().strip() for c in cve.get("cwe_ids") or []}
    return bool(gt_cwes & _ADJACENT_AUTHZ_CWES)


def _score_location(
    finding: dict[str, Any],
    loc: dict[str, Any],
    matching_evidences: list[dict[str, Any]],
    *,
    exact_type: bool,
    same_group: bool,
    adjacent_authz: bool = False,
    line_tolerance: int,
) -> tuple[str, int, str]:
    matched_line_coords = [
        (ev["line_start"], ev["line_end"])
        for ev in matching_evidences
        if ev["line_start"] > 0
    ]
    symbol_or_line_ok = _line_or_symbol_matches(
        finding,
        loc,
        line_tolerance=line_tolerance,
        matched_line_coords=matched_line_coords,
    )
    has_gt_lines = bool(
        [rng for rng in (loc.get("line_ranges") or []) if isinstance(rng, list) and len(rng) == 2]
    )
    has_finding_lines = bool(matched_line_coords)
    has_primary_match = any(ev.get("is_primary") for ev in matching_evidences)
    if symbol_or_line_ok and exact_type:
        return "auto_matched", 100, "file + line/symbol + exact CWE/category"
    if symbol_or_line_ok and same_group and has_primary_match:
        return "auto_matched", 85, "file + line/symbol + same vuln_group"
    if symbol_or_line_ok and adjacent_authz and has_primary_match:
        return "auto_matched", 85, "file + line/symbol + adjacent authz/disclosure CWE"
    if exact_type and not (has_gt_lines and has_finding_lines):
        return "auto_matched", 75, "file + exact CWE/category (no line coordinates to disambiguate)"
    if exact_type:
        return "needs_review", 60, "same file + exact CWE/category but distant line/symbol"
    if symbol_or_line_ok or same_group:
        return "needs_review", 50, "file match with partial line/type agreement"
    return "needs_review", 30, "same file only (different CWE/category)"


def score_finding_against_cve(
    finding: dict[str, Any],
    cve: dict[str, Any],
    *,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
) -> tuple[str, int, str]:
    """Return (match_level, score, reason) where match_level in {'auto_matched', 'needs_review', 'none'}."""
    evidences = _extract_location_evidences(finding)
    exact_type, same_group = _type_compatible(finding, cve)
    adjacent_authz = _adjacent_authz_match(finding, cve)
    best: tuple[str, int, str] = ("none", 0, "")
    for loc in cve.get("vulnerable_locations") or []:
        gt_path = loc.get("file_path", "")
        matching_evidences = [
            ev for ev in evidences if _single_path_matches(ev["path"], gt_path)
        ]
        if not matching_evidences:
            continue
        candidate = _score_location(
            finding,
            loc,
            matching_evidences,
            exact_type=exact_type,
            same_group=same_group,
            adjacent_authz=adjacent_authz,
            line_tolerance=line_tolerance,
        )
        if candidate[1] > best[1]:
            best = candidate
    return best


def _compute_prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    f1 = (
        (2 * precision * recall / (precision + recall))
        if (precision is not None and (precision + recall) > 0)
        else None
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "recall": round(recall, 4),
        "precision": round(precision, 4) if precision is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
    }


def evaluate_project_findings(
    *,
    project: dict[str, Any],
    gt_doc: dict[str, Any],
    findings: list[dict[str, Any]],
    triage_map: dict[str, dict[str, Any]],
    stage_mode: str = "audit_all",
) -> dict[str, Any]:
    """Evaluate a project's findings under a given stage filter.

    stage_mode:
      - 'audit_all': status in {'confirmed', 'needs_validation'}
      - 'audit_confirmed': status == 'confirmed'
      - 'validate_confirmed': validation_status == 'confirmed'
    """
    if stage_mode == "audit_all":
        active = [f for f in findings if f.get("status") in {"confirmed", "needs_validation"}]
    elif stage_mode == "audit_confirmed":
        active = [f for f in findings if f.get("status") == "confirmed"]
    elif stage_mode == "validate_confirmed":
        active = [f for f in findings if f.get("validation_status") == "confirmed"]
    else:
        raise ValueError(f"unsupported stage_mode: {stage_mode}")

    cves = gt_doc.get("cves") or []
    matched_cve_ids: set[str] = set()
    cve_to_findings: dict[str, list[str]] = defaultdict(list)

    finding_records: list[dict[str, Any]] = []
    extra_tp_count = 0
    confirmed_fp_count = 0
    unreviewed_count = 0
    duplicate_count = 0

    for f in active:
        fid = f["finding_id"]
        triage_entry = triage_map.get(fid)

        # Check explicit triage override first
        if triage_entry and triage_entry.get("disposition"):
            disp = str(triage_entry["disposition"])
            if disp.startswith("matched:"):
                cid = disp.split(":", 1)[1].strip()
                matched_cve_ids.add(cid)
                cve_to_findings[cid].append(fid)
                finding_records.append({"finding_id": fid, "verdict": "matched_cve_tp", "cve_id": cid, "source": "triage"})
                continue
            if disp.startswith("duplicate_of:"):
                duplicate_count += 1
                finding_records.append({"finding_id": fid, "verdict": "duplicate", "target": disp.split(":", 1)[1].strip(), "source": "triage"})
                continue
            if disp == "extra_true_positive":
                extra_tp_count += 1
                finding_records.append({"finding_id": fid, "verdict": "extra_tp", "source": "triage"})
                continue
            if disp == "false_positive":
                confirmed_fp_count += 1
                finding_records.append({"finding_id": fid, "verdict": "false_positive", "source": "triage"})
                continue
            if disp == "unreviewed":
                unreviewed_count += 1
                finding_records.append({
                    "finding_id": fid,
                    "verdict": "unreviewed",
                    "source": "triage",
                    "title": f.get("title", ""),
                    "file_path": f.get("file_path", ""),
                    "line_start": f.get("line_start", 0),
                    "cwe_id": f.get("cwe_id", ""),
                    "status": f.get("status", ""),
                    "validation_status": f.get("validation_status", ""),
                })
                continue

        # Automatic matching against GT CVEs
        best_match: tuple[str, int, str, str] | None = None
        for cve in cves:
            level, score, reason = score_finding_against_cve(f, cve)
            if level != "none" and (best_match is None or score > best_match[1]):
                best_match = (level, score, reason, cve["cve_id"])

        if best_match and best_match[0] == "auto_matched":
            cid = best_match[3]
            if cid in matched_cve_ids:
                duplicate_count += 1
                finding_records.append({
                    "finding_id": fid,
                    "verdict": "duplicate",
                    "cve_id": cid,
                    "reason": best_match[2],
                    "source": "auto",
                })
            else:
                matched_cve_ids.add(cid)
                cve_to_findings[cid].append(fid)
                finding_records.append({
                    "finding_id": fid,
                    "verdict": "matched_cve_tp",
                    "cve_id": cid,
                    "reason": best_match[2],
                    "source": "auto",
                })
        else:
            unreviewed_count += 1
            finding_records.append({
                "finding_id": fid,
                "verdict": "needs_review" if (best_match and best_match[0] == "needs_review") else "unmatched_unreviewed",
                "candidate_cve_id": best_match[3] if best_match else "",
                "reason": best_match[2] if best_match else "no ground-truth file overlap",
                "title": f.get("title", ""),
                "file_path": f.get("file_path", ""),
                "line_start": f.get("line_start", 0),
                "cwe_id": f.get("cwe_id", ""),
                "status": f.get("status", ""),
                "validation_status": f.get("validation_status", ""),
            })

    cve_tp = len(matched_cve_ids)
    cve_fn = len(cves) - cve_tp
    total_tp_for_precision = cve_tp + extra_tp_count

    # Strict-closed-world upper-bound FP (if all unreviewed were FP) vs confirmed-only FP
    strict_fp = confirmed_fp_count + unreviewed_count

    by_group: dict[str, dict[str, int]] = {
        "injection": {"tp": 0, "fn": 0},
        "info_leak": {"tp": 0, "fn": 0},
        "logic_auth": {"tp": 0, "fn": 0},
    }
    missed_cves: list[str] = []
    for cve in cves:
        vg = cve["vuln_group"]
        if cve["cve_id"] in matched_cve_ids:
            by_group[vg]["tp"] += 1
        else:
            by_group[vg]["fn"] += 1
            missed_cves.append(cve["cve_id"])

    eligible_for_validate = sum(1 for f in findings if f.get("status") in {"confirmed", "needs_validation"})
    environment_limited_count = sum(
        1 for f in findings if str(f.get("blocker_kind") or "") == "environment_limited"
    )
    validate_truncated = (
        stage_mode == "validate_confirmed" and eligible_for_validate > DEFAULT_MAX_VALIDATE_FINDINGS
    )

    return {
        "project_id": project["id"],
        "language": project["language"],
        "stage_mode": stage_mode,
        "gt_cve_count": len(cves),
        "reported_findings": len(active),
        "matched_cve_tp": cve_tp,
        "cve_fn": cve_fn,
        "extra_verified_tp": extra_tp_count,
        "duplicate_findings": duplicate_count,
        "confirmed_fp": confirmed_fp_count,
        "unreviewed_findings": unreviewed_count,
        "environment_limited_findings": environment_limited_count,
        "metrics_triaged": _compute_prf(total_tp_for_precision, confirmed_fp_count, cve_fn),
        "metrics_strict_lower_bound": _compute_prf(total_tp_for_precision, strict_fp, cve_fn),
        "known_cve_recall": round(cve_tp / len(cves), 4) if cves else 0.0,
        "by_vuln_group": by_group,
        "matched_cves": sorted(matched_cve_ids),
        "missed_cves": missed_cves,
        "validate_cap_warning": validate_truncated,
        "finding_records": finding_records,
    }


def resolve_project_run_dir(runs_root: Path, project_id: str) -> Path | None:
    """Locate a project's run directory under runs_root/<project_id>."""
    base = runs_root / project_id
    if not base.is_dir():
        return None
    if (base / "workspace.sqlite").is_file() or (base / "stages").is_dir():
        return base
    # Otherwise pick the newest timestamped child run directory
    candidates = [
        p for p in base.iterdir()
        if p.is_dir() and ((p / "workspace.sqlite").is_file() or (p / "stages").is_dir())
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def aggregate_reports(project_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate metrics overall, by language, and by vuln_group."""
    def _agg(items: list[dict[str, Any]]) -> dict[str, Any]:
        gt_total = sum(x["gt_cve_count"] for x in items)
        cve_tp = sum(x["matched_cve_tp"] for x in items)
        cve_fn = sum(x["cve_fn"] for x in items)
        extra_tp = sum(x["extra_verified_tp"] for x in items)
        conf_fp = sum(x["confirmed_fp"] for x in items)
        unrev = sum(x["unreviewed_findings"] for x in items)
        dup = sum(x["duplicate_findings"] for x in items)
        return {
            "projects": len(items),
            "gt_cves": gt_total,
            "matched_cve_tp": cve_tp,
            "cve_fn": cve_fn,
            "extra_verified_tp": extra_tp,
            "confirmed_fp": conf_fp,
            "unreviewed_findings": unrev,
            "duplicate_findings": dup,
            "known_cve_recall": round(cve_tp / gt_total, 4) if gt_total else 0.0,
            "metrics_triaged": _compute_prf(cve_tp + extra_tp, conf_fp, cve_fn),
            "metrics_strict_lower_bound": _compute_prf(cve_tp + extra_tp, conf_fp + unrev, cve_fn),
        }

    by_lang: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_group = {g: {"tp": 0, "fn": 0} for g in ("injection", "info_leak", "logic_auth")}
    for item in project_results:
        by_lang[item["language"]].append(item)
        for g, counts in item["by_vuln_group"].items():
            by_group[g]["tp"] += counts["tp"]
            by_group[g]["fn"] += counts["fn"]

    group_summary = {}
    for g, counts in by_group.items():
        tot = counts["tp"] + counts["fn"]
        group_summary[g] = {
            **counts,
            "total": tot,
            "recall": round(counts["tp"] / tot, 4) if tot else 0.0,
        }

    return {
        "overall": _agg(project_results),
        "by_language": {lang: _agg(items) for lang, items in sorted(by_lang.items())},
        "by_vuln_group": group_summary,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    lines: list[str] = [
        "# YASAVulAgent Benchmark Evaluation Report",
        "",
        f"- Stage Mode: `{report['stage_mode']}`",
        f"- Evaluated Projects: `{report['summary']['overall']['projects']}`",
        f"- Total Ground Truth CVEs: `{report['summary']['overall']['gt_cves']}`",
        f"- Total Tokens: `{report['usage']['total_tokens']}` | Estimated Cost: `${report['usage']['total_cost_usd']:.4f}`",
        "",
        "## Overall Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
    ]
    ov = report["summary"]["overall"]
    mt = ov["metrics_triaged"]
    ms = ov["metrics_strict_lower_bound"]
    prec_triaged = f"{mt['precision']:.2%}" if mt["precision"] is not None else "N/A"
    prec_strict = f"{ms['precision']:.2%}" if ms["precision"] is not None else "N/A"
    f1_triaged = f"{mt['f1']:.2%}" if mt["f1"] is not None else "N/A"
    lines.extend([
        f"| Known-CVE TP | {ov['matched_cve_tp']} |",
        f"| Known-CVE FN | {ov['cve_fn']} |",
        f"| Known-CVE Recall | {ov['known_cve_recall']:.2%} |",
        f"| Extra Verified TP (Open-World Bonus) | {ov['extra_verified_tp']} |",
        f"| Confirmed FP | {ov['confirmed_fp']} |",
        f"| Unreviewed Findings | {ov['unreviewed_findings']} |",
        f"| Duplicate Findings | {ov['duplicate_findings']} |",
        f"| Precision (Triaged) | {prec_triaged} |",
        f"| Precision (Strict Lower Bound) | {prec_strict} |",
        f"| F1 (Triaged) | {f1_triaged} |",
        "",
        "## By Language",
        "",
        "| Language | Projects | GT CVEs | CVE TP | CVE FN | Recall | Extra TP | Confirmed FP | Unreviewed |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for lang, stats in report["summary"]["by_language"].items():
        lines.append(
            f"| {lang} | {stats['projects']} | {stats['gt_cves']} | {stats['matched_cve_tp']} | "
            f"{stats['cve_fn']} | {stats['known_cve_recall']:.2%} | {stats['extra_verified_tp']} | "
            f"{stats['confirmed_fp']} | {stats['unreviewed_findings']} |"
        )

    lines.extend([
        "",
        "## By Vulnerability Group",
        "",
        "| Group | GT CVEs | TP | FN | Recall |",
        "|---|---:|---:|---:|---:|",
    ])
    for grp, stats in report["summary"]["by_vuln_group"].items():
        lines.append(f"| `{grp}` | {stats['total']} | {stats['tp']} | {stats['fn']} | {stats['recall']:.2%} |")

    lines.extend([
        "",
        "## Per-Project Breakdown",
        "",
        "| Project | Lang | GT CVEs | Reported | CVE TP | CVE FN | Recall | Extra TP | Conf FP | Unreviewed | Missed CVEs |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ])
    for item in report["projects"]:
        missed = ", ".join(item["missed_cves"]) if item["missed_cves"] else "-"
        lines.append(
            f"| `{item['project_id']}` | {item['language']} | {item['gt_cve_count']} | "
            f"{item['reported_findings']} | {item['matched_cve_tp']} | {item['cve_fn']} | "
            f"{item['known_cve_recall']:.2%} | {item['extra_verified_tp']} | "
            f"{item['confirmed_fp']} | {item['unreviewed_findings']} | {missed} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY_PATH)
    parser.add_argument("--project", help="Single project id (use with --run-dir)")
    parser.add_argument("--run-dir", type=Path, help="Single run directory containing workspace.sqlite or stages/")
    parser.add_argument("--runs-root", type=Path, help="Root directory containing <project_id>/ run folders")
    parser.add_argument("--subset", help="Subset from registry.subsets (quick, java, php, full)")
    parser.add_argument(
        "--stage-mode",
        choices=("audit_all", "audit_confirmed", "validate_confirmed"),
        default="audit_all",
        help="Which findings to evaluate (default: audit_all)",
    )
    parser.add_argument("--triage", type=Path, help="Optional triage JSON file for Open-World FP/Extra-TP labels")
    parser.add_argument("--emit-triage-skeleton", type=Path, help="Write unreviewed findings skeleton for manual triage")
    parser.add_argument("--out-dir", type=Path, help="Directory to write evaluation.json and evaluation.md")
    args = parser.parse_args()

    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    triage_data: dict[str, dict[str, dict[str, Any]]] = {}
    if args.triage and args.triage.is_file():
        triage_data = json.loads(args.triage.read_text(encoding="utf-8"))

    targets: list[tuple[dict[str, Any], Path]] = []
    if args.project and args.run_dir:
        projs = select_projects(registry, only=[args.project])
        targets.append((projs[0], args.run_dir))
    elif args.runs_root:
        projs = select_projects(registry, subset=args.subset)
        for p in projs:
            rdir = resolve_project_run_dir(args.runs_root, p["id"])
            if rdir is not None:
                targets.append((p, rdir))
    else:
        parser.error("Provide either (--project and --run-dir) or --runs-root")

    if not targets:
        print("[evaluate] no matching run directories found", file=sys.stderr)
        return 1

    project_results = []
    total_tokens = 0
    total_cost = 0.0
    triage_skeleton: dict[str, dict[str, Any]] = {}

    for proj, rdir in targets:
        gt_doc = json.loads((ROOT / proj["ground_truth"]).read_text(encoding="utf-8"))
        findings, usage = load_run_findings(rdir)
        total_tokens += usage["tokens"]
        total_cost += usage["cost_usd"]

        res = evaluate_project_findings(
            project=proj,
            gt_doc=gt_doc,
            findings=findings,
            triage_map=triage_data.get(proj["id"], {}),
            stage_mode=args.stage_mode,
        )
        res["run_dir"] = str(rdir)
        res["usage"] = usage
        project_results.append(res)

        unrev_items = {
            rec["finding_id"]: {
                "disposition": "",
                "allowed": [
                    "matched:<CVE-ID>",
                    "extra_true_positive",
                    "duplicate_of:<CVE-ID>",
                    "false_positive",
                    "unreviewed",
                ],
                "candidate_cve_id": rec.get("candidate_cve_id", ""),
                "reason": rec.get("reason", ""),
                "title": rec.get("title", ""),
                "file_path": rec.get("file_path", ""),
                "line_start": rec.get("line_start", 0),
                "cwe_id": rec.get("cwe_id", ""),
            }
            for rec in res["finding_records"]
            if rec["verdict"] in {"needs_review", "unmatched_unreviewed"}
        }
        if unrev_items:
            triage_skeleton[proj["id"]] = unrev_items

    report = {
        "stage_mode": args.stage_mode,
        "summary": aggregate_reports(project_results),
        "usage": {"total_tokens": total_tokens, "total_cost_usd": round(total_cost, 6)},
        "projects": project_results,
    }
    md = render_markdown_report(report)

    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "evaluation.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (args.out_dir / "evaluation.md").write_text(md, encoding="utf-8")
        print(f"[evaluate] wrote {args.out_dir / 'evaluation.json'} and evaluation.md")
    else:
        print(md)

    if args.emit_triage_skeleton:
        args.emit_triage_skeleton.parent.mkdir(parents=True, exist_ok=True)
        args.emit_triage_skeleton.write_text(
            json.dumps(triage_skeleton, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"[evaluate] wrote triage skeleton to {args.emit_triage_skeleton}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
