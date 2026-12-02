"""Deterministic root-cause clustering and micro-batching for candidate findings."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


_PROXIMITY_LINES = 25


def _evidence_keys(finding: dict[str, Any]) -> set[str]:
    keys: set[str] = set()
    for ref in finding.get("evidence_refs") or []:
        text = str(ref or "").strip()
        if text:
            keys.add(text)
    return keys


def _findings_related(a: dict[str, Any], b: dict[str, Any]) -> bool:
    cat_a = str(a.get("category") or "").strip().lower()
    cat_b = str(b.get("category") or "").strip().lower()
    same_family = bool(cat_a and cat_a == cat_b) or (
        str(a.get("cwe_id") or "").upper() == str(b.get("cwe_id") or "").upper()
    )
    if not same_family:
        return False

    # 1. Same file with overlapping or nearby line ranges
    if str(a.get("file_path") or "") == str(b.get("file_path") or ""):
        a_s, a_e = int(a.get("line_start") or 0), int(a.get("line_end") or 0)
        b_s, b_e = int(b.get("line_start") or 0), int(b.get("line_end") or 0)
        if a_s <= b_e + _PROXIMITY_LINES and b_s <= a_e + _PROXIMITY_LINES:
            return True

    # 2. Same entry_id and same category/CWE family
    eid_a = str(a.get("entry_id") or "").strip()
    eid_b = str(b.get("entry_id") or "").strip()
    if eid_a and eid_a == eid_b:
        return True

    # 3. Shared exact evidence ref + same category/CWE family
    ev_a = _evidence_keys(a)
    ev_b = _evidence_keys(b)
    if ev_a and ev_b and (ev_a & ev_b):
        return True

    return False


def cluster_candidate_findings(candidates: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group candidate findings that likely share a root cause using union-find."""
    n = len(candidates)
    if n <= 1:
        return [list(candidates)] if candidates else []

    parent = list(range(n))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(x: int, y: int) -> None:
        rx, ry = _find(x), _find(y)
        if rx != ry:
            parent[ry] = rx

    for i in range(n):
        for j in range(i + 1, n):
            if _findings_related(candidates[i], candidates[j]):
                _union(i, j)

    grouped: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for idx, item in enumerate(candidates):
        grouped[_find(idx)].append(item)

    clusters = list(grouped.values())
    clusters.sort(key=lambda grp: (-len(grp), str(grp[0].get("file_path") or ""), str(grp[0].get("finding_id") or "")))
    return clusters


def plan_verifier_chunks(
    candidates: list[dict[str, Any]],
    *,
    max_per_session: int = 4,
) -> list[list[dict[str, Any]]]:
    """Pack root-cause clusters into small stateless verifier chunks (<= max_per_session findings)."""
    cap = max(1, int(max_per_session))
    clusters = cluster_candidate_findings(candidates)
    chunks: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []

    for cluster in clusters:
        if len(cluster) >= cap:
            if current:
                chunks.append(current)
                current = []
            for idx in range(0, len(cluster), cap):
                chunks.append(cluster[idx : idx + cap])
            continue
        if current and len(current) + len(cluster) > cap:
            chunks.append(current)
            current = []
        current.extend(cluster)

    if current:
        chunks.append(current)
    return chunks
