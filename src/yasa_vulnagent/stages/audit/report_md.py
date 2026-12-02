"""Render a concise human-readable Markdown audit report."""

from __future__ import annotations

from typing import Any


def render_audit_markdown(
    *,
    findings: list[dict[str, Any]],
    summary: str,
    usage_totals: dict[str, Any],
    sessions: list[dict[str, Any]],
) -> str:
    confirmed = [f for f in findings if f["status"] == "confirmed"]
    needs_val = [f for f in findings if f["status"] == "needs_validation"]
    hardening = [f for f in findings if f["status"] == "hardening"]
    duplicates = [f for f in findings if f["status"] == "duplicate"]
    rejected = [f for f in findings if f["status"] == "rejected"]
    unverified = [f for f in findings if f["status"] == "candidate"]

    lines: list[str] = [
        "# Static Security Audit Report",
        "",
        "## Summary",
        summary or "Audit stage finished.",
        "",
        f"- **Confirmed**: {len(confirmed)}",
        f"- **Needs Dynamic Validation**: {len(needs_val)}",
        f"- **Hardening / Low-Impact**: {len(hardening)}",
        f"- **Duplicates Consolidated**: {len(duplicates)}",
        f"- **Rejected**: {len(rejected)}",
        f"- **Unverified Candidates**: {len(unverified)}",
        f"- **LLM Calls**: {usage_totals.get('calls', 0)} | "
        f"**Cache Hit Rate**: {float(usage_totals.get('cache_hit_ratio', 0.0)) * 100:.1f}% | "
        f"**Compactions**: {usage_totals.get('compactions', 0)} | "
        f"**Sessions**: {len(sessions)}",
        "",
    ]

    for heading, group in (
        ("Confirmed Findings", confirmed),
        ("Findings Needing Dynamic Validation", needs_val),
        ("Hardening / Low-Impact Findings", hardening),
        ("Consolidated Duplicates", duplicates),
        ("Rejected Candidates", rejected),
    ):
        lines.append(f"## {heading}")
        if not group:
            lines.append("_None._")
            lines.append("")
            continue
        for item in group:
            lines.append(
                f"### [{item['severity'].upper()}] {item['title']} (`{item['finding_id']}` / `{item['cwe_id']}`)"
            )
            lines.append(f"- **Location**: `{item['file_path']}:{item['line_start']}-{item['line_end']}`")
            lines.append(f"- **Category**: `{item['category']}` | **Confidence**: `{item.get('static_confidence', '-')}`")
            lines.append(f"- **Description**: {item['description']}")
            if item.get("static_rationale"):
                lines.append(f"- **Verifier Rationale**: {item['static_rationale']}")
            if item.get("counterevidence"):
                lines.append(f"- **Counterevidence Checked**: {item['counterevidence']}")
            lines.append("")

    return "\n".join(lines).strip() + "\n"
