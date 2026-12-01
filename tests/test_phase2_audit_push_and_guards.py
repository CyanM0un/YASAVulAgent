"""Unit tests for SQLite-driven audit batch queue, noise gates, and FsToolbox hints."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from yasa_vulnagent.agent.toolboxes.fs import FsToolbox
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.stages.audit.node import _plan_audit_batches
from yasa_vulnagent.stages.audit.tools import specialist_tools


class Phase2AuditPushAndGuardsTests(unittest.TestCase):
    def test_plan_audit_batches_chunks_large_files_schedules_gaps_and_skips_audited(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(Path(tmp) / "workspace.sqlite")
            try:
                # 12 entries in one oversized controller -> must split into 2 bounded batches (10 + 2)
                conv_ids: list[str] = []
                for idx in range(12):
                    e = ws.record_entry(
                        path="app/Http/Controllers/ConversationsController.php",
                        line_start=100 + idx * 40,
                        line_end=135 + idx * 40,
                        name=f"ajax action: case_{idx}",
                        input_origin="POST /conversation/ajax",
                        registration="switch($request->action)",
                        activation="POST",
                        input_binding="conversation_id",
                        trust_boundary="auth",
                        evidence_refs=[f"source:app/Http/Controllers/ConversationsController.php:{100 + idx * 40}-{135 + idx * 40}"],
                        entry_kind="dispatcher_action",
                        entity="Conversation",
                        auth_gate="can('view', $conv)",
                    )
                    conv_ids.append(e["entry_id"])

                ws.record_coverage(
                    stage="discover",
                    target="app/Http/Controllers/MailboxesController.php — not read",
                    status="gap",
                    summary="budget exhausted",
                )

                batches = _plan_audit_batches(ws, audit_mode="combined", batch_size=10)
                entry_batches = [b for b in batches if b["kind"] == "entries"]
                gap_batches = [b for b in batches if b["kind"] == "gaps"]
                sink_batches = [b for b in batches if b["kind"] == "shared_sinks"]

                self.assertEqual(len(entry_batches), 2)
                self.assertEqual(len(entry_batches[0]["mandatory_entry_ids"]), 10)
                self.assertEqual(len(entry_batches[1]["mandatory_entry_ids"]), 2)
                self.assertIn("Conversation", entry_batches[0]["authz_matrix"])
                self.assertEqual(len(gap_batches), 1)
                self.assertEqual(gap_batches[0]["gaps"][0]["target"], "app/Http/Controllers/MailboxesController.php — not read")
                self.assertEqual(len(sink_batches), 1)

                # Resuming after first 10 entries + gap are audited skips them automatically
                for eid in conv_ids[:10]:
                    ws.record_coverage(stage="audit", target=eid, status="audited_safe", summary="checked")
                ws.record_coverage(
                    stage="audit",
                    target="app/Http/Controllers/MailboxesController.php",
                    status="complete",
                    summary="audited",
                )
                resumed = _plan_audit_batches(ws, audit_mode="combined", batch_size=10)
                self.assertEqual(
                    [eid for b in resumed if b["kind"] == "entries" for eid in b["mandatory_entry_ids"]],
                    conv_ids[10:],
                )
                self.assertEqual([b for b in resumed if b["kind"] == "gaps"], [])

                # WorkspaceStore.summarize_progress reflects live SQLite progress
                hint = ws.summarize_progress(stage="audit", mandatory_ids=conv_ids)
                self.assertIn("Batch entries remaining (2/12)", hint)
            finally:
                ws.close()

    def test_specialist_agent_finish_enforces_batch_entries_with_single_grace_nudge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / "app").mkdir(parents=True)
            (repo / "app" / "Conv.php").write_text("<?php\n// line2\n", encoding="utf-8")
            ws = WorkspaceStore(root / "workspace.sqlite")
            try:
                tools = {
                    t.name: t
                    for t in specialist_tools(
                        ws,
                        repo,
                        session_id="audit-batch-01",
                        mandatory_entry_ids=["entry-aaa", "entry-bbb"],
                    )
                }
                # Attempt 1: blocks both missing
                res1 = tools["agent_finish"].invoke({"summary": "trying early exit"})
                self.assertIn("error", res1)
                self.assertEqual(res1["missing_entry_ids"], ["entry-aaa", "entry-bbb"])

                # Cover entry-aaa via record_finding
                saved = tools["record_finding"].invoke(
                    {
                        "title": "Merge auth bypass",
                        "cwe_id": "CWE-863",
                        "category": "identity_authentication_authorization",
                        "severity": "high",
                        "file_path": "app/Conv.php",
                        "line_start": 1,
                        "line_end": 2,
                        "source_sink": ["merge -> save"],
                        "description": "Bypass",
                        "entry_id": "entry-aaa",
                    }
                )
                self.assertNotIn("error", saved)

                # Attempt 2: grace valve lets it finish while persisting uncovered entry-bbb as audit gap
                res2 = tools["agent_finish"].invoke({"summary": "budget exhausted"})
                self.assertEqual(res2["status"], "finished")
                self.assertEqual(res2["uncovered_entry_ids"], ["entry-bbb"])
                audit_gaps = ws.list_coverage(stage="audit", status="gap")
                self.assertEqual([g["target"] for g in audit_gaps], ["entry-bbb"])

                # A 'gap' coverage record MUST NOT satisfy the finish gate on a new specialist
                tools_gap_check = {
                    t.name: t
                    for t in specialist_tools(
                        ws,
                        repo,
                        session_id="audit-batch-gap",
                        mandatory_entry_ids=["entry-aaa", "entry-bbb"],
                    )
                }
                res_gap = tools_gap_check["agent_finish"].invoke({"summary": "trying to finish with gap"})
                self.assertIn("error", res_gap)
                self.assertEqual(res_gap["missing_entry_ids"], ["entry-bbb"])

                # Clean path: both entries covered -> finishes on first try and list_entries(unaudited_only=True) == 0
                ws.record_coverage(stage="audit", target="entry-bbb", status="audited_safe", summary="verified safe")
                tools_clean = {
                    t.name: t
                    for t in specialist_tools(
                        ws,
                        repo,
                        session_id="audit-batch-02",
                        mandatory_entry_ids=["entry-aaa", "entry-bbb"],
                    )
                }
                res_ok = tools_clean["agent_finish"].invoke({"summary": "all covered"})
                self.assertEqual(res_ok["status"], "finished")
                self.assertNotIn("uncovered_entry_ids", res_ok)
            finally:
                ws.close()

    def test_record_finding_blocks_vendor_primary_path_and_allows_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / "vendor" / "laravel").mkdir(parents=True)
            (repo / "vendor" / "laravel" / "ThrottlesLogins.php").write_text("<?php\n", encoding="utf-8")
            (repo / "overrides" / "laravel").mkdir(parents=True)
            (repo / "overrides" / "laravel" / "Request.php").write_text("<?php\n", encoding="utf-8")
            ws = WorkspaceStore(root / "workspace.sqlite")
            try:
                tools = {t.name: t for t in specialist_tools(ws, repo, session_id="audit-spec-3")}
                bad = tools["record_finding"].invoke(
                    {
                        "title": "Vendor throttle",
                        "cwe_id": "CWE-307",
                        "category": "identity_authentication_authorization",
                        "severity": "medium",
                        "file_path": "vendor/laravel/ThrottlesLogins.php",
                        "line_start": 1,
                        "line_end": 1,
                        "source_sink": ["XFF -> throttle"],
                        "description": "vendor file",
                    }
                )
                self.assertIn("error", bad)
                self.assertIn("third-party dependency", bad["error"])

                good = tools["record_finding"].invoke(
                    {
                        "title": "First-party override trust issue",
                        "cwe_id": "CWE-290",
                        "category": "identity_authentication_authorization",
                        "severity": "medium",
                        "file_path": "overrides/laravel/Request.php",
                        "line_start": 1,
                        "line_end": 1,
                        "source_sink": ["header -> ip"],
                        "description": "first-party patch",
                        "evidence_refs": [
                            "source:overrides/laravel/Request.php:1-1",
                            "source:vendor/laravel/ThrottlesLogins.php:1-1",
                        ],
                    }
                )
                self.assertNotIn("error", good)
            finally:
                ws.close()

    def test_fs_read_file_navigation_hint_only_on_large_wide_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "big.php").write_text("\n".join(f"// line {i}" for i in range(1, 601)), encoding="utf-8")
            (repo / "small.php").write_text("\n".join(f"// line {i}" for i in range(1, 51)), encoding="utf-8")
            fs = FsToolbox(repo)

            wide_big = fs.read_file("big.php", start_line=1, end_line=160)
            self.assertIn("navigation_hint", wide_big)
            self.assertIn("get_function", wide_big["navigation_hint"])

            narrow_big = fs.read_file("big.php", start_line=200, end_line=240)
            self.assertNotIn("navigation_hint", narrow_big)

            small = fs.read_file("small.php", start_line=1, end_line=50)
            self.assertNotIn("navigation_hint", small)


if __name__ == "__main__":
    unittest.main()
