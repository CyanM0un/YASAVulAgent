"""Unit tests for Phase 2 (P1) push-based Discover->Audit queue, noise gates, and FsToolbox hints."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from yasa_vulnagent.agent.toolboxes.fs import FsToolbox
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.stages.audit.node import _build_specialist_assignment_dossier
from yasa_vulnagent.stages.audit.tools import specialist_tools


class Phase2AuditPushAndGuardsTests(unittest.TestCase):
    def test_build_specialist_assignment_dossier_pushes_entries_authz_matrix_and_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(Path(tmp) / "workspace.sqlite")
            try:
                e_http = ws.record_entry(
                    path="app/Http/Controllers/ConversationsController.php",
                    line_start=50,
                    line_end=90,
                    name="ConversationsController@view",
                    input_origin="GET /conversation/{id}",
                    registration="routes/web.php:40",
                    activation="GET",
                    input_binding="id",
                    trust_boundary="auth",
                    evidence_refs=["source:app/Http/Controllers/ConversationsController.php:50-90"],
                    entry_kind="http",
                    entity="Conversation",
                    auth_gate="authorize('viewCached', $conv)",
                )
                e_disp = ws.record_entry(
                    path="app/Http/Controllers/ConversationsController.php",
                    line_start=2249,
                    line_end=2290,
                    name="ajax action: conversation_merge",
                    input_origin="POST /conversation/ajax",
                    registration="switch($request->action)",
                    activation="POST",
                    input_binding="conversation_id, merge_id",
                    trust_boundary="auth",
                    evidence_refs=["source:app/Http/Controllers/ConversationsController.php:2249-2290"],
                    entry_kind="dispatcher_action",
                    entity="Conversation",
                    auth_gate="can('view', $conv) only",
                )
                ws.record_coverage(
                    stage="discover",
                    target="app/Http/Controllers/MailboxesController.php",
                    status="gap",
                    summary="OAuth routes not yet audited",
                )

                block, mandatory = _build_specialist_assignment_dossier(
                    ws,
                    scope_paths=["app/Http/Controllers/ConversationsController.php"],
                    assigned_gaps=["MailboxesController"],
                )
                self.assertIn("[PRE-LOADED DISCOVER DOSSIER", block)
                payload = json.loads(block.split("\n", 3)[-1])
                self.assertEqual(payload["assigned_entries_count"], 2)
                # Auto-matched mandatory includes dispatcher_action (not plain http unless explicitly assigned)
                self.assertEqual(mandatory, [e_disp["entry_id"]])
                self.assertIn("Conversation", payload["pre_rendered_entity_authz_matrix"])
                self.assertEqual(len(payload["pre_rendered_entity_authz_matrix"]["Conversation"]), 2)
                self.assertEqual(
                    payload["assigned_discover_gaps"][0]["target"],
                    "app/Http/Controllers/MailboxesController.php",
                )

                # Explicit assigned_entry_ids makes even plain http entries mandatory
                _, explicit_mandatory = _build_specialist_assignment_dossier(
                    ws,
                    assigned_entry_ids=[e_http["entry_id"], e_disp["entry_id"]],
                )
                self.assertEqual(explicit_mandatory, [e_http["entry_id"], e_disp["entry_id"]])
            finally:
                ws.close()

    def test_specialist_agent_finish_enforces_mandatory_entries_with_grace_valve(self) -> None:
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
                        session_id="audit-spec-1",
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

                # Attempt 2: blocks only entry-bbb
                res2 = tools["agent_finish"].invoke({"summary": "still missing bbb"})
                self.assertIn("error", res2)
                self.assertEqual(res2["missing_entry_ids"], ["entry-bbb"])

                # Attempt 3: grace valve lets it finish while surfacing and persisting uncovered_entry_ids as audit gap
                res3 = tools["agent_finish"].invoke({"summary": "budget exhausted"})
                self.assertEqual(res3["status"], "finished")
                self.assertEqual(res3["uncovered_entry_ids"], ["entry-bbb"])
                audit_gaps = ws.list_coverage(stage="audit", status="gap")
                self.assertEqual([g["target"] for g in audit_gaps], ["entry-bbb"])

                # A 'gap' coverage record MUST NOT satisfy the mandatory finish gate on a new specialist
                tools_gap_check = {
                    t.name: t
                    for t in specialist_tools(
                        ws,
                        repo,
                        session_id="audit-spec-gap",
                        mandatory_entry_ids=["entry-aaa", "entry-bbb"],
                    )
                }
                res_gap = tools_gap_check["agent_finish"].invoke({"summary": "trying to finish with gap"})
                self.assertIn("error", res_gap)
                self.assertEqual(res_gap["missing_entry_ids"], ["entry-bbb"])

                # Clean path: both entries covered -> finishes on first try without uncovered_entry_ids
                ws.record_coverage(stage="audit", target="entry-bbb", status="complete", summary="verified safe")
                tools_clean = {
                    t.name: t
                    for t in specialist_tools(
                        ws,
                        repo,
                        session_id="audit-spec-2",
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
