"""Unit tests for Stage B structured inter-stage handoff contracts and queries."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.stages.audit.node import _plan_audit_batches
from yasa_vulnagent.stages.audit.tools import specialist_tools


class StageBHandoffTests(unittest.TestCase):
    def test_legacy_sqlite_migrates_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "workspace.sqlite"
            # Construct a legacy database without Stage B columns
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                CREATE TABLE entries (
                    entry_id TEXT PRIMARY KEY,
                    path TEXT NOT NULL,
                    line_start INTEGER NOT NULL,
                    line_end INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    input_origin TEXT NOT NULL,
                    registration TEXT NOT NULL,
                    activation TEXT NOT NULL,
                    input_binding TEXT NOT NULL,
                    trust_boundary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'confirmed',
                    session_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE findings (
                    finding_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    cwe_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    entry_id TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL,
                    line_start INTEGER NOT NULL,
                    line_end INTEGER NOT NULL,
                    source_sink_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'candidate',
                    static_verdict TEXT NOT NULL DEFAULT '',
                    static_confidence TEXT NOT NULL DEFAULT '',
                    static_rationale TEXT NOT NULL DEFAULT '',
                    counterevidence TEXT NOT NULL DEFAULT '',
                    needs_dynamic_validation INTEGER NOT NULL DEFAULT 0,
                    validation_status TEXT NOT NULL DEFAULT 'not_run',
                    validation_json TEXT NOT NULL DEFAULT '{}',
                    advisory_json TEXT NOT NULL DEFAULT '{}',
                    content_hash TEXT NOT NULL DEFAULT '',
                    session_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO entries VALUES (
                    'entry-legacy-1', 'app/Http/Controllers/UsersController.php', 10, 40,
                    'profileSave', 'POST body', 'POST /users/profile/{id}', 'auth middleware',
                    '$request->all()', 'authenticated user', '["app/Http/Controllers/UsersController.php:10-40"]',
                    'confirmed', 's1', '2026-01-01T00:00:00Z'
                );
                """
            )
            conn.commit()
            conn.close()

            ws = WorkspaceStore(db_path)
            try:
                entries = ws.list_entries(status="confirmed")
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0]["entry_kind"], "http")
                self.assertEqual(entries[0]["entity"], "")
                # Fallback entity inference still works for legacy entries
                matrix = ws.summarize_entity_authz_matrix()
                self.assertIn("Users", matrix)
                self.assertEqual(len(matrix["Users"]), 1)
            finally:
                ws.close()

    def test_audit_tools_entry_detail_filtering_authz_matrix_and_repro_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            (repo / "app" / "Http" / "Controllers").mkdir(parents=True)
            (repo / "app" / "Events").mkdir(parents=True)
            ctrl = repo / "app" / "Http" / "Controllers" / "ConversationsController.php"
            ctrl.write_text("\n".join(f"// line {i}" for i in range(1, 300)), encoding="utf-8")
            evt = repo / "app" / "Events" / "RealtimeConvNewThread.php"
            evt.write_text("\n".join(f"// evt {i}" for i in range(1, 120)), encoding="utf-8")

            ws = WorkspaceStore(tmp_path / "workspace.sqlite")
            try:
                parent = ws.record_entry(
                    path="app/Http/Controllers/ConversationsController.php",
                    line_start=50,
                    line_end=290,
                    name="POST /conversation/ajax -> ajax",
                    input_origin="POST action + JSON payload",
                    registration="Route::post('/conversation/ajax', 'ConversationsController@ajax')",
                    activation="auth middleware + CSRF",
                    input_binding="$request->action switches across sub-actions",
                    trust_boundary="authenticated agent; per-action policy required",
                    evidence_refs=["app/Http/Controllers/ConversationsController.php:50-290"],
                    entry_kind="http",
                    entity="Conversation",
                    auth_gate="middleware:auth",
                )
                sub1 = ws.record_entry(
                    path="app/Http/Controllers/ConversationsController.php",
                    line_start=120,
                    line_end=160,
                    name="ajax:conversation_merge",
                    input_origin="POST conversation_id, merge_conversation_id",
                    registration="switch($request->action) case 'conversation_merge'",
                    activation="auth middleware",
                    input_binding="direct integer IDs from $request",
                    trust_boundary="mailbox authorization expected on both conversations",
                    evidence_refs=["app/Http/Controllers/ConversationsController.php:120-160"],
                    entry_kind="dispatcher_action",
                    entity="Conversation",
                    auth_gate="authorize(view, source) ONLY",
                    parent_entry_id=parent["entry_id"],
                )
                sub2 = ws.record_entry(
                    path="app/Events/RealtimeConvNewThread.php",
                    line_start=80,
                    line_end=105,
                    name="RealtimeConvNewThread::dispatchSelf",
                    input_origin="new thread event payload broadcast on Polycast channel",
                    registration="Broadcast event dispatched on reply creation",
                    activation="Polycast realtime enabled",
                    input_binding="Channel name derived from mailbox/user id",
                    trust_boundary="restricted agent must not receive unassigned conversation events",
                    evidence_refs=["app/Events/RealtimeConvNewThread.php:80-105"],
                    entry_kind="event_broadcast",
                    entity="Conversation",
                    auth_gate="channel subscription only (no per-conversation check)",
                )
                ws.record_coverage(stage="discover", target="overrides/laravel", status="gap", summary="Framework fork unread")
                ws.record_coverage(stage="discover", target="app/Http", status="complete", summary="Read")
                ws.record_coverage(stage="audit", target=sub1["entry_id"], status="complete", summary="Audited merge")

                tools = {t.name: t for t in specialist_tools(ws, repo, session_id="audit-spec-1")}

                # 1. Filtered list_entries + unaudited_only
                disp_only = tools["list_entries"].invoke({"entry_kind": "dispatcher_action"})
                self.assertEqual(disp_only["count"], 1)
                self.assertEqual(disp_only["entries"][0]["entry_id"], sub1["entry_id"])
                self.assertTrue(disp_only["entries"][0]["audited"])

                unaudited = tools["list_entries"].invoke({"entity": "Conversation", "unaudited_only": True})
                unaudited_ids = {e["entry_id"] for e in unaudited["entries"]}
                self.assertNotIn(sub1["entry_id"], unaudited_ids)
                self.assertIn(sub2["entry_id"], unaudited_ids)

                # 2. Full 5-field get_entry_detail without truncation
                details = tools["get_entry_detail"].invoke({"entry_ids": [sub1["entry_id"], sub2["entry_id"]]})
                self.assertEqual(details["count"], 2)
                by_id = {e["entry_id"]: e for e in details["entries"]}
                self.assertIn("switch($request->action)", by_id[sub1["entry_id"]]["registration"])
                self.assertEqual(by_id[sub1["entry_id"]]["parent_entry_id"], parent["entry_id"])

                # 3. Entity authz matrix exposes sibling differences
                matrix = tools["get_entity_authz_matrix"].invoke({"entity": "Conversation"})
                self.assertEqual(matrix["entity_count"], 1)
                self.assertEqual(len(matrix["entities"]["Conversation"]), 3)

                # 4. Discover gaps and confirmed entries flow into SQLite audit batches
                gaps = ws.list_coverage(stage="discover", status="gap")
                self.assertEqual(len(gaps), 1)
                self.assertEqual(gaps[0]["target"], "overrides/laravel")

                batches = _plan_audit_batches(ws, audit_mode="combined", batch_size=10)
                entry_batches = [b for b in batches if b["kind"] == "entries"]
                gap_batches = [b for b in batches if b["kind"] == "gaps"]
                self.assertTrue(entry_batches)
                planned_ids = {eid for b in entry_batches for eid in b["mandatory_entry_ids"]}
                self.assertEqual(planned_ids, {parent["entry_id"], sub2["entry_id"]})
                self.assertEqual(len(gap_batches), 1)
                self.assertEqual(gap_batches[0]["gaps"][0]["target"], "overrides/laravel")

                # 5. record_finding persists normalized repro_hint for validate
                saved = tools["record_finding"].invoke(
                    {
                        "title": "Cross-mailbox conversation merge bypass",
                        "cwe_id": "CWE-863",
                        "category": "identity_authentication_authorization",
                        "severity": "medium",
                        "file_path": "app/Http/Controllers/ConversationsController.php",
                        "line_start": 120,
                        "line_end": 160,
                        "source_sink": ["POST /conversation/ajax -> conversation_merge"],
                        "description": "Target mailbox authorization result overwritten",
                        "entry_id": sub1["entry_id"],
                        "repro_hint": {
                            "entry_route": "/conversation/ajax",
                            "http_method": "POST",
                            "required_role": "authenticated agent in mailbox A",
                            "preconditions": "two mailboxes exist",
                            "expected_oracle": "threads from mailbox B merged into mailbox A conversation",
                        },
                    }
                )
                finding = ws.get_finding(saved["finding_id"])
                self.assertIsNotNone(finding)
                self.assertEqual(finding["repro_hint"]["entry_route"], "/conversation/ajax")
                self.assertEqual(finding["repro_hint"]["http_method"], "POST")
            finally:
                ws.close()

    def test_record_entry_omitted_kind_preserves_existing_kind_on_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(Path(tmp) / "workspace.sqlite")
            try:
                # Brand-new entry with omitted entry_kind defaults to 'http'
                default_entry = ws.record_entry(
                    path="app/Http/Controllers/HomeController.php",
                    line_start=10,
                    line_end=20,
                    name="HomeController@index",
                    input_origin="GET /",
                    registration="routes/web.php:10",
                    activation="GET /",
                    input_binding="query",
                    trust_boundary="auth",
                    evidence_refs=["source:app/Http/Controllers/HomeController.php:10-20"],
                )
                self.assertEqual(default_entry["entry_kind"], "http")

                # Save as event_broadcast, then re-record omitting entry_kind -> must preserve event_broadcast
                first = ws.record_entry(
                    path="app/Events/ConversationUpdated.php",
                    line_start=15,
                    line_end=45,
                    name="ConversationUpdated::broadcastOn",
                    input_origin="pusher channel",
                    registration="routes/channels.php:12",
                    activation="event dispatch",
                    input_binding="event payload",
                    trust_boundary="auth",
                    evidence_refs=["source:app/Events/ConversationUpdated.php:15-45"],
                    entry_kind="event_broadcast",
                    entity="Conversation",
                )
                self.assertEqual(first["entry_kind"], "event_broadcast")

                updated_omit = ws.record_entry(
                    path="app/Events/ConversationUpdated.php",
                    line_start=15,
                    line_end=50,
                    name="ConversationUpdated::broadcastOn",
                    input_origin="pusher channel",
                    registration="routes/channels.php:12",
                    activation="event dispatch",
                    input_binding="event payload updated",
                    trust_boundary="auth",
                    evidence_refs=["source:app/Events/ConversationUpdated.php:15-50"],
                )
                self.assertEqual(updated_omit["entry_kind"], "event_broadcast")
                self.assertEqual(updated_omit["entity"], "Conversation")
                filtered = ws.list_entries(entry_kind="event_broadcast")
                self.assertEqual([e["entry_id"] for e in filtered], [first["entry_id"]])

                # Explicit new valid entry_kind still updates the column
                updated_explicit = ws.record_entry(
                    path="app/Events/ConversationUpdated.php",
                    line_start=15,
                    line_end=50,
                    name="ConversationUpdated::broadcastOn",
                    input_origin="pusher channel",
                    registration="routes/channels.php:12",
                    activation="event dispatch",
                    input_binding="event payload updated",
                    trust_boundary="auth",
                    evidence_refs=["source:app/Events/ConversationUpdated.php:15-50"],
                    entry_kind="job_command",
                )
                self.assertEqual(updated_explicit["entry_kind"], "job_command")
                self.assertEqual(ws.list_entries(entry_kind="job_command")[0]["entry_id"], first["entry_id"])
            finally:
                ws.close()


if __name__ == "__main__":
    unittest.main()
