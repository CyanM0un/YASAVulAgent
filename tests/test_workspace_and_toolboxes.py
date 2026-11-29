from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from yasa_vulnagent.agent.toolboxes import (
    FsToolbox,
    ReadCache,
    YasaMcpManager,
    normalize_evidence_ref,
    redact_secrets,
)
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import Settings


class TestWorkspaceAndToolboxes(unittest.TestCase):
    def test_workspace_crud_and_fts5_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with WorkspaceStore(Path(tmp) / "workspace.sqlite") as ws:
                ws.set_kv("overview_markdown", "# Demo App")
                self.assertEqual(ws.get_kv("overview_markdown"), "# Demo App")

                ws.save_document(path="README.md", category="readme", summary="Django monitor")
                self.assertEqual(len(ws.list_documents()), 1)

                entry = ws.record_entry(
                    path="app/views.py",
                    line_start=10,
                    line_end=25,
                    name="ping_view",
                    input_origin="HTTP GET",
                    registration="urls.py",
                    activation="csrf_exempt",
                    input_binding="request.GET",
                    trust_boundary="anonymous",
                    evidence_refs=["source:app/views.py:10-25"],
                )
                self.assertEqual(len(ws.list_entries()), 1)

                finding = ws.record_finding(
                    title="SSRF in webhook",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=12,
                    line_end=20,
                    source_sink=["request.GET['url']", "requests.get(url)"],
                    evidence_refs=["source:app/views.py:12-20"],
                    description="Unvalidated outbound URL",
                    entry_id=entry["entry_id"],
                )
                verdict = ws.submit_static_verdict(
                    finding_id=finding["finding_id"],
                    verdict="confirmed",
                    confidence="high",
                    rationale="No IP filtering",
                    counterevidence="Checked middleware; none blocks private IPs",
                    needs_dynamic_validation=True,
                )
                self.assertEqual(verdict["status"], "confirmed")

                ws.save_note(stage="audit", scope="app/views.py", key="auth", content="Global CSRF middleware enabled")
                hits = ws.search_notes("CSRF middleware")
                self.assertEqual(len(hits), 1)

    def test_evidence_ref_normalization_handles_single_line_and_rejects_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            target = repo / "app" / "urls.py"
            target.parent.mkdir(parents=True)
            target.write_text("line1\nline2\nline3\n", encoding="utf-8")

            norm, err = normalize_evidence_ref(repo, "source:app/urls.py:2")
            self.assertIsNone(err)
            self.assertEqual(norm, "source:app/urls.py:2-2")

            norm_bad, err_bad = normalize_evidence_ref(repo, "source:app/urls.py:99")
            self.assertIsNone(norm_bad)
            self.assertIn("exceeds", err_bad or "")

            norm_esc, err_esc = normalize_evidence_ref(repo, "../etc/passwd:1")
            self.assertIsNone(norm_esc)
            self.assertIn("outside", err_esc or "")

    def test_fs_toolbox_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")
            fs = FsToolbox(repo, cache=ReadCache())
            read = fs.read_file("src.py", 1, 10)
            self.assertEqual(read["total_lines"], 2)
            self.assertIn("1: def hello():", read["text"])
            found = fs.search_text("world")
            self.assertEqual(len(found["hits"]), 1)

        masked = redact_secrets("Authorization: Bearer tok12345678 api_key=mysecretvalue sk-abcdef1234567890")
        self.assertNotIn("tok12345678", masked)
        self.assertNotIn("mysecretvalue", masked)
        self.assertNotIn("sk-abcdef1234567890", masked)

    def test_yasa_mcp_manager_gracefully_handles_missing_paths_without_cancel_scope_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = Settings()
            # Point to non-existent dirs so manager degrades gracefully and exits cleanly in owner task
            object.__setattr__(
                settings,
                "infra",
                settings.infra.__class__(
                    yasa_source_path=str(Path(tmp) / "no_src"),
                    yasa_bin_path=str(Path(tmp) / "no_bin"),
                ),
            )

            async def run_check() -> None:
                async with YasaMcpManager(settings, Path(tmp)) as mgr:
                    self.assertIsNone(mgr.session)

            asyncio.run(run_check())


if __name__ == "__main__":
    unittest.main()
