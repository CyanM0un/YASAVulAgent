from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rich.console import Console

from yasa_vulnagent.agent.usage import UsageRecorder
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.cli import _parser
from yasa_vulnagent.dashboard import RunDashboard


class TestDashboard(unittest.TestCase):
    def test_dashboard_renders_metrics_sessions_findings_and_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run-1"
            run_dir.mkdir()
            run_file = run_dir / "run.json"
            run_file.write_text(
                json.dumps(
                    {
                        "stages": [
                            {"name": "init", "status": "complete"},
                            {"name": "discover", "status": "complete"},
                            {"name": "audit", "status": "running"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with WorkspaceStore(run_dir / "workspace.sqlite") as ws:
                ws.record_entry(
                    path="app/views.py",
                    line_start=1,
                    line_end=10,
                    name="ping",
                    input_origin="GET",
                    registration="/ping",
                    activation="always",
                    input_binding="args",
                    trust_boundary="anon",
                    evidence_refs=["source:app/views.py:1-10"],
                )
                f = ws.record_finding(
                    title="SSRF in webhook",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=2,
                    line_end=8,
                    source_sink=["url", "requests.get"],
                    evidence_refs=["source:app/views.py:2-8"],
                    description="Unvalidated URL",
                )
                ws.submit_static_verdict(
                    finding_id=f["finding_id"],
                    verdict="confirmed",
                    confidence="high",
                    rationale="Direct SSRF",
                )
                ws.upsert_session(
                    {
                        "session_id": "audit-spec-1",
                        "name": "SSRF Specialist",
                        "role": "specialist",
                        "stage": "audit.specialist",
                        "status": "running",
                        "turns": 1,
                        "rounds": 4,
                        "tool_calls": 6,
                        "compactions": 0,
                    }
                )

            usage = UsageRecorder()
            usage.record(
                stage="audit.specialist",
                task_id="audit-spec-1",
                session_id="audit-spec-1",
                model="deepseek-flash",
                usage={
                    "input_tokens": 40_000,
                    "output_tokens": 500,
                    "total_tokens": 40_500,
                    "input_token_details": {"cache_read": 36_000},
                    "output_token_details": {"reasoning": 200},
                },
            )

            dash = RunDashboard(
                run_file=run_file,
                repository=Path("/tmp/demo-repo"),
                run_id="20261129-demo",
                model="deepseek-flash",
                usage=usage,
                enabled=False,
            )
            dash.push_event("agent spawn session=audit-spec-1 name=SSRF Specialist")

            console = Console(record=True, width=120)
            console.print(dash.render())
            rendered = console.export_text()

            self.assertIn("YASAVulAgent V2 Live Dashboard", rendered)
            self.assertIn("demo-repo", rendered)
            self.assertIn("90.0%", rendered)
            self.assertIn("SSRF Specialist", rendered)
            self.assertIn("confirmed=1", rendered)
            self.assertIn("agent spawn session=audit-spec-1", rendered)

            # Context manager is a clean no-op when disabled / non-TTY
            with dash:
                self.assertFalse(dash.active)

    def test_cli_parses_no_dashboard_flag(self) -> None:
        args = _parser().parse_args(["run", "/tmp/repo", "--no-dashboard"])
        self.assertTrue(args.no_dashboard)


if __name__ == "__main__":
    unittest.main()
