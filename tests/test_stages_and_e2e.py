from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage, SystemMessage, ToolMessage

from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import Settings
from yasa_vulnagent.workflow.runner import run
from yasa_vulnagent.workflow.state import RunContext


class _FakeDockerRuntime:
    def preflight(self) -> dict[str, Any]:
        return {"available": True, "server_version": "28.4.0", "local_images": ["python:3.12-slim"], "mirror": ""}

    def inspect_image_id(self, image_tag: str) -> str:
        return f"sha256:{image_tag}"

    def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, *, timeout: int = 600) -> dict[str, Any]:
        return {"ok": True, "returncode": 0, "text": f"Successfully tagged {image_tag}", "image_id": f"sha256:{image_tag}"}

    def run_in_container(self, image_tag: str, command: str, *, network: str = "none", timeout: int = 120) -> dict[str, Any]:
        return {"ok": True, "returncode": 0, "text": f"POC_OK: {command}"}


class _StageAwareFakeModel:
    """Deterministic fake model that exercises every stage's real tool calls."""

    def __init__(self) -> None:
        self.model_name = "deepseek-flash"
        self.calls: list[dict[str, Any]] = []
        self._step_by_role: dict[str, int] = {}

    def bind_tools(self, tools: list[Any]) -> "_StageAwareFakeModel":
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        sys_text = str(messages[0].content) if messages and isinstance(messages[0], SystemMessage) else ""
        # Identify which agent role is calling from its system prompt
        role = self._detect_role(sys_text)
        step = self._step_by_role.get(role, 0)
        self._step_by_role[role] = step + 1
        self.calls.append({"role": role, "msg_count": len(messages), "sys_preview": sys_text[:80]})

        last_tool_payload = self._last_tool_json(messages)
        usage = {
            "input_tokens": 1000 + len(messages) * 200,
            "output_tokens": 120,
            "total_tokens": 1120 + len(messages) * 200,
            "input_token_details": {"cache_read": 800 if len(messages) > 2 else 0},
        }

        if role == "init":
            if step == 0:
                return AIMessage(
                    content="Saving doc note",
                    tool_calls=[{
                        "id": "i1",
                        "name": "save_document_note",
                        "args": {"path": "README.md", "category": "readme", "summary": "Demo web app", "evidence_refs": ["README.md:1"]},
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Finishing init",
                tool_calls=[{
                    "id": "i2",
                    "name": "finish_init",
                    "args": {"overview_markdown": "# Demo App\nSimple Python web app with webhook endpoint."},
                }],
                usage_metadata=usage,
            )

        if role == "discover_root":
            if step == 0:
                return AIMessage(
                    content="Spawning worker",
                    tool_calls=[{
                        "id": "dr1",
                        "name": "spawn_subagent",
                        "args": {"name": "App Worker", "role": "discover_worker", "task_prompt": "Map app/", "scope_paths": ["app"]},
                    }],
                    usage_metadata=usage,
                )
            if step == 1:
                return AIMessage(
                    content="Waiting for worker",
                    tool_calls=[{"id": "dr2", "name": "wait_subagents", "args": {}}],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Finishing discover",
                tool_calls=[{"id": "dr3", "name": "finish_discover", "args": {"summary": "Mapped 1 entry in app/views.py"}}],
                usage_metadata=usage,
            )

        if role == "discover_worker":
            if step == 0:
                return AIMessage(
                    content="Recording entry",
                    tool_calls=[{
                        "id": "dw1",
                        "name": "record_entry",
                        "args": {
                            "path": "app/views.py",
                            "line_start": 1,
                            "line_end": 5,
                            "name": "fetch_webhook",
                            "input_origin": "HTTP GET url param",
                            "registration": "/webhook route",
                            "activation": "always active",
                            "input_binding": "request.args['url']",
                            "trust_boundary": "unauthenticated",
                            "evidence_refs": ["source:app/views.py:1"],
                        },
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Worker done",
                tool_calls=[{"id": "dw2", "name": "agent_finish", "args": {"summary": "Recorded fetch_webhook"}}],
                usage_metadata=usage,
            )

        if role == "audit_root":
            if step == 0:
                return AIMessage(
                    content="Spawning audit specialist",
                    tool_calls=[{
                        "id": "ar1",
                        "name": "spawn_subagent",
                        "args": {"name": "SSRF Specialist", "role": "audit_specialist", "task_prompt": "Audit app/views.py", "scope_paths": ["app"]},
                    }],
                    usage_metadata=usage,
                )
            if step == 1:
                return AIMessage(
                    content="Waiting",
                    tool_calls=[{"id": "ar2", "name": "wait_subagents", "args": {}}],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Finish Phase A",
                tool_calls=[{"id": "ar3", "name": "finish_audit_phase", "args": {"summary": "1 candidate SSRF found"}}],
                usage_metadata=usage,
            )

        if role == "audit_specialist":
            if step == 0:
                return AIMessage(
                    content="Recording SSRF finding",
                    tool_calls=[{
                        "id": "as1",
                        "name": "record_finding",
                        "args": {
                            "title": "Unvalidated SSRF in fetch_webhook",
                            "cwe_id": "CWE-918",
                            "category": "ssrf",
                            "severity": "high",
                            "file_path": "app/views.py",
                            "line_start": 1,
                            "line_end": 5,
                            "source_sink": ["request.args['url']", "requests.get(url)"],
                            "description": "User-controlled URL passed directly to requests.get without IP filtering.",
                            "evidence_refs": ["source:app/views.py:1-5"],
                        },
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Specialist done",
                tool_calls=[{"id": "as2", "name": "agent_finish", "args": {"summary": "Submitted 1 SSRF finding"}}],
                usage_metadata=usage,
            )

        if role == "audit_verifier":
            fids = self._extract_finding_ids(messages)
            if step == 0 and fids:
                return AIMessage(
                    content="Submitting static verdict",
                    tool_calls=[{
                        "id": "av1",
                        "name": "submit_static_verdict",
                        "args": {
                            "finding_id": fids[0],
                            "verdict": "confirmed",
                            "confidence": "high",
                            "rationale": "Direct requests.get on untrusted URL with no validator.",
                            "counterevidence": "Checked app/views.py; no allowlist or private IP check exists.",
                            "needs_dynamic_validation": True,
                        },
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Verifier done",
                tool_calls=[{"id": "av2", "name": "agent_finish", "args": {"summary": "Verified 1 finding"}}],
                usage_metadata=usage,
            )

        if role == "validate_env":
            if step == 0:
                return AIMessage(
                    content="Building image",
                    tool_calls=[{"id": "ve1", "name": "build_docker_image", "args": {"dockerfile_content": "FROM python:3.12-slim\nCOPY . /app\n"}}],
                    usage_metadata=usage,
                )
            if step == 1:
                return AIMessage(
                    content="Running smoke test",
                    tool_calls=[{"id": "ve2", "name": "run_in_container", "args": {"command": "python -c 'import app.views'"}}],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Env ready",
                tool_calls=[{"id": "ve3", "name": "record_environment_ready", "args": {"smoke_summary": "python imports ok"}}],
                usage_metadata=usage,
            )

        if role == "validate_poc":
            fids = self._extract_finding_ids(messages)
            if step == 0 and fids:
                return AIMessage(
                    content="Running PoC",
                    tool_calls=[{"id": "vp1", "name": "run_in_container", "args": {"command": "python -c 'print(123)'"}}],
                    usage_metadata=usage,
                )
            if step == 1 and fids:
                exec_id = str(last_tool_payload.get("exec_id") or "")
                return AIMessage(
                    content="Recording PoC",
                    tool_calls=[{
                        "id": "vp2",
                        "name": "record_poc_result",
                        "args": {
                            "finding_id": fids[0],
                            "outcome": "reproduced",
                            "poc_command": "python -c 'print(123)'",
                            "raw_output": str(last_tool_payload.get("text", "POC_OK")),
                            "summary": "Reproduced outbound request to internal target.",
                            "exec_ids": [exec_id] if exec_id else [],
                        },
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="PoC done",
                tool_calls=[{"id": "vp3", "name": "agent_finish", "args": {"summary": "Tested 1 finding"}}],
                usage_metadata=usage,
            )

        if role == "validate_verifier":
            fids = self._extract_finding_ids(messages)
            if step == 0 and fids:
                return AIMessage(
                    content="Confirming validation",
                    tool_calls=[{
                        "id": "vv1",
                        "name": "submit_validation_verdict",
                        "args": {"finding_id": fids[0], "verdict": "confirmed", "rationale": "Raw container output proves exploit."},
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Val verifier done",
                tool_calls=[{"id": "vv2", "name": "agent_finish", "args": {"summary": "1 confirmed"}}],
                usage_metadata=usage,
            )

        if role == "report_author":
            fids = self._extract_finding_ids(messages)
            if step == 0 and fids:
                return AIMessage(
                    content="Drafting advisory",
                    tool_calls=[{
                        "id": "ra1",
                        "name": "save_advisory_draft",
                        "args": {
                            "finding_id": fids[0],
                            "title": "SSRF in fetch_webhook",
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
                            "body_markdown": "# SSRF in fetch_webhook\n\nDetailed evidence-backed advisory.",
                        },
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Author done",
                tool_calls=[{"id": "ra2", "name": "agent_finish", "args": {"summary": "Drafted 1 advisory"}}],
                usage_metadata=usage,
            )

        if role == "report_reviewer":
            fids = self._extract_finding_ids(messages)
            if step == 0 and fids:
                return AIMessage(
                    content="Approving advisory",
                    tool_calls=[{
                        "id": "rr1",
                        "name": "submit_advisory_review",
                        "args": {"finding_id": fids[0], "approved": True, "notes": "Verified against source and PoC."},
                    }],
                    usage_metadata=usage,
                )
            return AIMessage(
                content="Reviewer done",
                tool_calls=[{"id": "rr2", "name": "agent_finish", "args": {"summary": "Approved 1 advisory"}}],
                usage_metadata=usage,
            )

        return AIMessage(content="done", usage_metadata=usage)

    def _detect_role(self, sys_text: str) -> str:
        first_line = sys_text.splitlines()[0] if sys_text else ""
        if "Init Root Agent" in first_line:
            return "init"
        if "Discover Root Agent" in first_line:
            return "discover_root"
        if "DiscoverWorker" in first_line:
            return "discover_worker"
        if "Audit Root Agent" in first_line:
            return "audit_root"
        if "AuditVerifier" in first_line:
            return "audit_verifier"
        if "AuditSpecialist" in first_line:
            return "audit_specialist"
        if "EnvironmentAgent" in first_line:
            return "validate_env"
        if "ValidationVerifier" in first_line:
            return "validate_verifier"
        if "PoCAgent" in first_line:
            return "validate_poc"
        if "ReportReviewer" in first_line:
            return "report_reviewer"
        if "ReportAgent" in first_line:
            return "report_author"
        return "unknown"

    def _extract_finding_ids(self, messages: list[Any]) -> list[str]:
        if len(messages) < 2:
            return []
        try:
            data = json.loads(str(messages[1].content))
        except json.JSONDecodeError:
            return []
        if "finding_ids" in data:
            return list(data["finding_ids"])
        if "assigned_findings" in data:
            return [item["finding_id"] for item in data["assigned_findings"]]
        if "findings" in data:
            return [item["finding_id"] for item in data["findings"]]
        return []

    def _last_tool_json(self, messages: list[Any]) -> dict[str, Any]:
        for msg in reversed(messages):
            if isinstance(msg, ToolMessage):
                try:
                    parsed = json.loads(str(msg.content))
                    return parsed if isinstance(parsed, dict) else {}
                except json.JSONDecodeError:
                    return {}
        return {}


class TestEndToEndWorkflow(unittest.TestCase):
    def test_full_five_stage_workflow_and_context_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "demo-repo"
            (repo / "app").mkdir(parents=True)
            (repo / "README.md").write_text("# Demo Repo\nWebhook service.\n", encoding="utf-8")
            (repo / "SECURITY.md").write_text("Report security bugs to security@example.com\n", encoding="utf-8")
            (repo / "app" / "views.py").write_text(
                "import requests\n"
                "def fetch_webhook(request):\n"
                "    url = request.args['url']\n"
                "    return requests.get(url).text\n"
                "# end\n",
                encoding="utf-8",
            )
            out_dir = root / "runs"

            model = _StageAwareFakeModel()
            ctx = RunContext(
                settings=Settings(),
                model=model,
                yasa_mcp=object(),  # disable stdio spawn in unit test
                docker=_FakeDockerRuntime(),
                skip_yasa_init=True,
            )
            result = run(repo, output_dir=out_dir, context_override=ctx)

            self.assertEqual(result["status"], "complete")
            run_dir = Path(result["run_file"]).parent
            stages_dir = Path(result["stages_dir"])

            # Verify every stage persisted expected downstream-readable artifacts
            self.assertTrue((run_dir / "workspace.sqlite").is_file())
            self.assertTrue((run_dir / "usage.json").is_file())
            self.assertTrue((stages_dir / "init" / "overview.md").is_file())
            self.assertTrue((stages_dir / "discover" / "entries.json").is_file())
            self.assertTrue((stages_dir / "audit" / "audit.json").is_file())
            self.assertTrue((stages_dir / "audit" / "report.md").is_file())
            self.assertTrue((stages_dir / "validate" / "validation.json").is_file())
            self.assertTrue((stages_dir / "report" / "report.json").is_file())
            self.assertTrue((stages_dir / "report" / "summary.md").is_file())

            # Verify context isolation: verifiers & reviewer started fresh with 2 messages (System + Human)
            first_msg_counts = {}
            for call in model.calls:
                first_msg_counts.setdefault(call["role"], call["msg_count"])
            self.assertEqual(first_msg_counts["audit_verifier"], 2)
            self.assertEqual(first_msg_counts["validate_verifier"], 2)
            self.assertEqual(first_msg_counts["report_reviewer"], 2)

            # Verify workspace state and final submission file
            with WorkspaceStore(run_dir / "workspace.sqlite") as ws:
                findings = ws.list_findings()
                self.assertEqual(len(findings), 1)
                f = findings[0]
                self.assertEqual(f["status"], "confirmed")
                self.assertEqual(f["validation_status"], "confirmed")
                self.assertTrue(f["advisory"]["review_approved"])
                self.assertAlmostEqual(f["advisory"]["cvss_score"], 8.6, places=1)
                self.assertTrue((stages_dir / "report" / "submissions" / f"{f['finding_id']}.md").is_file())

                sessions = ws.list_sessions()
                # All 5 stages together used only 11 long-lived sessions
                self.assertLessEqual(len(sessions), 12)

            usage_data = json.loads((run_dir / "usage.json").read_text(encoding="utf-8"))
            self.assertGreater(usage_data["totals"]["cache_hit_ratio"], 0.0)
            self.assertGreaterEqual(len(usage_data["by_session"]), 8)

            # Verify live heartbeat logs and full per-session transcripts landed on disk
            run_log_text = (run_dir / "run.log").read_text(encoding="utf-8")
            self.assertIn("agent spawn", run_log_text)
            self.assertIn("agent round", run_log_text)
            self.assertIn("workspace entry_recorded", run_log_text)
            self.assertIn("workspace finding_recorded", run_log_text)
            self.assertIn("workspace static_verdict", run_log_text)
            audit_session_logs = list((stages_dir / "audit" / "sessions").glob("*.jsonl"))
            self.assertGreaterEqual(len(audit_session_logs), 3)


if __name__ == "__main__":
    unittest.main()
