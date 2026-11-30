from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langgraph.runtime import Runtime

from yasa_vulnagent.agent.context import ContextManager, TokenCounter
from yasa_vulnagent.agent.session import AgentSession
from yasa_vulnagent.agent.toolboxes.fs import FsToolbox
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import DEFAULT_BASE_URL, Settings, load_settings
from yasa_vulnagent.stages.audit.node import run_stage as audit_stage
from yasa_vulnagent.stages.audit.tools import verifier_tools
from yasa_vulnagent.stages.common import record_stage
from yasa_vulnagent.stages.discover.node import run_stage as discover_stage
from yasa_vulnagent.stages.init.node import run_stage as init_stage
from yasa_vulnagent.stages.init.scanner import scan_candidate_documents
from yasa_vulnagent.stages.report.node import run_report
from yasa_vulnagent.stages.report.node import run_stage as report_stage
from yasa_vulnagent.stages.validate.node import run_stage as validate_stage
from yasa_vulnagent.stages.validate.node import run_validate
from yasa_vulnagent.storage import create_run, load_state, save_state
from yasa_vulnagent.workflow.runner import run_audit, run_discover
from yasa_vulnagent.workflow.state import RunContext


class _SilentDoneModel:
    """Fake model that always replies with plain text 'done' and zero tool calls."""

    def __init__(self) -> None:
        self.model_name = "deepseek-flash"

    def bind_tools(self, tools: list[Any]) -> "_SilentDoneModel":
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        return AIMessage(
            content="done",
            usage_metadata={"input_tokens": 100, "output_tokens": 5, "total_tokens": 105},
        )


class _ScriptedModel:
    """Fake model that replays a sequence of AIMessage responses."""

    def __init__(self, responses: list[AIMessage]) -> None:
        self.model_name = "deepseek-flash"
        self._responses = list(responses)
        self.calls: int = 0

    def bind_tools(self, tools: list[Any]) -> "_ScriptedModel":
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return self._responses[idx]


class _FakeDocker:
    def __init__(self, *, image_exists: bool = True, smoke_ok: bool = True) -> None:
        self.image_exists = image_exists
        self.smoke_ok = smoke_ok
        self.build_calls: list[str] = []
        self.run_calls: list[str] = []

    def preflight(self) -> dict[str, Any]:
        return {"available": True, "server_version": "28.4.0", "local_images": ["python:3.12-slim"], "mirror": ""}

    def inspect_image_id(self, image_tag: str) -> str:
        return f"sha256:{image_tag}" if self.image_exists else ""

    def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, *, timeout: int = 600) -> dict[str, Any]:
        self.build_calls.append(image_tag)
        self.image_exists = True
        return {"ok": True, "returncode": 0, "text": f"Successfully tagged {image_tag}", "image_id": f"sha256:{image_tag}"}

    def run_in_container(self, image_tag: str, command: str, *, network: str = "none", timeout: int = 120) -> dict[str, Any]:
        self.run_calls.append(command)
        return {
            "ok": self.smoke_ok,
            "returncode": 0 if self.smoke_ok else 1,
            "text": "OK" if self.smoke_ok else "FAIL",
        }


def _make_demo_repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "README.md").write_text("# Demo\nSimple web app.\n", encoding="utf-8")
    (repo / "app" / "views.py").write_text(
        "import requests\n"
        "def fetch(request):\n"
        "    return requests.get(request.args['url']).text\n",
        encoding="utf-8",
    )
    return repo


class TestReviewRegressions(unittest.TestCase):
    # ------------------------------------------------------------------
    # P1-2: Zero-tool plain-text exit must NOT mark init/discover/audit complete
    # ------------------------------------------------------------------
    def test_p1_2_zero_tool_done_never_marks_init_discover_or_audit_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_demo_repo(root)
            state = create_run(repo, root / "runs", Settings())
            ctx = RunContext(settings=Settings(), model=_SilentDoneModel(), yasa_mcp=object(), skip_yasa_init=True)

            init_upd = init_stage(state, runtime=Runtime(context=ctx))
            self.assertEqual(init_upd["stages"][-1]["status"], "partial")
            state = {**state, **init_upd}

            disc_upd = discover_stage(state, runtime=Runtime(context=ctx))
            self.assertEqual(disc_upd["discover"]["status"], "partial")
            self.assertEqual(disc_upd["stages"][-1]["status"], "partial")
            state = {**state, **disc_upd}

            # Seed one confirmed entry so audit has real work to do
            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                ws.record_entry(
                    path="app/views.py",
                    line_start=2,
                    line_end=3,
                    name="fetch",
                    input_origin="http",
                    registration="/fetch",
                    activation="always",
                    input_binding="request.args['url']",
                    trust_boundary="unauthenticated",
                    evidence_refs=["source:app/views.py:2-3"],
                )

            audit_upd = audit_stage(state, runtime=Runtime(context=ctx))
            self.assertEqual(audit_upd["audit"]["status"], "partial")
            self.assertEqual(audit_upd["stages"][-1]["status"], "partial")

    # ------------------------------------------------------------------
    # P1-3: Standalone stage commands persist merged state & updated overall status
    # ------------------------------------------------------------------
    def test_p1_3_standalone_commands_persist_merged_summary_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_demo_repo(root)
            state = create_run(repo, root / "runs", Settings())
            run_file = Path(state["run_file"])
            # Mark init as complete and discover previously blocked -> verify recovery updates status!
            state = {**state, **record_stage("init", state, status="complete", message="ok")}
            state = {**state, **record_stage("discover", state, status="blocked", message="old failure")}
            save_state(state)

            def _fake_discover(st: dict[str, Any], *, runtime: Any = None) -> dict[str, Any]:
                upd = record_stage("discover", st, status="complete", message="done")
                return {**upd, "discover": {"status": "complete", "entries": 1}}

            def _fake_audit(st: dict[str, Any], *, runtime: Any = None) -> dict[str, Any]:
                upd = record_stage("audit", st, status="complete", message="done")
                return {**upd, "audit": {"status": "complete", "findings": 0}}

            with (
                patch("yasa_vulnagent.workflow.runner.load_settings", return_value=Settings()),
                patch("yasa_vulnagent.workflow.runner.discover_stage", side_effect=_fake_discover),
                patch("yasa_vulnagent.workflow.runner.audit_stage", side_effect=_fake_audit),
            ):
                run_discover(run_file)
                persisted = load_state(run_file)
                self.assertEqual(persisted["discover"]["entries"], 1)
                self.assertEqual(persisted["status"], "complete")

                run_audit(run_file)
                persisted = load_state(run_file)
                self.assertEqual(persisted["audit"]["status"], "complete")
                self.assertEqual(persisted["status"], "complete")

            # Standalone validate & report with zero findings -> complete (also verifies P2-2)
            with (
                patch("yasa_vulnagent.stages.validate.node.load_settings", return_value=Settings()),
                patch("yasa_vulnagent.stages.report.node.load_settings", return_value=Settings()),
            ):
                run_validate(run_file)
                persisted = load_state(run_file)
                self.assertEqual(persisted["validation"]["status"], "complete")
                self.assertEqual(persisted["status"], "complete")

                run_report(run_file)
                persisted = load_state(run_file)
                self.assertEqual(persisted["report"]["status"], "complete")
                self.assertEqual(persisted["status"], "complete")

    # ------------------------------------------------------------------
    # P1-4: Content hash invalidation, rejection clearing, and verifier scoping
    # ------------------------------------------------------------------
    def test_p1_4_finding_content_change_resets_state_and_verifier_is_scoped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "workspace.sqlite"
            with WorkspaceStore(db) as ws:
                res1 = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=2,
                    line_end=3,
                    source_sink=["url", "requests.get"],
                    description="Initial description",
                    evidence_refs=["source:app/views.py:2-3"],
                )
                fid = res1["finding_id"]
                ws.submit_static_verdict(
                    finding_id=fid,
                    verdict="confirmed",
                    confidence="high",
                    rationale="verified",
                    needs_dynamic_validation=True,
                )
                ws.update_validation(finding_id=fid, validation_status="confirmed", payload={"rationale": "poc ok"})
                ws.update_advisory(
                    finding_id=fid,
                    advisory={"title": "SSRF", "review_approved": True, "body_markdown": "# SSRF\nbody"},
                )

                # Re-recording unchanged finding returns actual existing status (not fake 'candidate')
                same = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=2,
                    line_end=3,
                    source_sink=["url", "requests.get"],
                    description="Initial description",
                    evidence_refs=["source:app/views.py:2-3"],
                )
                self.assertEqual(same["status"], "confirmed")
                self.assertFalse(same["invalidated_previous"])

                # Changing description/evidence invalidates old static, validation, and advisory state
                changed = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=2,
                    line_end=3,
                    source_sink=["url", "requests.get"],
                    description="Modified description with new sink",
                    evidence_refs=["source:app/views.py:2-3"],
                )
                self.assertTrue(changed["invalidated_previous"])
                self.assertEqual(changed["status"], "candidate")
                f = ws.get_finding(fid)
                assert f is not None
                self.assertEqual(f["validation_status"], "not_run")
                self.assertEqual(f["advisory"], {})

                # Re-confirm and validate, then statically reject -> validation_status must be cleared
                ws.submit_static_verdict(finding_id=fid, verdict="confirmed", confidence="high", rationale="ok")
                ws.update_validation(finding_id=fid, validation_status="confirmed", payload={"rationale": "poc ok"})
                ws.submit_static_verdict(finding_id=fid, verdict="rejected", confidence="high", rationale="false positive")
                f2 = ws.get_finding(fid)
                assert f2 is not None
                self.assertEqual(f2["status"], "rejected")
                self.assertEqual(f2["validation_status"], "not_run")

                # Verifier tool scoping rejects finding_id outside allowed_finding_ids
                vtools = {t.name: t for t in verifier_tools(ws, allowed_finding_ids={"other-id"})}
                resp = vtools["submit_static_verdict"].invoke(
                    {"finding_id": fid, "verdict": "confirmed", "confidence": "high", "rationale": "sneaky"}
                )
                self.assertIn("error", resp)

    # ------------------------------------------------------------------
    # P1-5 & P1-7: Validate requires build+smoke, reuse never builds, PoC/verdict require trusted exec_ids
    # ------------------------------------------------------------------
    def test_p1_5_and_p1_7_validate_trust_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_demo_repo(root)
            state = create_run(repo, root / "runs", Settings())
            for name in ("init", "discover", "audit"):
                state = {**state, **record_stage(name, state, status="complete", message="ok")}

            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                fid = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=2,
                    line_end=3,
                    source_sink=["url", "requests.get"],
                    description="desc",
                    evidence_refs=["source:app/views.py:2-3"],
                )["finding_id"]
                ws.submit_static_verdict(finding_id=fid, verdict="confirmed", confidence="high", rationale="ok")

            # Case A: env_mode="reuse" with no existing image must block and NEVER build
            docker_no_img = _FakeDocker(image_exists=False)
            ctx_reuse = RunContext(
                settings=Settings(),
                model=_SilentDoneModel(),
                docker=docker_no_img,
                yasa_mcp=object(),
                skip_yasa_init=True,
            )
            upd = validate_stage(
                {**state, "validation_environment_mode": "reuse"},
                runtime=Runtime(context=ctx_reuse),
            )
            self.assertEqual(upd["validation"]["status"], "blocked")
            self.assertEqual(docker_no_img.build_calls, [])

            # Case B: PoCAgent tries to record_poc_result & ValidationVerifier tries to confirm WITHOUT run_in_container
            docker_ok = _FakeDocker(image_exists=True)
            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                ws.set_kv(
                    "environment_state",
                    {
                        "ready": True,
                        "image_tag": f"yasa-val-{state['run_id']}",
                        "image_id": f"sha256:yasa-val-{state['run_id']}",
                        "repo_commit": "",
                        "smoke_summary": "ok",
                    },
                )
            class _ForgedRoleModel:
                model_name = "deepseek-flash"

                def __init__(self) -> None:
                    self._steps: dict[str, int] = {}

                def bind_tools(self, tools: list[Any]) -> "_ForgedRoleModel":
                    return self

                def invoke(self, messages: list[Any]) -> AIMessage:
                    sys_text = str(messages[0].content) if messages else ""
                    role = "verifier" if "ValidationVerifier" in sys_text else "poc"
                    step = self._steps.get(role, 0)
                    self._steps[role] = step + 1
                    usage = {"input_tokens": 100, "output_tokens": 20, "total_tokens": 120}
                    if role == "poc":
                        if step == 0:
                            return AIMessage(
                                content="Forging PoC",
                                tool_calls=[
                                    {
                                        "id": "p1",
                                        "name": "record_poc_result",
                                        "args": {
                                            "finding_id": fid,
                                            "outcome": "reproduced",
                                            "poc_command": "echo fake",
                                            "raw_output": "forged output",
                                            "summary": "forged",
                                        },
                                    }
                                ],
                                usage_metadata=usage,
                            )
                        return AIMessage(
                            content="Giving up",
                            usage_metadata=usage,
                        )
                    if step == 0:
                        return AIMessage(
                            content="Forging confirm",
                            tool_calls=[
                                {
                                    "id": "v1",
                                    "name": "submit_validation_verdict",
                                    "args": {"finding_id": fid, "verdict": "confirmed", "rationale": "looks fine"},
                                }
                            ],
                            usage_metadata=usage,
                        )
                    return AIMessage(content="Done", usage_metadata=usage)

            forged_model = _ForgedRoleModel()
            ctx_forge = RunContext(
                settings=Settings(),
                model=forged_model,
                docker=docker_ok,
                yasa_mcp=object(),
                skip_yasa_init=True,
            )
            upd2 = validate_stage(
                {**state, "validation_environment_mode": "reuse"},
                runtime=Runtime(context=ctx_forge),
            )
            self.assertEqual(upd2["validation"]["counts"]["confirmed"], 0)
            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                f = ws.get_finding(fid)
                assert f is not None
                self.assertNotEqual(f["validation_status"], "confirmed")

    # ------------------------------------------------------------------
    # P1-6 & P2-2: Report requires valid CVSS/body, hash-bound approval, drafts vs submissions, and clean --rerun
    # ------------------------------------------------------------------
    def test_p1_6_and_p2_2_report_approval_binding_and_rerun_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_demo_repo(root)
            state = create_run(repo, root / "runs", Settings())
            for stage_name in ("init", "discover", "audit", "validate"):
                state = {**state, **record_stage(stage_name, state, status="complete", message="ok")}

            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                fid = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=2,
                    line_end=3,
                    source_sink=["url", "requests.get"],
                    description="desc",
                    evidence_refs=["source:app/views.py:2-3"],
                )["finding_id"]
                ws.submit_static_verdict(finding_id=fid, verdict="confirmed", confidence="high", rationale="ok")
                ws.update_validation(finding_id=fid, validation_status="confirmed", payload={"rationale": "poc ok"})

            # Seed a stale submission file to verify --rerun cleans it up
            submissions_dir = Path(state["stages_dir"]) / "report" / "submissions"
            submissions_dir.mkdir(parents=True, exist_ok=True)
            stale = submissions_dir / "stale-old-finding.md"
            stale.write_text("# Old\n", encoding="utf-8")

            # First: invalid explicit finding ID with rerun=True must return blocked BEFORE clearing anything
            ctx_invalid = RunContext(settings=Settings(), model=_SilentDoneModel(), yasa_mcp=object(), skip_yasa_init=True)
            invalid_upd = report_stage(
                {**state, "report_finding_ids": ["nonexistent-id"], "report_rerun": True},
                runtime=Runtime(context=ctx_invalid),
            )
            self.assertEqual(invalid_upd["report"]["status"], "blocked")
            self.assertTrue(stale.is_file())

            # Second: author writes invalid CVSS -> rejected; writes valid draft -> reviewer rejects -> drafts/ only
            scripted = _ScriptedModel(
                [
                    AIMessage(
                        content="Bad CVSS",
                        tool_calls=[
                            {
                                "id": "r1",
                                "name": "save_advisory_draft",
                                "args": {
                                    "finding_id": fid,
                                    "title": "SSRF",
                                    "cvss_vector": "INVALID-VECTOR",
                                    "body_markdown": "# SSRF\n\nDetailed advisory body exceeding forty characters.",
                                },
                            }
                        ],
                    ),
                    AIMessage(
                        content="Good draft",
                        tool_calls=[
                            {
                                "id": "r2",
                                "name": "save_advisory_draft",
                                "args": {
                                    "finding_id": fid,
                                    "title": "SSRF",
                                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
                                    "body_markdown": "# SSRF\n\nDetailed advisory body exceeding forty characters.",
                                },
                            }
                        ],
                    ),
                    AIMessage(
                        content="Author done",
                        tool_calls=[{"id": "r3", "name": "agent_finish", "args": {"summary": "drafted"}}],
                    ),
                    AIMessage(
                        content="Reject",
                        tool_calls=[
                            {
                                "id": "rv1",
                                "name": "submit_advisory_review",
                                "args": {"finding_id": fid, "approved": False, "notes": "Needs remediation"},
                            }
                        ],
                    ),
                    AIMessage(
                        content="Reviewer done",
                        tool_calls=[{"id": "rv2", "name": "agent_finish", "args": {"summary": "rejected"}}],
                    ),
                    AIMessage(content="done"),
                ]
            )
            ctx = RunContext(settings=Settings(), model=scripted, yasa_mcp=object(), skip_yasa_init=True)
            upd = report_stage({**state, "report_rerun": True}, runtime=Runtime(context=ctx))
            self.assertEqual(upd["report"]["status"], "partial")
            self.assertEqual(upd["report"]["approved"], 0)
            self.assertFalse(stale.exists())
            self.assertFalse((submissions_dir / f"{fid}.md").exists())
            self.assertTrue((Path(state["stages_dir"]) / "report" / "drafts" / f"{fid}.md").is_file())

    # ------------------------------------------------------------------
    # P1-8: Symlink escape protection across FS toolbox and init scanner
    # ------------------------------------------------------------------
    def test_p1_8_symlinks_pointing_outside_repo_are_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_demo_repo(root)
            secret_file = root / "outside_secret.txt"
            secret_file.write_text("TOP_SECRET_MARKER_XYZ\n", encoding="utf-8")
            (repo / "README_link.md").symlink_to(secret_file)
            outside_dir = root / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "leak.py").write_text("TOP_SECRET_MARKER_XYZ = 1\n", encoding="utf-8")
            (repo / "linked_dir").symlink_to(outside_dir)

            fs = FsToolbox(repo)
            tools = {t.name: t for t in fs.langchain_tools()}

            listed = tools["list_directory"].invoke({"path": "."})
            all_names = list(listed["directories"]) + list(listed["files"])
            self.assertFalse(any("README_link" in n or "linked_dir" in n for n in all_names))

            globbed = tools["glob_files"].invoke({"pattern": "*"})
            self.assertFalse(any("README_link" in m or "linked_dir" in m for m in globbed["matches"]))

            searched = tools["search_text"].invoke({"query": "TOP_SECRET_MARKER_XYZ"})
            self.assertEqual(searched["hits"], [])

            scanned = scan_candidate_documents(repo)
            self.assertFalse(any("README_link" in c["path"] for c in scanned))

    # ------------------------------------------------------------------
    # P2-1: Audit filters confirmed entries and enforces audit_mode lock
    # ------------------------------------------------------------------
    def test_p2_1_audit_mode_lock_and_confirmed_entry_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_demo_repo(root)
            state = create_run(repo, root / "runs", Settings(), audit_mode="discover")
            state = {**state, **record_stage("init", state, status="complete", message="ok")}
            state = {**state, **record_stage("discover", state, status="complete", message="ok")}

            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                ws.record_entry(
                    path="app/views.py",
                    line_start=2,
                    line_end=3,
                    name="confirmed_ep",
                    input_origin="http",
                    registration="/ok",
                    activation="always",
                    input_binding="req",
                    trust_boundary="public",
                    evidence_refs=["source:app/views.py:2-3"],
                    status="confirmed",
                )
                ws.record_entry(
                    path="app/views.py",
                    line_start=2,
                    line_end=3,
                    name="rejected_ep",
                    input_origin="http",
                    registration="/no",
                    activation="always",
                    input_binding="req",
                    trust_boundary="public",
                    evidence_refs=["source:app/views.py:2-3"],
                    status="rejected",
                )
                self.assertEqual(len(ws.list_entries(status="confirmed")), 1)

            ctx = RunContext(settings=Settings(), model=_SilentDoneModel(), yasa_mcp=object(), skip_yasa_init=True)
            audit_stage(state, runtime=Runtime(context=ctx))

            # Changing audit_mode on the same workspace must raise ValueError
            with self.assertRaises(ValueError):
                audit_stage({**state, "audit_mode": "history"}, runtime=Runtime(context=ctx))

    # ------------------------------------------------------------------
    # P2-3: read_file pagination never skips lines & ContextManager hard ceiling
    # ------------------------------------------------------------------
    def test_p2_3_read_file_pagination_never_skips_lines_and_hard_ceiling_trims(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            lines = [f"line_{i:02d}_" + ("x" * 400) for i in range(1, 21)]
            (repo / "big.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

            fs = FsToolbox(repo, max_output_chars=2_000)
            read_tool = {t.name: t for t in fs.langchain_tools()}["read_file"]
            seen: list[str] = []
            start = 1
            pages = 0
            for _ in range(30):
                res = read_tool.invoke({"path": "big.txt", "start_line": start, "end_line": start + 19})
                pages += 1
                self.assertGreaterEqual(res["end_line"], res["start_line"])
                for raw in res["text"].splitlines():
                    seen.append(raw.split(":", 1)[1].strip())
                if res["next_line"] is None:
                    break
                # next_line must equal end_line + 1 so zero lines are skipped
                self.assertEqual(res["next_line"], res["end_line"] + 1)
                start = res["next_line"]
            self.assertGreater(pages, 1)
            self.assertEqual(seen, lines)

        # ContextManager hard ceiling trims an oversized 2-message input
        cm = ContextManager(TokenCounter(), max_tokens=8_000, trigger=0.85, target_ratio=0.40)
        msgs = [SystemMessage(content="sys"), HumanMessage(content="word " * 12_000)]
        self.assertTrue(cm.should_compact(msgs))
        trimmed = cm.fit_hard_ceiling(msgs)
        self.assertLessEqual(cm.counter.count_messages(trimmed), cm.hard_ceiling_tokens())

    # ------------------------------------------------------------------
    # P2-4: Secret redaction in WorkspaceStore.save_note and AgentSession transcript
    # ------------------------------------------------------------------
    def test_p2_4_secret_redaction_in_notes_and_session_transcript(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = "sk-1234567890abcdefghijklmnop"
            with WorkspaceStore(root / "ws.sqlite") as ws:
                ws.save_note(stage="validate", scope="env", key="creds", content=f"api_key={secret}")
                notes = ws.list_notes(stage="validate")
                self.assertEqual(len(notes), 1)
                self.assertNotIn(secret, notes[0]["content"])
                self.assertIn("REDACTED", notes[0]["content"])

            transcript_dir = root / "sessions"
            model = _ScriptedModel(
                [
                    AIMessage(
                        content=f"Found token {secret}",
                        usage_metadata={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                    )
                ]
            )
            session = AgentSession(
                session_id="s1",
                name="Test",
                role="test",
                stage="test",
                model=model,
                system_prompt="sys",
                tools=[],
                transcript_dir=transcript_dir,
            )
            asyncio.run(session.run_turn("go", max_rounds=2))
            log_text = (transcript_dir / "s1.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(secret, log_text)
            self.assertIn("REDACTED", log_text)

    # ------------------------------------------------------------------
    # P2-5: Default base_url matches deepseek-flash and STAGE_TIMEOUT fallback works
    # ------------------------------------------------------------------
    def test_p2_5_default_base_url_and_stage_timeout_fallback(self) -> None:
        self.assertEqual(DEFAULT_BASE_URL, "https://api.deepseek.com")
        with tempfile.TemporaryDirectory() as tmp:
            empty_env = Path(tmp) / ".env"
            empty_env.write_text("STAGE_TIMEOUT=777\n", encoding="utf-8")
            saved = {k: os.environ.pop(k) for k in list(os.environ) if k.endswith("_TIMEOUT") or k.startswith("LLM_")}
            try:
                settings = load_settings(env_file=empty_env)
                self.assertEqual(settings.llm.base_url, "https://api.deepseek.com")
                self.assertEqual(settings.stage_timeout_for("init"), 777)
                self.assertEqual(settings.stage_timeout_for("audit"), 777)
                self.assertEqual(settings.stage_timeout_for("validate"), 777)
            finally:
                os.environ.update(saved)


if __name__ == "__main__":
    unittest.main()
