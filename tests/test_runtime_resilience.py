"""Tests for runtime resilience, protocol safety, and verified Phase 1 fixes."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from yasa_vulnagent.agent.budget import TaskBudget
from yasa_vulnagent.agent.context import assert_valid_pairing
from yasa_vulnagent.agent.retry import RetryPolicy, classify_model_error
from yasa_vulnagent.agent.runtime import run_tool_loop_async
from yasa_vulnagent.agent.session import AgentSession
from yasa_vulnagent.agent.toolboxes import normalize_evidence_ref
from yasa_vulnagent.agent.usage import UsageRecorder
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import Settings
from yasa_vulnagent.stages.audit.node import _plan_audit_batches, run_stage as audit_run_stage
from yasa_vulnagent.stages.audit.tools import catalog_tools, normalize_finding_category
from yasa_vulnagent.stages.validate.environment import _apply_image_cleanup, _prepare_environment
from yasa_vulnagent.storage import create_run
from yasa_vulnagent.workflow.state import RunContext


class APIConnectionError(Exception):
    """Fake openai.APIConnectionError with status_code=None and message 'Connection error.'."""


class _ScriptedModel:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.seen_messages: list[list[Any]] = []
        self.model_name = "fake-deepseek"

    def bind_tools(self, tools: Any) -> "_ScriptedModel":
        return self

    def invoke(self, messages: list[Any]) -> Any:
        self.seen_messages.append(list(messages))
        if not self._responses:
            return AIMessage(content="done")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class RuntimeResilienceTests(unittest.TestCase):
    def test_retry_policy_retries_api_connection_error(self) -> None:
        err = APIConnectionError("Connection error.")
        self.assertEqual(classify_model_error(err), "retryable")

        attempts = [0]

        async def _flaky() -> str:
            attempts[0] += 1
            if attempts[0] < 3:
                raise APIConnectionError("Connection error.")
            return "recovered"

        policy = RetryPolicy(attempts=4, base_delay=0.001, max_delay=0.005)
        result = asyncio.run(policy.model_async(_flaky))
        self.assertEqual(result, "recovered")
        self.assertEqual(attempts[0], 3)

    def test_runtime_handles_invalid_tool_calls_without_400(self) -> None:
        from langchain_core.tools import StructuredTool

        def ping(val: str) -> dict[str, Any]:
            return {"pong": val}

        tool = StructuredTool.from_function(func=ping, name="ping", description="ping tool")
        # Simulate LangChain AIMessage with call_00 malformed (invalid_tool_calls) and call_01 valid
        msg_round_0 = AIMessage(
            content="",
            tool_calls=[{"id": "call_01", "name": "ping", "args": {"val": "ok"}}],
            invalid_tool_calls=[
                {
                    "id": "call_00",
                    "name": "ping",
                    "args": '{"val": "unterminated',
                    "error": "JSONDecodeError",
                }
            ],
            additional_kwargs={
                "tool_calls": [
                    {"id": "call_00", "type": "function", "function": {"name": "ping", "arguments": '{"val": '}},
                    {"id": "call_01", "type": "function", "function": {"name": "ping", "arguments": '{"val":"ok"}'}},
                ]
            },
        )
        model = _ScriptedModel([msg_round_0, AIMessage(content="recovered cleanly")])

        result = asyncio.run(
            run_tool_loop_async(
                model,
                "system",
                "user",
                [tool],
                budget=TaskBudget(max_model_calls=10, max_rounds_per_invocation=5),
                max_rounds=5,
            )
        )
        self.assertEqual(result.stop_reason, "complete")
        # Second invocation must include ToolMessages for BOTH call_00 and call_01
        second_call_msgs = model.seen_messages[1]
        assert_valid_pairing(second_call_msgs)
        tool_ids = {m.tool_call_id for m in second_call_msgs if isinstance(m, ToolMessage)}
        self.assertEqual(tool_ids, {"call_00", "call_01"})

    def test_session_preserves_progress_on_turn_error(self) -> None:
        from langchain_core.tools import StructuredTool

        tool = StructuredTool.from_function(func=lambda: {"ok": True}, name="noop", description="noop")
        model = _ScriptedModel(
            [
                AIMessage(content="", tool_calls=[{"id": "c1", "name": "noop", "args": {}}]),
                RuntimeError("status code: 400 fatal"),
            ]
        )
        session = AgentSession(
            session_id="sess-err",
            name="ErrTest",
            role="audit_specialist",
            stage="audit.specialist",
            model=model,
            system_prompt="sys",
            tools=[tool],
            max_retries=1,
        )
        with self.assertRaises(Exception):
            asyncio.run(session.run_turn("go", max_rounds=5, max_model_calls=5))
        snap = session.snapshot()
        self.assertEqual(snap["status"], "failed")
        self.assertEqual(snap["rounds"], 1)
        self.assertEqual(snap["tool_calls"], 1)

    def test_get_category_details_and_category_normalization(self) -> None:
        tools = {t.name: t for t in catalog_tools()}
        res = tools["get_category_details"].invoke({"category": "injection_interpretation"})
        self.assertIn("injection_interpretation", res["categories"])
        self.assertIn(89, res["categories"]["injection_interpretation"]["cwe_ids"])
        self.assertNotIn("unknown", res)

        self.assertEqual(normalize_finding_category("stored-xss"), "injection_interpretation")
        self.assertEqual(normalize_finding_category("Broken Access Control / IDOR"), "identity_authentication_authorization")
        self.assertEqual(normalize_finding_category("weird_custom_label", "CWE-918"), "network_protocol_boundaries")

    def test_normalize_evidence_ref_tolerates_trailing_annotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            app = repo / "app" / "Foo.php"
            app.parent.mkdir(parents=True)
            app.write_text("\n".join(f"line {i}" for i in range(1, 30)), encoding="utf-8")

            norm1, err1 = normalize_evidence_ref(repo, "app/Foo.php:10-20 (sink description)")
            self.assertIsNone(err1)
            self.assertEqual(norm1, "source:app/Foo.php:10-20")

            norm2, err2 = normalize_evidence_ref(repo, "sink:app/Foo.php:5-8 some note")
            self.assertIsNone(err2)
            self.assertEqual(norm2, "source:app/Foo.php:5-8")

            norm_bad, err_bad = normalize_evidence_ref(repo, "app/Foo.php:99 (out of range)")
            self.assertIsNone(norm_bad)
            self.assertIsNotNone(err_bad)

    def test_audit_verifier_failure_preserves_artifacts_and_stable_batch_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def handle(x):\n    return x\n", encoding="utf-8")

            state = create_run(repo, root / "runs", Settings(), audit_mode="discover")
            ws = WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite")
            try:
                e = ws.record_entry(
                    path="app.py",
                    line_start=1,
                    line_end=2,
                    name="handle",
                    input_origin="http",
                    registration="route",
                    activation="always",
                    input_binding="param",
                    trust_boundary="public",
                    evidence_refs=["source:app.py:1-2"],
                )
                batches1 = _plan_audit_batches(ws, audit_mode="discover")
                batches2 = _plan_audit_batches(ws, audit_mode="discover")
                self.assertEqual([b["batch_id"] for b in batches1], [b["batch_id"] for b in batches2])
                self.assertTrue(batches1[0]["batch_id"].startswith("audit-entries-"))

                # Pre-record a candidate finding & cover entry so audit goes straight to Phase B verifier
                ws.record_finding(
                    title="Test finding",
                    cwe_id="CWE-79",
                    category="injection_interpretation",
                    severity="high",
                    file_path="app.py",
                    line_start=1,
                    line_end=2,
                    source_sink=["param -> return"],
                    evidence_refs=["source:app.py:1-2"],
                    description="desc",
                    entry_id=e["entry_id"],
                )
                ws.record_coverage(stage="audit", target=e["entry_id"], status="complete", summary="covered")
            finally:
                ws.close()

            # Verifier model raises fatal error; audit must still complete with partial status & persist audit.json!
            bad_model = _ScriptedModel([RuntimeError("status code: 400 fatal")])
            ctx = RunContext(settings=Settings(), model=bad_model, usage=UsageRecorder(), yasa_mcp=None)

            class _RuntimeStub:
                def __init__(self, context: RunContext) -> None:
                    self.context = context

            res = audit_run_stage(state, runtime=_RuntimeStub(ctx))  # type: ignore[arg-type]
            audit_json = Path(res["audit"]["audit_file"])
            self.assertTrue(audit_json.is_file())
            payload = json.loads(audit_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "partial")
            self.assertEqual(payload["counts"]["total"], 1)

    def test_validate_env_preserves_last_good_image_and_protects_hot_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "index.php").write_text("<?php echo 'ok';\n", encoding="utf-8")
            ws = WorkspaceStore(root / "workspace.sqlite")

            class _FakeDocker:
                def __init__(self) -> None:
                    self.builds = 0
                    self.removed: list[str] = []

                def preflight(self) -> dict[str, Any]:
                    return {"available": True, "server_version": "28.0", "local_images": ["php:8.2-cli"]}

                def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, **kwargs: Any) -> dict[str, Any]:
                    self.builds += 1
                    if self.builds == 1:
                        return {"ok": True, "returncode": 0, "image_id": "sha256:good111", "text": "built"}
                    return {"ok": False, "returncode": 1, "text": "apt failed"}

                def run_in_container(self, image_tag: str, command: str, **kwargs: Any) -> dict[str, Any]:
                    return {"ok": True, "returncode": 0, "text": "ok"}

                def remove_image(self, ref: str) -> dict[str, Any]:
                    self.removed.append(ref)
                    return {"ok": True}

            docker = _FakeDocker()
            # Build 1 succeeds -> Build 2 fails -> run_in_container STILL works -> record_environment_ready succeeds!
            model = _ScriptedModel(
                [
                    AIMessage(content="", tool_calls=[{"id": "b1", "name": "build_docker_image", "args": {"dockerfile_content": "FROM php:8.2-cli\n"}}]),
                    AIMessage(content="", tool_calls=[{"id": "b2", "name": "build_docker_image", "args": {"dockerfile_content": "FROM php:8.2-cli\nRUN bad\n"}}]),
                    AIMessage(content="", tool_calls=[{"id": "r1", "name": "run_in_container", "args": {"command": "php -v"}}]),
                    AIMessage(content="", tool_calls=[{"id": "ok", "name": "record_environment_ready", "args": {"smoke_summary": "php ok"}}]),
                ]
            )
            settings = Settings()
            ctx = RunContext(settings=settings, model=model, usage=UsageRecorder())
            env_state, _ = asyncio.run(
                _prepare_environment(
                    repository=repo,
                    run_id="run1",
                    artifact_dir=root / "val",
                    env_mode="build",
                    env_cache_mode="off",
                    context=ctx,
                    workspace=ws,
                    usage=ctx.usage,  # type: ignore[arg-type]
                    docker=docker,  # type: ignore[arg-type]
                    model=model,
                    deadline=10**12,
                    read_cache=None,  # type: ignore[arg-type]
                    tool_store=None,  # type: ignore[arg-type]
                    semaphore=asyncio.Semaphore(2),
                )
            )
            self.assertTrue(env_state["ready"])
            self.assertTrue(env_state["has_valid_image"])
            self.assertEqual(env_state["last_good_image_id"], "sha256:good111")

            # Verify hot_image shared cache is never deleted by cleanup_mode='always'
            cached_env = {
                "image_tag": "yasa-validate-cached:latest",
                "image_id": "sha256:hot999",
                "cache_hit": "hot_image",
                "env_key": "abc123",
            }
            _apply_image_cleanup(
                docker=docker,
                env_state=cached_env,
                cleanup_mode="always",
                status="complete",
                deferred_count=0,
                run_file="",
                workspace=ws,
            )
            self.assertEqual(docker.removed, [])
            self.assertFalse(cached_env["cleaned_up"])
            ws.close()


if __name__ == "__main__":
    unittest.main()
