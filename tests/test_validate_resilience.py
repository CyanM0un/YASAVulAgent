from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import StructuredTool
from langgraph.runtime import Runtime

from yasa_vulnagent.agent.session import AgentSession
from yasa_vulnagent.agent.toolboxes.shell import redact_secrets
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import Settings, load_settings
from yasa_vulnagent.stages.common import record_stage
from yasa_vulnagent.stages.validate.docker_env import DockerRuntime
from yasa_vulnagent.stages.validate.node import _load_prompt
from yasa_vulnagent.stages.validate.node import run_stage as validate_stage
from yasa_vulnagent.storage import create_run
from yasa_vulnagent.workflow.state import RunContext


class _SequenceModel:
    def __init__(self, responses: list[AIMessage]) -> None:
        self.model_name = "deepseek-flash"
        self._responses = list(responses)
        self.calls = 0

    def bind_tools(self, tools: list[Any]) -> "_SequenceModel":
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return self._responses[idx]


class _FakeDocker:
    def preflight(self) -> dict[str, Any]:
        return {
            "available": True,
            "server_version": "28.4.0",
            "local_images": ["alpine:3.24"],
            "mirror": "",
            "build_timeout": 300,
            "configured_build_arg_keys": ["GOPROXY"],
        }

    def inspect_image_id(self, image_tag: str) -> str:
        return f"sha256:{image_tag}"

    def run_in_container(
        self,
        image_tag: str,
        command: str,
        *,
        network: str = "none",
        timeout: int = 120,
        run_id: str = "",
    ) -> dict[str, Any]:
        return {"ok": True, "returncode": 0, "text": f"RAN: {command}"}


def _make_repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "views.py").write_text("def a():\n    return 1\n", encoding="utf-8")
    return repo


class TestValidateAndRuntimeResilience(unittest.TestCase):
    def test_empty_reasoning_response_retries_and_recovers(self) -> None:
        finished: list[str] = []
        finish_tool = StructuredTool.from_function(
            func=lambda summary: (finished.append(summary) or {"status": "finished"}),
            name="agent_finish",
            description="Finish work.",
        )
        empty_reasoning = AIMessage(
            content="",
            tool_calls=[],
            usage_metadata={
                "input_tokens": 500,
                "output_tokens": 73,
                "total_tokens": 573,
                "output_token_details": {"reasoning": 73},
            },
        )
        recovered = AIMessage(
            content="Completing now",
            tool_calls=[{"id": "f1", "name": "agent_finish", "args": {"summary": "all done"}}],
            usage_metadata={"input_tokens": 600, "output_tokens": 30, "total_tokens": 630},
        )
        model = _SequenceModel([empty_reasoning, recovered])
        session = AgentSession(
            session_id="s-empty-recover",
            name="Recover",
            role="test",
            stage="validate.poc",
            model=model,
            system_prompt="sys",
            tools=[finish_tool],
            stop_tools=("agent_finish",),
            require_stop_tool=True,
        )
        res = asyncio.run(session.run_turn("start", max_rounds=6))
        self.assertEqual(res.stop_reason, "finish_tool")
        self.assertEqual(session.status, "completed")
        self.assertEqual(finished, ["all done"])
        self.assertEqual(model.calls, 2)

    def test_persistent_empty_response_marks_partial_never_complete(self) -> None:
        empty = AIMessage(
            content="",
            tool_calls=[],
            usage_metadata={"input_tokens": 200, "output_tokens": 50, "total_tokens": 250},
        )
        model = _SequenceModel([empty])
        session = AgentSession(
            session_id="s-empty-stop",
            name="Empty",
            role="test",
            stage="validate.poc",
            model=model,
            system_prompt="sys",
            tools=[],
        )
        res = asyncio.run(session.run_turn("start", max_rounds=6))
        self.assertEqual(res.stop_reason, "empty_response")
        self.assertEqual(session.status, "partial")
        self.assertEqual(model.calls, 3)

    def test_require_stop_tool_nudges_plain_text_early_exit(self) -> None:
        finish_tool = StructuredTool.from_function(
            func=lambda summary: {"status": "finished", "summary": summary},
            name="agent_finish",
            description="Finish work.",
        )
        model = _SequenceModel(
            [
                AIMessage(
                    content="Looks good, stopping early.",
                    usage_metadata={"input_tokens": 100, "output_tokens": 10, "total_tokens": 110},
                ),
                AIMessage(
                    content="Calling finish tool.",
                    tool_calls=[{"id": "f1", "name": "agent_finish", "args": {"summary": "done"}}],
                    usage_metadata={"input_tokens": 120, "output_tokens": 15, "total_tokens": 135},
                ),
            ]
        )
        session = AgentSession(
            session_id="s-stop-guard",
            name="Guard",
            role="test",
            stage="validate.poc",
            model=model,
            system_prompt="sys",
            tools=[finish_tool],
            stop_tools=("agent_finish",),
            require_stop_tool=True,
        )
        res = asyncio.run(session.run_turn("start", max_rounds=6))
        self.assertEqual(res.stop_reason, "finish_tool")
        self.assertEqual(model.calls, 2)

    def test_checkpoint_summarizer_decouples_semaphore_wait_and_logs_error_type(self) -> None:
        class _SlowFailModel:
            model_name = "deepseek-flash"

            def invoke(self, messages: list[Any]) -> AIMessage:
                raise asyncio.TimeoutError()

        sem = asyncio.Semaphore(1)
        session = AgentSession(
            session_id="audit-sem-test",
            name="Test",
            role="test",
            stage="audit.specialist",
            model=_SlowFailModel(),
            system_prompt="sys",
            tools=[],
            request_timeout=2.0,
            model_semaphore=sem,
        )

        async def _run() -> str | None:
            return await session._summarize_checkpoint("earlier history")

        with self.assertLogs("yasa_vulnagent.agent.session", level=logging.WARNING) as captured:
            out = asyncio.run(_run())
        self.assertIsNone(out)
        joined = "\n".join(captured.output)
        self.assertIn("session=audit-sem-test", joined)
        self.assertIn("error_type=TimeoutError", joined)
        self.assertIn("(no message)", joined)

    def test_poc_gate_rejects_implicit_exec_id_and_premature_finish_and_runs_warm_continuation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_repo(root)
            state = create_run(repo, root / "runs", Settings())
            for name in ("init", "discover", "audit"):
                state = {**state, **record_stage(name, state, status="complete", message="ok")}

            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                f1 = ws.record_finding(
                    title="Finding One",
                    cwe_id="CWE-307",
                    category="auth",
                    severity="medium",
                    file_path="app/views.py",
                    line_start=1,
                    line_end=2,
                    source_sink=["a", "b"],
                    description="desc 1",
                    evidence_refs=["source:app/views.py:1-2"],
                )["finding_id"]
                f2 = ws.record_finding(
                    title="Finding Two",
                    cwe_id="CWE-532",
                    category="secrets",
                    severity="low",
                    file_path="app/views.py",
                    line_start=1,
                    line_end=2,
                    source_sink=["a", "b"],
                    description="desc 2",
                    evidence_refs=["source:app/views.py:1-2"],
                )["finding_id"]
                ws.submit_static_verdict(finding_id=f1, verdict="confirmed", confidence="high", rationale="ok")
                ws.submit_static_verdict(finding_id=f2, verdict="confirmed", confidence="high", rationale="ok")
                ws.set_kv(
                    "environment_state",
                    {
                        "ready": True,
                        "image_tag": f"yasa-val-{state['run_id']}",
                        "image_id": f"sha256:yasa-val-{state['run_id']}",
                        "repo_commit": "",
                        "smoke_summary": "miniflux ready on 127.0.0.1:8080",
                    },
                )
                ws.save_note(
                    stage="validate.env",
                    scope="env",
                    key="image-runtime-recipe",
                    content="Boot recipe: initdb && miniflux",
                )

            class _TwoFindingModel:
                model_name = "deepseek-flash"

                def __init__(self) -> None:
                    self.poc_step = 0
                    self.ver_step = 0
                    self.saw_runtime_recipe = False
                    self.saw_explicit_exec_error = False
                    self.saw_premature_finish_error = False
                    self.saw_warm_continuation = False
                    self.last_exec_id = ""

                def bind_tools(self, tools: list[Any]) -> "_TwoFindingModel":
                    return self

                def invoke(self, messages: list[Any]) -> AIMessage:
                    sys_text = str(messages[0].content)
                    usage = {"input_tokens": 200, "output_tokens": 30, "total_tokens": 230}
                    last_tool: dict[str, Any] = {}
                    for msg in reversed(messages):
                        if isinstance(msg, ToolMessage):
                            try:
                                parsed = json.loads(str(msg.content))
                                if isinstance(parsed, dict):
                                    last_tool = parsed
                            except json.JSONDecodeError:
                                pass
                            break

                    first_line = str(messages[0].content).splitlines()[0]
                    if "PoCAgent" in first_line:
                        if "Boot recipe: initdb && miniflux" in str(messages[1].content):
                            self.saw_runtime_recipe = True
                        if any("continue_missing_pocs" in str(getattr(m, "content", "")) for m in messages):
                            self.saw_warm_continuation = True

                        step = self.poc_step
                        self.poc_step += 1
                        if step == 0:
                            # Run a container command first
                            return AIMessage(
                                content="Running PoC 1",
                                tool_calls=[{"id": "c1", "name": "run_in_container", "args": {"command": "echo POC1"}}],
                                usage_metadata=usage,
                            )
                        if step == 1:
                            self.last_exec_id = str(last_tool.get("exec_id") or "")
                            # Omit exec_ids -> must be REJECTED (no silent fallback!)
                            return AIMessage(
                                content="Trying implicit exec_id",
                                tool_calls=[
                                    {
                                        "id": "c2",
                                        "name": "record_poc_result",
                                        "args": {"finding_id": f1, "outcome": "reproduced", "summary": "reproduced 1"},
                                    }
                                ],
                                usage_metadata=usage,
                            )
                        if step == 2:
                            if "error" in last_tool and self.last_exec_id in (last_tool.get("recent_exec_ids") or []):
                                self.saw_explicit_exec_error = True
                            # Now record f1 properly with explicit exec_id
                            return AIMessage(
                                content="Recording PoC 1 properly",
                                tool_calls=[
                                    {
                                        "id": "c3",
                                        "name": "record_poc_result",
                                        "args": {
                                            "finding_id": f1,
                                            "outcome": "reproduced",
                                            "exec_ids": [self.last_exec_id],
                                            "summary": "reproduced finding 1 cleanly",
                                        },
                                    }
                                ],
                                usage_metadata=usage,
                            )
                        if step == 3:
                            # Premature agent_finish while f2 is still missing -> must be REJECTED!
                            return AIMessage(
                                content="Trying early finish",
                                tool_calls=[{"id": "c4", "name": "agent_finish", "args": {"summary": "done early"}}],
                                usage_metadata=usage,
                            )
                        if step == 4:
                            if f2 in (last_tool.get("missing_finding_ids") or []):
                                self.saw_premature_finish_error = True
                            # Simulate persistent empty reasoning responses to force turn 1 to end early
                            return AIMessage(content="", tool_calls=[], usage_metadata=usage)
                        if step in {5, 6}:
                            return AIMessage(content="", tool_calls=[], usage_metadata=usage)
                        if step == 7:
                            # Warm continuation turn: now test f2!
                            return AIMessage(
                                content="Running PoC 2 on warm continuation",
                                tool_calls=[{"id": "c5", "name": "run_in_container", "args": {"command": "echo POC2"}}],
                                usage_metadata=usage,
                            )
                        if step == 8:
                            exec2 = str(last_tool.get("exec_id") or "")
                            return AIMessage(
                                content="Recording PoC 2",
                                tool_calls=[
                                    {
                                        "id": "c6",
                                        "name": "record_poc_result",
                                        "args": {
                                            "finding_id": f2,
                                            "outcome": "reproduced",
                                            "exec_ids": [exec2],
                                            "summary": "reproduced finding 2 cleanly",
                                        },
                                    }
                                ],
                                usage_metadata=usage,
                            )
                        return AIMessage(
                            content="All PoCs done",
                            tool_calls=[{"id": "c7", "name": "agent_finish", "args": {"summary": "2/2 tested"}}],
                            usage_metadata=usage,
                        )

                    # ValidationVerifier
                    vstep = self.ver_step
                    self.ver_step += 1
                    if vstep == 0:
                        return AIMessage(
                            content="Verifying both",
                            tool_calls=[
                                {
                                    "id": "v1",
                                    "name": "submit_validation_verdict",
                                    "args": {"finding_id": f1, "verdict": "confirmed", "rationale": "proven by exec"},
                                },
                                {
                                    "id": "v2",
                                    "name": "submit_validation_verdict",
                                    "args": {"finding_id": f2, "verdict": "confirmed", "rationale": "proven by exec"},
                                },
                            ],
                            usage_metadata=usage,
                        )
                    return AIMessage(
                        content="Verifier done",
                        tool_calls=[{"id": "v3", "name": "agent_finish", "args": {"summary": "2 confirmed"}}],
                        usage_metadata=usage,
                    )

            model = _TwoFindingModel()
            ctx = RunContext(
                settings=Settings(),
                model=model,
                docker=_FakeDocker(),
                yasa_mcp=object(),
                skip_yasa_init=True,
            )
            upd = validate_stage(
                {**state, "validation_environment_mode": "reuse"},
                runtime=Runtime(context=ctx),
            )
            self.assertTrue(model.saw_runtime_recipe)
            self.assertTrue(model.saw_explicit_exec_error)
            self.assertTrue(model.saw_premature_finish_error)
            self.assertTrue(model.saw_warm_continuation)
            self.assertEqual(upd["validation"]["status"], "complete")
            self.assertEqual(upd["validation"]["counts"]["poc_recorded"], 2)
            self.assertEqual(upd["validation"]["counts"]["poc_missing"], 0)
            self.assertEqual(upd["validation"]["counts"]["confirmed"], 2)

    def test_docker_timeout_preserves_partial_output_and_build_args_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "VALIDATE_DOCKER_BUILD_TIMEOUT=240\n"
                "VALIDATE_DOCKER_BUILD_ARGS=GOPROXY=https://goproxy.cn,direct;PIP_INDEX_URL=https://mirror.example/simple\n",
                encoding="utf-8",
            )
            saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("VALIDATE_DOCKER_")}
            try:
                settings = load_settings(env_file=env_file)
                self.assertEqual(settings.docker.docker_build_timeout, 240)
                self.assertEqual(
                    settings.docker.build_args_dict,
                    {
                        "GOPROXY": "https://goproxy.cn,direct",
                        "PIP_INDEX_URL": "https://mirror.example/simple",
                    },
                )
                safe = settings.safe_dict()
                self.assertEqual(safe["docker"]["docker_build_args"], ["GOPROXY", "PIP_INDEX_URL"])
            finally:
                os.environ.update(saved)

        # Verify TimeoutExpired preserves redacted stdout/stderr tail
        rt = DockerRuntime(build_timeout=180, build_args={"GOPROXY": "https://goproxy.cn,direct"})
        timeout_exc = subprocess.TimeoutExpired(
            cmd=["docker", "build"],
            timeout=180,
            output=b"step 1 ok\n",
            stderr=b"#12 RUN go mod download\ndial tcp proxy.golang.org:443: i/o timeout\ntoken=sk-1234567890abcdefghijklmnop\n",
        )
        with patch("yasa_vulnagent.stages.validate.docker_env.subprocess.run", side_effect=timeout_exc):
            res = rt.build_image(Path("/tmp/Dockerfile"), Path("/tmp"), "test:latest")
        self.assertFalse(res["ok"])
        self.assertTrue(res["timed_out"])
        self.assertIn("proxy.golang.org", res["text"])
        self.assertIn("REDACTED", res["text"])
        self.assertNotIn("sk-1234567890", res["text"])

        # Verify build_image passes --progress=plain and --build-arg
        captured_cmds: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
            captured_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with patch("yasa_vulnagent.stages.validate.docker_env.subprocess.run", side_effect=_fake_run):
            rt.build_image(Path("/tmp/Dockerfile"), Path("/tmp"), "test:latest")
        build_cmd = captured_cmds[0]
        self.assertIn("--progress=plain", build_cmd)
        self.assertIn("--build-arg", build_cmd)
        self.assertIn("GOPROXY=https://goproxy.cn,direct", build_cmd)

    def test_redact_secrets_masks_real_secrets_without_corrupting_code_or_multiline_output(self) -> None:
        # Real secrets (provider keys, bearer tokens, compound assignments, and host env values) MUST be redacted
        with patch.dict(os.environ, {"CUSTOM_HOST_API_KEY": "HostSecretVal99887766"}):
            raw = (
                "provider=sk-1234567890abcdefghijklmnop\n"
                "github=ghp_1234567890abcdefghij1234567890\n"
                "aws=AKIAIOSFODNN7EXAMPLE\n"
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"
                "api_key=\"custom_non_sk_key_12345\"\n"
                "OAUTH2_CLIENT_SECRET='oauth_real_secret_xyz'\n"
                "leaked_bare=HostSecretVal99887766\n"
            )
            masked = redact_secrets(raw)
            self.assertNotIn("sk-1234567890", masked)
            self.assertNotIn("ghp_1234567890", masked)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", masked)
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", masked)
            self.assertNotIn("custom_non_sk_key_12345", masked)
            self.assertNotIn("oauth_real_secret_xyz", masked)
            self.assertNotIn("HostSecretVal99887766", masked)
            # Quote integrity preserved
            self.assertIn('api_key="[REDACTED]"', masked)
            self.assertIn("OAUTH2_CLIENT_SECRET='[REDACTED]'", masked)

        # Go source code, shell expansions, multiline output, and synthetic container test recipes MUST NOT be corrupted
        benign = (
            'secret: true,\n'
            'token = r.FormValue("T")\n'
            'token = username + "/" + token\n'
            'echo "log_hits_cookie_secret=$(grep -c \'THIRDPARTYSECRETCOOKIE\' /tmp/mf.log)"\n'
            '=== CONTROL: state-changing POST with session cookie but NO csrf token ===\n'
            'POST /mark-all-read (no csrf) -> 400\n'
            'log_hits_cookie_secret=6\n'
            'log_hits_basic_auth_b64=2\n'
            'level=DEBUG msg="Making outgoing request"\n'
            'ADMIN_USERNAME=admin ADMIN_PASSWORD=test123 LISTEN_ADDR=127.0.0.1:8080\n'
        )
        self.assertEqual(redact_secrets(benign), benign)

    def test_container_execution_preserves_synthetic_poc_proofs_while_redacting_host_secrets(self) -> None:
        poc_cmd = (
            "export ADMIN_PASSWORD='SuperSecretAdminPw-93kd' "
            "OAUTH2_CLIENT_SECRET='oauth-client-secret-ABCDEF123456' "
            "YOUTUBE_API_KEY='yt-api-key-QUJDRA'\n"
            "miniflux --config-dump"
        )
        poc_out = (
            "ADMIN_PASSWORD=SuperSecretAdminPw-93kd\n"
            "OAUTH2_CLIENT_SECRET=oauth-client-secret-ABCDEF123456\n"
            "YOUTUBE_API_KEY=yt-api-key-QUJDRA\n"
            "real_leak=sk-9999999999abcdefghijklmno\n"
            "host_leak=LiveHostTokenABC123456\n"
        )
        with patch.dict(os.environ, {"LLM_API_KEY": "LiveHostTokenABC123456"}):
            rt = DockerRuntime()
            fake_proc = subprocess.CompletedProcess(["docker", "run"], 0, stdout=poc_out, stderr="")
            with patch("yasa_vulnagent.stages.validate.docker_env.subprocess.run", return_value=fake_proc):
                run_res = rt.run_in_container("test:latest", poc_cmd)
            self.assertIn("OAUTH2_CLIENT_SECRET=oauth-client-secret-ABCDEF123456", run_res["text"])
            self.assertIn("YOUTUBE_API_KEY=yt-api-key-QUJDRA", run_res["text"])
            self.assertNotIn("sk-9999999999", run_res["text"])
            self.assertNotIn("LiveHostTokenABC123456", run_res["text"])

            with tempfile.TemporaryDirectory() as tmp:
                with WorkspaceStore(Path(tmp) / "ws.sqlite") as ws:
                    receipt = ws.record_execution(
                        stage="validate.poc",
                        image_tag="test:latest",
                        command=poc_cmd,
                        returncode=0,
                        ok=True,
                        output=poc_out,
                    )
                    self.assertIn("OAUTH2_CLIENT_SECRET='oauth-client-secret-ABCDEF123456'", receipt["command"])
                    self.assertIn("YOUTUBE_API_KEY=yt-api-key-QUJDRA", receipt["output"])
                    self.assertNotIn("sk-9999999999", receipt["output"])
                    self.assertNotIn("LiveHostTokenABC123456", receipt["output"])

    def test_validate_prompts_document_ephemeral_containers_and_tooling(self) -> None:
        poc_prompt = _load_prompt("poc_agent.md")
        self.assertIn("fresh ephemeral container", poc_prompt)
        self.assertIn("Do **NOT** combine unrelated findings", poc_prompt)
        env_prompt = _load_prompt("env_agent.md")
        self.assertIn("openssl", env_prompt)


if __name__ == "__main__":
    unittest.main()
