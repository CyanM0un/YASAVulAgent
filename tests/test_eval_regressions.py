from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import StructuredTool
from langgraph.runtime import Runtime

from yasa_vulnagent import cli
from yasa_vulnagent.agent.session import AgentSession
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import DockerSettings, Settings, load_settings
from yasa_vulnagent.stages.common import record_stage
from yasa_vulnagent.stages.validate.docker_env import DockerRuntime
from yasa_vulnagent.stages.validate.node import run_cleanup
from yasa_vulnagent.stages.validate.node import run_stage as validate_stage
from yasa_vulnagent.storage import create_run, load_state, save_state
from yasa_vulnagent.workflow.state import RunContext


def _usage() -> dict[str, Any]:
    return {"input_tokens": 100, "output_tokens": 20, "total_tokens": 120}


class _WindDownAndGraceModel:
    """Fake model that explores until exhaustion, then uses the terminal-tool grace call."""

    def __init__(self, *, obey_grace: bool = True) -> None:
        self.model_name = "deepseek-flash"
        self.obey_grace = obey_grace
        self.bound_tool_sets: list[list[str]] = []
        self.seen_messages: list[list[Any]] = []
        self._current_tools: list[str] = []

    def bind_tools(self, tools: list[Any]) -> "_WindDownAndGraceModel":
        names = [getattr(t, "name", "") for t in tools]
        self.bound_tool_sets.append(names)
        clone = _WindDownAndGraceModel(obey_grace=self.obey_grace)
        clone.bound_tool_sets = self.bound_tool_sets
        clone.seen_messages = self.seen_messages
        clone._current_tools = names
        return clone

    def invoke(self, messages: list[Any]) -> AIMessage:
        self.seen_messages.append(list(messages))
        # Grace call only binds finish_task (no explore tool)
        if self._current_tools == ["finish_task"]:
            if self.obey_grace:
                return AIMessage(
                    content="Finalizing via grace call",
                    tool_calls=[{"id": "grace-1", "name": "finish_task", "args": {"summary": "grace ok"}}],
                    usage_metadata=_usage(),
                )
            return AIMessage(content="Plain text fallback", usage_metadata=_usage())
        return AIMessage(
            content="Still exploring",
            tool_calls=[{"id": f"exp-{len(self.seen_messages)}", "name": "explore", "args": {"n": len(self.seen_messages)}}],
            usage_metadata=_usage(),
        )


class _EnvBuildAndSmokeThenExhaustModel:
    """Builds image, runs smoke test, then loops exploring until round_limit (never calls record_environment_ready)."""

    def __init__(self, *, rebuild_twice: bool = False, call_finish_blocked: bool = False) -> None:
        self.model_name = "deepseek-flash"
        self.rebuild_twice = rebuild_twice
        self.call_finish_blocked = call_finish_blocked
        self.step = 0
        self._current_tools: list[str] = []

    def bind_tools(self, tools: list[Any]) -> "_EnvBuildAndSmokeThenExhaustModel":
        names = [getattr(t, "name", "") for t in tools]
        self._current_tools = names
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        sys_text = str(messages[0].content) if messages else ""
        first_line = sys_text.splitlines()[0] if sys_text else ""
        if "EnvironmentAgent" in first_line:
            # In grace call, refuse to call record_environment_ready to exercise deterministic auto-finalization
            if set(self._current_tools) == {"record_environment_ready", "finish_environment"}:
                if self.call_finish_blocked:
                    return AIMessage(
                        content="Blocked",
                        tool_calls=[{"id": "fe1", "name": "finish_environment", "args": {"reason": "missing db"}}],
                        usage_metadata=_usage(),
                    )
                return AIMessage(content="Built and smoke tested ok, ran out of rounds.", usage_metadata=_usage())

            step = self.step
            self.step += 1
            if step == 0:
                return AIMessage(
                    content="Build #1",
                    tool_calls=[{"id": "b1", "name": "build_docker_image", "args": {"dockerfile_content": "FROM python:3.12-slim\n"}}],
                    usage_metadata=_usage(),
                )
            if self.rebuild_twice and step == 1:
                return AIMessage(
                    content="Build #2",
                    tool_calls=[{"id": "b2", "name": "build_docker_image", "args": {"dockerfile_content": "FROM python:3.12-slim\nENV V=2\n"}}],
                    usage_metadata=_usage(),
                )
            if (step == 1 and not self.rebuild_twice) or (step == 2 and self.rebuild_twice):
                return AIMessage(
                    content="Smoke test",
                    tool_calls=[{"id": "s1", "name": "run_in_container", "args": {"command": "python -c 'print(1)'"}}],
                    usage_metadata=_usage(),
                )
            if self.call_finish_blocked:
                return AIMessage(
                    content="Explicitly blocked",
                    tool_calls=[{"id": "fe0", "name": "finish_environment", "args": {"reason": "explicitly blocked"}}],
                    usage_metadata=_usage(),
                )
            return AIMessage(
                content="Keep checking routes",
                tool_calls=[{"id": f"ls-{step}", "name": "list_directory", "args": {"path": "."}}],
                usage_metadata=_usage(),
            )

        if "PoCAgent" in first_line:
            if "run_in_container" in self._current_tools and self.step < 100:
                self.step = 100
                return AIMessage(
                    content="Run PoC",
                    tool_calls=[{"id": "p1", "name": "run_in_container", "args": {"command": "echo EXPLOIT_OK"}}],
                    usage_metadata=_usage(),
                )
            if self.step == 100:
                self.step = 101
                fid = json.loads(str(messages[1].content))["findings"][0]["finding_id"]
                exec_id = ""
                for msg in reversed(messages):
                    content = str(getattr(msg, "content", ""))
                    if '"exec_id"' in content:
                        try:
                            exec_id = str(json.loads(content).get("exec_id") or "")
                        except json.JSONDecodeError:
                            pass
                        break
                return AIMessage(
                    content="Record PoC",
                    tool_calls=[
                        {
                            "id": "p2",
                            "name": "record_poc_result",
                            "args": {
                                "finding_id": fid,
                                "outcome": "reproduced",
                                "exec_ids": [exec_id] if exec_id else [],
                                "poc_command": "echo EXPLOIT_OK",
                                "raw_output": "EXPLOIT_OK",
                                "summary": "reproduced",
                            },
                        }
                    ],
                    usage_metadata=_usage(),
                )
            return AIMessage(
                content="PoC done",
                tool_calls=[{"id": "p3", "name": "agent_finish", "args": {"summary": "done"}}],
                usage_metadata=_usage(),
            )

        if "ValidationVerifier" in first_line:
            if self.step < 200:
                self.step = 200
                fid = json.loads(str(messages[1].content))["finding_ids"][0]
                return AIMessage(
                    content="Confirm",
                    tool_calls=[
                        {
                            "id": "v1",
                            "name": "submit_validation_verdict",
                            "args": {"finding_id": fid, "verdict": "confirmed", "rationale": "exec verified"},
                        }
                    ],
                    usage_metadata=_usage(),
                )
            return AIMessage(
                content="Verify done",
                tool_calls=[{"id": "v2", "name": "agent_finish", "args": {"summary": "done"}}],
                usage_metadata=_usage(),
            )

        return AIMessage(content="done", usage_metadata=_usage())


class _TrackingFakeDocker:
    def __init__(self) -> None:
        self.build_count = 0
        self.labels_seen: list[dict[str, str]] = []
        self.removed_images: list[str] = []
        self.images: dict[str, dict[str, Any]] = {}

    def preflight(self) -> dict[str, Any]:
        return {"available": True, "server_version": "28.4.0", "local_images": ["python:3.12-slim"], "mirror": ""}

    def build_image(
        self,
        dockerfile: Path,
        context_dir: Path,
        image_tag: str,
        *,
        timeout: int = 600,
        labels: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self.build_count += 1
        self.labels_seen.append(dict(labels or {}))
        image_id = f"sha256:img-{self.build_count:04d}"
        self.images[image_tag] = {
            "tag": image_tag,
            "ref": image_tag,
            "image_id": image_id,
            "size_bytes": 128 * 1024 * 1024,
            "size_human": "128.0MB",
            "run_id": (labels or {}).get("yasa.run_id", ""),
        }
        return {
            "ok": True,
            "returncode": 0,
            "text": f"built {image_tag}",
            "image_id": image_id,
            "size_bytes": 128 * 1024 * 1024,
            "size_human": "128.0MB",
        }

    def inspect_image_id(self, image_tag: str) -> str | None:
        info = self.images.get(image_tag)
        return str(info["image_id"]) if info else None

    def inspect_image_info(self, image_tag: str) -> dict[str, Any]:
        return dict(self.images.get(image_tag) or {})

    def run_in_container(
        self, image_tag: str, command: str, *, network: str = "none", timeout: int = 120, run_id: str = ""
    ) -> dict[str, Any]:
        return {"ok": True, "returncode": 0, "text": f"OK: {command}"}

    def remove_image(self, image_ref: str) -> dict[str, Any]:
        self.removed_images.append(image_ref)
        self.images.pop(image_ref, None)
        return {"ok": True, "returncode": 0, "text": f"Untagged: {image_ref}"}

    def list_managed_images(self, *, run_id: str | None = None) -> list[dict[str, Any]]:
        out = []
        for info in self.images.values():
            if run_id and info.get("run_id") != run_id:
                continue
            out.append(
                {
                    "tag": info["tag"],
                    "ref": info["ref"],
                    "image_id": info["image_id"],
                    "size": info["size_human"],
                }
            )
        return out


def _make_repo(root: Path) -> Path:
    repo = root / "demo"
    (repo / "app").mkdir(parents=True)
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    (repo / "app" / "views.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
    return repo


class TestPostEvalRegressions(unittest.TestCase):
    def test_wind_down_notice_and_terminal_tool_grace_call_preserve_prefix(self) -> None:
        finished: dict[str, str] = {}

        def explore(n: int) -> dict[str, Any]:
            return {"explored": n}

        def finish_task(summary: str) -> dict[str, Any]:
            finished["summary"] = summary
            return {"status": "ok"}

        model = _WindDownAndGraceModel(obey_grace=True)
        session = AgentSession(
            session_id="s-grace",
            name="GraceTest",
            role="test",
            stage="test",
            model=model,
            system_prompt="System prompt",
            tools=[
                StructuredTool.from_function(func=explore, name="explore", description="Explore item."),
                StructuredTool.from_function(func=finish_task, name="finish_task", description="Finish task."),
            ],
            stop_tools=("finish_task",),
        )
        res = asyncio.run(
            session.run_turn("Do work", max_rounds=5, max_model_calls=12, finalize_on_exhaustion=True)
        )
        # Grace call succeeded and converted exhaustion into finish_tool
        self.assertEqual(res.stop_reason, "finish_tool")
        self.assertEqual(res.stopped_by_tool, "finish_task")
        self.assertEqual(finished.get("summary"), "grace ok")

        # Wind-down notice was injected exactly once before exhaustion
        wind_down_msgs = [
            m for m in res.messages if isinstance(m, HumanMessage) and "[Budget Notice]" in str(m.content)
        ]
        self.assertEqual(len(wind_down_msgs), 1)
        self.assertIn("finish_task", str(wind_down_msgs[0].content))

        # Prefix remained strictly append-only (first 2 messages identical across all calls)
        self.assertGreaterEqual(len(model.seen_messages), 5)
        for call_msgs in model.seen_messages:
            self.assertEqual(call_msgs[0].content, "System prompt")
            self.assertEqual(call_msgs[1].content, "Do work")

        # Grace call bound ONLY the stop_tool (not explore)
        self.assertIn(["finish_task"], model.bound_tool_sets)

    def test_validate_auto_finalizes_ready_env_cleans_superseded_image_and_respects_cleanup_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_repo(root)
            settings_keep = Settings(docker=DockerSettings(docker_cleanup="keep"))
            state = create_run(repo, root / "runs", settings_keep)
            for stage_name in ("init", "discover", "audit"):
                state = {**state, **record_stage(stage_name, state, status="complete", message="ok")}

            with WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite") as ws:
                fid = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=1,
                    line_end=2,
                    source_sink=["a", "b"],
                    description="desc",
                    evidence_refs=["source:app/views.py:1-2"],
                )["finding_id"]
                ws.submit_static_verdict(finding_id=fid, verdict="confirmed", confidence="high", rationale="ok")

            # Case 1: keep policy + 2 builds + agent hits round_limit without calling record_environment_ready
            docker = _TrackingFakeDocker()
            ctx = RunContext(
                settings=settings_keep,
                model=_EnvBuildAndSmokeThenExhaustModel(rebuild_twice=True),
                docker=docker,
                yasa_mcp=object(),
                skip_yasa_init=True,
            )
            upd = validate_stage(state, runtime=Runtime(context=ctx))
            self.assertEqual(upd["validation"]["status"], "complete")
            self.assertEqual(upd["validation"]["counts"]["confirmed"], 1)
            env = upd["environment"]
            self.assertTrue(env["ready"])
            self.assertTrue(env["auto_finalized"])
            self.assertFalse(env["cleaned_up"])
            self.assertEqual(env["size_human"], "128.0MB")
            self.assertIn("docker rmi ", env["cleanup_command"])
            # Superseded build #1 image_id was removed automatically on build #2
            self.assertEqual(docker.removed_images, ["sha256:img-0001"])
            self.assertEqual(docker.labels_seen[-1]["yasa.run_id"], state["run_id"])

            # Verify cleanup CLI helper removes the retained image for this run
            save_state({**state, **upd})
            dry = run_cleanup(Path(state["run_file"]), dry_run=True, docker_override=docker)
            self.assertEqual(len(dry["candidates"]), 1)
            self.assertEqual(dry["removed"], [])

            cleaned = run_cleanup(Path(state["run_file"]), docker_override=docker)
            self.assertEqual(cleaned["status"], "complete")
            self.assertEqual(len(cleaned["removed"]), 1)
            self.assertTrue(load_state(Path(state["run_file"]))["environment"]["cleaned_up"])

            # Case 2: on_complete policy removes image automatically when complete & deferred_count == 0
            docker2 = _TrackingFakeDocker()
            settings_auto = Settings(docker=DockerSettings(docker_cleanup="on_complete"))
            state2 = create_run(repo, root / "runs2", settings_auto)
            for stage_name in ("init", "discover", "audit"):
                state2 = {**state2, **record_stage(stage_name, state2, status="complete", message="ok")}
            with WorkspaceStore(Path(state2["run_file"]).parent / "workspace.sqlite") as ws:
                fid2 = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=1,
                    line_end=2,
                    source_sink=["a", "b"],
                    description="desc",
                    evidence_refs=["source:app/views.py:1-2"],
                )["finding_id"]
                ws.submit_static_verdict(finding_id=fid2, verdict="confirmed", confidence="high", rationale="ok")
            ctx2 = RunContext(
                settings=settings_auto,
                model=_EnvBuildAndSmokeThenExhaustModel(rebuild_twice=False),
                docker=docker2,
                yasa_mcp=object(),
                skip_yasa_init=True,
            )
            upd2 = validate_stage(state2, runtime=Runtime(context=ctx2))
            self.assertEqual(upd2["validation"]["status"], "complete")
            self.assertTrue(upd2["environment"]["cleaned_up"])
            self.assertIn(upd2["environment"]["image_tag"], docker2.removed_images)

            # Case 3: explicit finish_environment(reason=...) is NEVER auto-finalized as ready
            docker3 = _TrackingFakeDocker()
            state3 = create_run(repo, root / "runs3", settings_keep)
            for stage_name in ("init", "discover", "audit"):
                state3 = {**state3, **record_stage(stage_name, state3, status="complete", message="ok")}
            with WorkspaceStore(Path(state3["run_file"]).parent / "workspace.sqlite") as ws:
                fid3 = ws.record_finding(
                    title="SSRF",
                    cwe_id="CWE-918",
                    category="ssrf",
                    severity="high",
                    file_path="app/views.py",
                    line_start=1,
                    line_end=2,
                    source_sink=["a", "b"],
                    description="desc",
                    evidence_refs=["source:app/views.py:1-2"],
                )["finding_id"]
                ws.submit_static_verdict(finding_id=fid3, verdict="confirmed", confidence="high", rationale="ok")
            ctx3 = RunContext(
                settings=settings_keep,
                model=_EnvBuildAndSmokeThenExhaustModel(call_finish_blocked=True),
                docker=docker3,
                yasa_mcp=object(),
                skip_yasa_init=True,
            )
            upd3 = validate_stage(state3, runtime=Runtime(context=ctx3))
            self.assertEqual(upd3["validation"]["status"], "blocked")
            self.assertFalse(upd3["environment"]["ready"])

    def test_docker_timeout_force_removes_named_container(self) -> None:
        calls: list[list[str]] = []

        def _fake_subprocess_run(argv: list[str], **kwargs: Any) -> Any:
            calls.append(list(argv))
            if argv[1] == "run":
                raise subprocess.TimeoutExpired(cmd=argv, timeout=10)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        rt = DockerRuntime(docker_bin="docker")
        with patch("yasa_vulnagent.stages.validate.docker_env.subprocess.run", side_effect=_fake_subprocess_run):
            res = rt.run_in_container("demo:latest", "sleep 999", timeout=10, run_id="run-1")
        self.assertFalse(res["ok"])
        self.assertEqual(len(calls), 2)
        run_cmd, rm_cmd = calls
        name_idx = run_cmd.index("--name") + 1
        container_name = run_cmd[name_idx]
        self.assertEqual(rm_cmd, ["docker", "rm", "-f", container_name])

    def test_cli_exit_codes_for_run_discover_audit_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            run_file = repo / "run.json"
            run_file.write_text("{}", encoding="utf-8")

            with patch("yasa_vulnagent.cli.run", return_value={"status": "blocked"}):
                self.assertEqual(cli.main(["run", str(repo), "--no-dashboard"]), 1)
            with patch("yasa_vulnagent.cli.run", return_value={"status": "partial"}):
                self.assertEqual(cli.main(["run", str(repo), "--no-dashboard"]), 0)
            with patch("yasa_vulnagent.cli.run", return_value={"status": "complete"}):
                self.assertEqual(cli.main(["run", str(repo), "--no-dashboard"]), 0)

            with patch("yasa_vulnagent.cli.run_discover", return_value={"discover": {"status": "blocked"}}):
                self.assertEqual(cli.main(["discover", "--run-file", str(run_file)]), 1)
            with patch("yasa_vulnagent.cli.run_audit", return_value={"audit": {"status": "failed"}}):
                self.assertEqual(cli.main(["audit", "--run-file", str(run_file)]), 1)
            with patch("yasa_vulnagent.cli.run_cleanup", return_value={"status": "complete", "removed": []}):
                self.assertEqual(cli.main(["cleanup", "--all", "--dry-run"]), 0)

    def test_transcript_jsonl_stays_valid_json_with_code_quotes_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            transcript_dir = Path(tmp) / "sessions"
            secret = "sk-1234567890abcdefghijklmnop"
            tricky_snippet = (
                'DISCORD_CLIENT_SECRET = os.getenv("DISCORD_CLIENT_SECRET")\n'
                'api_key = request.headers["X-Api-Key"]\n'
                f'curl -d "csrfmiddlewaretoken=abcdef123456" -H "Authorization: Bearer {secret}"\n'
            )

            class _TrickyModel:
                model_name = "deepseek-flash"

                def bind_tools(self, tools: list[Any]) -> "_TrickyModel":
                    return self

                def invoke(self, messages: list[Any]) -> AIMessage:
                    return AIMessage(content=tricky_snippet, usage_metadata=_usage())

            session = AgentSession(
                session_id="json-safe",
                name="JsonSafe",
                role="test",
                stage="test",
                model=_TrickyModel(),
                system_prompt="sys",
                tools=[],
                transcript_dir=transcript_dir,
            )
            asyncio.run(session.run_turn(f"Check {tricky_snippet}", max_rounds=2))
            lines = (transcript_dir / "json-safe.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 3)
            for line in lines:
                parsed = json.loads(line)  # MUST NOT raise JSONDecodeError!
                self.assertIsInstance(parsed, dict)
            joined = "\n".join(lines)
            self.assertNotIn(secret, joined)
            self.assertIn("REDACTED", joined)

    def test_docker_cleanup_setting_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text("VALIDATE_DOCKER_CLEANUP=on_complete\n", encoding="utf-8")
            settings = load_settings(env_file=env_file)
            self.assertEqual(settings.docker.docker_cleanup, "on_complete")

            env_file.write_text("VALIDATE_DOCKER_CLEANUP=invalid_mode\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_settings(env_file=env_file)

    def test_step_budget_exhaustion_triggers_terminal_tool_grace_call(self) -> None:
        finished: dict[str, str] = {}

        def explore(n: int) -> dict[str, Any]:
            return {"explored": n}

        def finish_task(summary: str) -> dict[str, Any]:
            finished["summary"] = summary
            return {"status": "ok"}

        model = _WindDownAndGraceModel(obey_grace=True)
        session = AgentSession(
            session_id="s-step-budget",
            name="StepBudgetTest",
            role="test",
            stage="test",
            model=model,
            system_prompt="System prompt",
            tools=[
                StructuredTool.from_function(func=explore, name="explore", description="Explore item."),
                StructuredTool.from_function(func=finish_task, name="finish_task", description="Finish task."),
            ],
            stop_tools=("finish_task",),
        )
        res = asyncio.run(
            session.run_turn("Do work", max_rounds=10, max_model_calls=2, finalize_on_exhaustion=True)
        )
        self.assertEqual(res.stop_reason, "finish_tool")
        self.assertEqual(res.stopped_by_tool, "finish_task")
        self.assertEqual(finished.get("summary"), "grace ok")
        self.assertIn(["finish_task"], model.bound_tool_sets)

    def test_cleanup_rejects_missing_run_id_and_skips_replaced_image_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docker = _TrackingFakeDocker()
            docker.images["yasa-validate-other:latest"] = {
                "tag": "yasa-validate-other:latest",
                "ref": "yasa-validate-other:latest",
                "image_id": "sha256:other1111",
                "size_bytes": 100,
                "size_human": "100B",
                "run_id": "other-run",
            }
            docker.images["yasa-validate-old:latest"] = {
                "tag": "yasa-validate-old:latest",
                "ref": "yasa-validate-old:latest",
                "image_id": "sha256:replacement",
                "size_bytes": 100,
                "size_human": "100B",
                "run_id": "different-run",
            }

            # Case 1: missing run_id in run.json must raise ValueError and never list/remove other runs' images
            bad_run = root / "empty_run.json"
            bad_run.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                run_cleanup(bad_run, dry_run=True, docker_override=docker)
            self.assertEqual(docker.removed_images, [])

            # Case 2: tag now points to sha256:replacement while run.json recorded sha256:original -> must NOT include
            stale_run = root / "stale_run.json"
            stale_run.write_text(
                json.dumps(
                    {
                        "run_id": "old-run",
                        "environment": {
                            "image_tag": "yasa-validate-old:latest",
                            "image_id": "sha256:original",
                        },
                    }
                ),
                encoding="utf-8",
            )
            dry = run_cleanup(stale_run, dry_run=True, docker_override=docker)
            self.assertEqual(dry["candidates"], [])

            # Case 3: tag changes right before removal -> pre-removal recheck blocks deletion
            class _MutatingTagDocker(_TrackingFakeDocker):
                def __init__(self) -> None:
                    super().__init__()
                    self.inspected = 0

                def inspect_image_id(self, image_tag: str) -> str | None:
                    self.inspected += 1
                    return "sha256:original" if self.inspected == 1 else "sha256:replaced-midflight"

            mut_docker = _MutatingTagDocker()
            res = run_cleanup(stale_run, dry_run=False, docker_override=mut_docker)
            self.assertEqual(res["removed"], [])
            self.assertEqual(len(res["failed"]), 1)
            self.assertIn("mismatch", res["failed"][0]["error"])
            self.assertEqual(mut_docker.removed_images, [])


if __name__ == "__main__":
    unittest.main()
