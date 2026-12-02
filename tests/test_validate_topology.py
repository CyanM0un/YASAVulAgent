"""Tests for cross-project build recipes, clean preflight, zero-budget probes, and persistent sidecar topology."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage

from yasa_vulnagent.agent.usage import UsageRecorder
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import DockerSettings, Settings
from yasa_vulnagent.stages.validate.docker_env import DockerRuntime
from yasa_vulnagent.stages.validate.environment import _prepare_environment
from yasa_vulnagent.stages.validate.node import run_stage as validate_run_stage
from yasa_vulnagent.stages.validate.recipes import BuildRecipeStore, infer_language_and_build_tool
from yasa_vulnagent.storage import create_run
from yasa_vulnagent.workflow.state import RunContext


class _ScriptedModel:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.seen_prompts: list[str] = []
        self.model_name = "fake-model"

    def bind_tools(self, tools: Any) -> "_ScriptedModel":
        return self

    def invoke(self, messages: list[Any]) -> Any:
        if len(messages) >= 2:
            self.seen_prompts.append(str(getattr(messages[1], "content", "")))
        if not self._responses:
            return AIMessage(content="done")
        return self._responses.pop(0)


class ValidateTopologyTests(unittest.TestCase):
    def test_cross_project_build_recipe_persists_and_injects_for_same_language(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recipe_dir = root / "recipes-root"
            store = BuildRecipeStore(recipe_dir)

            lang, tool = infer_language_and_build_tool(
                {"languages": {"java": 200}, "manifests": ["build.gradle"]}
            )
            self.assertEqual((lang, tool), ("java", "gradle"))

            saved = store.record_recipe(
                language="java",
                build_tool="gradle",
                source_repo="halo",
                dockerfile_content="FROM debian:12-slim\nRUN apt-get update && apt-get install -y openjdk-17-jdk\n",
                smoke_command="java -version",
                runtime_notes="apt mirror works cleanly",
                limitations=["offline maven repo"],
                build_arg_keys=["HTTP_PROXY"],
            )
            self.assertIsNotNone(saved)
            self.assertEqual(saved["base_images"], ["debian:12-slim"])
            self.assertTrue((recipe_dir / "recipes" / "java.md").is_file())

            # Different Java project looks up reference recipes
            refs = store.lookup_reference_recipes(language="java", build_tool="gradle", exclude_repo="traccar")
            self.assertEqual(len(refs), 1)
            self.assertEqual(refs[0]["source_repo"], "halo")

            # Verify EnvironmentAgent receives reference_build_recipes in its initial prompt
            repo = root / "traccar"
            repo.mkdir()
            (repo / "build.gradle").write_text("plugins { id 'java' }\n", encoding="utf-8")
            (repo / "App.java").write_text("class App {}\n", encoding="utf-8")
            ws = WorkspaceStore(root / "workspace.sqlite")

            class _FakeDocker:
                def preflight(self) -> dict[str, Any]:
                    return {"available": True, "server_version": "28.0", "local_images": ["debian:12-slim"]}

                def inspect_image_id(self, ref: str) -> str | None:
                    return "sha256:deb12" if ref == "debian:12-slim" else None

                def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, **kwargs: Any) -> dict[str, Any]:
                    return {"ok": True, "returncode": 0, "image_id": "sha256:new123", "text": "ok"}

                def run_in_container(self, image_tag: str, command: str, **kwargs: Any) -> dict[str, Any]:
                    return {"ok": True, "returncode": 0, "text": "openjdk 17"}

            model = _ScriptedModel(
                [
                    AIMessage(content="", tool_calls=[{"id": "b1", "name": "build_docker_image", "args": {"dockerfile_content": "FROM debian:12-slim\n"}}]),
                    AIMessage(content="", tool_calls=[{"id": "r1", "name": "run_in_container", "args": {"command": "java -version"}}]),
                    AIMessage(content="", tool_calls=[{"id": "ok", "name": "record_environment_ready", "args": {"smoke_summary": "ok"}}]),
                ]
            )
            settings = Settings(docker=DockerSettings(env_cache_mode="off", recipe_dir=str(recipe_dir)))
            ctx = RunContext(settings=settings, model=model, usage=UsageRecorder())
            env_state, _ = asyncio.run(
                _prepare_environment(
                    repository=repo,
                    run_id="run-tr",
                    artifact_dir=root / "val",
                    env_mode="build",
                    env_cache_mode="off",
                    context=ctx,
                    workspace=ws,
                    usage=ctx.usage,  # type: ignore[arg-type]
                    docker=_FakeDocker(),  # type: ignore[arg-type]
                    model=model,
                    deadline=10**12,
                    read_cache=None,  # type: ignore[arg-type]
                    tool_store=None,  # type: ignore[arg-type]
                    semaphore=asyncio.Semaphore(2),
                )
            )
            self.assertTrue(env_state["ready"])
            first_prompt = json.loads(model.seen_prompts[0])
            self.assertIn("reference_build_recipes", first_prompt)
            self.assertEqual(first_prompt["reference_build_recipes"][0]["source_repo"], "halo")
            ws.close()

    def test_preflight_filters_managed_clutter(self) -> None:
        runtime = DockerRuntime()
        fake_images = [f"yasa-validate-old-{i}:latest" for i in range(35)] + [
            "n132/arvo:1234-vul",
            "debian:12-slim",
            "php:8.2-cli",
        ]

        def _fake_exec(args: list[str], **kwargs: Any) -> dict[str, Any]:
            if args[:1] == ["info"]:
                return {"ok": True, "returncode": 0, "text": "28.4.0"}
            if args[:1] == ["images"]:
                return {"ok": True, "returncode": 0, "text": "\n".join(fake_images)}
            return {"ok": False, "returncode": 1, "text": ""}

        runtime._exec = _fake_exec  # type: ignore[method-assign]
        pf = runtime.preflight()
        self.assertTrue(pf["available"])
        self.assertEqual(pf["clean_base_images"], ["debian:12-slim", "php:8.2-cli"])
        self.assertEqual(pf["local_images"][:2], ["debian:12-slim", "php:8.2-cli"])
        self.assertEqual(pf["managed_image_count"], 36)

    def test_probe_local_image_does_not_consume_build_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
            ws = WorkspaceStore(root / "workspace.sqlite")

            class _FakeDocker:
                def __init__(self) -> None:
                    self.builds = 0
                    self.runs = 0

                def preflight(self) -> dict[str, Any]:
                    return {"available": True, "server_version": "28.0", "local_images": ["python:3.12-slim"]}

                def inspect_image_id(self, ref: str) -> str | None:
                    return "sha256:py312" if ref in {"python:3.12-slim", "yasa-validate-repo-run1:latest"} else None

                def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, **kwargs: Any) -> dict[str, Any]:
                    self.builds += 1
                    return {"ok": True, "returncode": 0, "image_id": f"sha256:b{self.builds}", "text": "ok"}

                def run_in_container(self, image_tag: str, command: str, **kwargs: Any) -> dict[str, Any]:
                    self.runs += 1
                    return {"ok": True, "returncode": 0, "text": "python 3.12"}

            docker = _FakeDocker()
            # 3 probes + 4 builds (all 4 allowed!) -> smoke -> ready
            model = _ScriptedModel(
                [
                    AIMessage(content="", tool_calls=[{"id": "p1", "name": "probe_local_image", "args": {"image_ref": "python:3.12-slim", "command": "python3 --version"}}]),
                    AIMessage(content="", tool_calls=[{"id": "p2", "name": "probe_local_image", "args": {"image_ref": "python:3.12-slim", "command": "which curl"}}]),
                    AIMessage(content="", tool_calls=[{"id": "p3", "name": "probe_local_image", "args": {"image_ref": "python:3.12-slim", "command": "cat /etc/os-release"}}]),
                    AIMessage(content="", tool_calls=[{"id": "b1", "name": "build_docker_image", "args": {"dockerfile_content": "FROM python:3.12-slim\n"}}]),
                    AIMessage(content="", tool_calls=[{"id": "s1", "name": "run_in_container", "args": {"command": "python3 app.py"}}]),
                    AIMessage(content="", tool_calls=[{"id": "ok", "name": "record_environment_ready", "args": {"smoke_summary": "ok"}}]),
                ]
            )
            settings = Settings(docker=DockerSettings(env_cache_mode="off", env_max_build_attempts=4))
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
            self.assertEqual(env_state["attempts"], 1)  # probes consumed 0 build attempts
            self.assertEqual(docker.builds, 1)
            self.assertEqual(docker.runs, 4)  # 3 probes + 1 smoke
            ws.close()

    def test_internal_network_and_persistent_exec_teardown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "index.php").write_text("<?php echo 'ok';\n", encoding="utf-8")

            settings = Settings(docker=DockerSettings(env_cache_mode="off", allow_sidecar=True))
            state = create_run(repo, root / "runs", settings)
            ws = WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite")
            try:
                f = ws.record_finding(
                    title="IDOR",
                    cwe_id="CWE-639",
                    category="identity_authentication_authorization",
                    severity="high",
                    file_path="index.php",
                    line_start=1,
                    line_end=1,
                    source_sink=["req -> db"],
                    evidence_refs=["source:index.php:1-1"],
                    description="desc",
                )
                ws.submit_static_verdict(
                    finding_id=f["finding_id"],
                    verdict="confirmed",
                    confidence="high",
                    rationale="confirmed",
                    needs_dynamic_validation=True,
                )
                ws.set_kv(
                    "environment_state",
                    {
                        "ready": True,
                        "image_tag": "yasa-validate-repo-test:latest",
                        "image_id": "sha256:appimg",
                        "sidecar_services": [{"name": "db", "image": "mysql:8", "env": {"MYSQL_ROOT_PASSWORD": "x"}}],
                        "startup_command": "php -S 0.0.0.0:8000",
                    },
                )
            finally:
                ws.close()

            class _FakeSidecarDocker:
                def __init__(self) -> None:
                    self.networks_created: list[str] = []
                    self.started: list[tuple[str, str, str]] = []
                    self.execs: list[tuple[str, str]] = []
                    self.torndown: list[tuple[list[str], str]] = []

                def inspect_image_id(self, ref: str) -> str | None:
                    return "sha256:appimg"

                def create_internal_network(self, name: str, *, run_id: str = "") -> dict[str, Any]:
                    self.networks_created.append(name)
                    return {"ok": True, "returncode": 0, "text": name}

                def start_container(self, name: str, image_tag: str, *, network: str = "none", **kwargs: Any) -> dict[str, Any]:
                    self.started.append((name, image_tag, network))
                    return {"ok": True, "returncode": 0, "text": name}

                def exec_in_container(self, container_name: str, command: str, *, timeout: int = 120) -> dict[str, Any]:
                    self.execs.append((container_name, command))
                    return {"ok": True, "returncode": 0, "text": "EXPLOIT_OK"}

                def teardown_session(self, *, containers: list[str], network: str = "") -> None:
                    self.torndown.append((list(containers), network))

            docker = _FakeSidecarDocker()
            fid = f["finding_id"]
            model = _ScriptedModel(
                [
                    # PoC Agent runs inside persistent target container
                    AIMessage(content="", tool_calls=[{"id": "e1", "name": "run_in_container", "args": {"command": "curl -s http://127.0.0.1:8000"}}]),
                    AIMessage(content="", tool_calls=[{"id": "rec", "name": "record_poc_result", "args": {"finding_id": fid, "outcome": "reproduced", "summary": "reproduced via sidecar mysql", "exec_ids": ["exec-0001"]}}]),
                    AIMessage(content="", tool_calls=[{"id": "fin", "name": "agent_finish", "args": {"summary": "done"}}]),
                    # Validation verifier confirms
                    AIMessage(content="", tool_calls=[{"id": "v1", "name": "submit_validation_verdict", "args": {"finding_id": fid, "verdict": "confirmed", "rationale": "verified via trusted exec-0001"}}]),
                    AIMessage(content="", tool_calls=[{"id": "vfin", "name": "agent_finish", "args": {"summary": "done"}}]),
                ]
            )
            ctx = RunContext(settings=settings, model=model, usage=UsageRecorder(), docker=docker)

            class _RuntimeStub:
                def __init__(self, context: RunContext) -> None:
                    self.context = context

            res = validate_run_stage(state, runtime=_RuntimeStub(ctx))  # type: ignore[arg-type]
            self.assertEqual(res["validation"]["status"], "complete")
            self.assertEqual(len(docker.networks_created), 1)
            self.assertEqual(len(docker.started), 2)  # sidecar db + persistent target app
            self.assertEqual(len(docker.execs), 1)
            self.assertEqual(len(docker.torndown), 1)
            self.assertEqual(len(docker.torndown[0][0]), 2)


if __name__ == "__main__":
    unittest.main()
