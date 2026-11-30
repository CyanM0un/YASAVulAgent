"""Unit tests for Stage A systemic pipeline optimizations."""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage

from yasa_vulnagent.agent.artifacts import ToolResultStore
from yasa_vulnagent.agent.toolboxes import ReadCache
from yasa_vulnagent.agent.usage import UsageRecorder
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import DockerSettings, Settings
from yasa_vulnagent.stages.audit.tools import verifier_tools
from yasa_vulnagent.stages.init.scanner import scan_candidate_documents, scan_repo_profile
from yasa_vulnagent.stages.validate.node import _prepare_environment
from yasa_vulnagent.workflow.state import RunContext


class _SeqModel:
    def __init__(self, responses: list[AIMessage]) -> None:
        self.model_name = "deepseek-flash"
        self._responses = list(responses)
        self.calls = 0

    def bind_tools(self, tools: list[Any]) -> "_SeqModel":
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return self._responses[idx]


class _FlakySmokeDocker:
    def __init__(self) -> None:
        self.smoke_calls = 0

    def preflight(self) -> dict[str, Any]:
        return {
            "available": True,
            "server_version": "28.4.0",
            "local_images": ["php:8.1-cli"],
            "mirror": "",
            "build_timeout": 300,
            "configured_build_arg_keys": [],
        }

    def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, *, timeout: int = 300, labels: dict[str, str] | None = None) -> dict[str, Any]:
        return {"ok": True, "image_id": "sha256:abc123", "size_bytes": 1000, "size_human": "1.0KB"}

    def run_in_container(self, image_tag: str, command: str, *, timeout: int = 60, run_id: str = "") -> dict[str, Any]:
        self.smoke_calls += 1
        if self.smoke_calls == 1:
            return {"ok": False, "returncode": 255, "text": "Fatal error: Class not found (missing autoload)"}
        return {"ok": True, "returncode": 0, "text": "SMOKE OK"}


class StageAOptimizationsTests(unittest.TestCase):
    def test_scan_repo_profile_detects_php_manifests_vendor_and_arch_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "composer.json").write_text(
                json.dumps({"require": {"php": ">=8.1", "ext-pdo": "*", "ext-mbstring": "*"}}),
                encoding="utf-8",
            )
            (repo / "vendor" / "guzzle").mkdir(parents=True)
            (repo / "vendor" / "autoload.php").write_text("<?php\n", encoding="utf-8")
            # Third-party Dockerfile inside vendor/ must be excluded
            (repo / "vendor" / "guzzle" / "Dockerfile").write_text("FROM php:8.1\n", encoding="utf-8")
            for rel in (
                "app/Http/Controllers/HomeController.php",
                "app/Policies/UserPolicy.php",
                "app/Events/RealtimeConv.php",
                "app/Console/Commands/LogsMonitor.php",
                "overrides/laravel/Request.php",
            ):
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("<?php\n", encoding="utf-8")

            docs = scan_candidate_documents(repo)
            self.assertTrue(any(d["path"] == "composer.json" for d in docs))

            profile = scan_repo_profile(repo)
            self.assertEqual(profile["languages"].get("php"), 5)
            self.assertEqual(profile["dockerfiles"], [])
            self.assertEqual(profile["runtime_hints"]["php_constraint"], ">=8.1")
            self.assertTrue(profile["runtime_hints"]["vendor_committed"])
            self.assertEqual(profile["runtime_hints"]["php_autoloader"], "vendor/autoload.php")
            self.assertIn("controllers", profile["architecture_dirs"])
            self.assertIn("policies_auth", profile["architecture_dirs"])
            self.assertIn("events_broadcast", profile["architecture_dirs"])
            self.assertIn("jobs_commands", profile["architecture_dirs"])
            self.assertIn("overrides", profile["architecture_dirs"])

    def test_scan_repo_profile_tolerates_malformed_json_shapes(self) -> None:
        for composer_payload, pkg_payload in (
            ("[]", '{"engines": ">=18"}'),
            ('{"require": ["php"]}', "[]"),
            ('{"require": {"php": ["8.1"]}}', '{"engines": {"node": ["18"]}}'),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "composer.json").write_text(composer_payload, encoding="utf-8")
                (repo / "package.json").write_text(pkg_payload, encoding="utf-8")
                profile = scan_repo_profile(repo)
                self.assertNotIn("php_constraint", profile["runtime_hints"])
                self.assertNotIn("node_constraint", profile["runtime_hints"])
                self.assertFalse(profile["runtime_hints"]["vendor_committed"])

    def test_verifier_agent_finish_blocks_when_candidates_remain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(Path(tmp) / "workspace.sqlite")
            try:
                f1 = ws.record_finding(
                    title="Issue 1", cwe_id="CWE-89", category="injection_interpretation",
                    severity="high", file_path="app/A.php", line_start=10, line_end=12,
                    source_sink=[], evidence_refs=[], description="desc1",
                )
                f2 = ws.record_finding(
                    title="Issue 2", cwe_id="CWE-79", category="injection_interpretation",
                    severity="medium", file_path="app/B.php", line_start=20, line_end=22,
                    source_sink=[], evidence_refs=[], description="desc2",
                )
                tools = {t.name: t for t in verifier_tools(ws, allowed_finding_ids={f1["finding_id"], f2["finding_id"]})}
                # Submit only f1 -> agent_finish must reject with f2 listed as missing
                tools["submit_static_verdict"].invoke({
                    "finding_id": f1["finding_id"],
                    "verdict": "confirmed",
                    "confidence": "high",
                    "rationale": "verified",
                })
                early = tools["agent_finish"].invoke({"summary": "done"})
                self.assertIn("error", early)
                self.assertEqual(early["missing_finding_ids"], [f2["finding_id"]])

                # Submit f2 -> agent_finish now succeeds
                tools["submit_static_verdict"].invoke({
                    "finding_id": f2["finding_id"],
                    "verdict": "rejected",
                    "confidence": "high",
                    "rationale": "mitigated",
                })
                done = tools["agent_finish"].invoke({"summary": "all verified"})
                self.assertEqual(done.get("status"), "finished")
            finally:
                ws.close()

    def test_validate_env_post_build_smoke_continuation_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            (repo / "composer.json").write_text('{"require":{"php":">=8.1"}}', encoding="utf-8")
            artifact_dir = tmp_path / "validate"
            artifact_dir.mkdir()
            ws = WorkspaceStore(tmp_path / "workspace.sqlite")
            docker = _FlakySmokeDocker()
            # Primary turn (max_rounds=8): 6 reads + build + 1 failed smoke -> hits round_limit (8),
            # then post-build smoke continuation runs fixed smoke + record_environment_ready!
            responses: list[AIMessage] = []
            for i in range(6):
                responses.append(AIMessage(
                    content="",
                    tool_calls=[{"id": f"r{i}", "name": "list_directory", "args": {"path": "."}}],
                ))
            responses.extend([
                AIMessage(content="", tool_calls=[{"id": "b1", "name": "build_docker_image", "args": {"dockerfile_content": "FROM php:8.1-cli\n"}}]),
                AIMessage(content="", tool_calls=[{"id": "s1", "name": "run_in_container", "args": {"command": "php -r 'require \"app.php\";'"}}]),
                AIMessage(content="", tool_calls=[{"id": "x1", "name": "list_directory", "args": {"path": "."}}]),
                # Finalize call on exhaustion (tool-free)
                AIMessage(content="Image built, smoke still pending", tool_calls=[]),
                # Smoke continuation turn: fixed smoke command -> succeeds, then record_environment_ready
                AIMessage(content="", tool_calls=[{"id": "s2", "name": "run_in_container", "args": {"command": "php -r 'require \"vendor/autoload.php\";'"}}]),
                AIMessage(content="", tool_calls=[{"id": "ok1", "name": "record_environment_ready", "args": {"smoke_summary": "PHP autoload smoke passed"}}]),
            ])
            model = _SeqModel(responses)
            settings = Settings(
                docker=DockerSettings(
                    env_max_rounds=8,
                    env_max_model_calls=12,
                    env_smoke_continuation_rounds=6,
                )
            )
            ctx = RunContext(settings=settings)
            try:
                import time
                env_state, _ = asyncio.run(
                    _prepare_environment(
                        repository=repo,
                        run_id="test-run",
                        artifact_dir=artifact_dir,
                        env_mode="build",
                        context=ctx,
                        workspace=ws,
                        usage=UsageRecorder(None),
                        docker=docker,  # type: ignore[arg-type]
                        model=model,
                        deadline=time.monotonic() + 300,
                        read_cache=ReadCache(),
                        tool_store=ToolResultStore(artifact_dir / "tool-results"),
                        semaphore=asyncio.Semaphore(2),
                    )
                )
                self.assertTrue(env_state["ready"])
                self.assertTrue(env_state["last_build_ok"])
                self.assertTrue(env_state["smoke_ok"])
                self.assertEqual(docker.smoke_calls, 2)
                self.assertIsInstance(ws.get_kv("repo_profile"), dict)
            finally:
                ws.close()


if __name__ == "__main__":
    unittest.main()
