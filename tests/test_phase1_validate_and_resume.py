"""Unit tests for Phase 1 (P0) validate checkpointing, batched verifier, guards, and resume ledger."""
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
from yasa_vulnagent.config import DockerSettings, Settings, load_settings
from yasa_vulnagent.stages.validate.docker_env import DockerRuntime
from yasa_vulnagent.stages.validate.node import (
    _has_reusable_poc,
    _has_reusable_verdict,
    _run_validate_async,
)
from yasa_vulnagent.storage import create_run, finalize_run_state, load_state, mark_failed
from yasa_vulnagent.workflow.state import RunContext


class _StubDocker:
    def __init__(self, image_id: str = "sha256:img-v1") -> None:
        self.image_id = image_id
        self.run_calls: list[str] = []

    def inspect_image_id(self, image_tag: str) -> str:
        return self.image_id

    def run_in_container(self, image_tag: str, command: str, *, timeout: int = 60, run_id: str = "") -> dict[str, Any]:
        self.run_calls.append(command)
        return {"ok": True, "returncode": 0, "text": "POC_OK"}


class _RecordingVerifierModel:
    """Fake model that records prompts and simulates batched + residual ValidationVerifier."""

    def __init__(self, *, skip_one_in_first_batch: bool = False) -> None:
        self.model_name = "deepseek-flash"
        self.skip_one_in_first_batch = skip_one_in_first_batch
        self.poc_invocations = 0
        self.verifier_prompts: list[dict[str, Any]] = []
        self._seen_batches: dict[tuple[str, ...], int] = {}

    def bind_tools(self, tools: list[Any]) -> "_RecordingVerifierModel":
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        sys_text = str(messages[0].content)
        human_text = str(messages[1].content)
        if "long-lived PoCAgent" in sys_text:
            self.poc_invocations += 1
            return AIMessage(
                content="unexpected poc call",
                tool_calls=[{"id": "p1", "name": "agent_finish", "args": {"summary": "done"}}],
            )
        payload = json.loads(human_text)
        fids = tuple(payload["finding_ids"])
        turn = self._seen_batches.get(fids, 0)
        self._seen_batches[fids] = turn + 1
        if turn == 0:
            self.verifier_prompts.append(payload)
            # In residual test, skip the second finding on first multi-item batch so residual pass fires
            to_submit = list(fids[:-1]) if (self.skip_one_in_first_batch and len(fids) > 1 and len(self.verifier_prompts) == 1) else list(fids)
            calls = [
                {
                    "id": f"v-{fid}",
                    "name": "submit_validation_verdict",
                    "args": {
                        "finding_id": fid,
                        "verdict": "confirmed",
                        "rationale": f"Verified {fid} against trusted receipts.",
                    },
                }
                for fid in to_submit
            ]
            return AIMessage(content="submitting verdicts", tool_calls=calls)
        if self.skip_one_in_first_batch and len(fids) > 1 and len(self.verifier_prompts) == 1 and turn == 1:
            # Stop without calling agent_finish to simulate exhaustion on that batch
            return AIMessage(content="stopping early without finishing all")
        return AIMessage(
            content="finishing batch",
            tool_calls=[{"id": f"fin-{len(fids)}-{turn}", "name": "agent_finish", "args": {"summary": "batch done"}}],
        )


class Phase1ValidateAndResumeTests(unittest.TestCase):
    def test_reusable_checkpoint_helpers_respect_hash_image_and_outcome(self) -> None:
        base = {
            "finding_id": "finding-1",
            "content_hash": "hash-a",
            "validation_status": "pending_verify",
            "validation": {
                "finding_content_hash": "hash-a",
                "image_id": "sha256:img1",
                "poc_outcome": "reproduced",
                "exec_ids": ["exec-0001"],
            },
        }
        self.assertTrue(_has_reusable_poc(base, "sha256:img1"))
        self.assertFalse(_has_reusable_poc(base, "sha256:img2"))
        self.assertFalse(_has_reusable_poc({**base, "content_hash": "hash-b"}, "sha256:img1"))
        self.assertFalse(
            _has_reusable_poc(
                {**base, "validation": {**base["validation"], "poc_outcome": "inconclusive"}},
                "sha256:img1",
            )
        )
        self.assertFalse(_has_reusable_verdict(base, "sha256:img1"))

        confirmed = {
            **base,
            "validation_status": "confirmed",
            "validation": {**base["validation"], "verified_content_hash": "hash-a"},
        }
        self.assertTrue(_has_reusable_verdict(confirmed, "sha256:img1"))
        self.assertFalse(_has_reusable_verdict(confirmed, "sha256:img2"))
        self.assertFalse(_has_reusable_verdict({**confirmed, "content_hash": "hash-b"}, "sha256:img1"))

    def test_checkpoint_skips_poc_and_batches_verifier_with_residual_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.php").write_text("<?php echo 1;\n", encoding="utf-8")
            artifact_dir = root / "stages" / "validate"
            artifact_dir.mkdir(parents=True)

            ws = WorkspaceStore(root / "workspace.sqlite")
            try:
                ws.set_kv(
                    "environment_state",
                    {
                        "ready": True,
                        "image_tag": "yasa-validate-demo:latest",
                        "image_id": "sha256:img-v1",
                        "repo_commit": "",
                        "smoke_summary": "PHP 8.1 SQLite smoke OK",
                        "limitations": ["fallback sqlite with empty DB credentials", "44/77 migrations applied"],
                    },
                )
                # Shared non-zero receipt used by f1 and f2 to trigger both nonzero & shared_exec_refs flags
                ex_shared = ws.record_execution(
                    stage="validate.poc",
                    image_tag="yasa-validate-demo:latest",
                    command="php poc.php",
                    returncode=1,
                    ok=False,
                    output="shared output",
                )
                ex_ok = ws.record_execution(
                    stage="validate.poc",
                    image_tag="yasa-validate-demo:latest",
                    command="php poc3.php",
                    returncode=0,
                    ok=True,
                    output="clean output",
                )

                selected = []
                for idx in range(1, 5):
                    saved = ws.record_finding(
                        title=f"Finding {idx}",
                        cwe_id="CWE-863",
                        category="identity_authentication_authorization",
                        severity="high",
                        file_path="app.php",
                        line_start=idx,
                        line_end=idx + 1,
                        source_sink=[],
                        evidence_refs=["source:app.php:1-1"],
                        description=f"desc {idx}",
                    )
                    full = ws.get_finding(saved["finding_id"])
                    assert full is not None
                    eid = ex_shared["exec_id"] if idx in (1, 2) else ex_ok["exec_id"]
                    val_status = "confirmed" if idx == 4 else "pending_verify"
                    ws.update_validation(
                        finding_id=full["finding_id"],
                        validation_status=val_status,
                        payload={
                            "finding_content_hash": full["content_hash"],
                            "verified_content_hash": full["content_hash"] if idx == 4 else "",
                            "image_tag": "yasa-validate-demo:latest",
                            "image_id": "sha256:img-v1",
                            "poc_outcome": "reproduced",
                            "exec_ids": [eid],
                            "trusted_executions": ws.get_executions([eid]),
                        },
                    )
                    selected.append(ws.get_finding(full["finding_id"]))

                model = _RecordingVerifierModel(skip_one_in_first_batch=True)
                docker = _StubDocker(image_id="sha256:img-v1")
                settings = Settings(docker=DockerSettings(verifier_batch_size=2))
                ctx = RunContext(settings=settings, model=model, docker=docker)
                usage = UsageRecorder()

                status, _, _, snaps, _ = asyncio.run(
                    _run_validate_async(
                        repository=repo,
                        run_id="run-1",
                        artifact_dir=artifact_dir,
                        selected=selected,
                        env_mode="reuse",
                        rerun=False,
                        context=ctx,
                        workspace=ws,
                        usage=usage,
                    )
                )

                # PoCAgent completely skipped because all 4 findings already had reusable PoCs
                self.assertEqual(model.poc_invocations, 0)
                self.assertEqual(docker.run_calls, [])
                # f4 was already confirmed, so only f1, f2, f3 entered verifier (2 batches of [2, 1] + 1 residual)
                self.assertEqual(status, "complete")
                session_ids = [s["session_id"] for s in snaps]
                self.assertIn("validate-verifier-1", session_ids)
                self.assertIn("validate-verifier-2", session_ids)
                self.assertIn("validate-verifier-residual", session_ids)
                # Environment limitations propagated to every verifier batch prompt
                for vp in model.verifier_prompts:
                    self.assertEqual(
                        vp["environment_limitations"],
                        ["fallback sqlite with empty DB credentials", "44/77 migrations applied"],
                    )
                # Shared exec_id and non-zero exit flags persisted on f1
                f1_after = ws.get_finding(selected[0]["finding_id"])
                assert f1_after is not None
                self.assertTrue(f1_after["validation"].get("has_nonzero_receipts"))
                self.assertIn(ex_shared["exec_id"], f1_after["validation"].get("shared_exec_refs", {}))
            finally:
                ws.close()

    def test_finalize_run_state_clears_stale_error_and_sums_all_stage_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            state = create_run(repo, root / "runs", Settings())
            failed = mark_failed(state, RuntimeError("model deadline reached during retry"))
            self.assertEqual(failed["error"], "model deadline reached during retry")

            stages_dir = Path(failed["stages_dir"])
            u_init = UsageRecorder()
            u_init.record(
                stage="init",
                task_id="init-root",
                model="deepseek-flash",
                usage={"prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200},
            )
            u_init.write(stages_dir / "init" / "usage.json", stage_prefix="init")

            # Two validate attempts merged into stages/validate/usage.json
            u_val1 = UsageRecorder()
            u_val1.record(
                stage="validate.poc",
                task_id="validate-poc",
                model="deepseek-flash",
                usage={"prompt_tokens": 3000, "completion_tokens": 500, "total_tokens": 3500},
            )
            u_val1.write(stages_dir / "validate" / "usage.json", stage_prefix="validate", merge_existing=True)

            u_val2 = UsageRecorder()
            u_val2.record(
                stage="validate.verify",
                task_id="validate-verifier",
                model="deepseek-flash",
                usage={"prompt_tokens": 800, "completion_tokens": 100, "total_tokens": 900},
            )
            u_val2.write(stages_dir / "validate" / "usage.json", stage_prefix="validate", merge_existing=True)

            merged = finalize_run_state(
                failed,
                {
                    "stages": [
                        {"name": "init", "status": "complete"},
                        {"name": "validate", "status": "partial"},
                    ]
                },
                usage=u_val2,
            )
            self.assertNotIn("error", merged)
            self.assertEqual(merged["status"], "partial")
            self.assertEqual(merged["usage"]["total_tokens"], 1200 + 3500 + 900)
            reloaded = load_state(Path(failed["run_file"]))
            self.assertNotIn("error", reloaded)
            self.assertEqual(reloaded["usage"]["total_tokens"], 5600)

    def test_docker_run_uses_init_flag_and_verifier_batch_size_config(self) -> None:
        captured: list[list[str]] = []
        rt = DockerRuntime()

        def _fake_exec(args: list[str], **kwargs: Any) -> dict[str, Any]:
            captured.append(args)
            return {"ok": True, "returncode": 0, "text": "ok"}

        rt._exec = _fake_exec  # type: ignore[method-assign]
        rt.run_in_container("demo:latest", "echo hi", run_id="r1")
        self.assertEqual(len(captured), 1)
        self.assertIn("--init", captured[0])

        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text("VALIDATE_VERIFIER_BATCH_SIZE=2\n", encoding="utf-8")
            settings = load_settings(env_file=env_file, environ={})
            self.assertEqual(settings.docker.verifier_batch_size, 2)


if __name__ == "__main__":
    unittest.main()
