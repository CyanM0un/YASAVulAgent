"""Unit tests for Phase 3 (P2) cross-run 2-tier env cache, diversity selection, and evaluator refinement."""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from yasa_vulnagent.agent.artifacts import ToolResultStore
from yasa_vulnagent.agent.toolboxes import ReadCache
from yasa_vulnagent.agent.usage import UsageRecorder
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import DockerSettings, Settings, load_settings
from yasa_vulnagent.stages.validate.env_cache import EnvCacheStore, compute_env_fingerprint
from yasa_vulnagent.stages.validate.node import _prepare_environment, _select_findings
from yasa_vulnagent.workflow.state import RunContext

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import evaluate_dataset  # noqa: E402


class _CacheDocker:
    def __init__(self, *, live_images: dict[str, str] | None = None, smoke_ok: bool = True) -> None:
        self.live_images = dict(live_images or {})
        self.smoke_ok = smoke_ok
        self.build_calls: list[str] = []
        self.run_calls: list[tuple[str, str]] = []
        self.removed: list[str] = []

    def preflight(self) -> dict[str, Any]:
        return {"available": True, "server_version": "28.4.0", "local_images": list(self.live_images.keys())}

    def inspect_image_id(self, image_tag: str) -> str | None:
        return self.live_images.get(image_tag)

    def inspect_image_info(self, image_tag: str) -> dict[str, Any]:
        iid = self.live_images.get(image_tag, "")
        return {"image_id": iid, "size_bytes": 1000, "size_human": "1.0KB"} if iid else {}

    def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, *, timeout: int = 300, labels: dict[str, str] | None = None) -> dict[str, Any]:
        self.build_calls.append(image_tag)
        iid = f"sha256:built-{len(self.build_calls)}"
        self.live_images[image_tag] = iid
        return {"ok": True, "image_id": iid, "size_bytes": 1000, "size_human": "1.0KB"}

    def run_in_container(self, image_tag: str, command: str, *, timeout: int = 60, run_id: str = "") -> dict[str, Any]:
        self.run_calls.append((image_tag, command))
        return {"ok": self.smoke_ok, "returncode": 0 if self.smoke_ok else 1, "text": "SMOKE"}

    def remove_image(self, image_ref: str) -> dict[str, Any]:
        self.removed.append(image_ref)
        self.live_images.pop(image_ref, None)
        return {"ok": True}


class _FailIfCalledModel:
    model_name = "deepseek-flash"

    def bind_tools(self, tools: list[Any]) -> "_FailIfCalledModel":
        return self

    def invoke(self, messages: list[Any]) -> Any:
        raise AssertionError("EnvAgent model must not be called on hot/warm cache hit")


class Phase3EnvCacheAndSelectionTests(unittest.TestCase):
    def test_env_cache_hot_image_warm_recipe_and_lru_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "demo-php"
            repo.mkdir()
            (repo / "composer.json").write_text('{"require":{"php":">=8.1"}}', encoding="utf-8")
            cache_dir = root / "env-cache"
            store = EnvCacheStore(cache_dir)

            fp = compute_env_fingerprint(repo)
            self.assertTrue(fp["cacheable"])
            saved = store.save(
                fp,
                image_tag="yasa-validate-demo:cached",
                image_id="sha256:hot123",
                size_bytes=2048,
                size_human="2.0KB",
                dockerfile_content="FROM php:8.1-cli\nCOPY . /app\n",
                smoke_command="php -v",
                smoke_summary="PHP 8.1 OK",
                runtime_recipe="Run php -S 0.0.0.0:8080",
                limitations=["fallback sqlite"],
            )
            self.assertIsNotNone(saved)
            self.assertEqual(saved["quality"], "degraded")

            # 1. Layer 1: Hot image hit -> 0 builds, 0 EnvAgent calls, Verify-on-Load runs smoke_command
            ws1 = WorkspaceStore(root / "ws1.sqlite")
            try:
                docker_hot = _CacheDocker(live_images={"yasa-validate-demo:cached": "sha256:hot123"})
                settings = Settings(
                    docker=DockerSettings(env_cache_mode="auto", env_cache_dir=str(cache_dir))
                )
                ctx = RunContext(settings=settings, model=_FailIfCalledModel(), docker=docker_hot)
                env_state, snap = asyncio.run(
                    _prepare_environment(
                        repository=repo,
                        run_id="run-hot",
                        artifact_dir=root / "art1",
                        env_mode="auto",
                        env_cache_mode="auto",
                        context=ctx,
                        workspace=ws1,
                        usage=UsageRecorder(),
                        docker=docker_hot,
                        model=_FailIfCalledModel(),
                        deadline=1e12,
                        read_cache=ReadCache(),
                        tool_store=ToolResultStore(root / "tr1"),
                        semaphore=asyncio.Semaphore(2),
                    )
                )
                self.assertTrue(env_state["ready"])
                self.assertEqual(env_state["cache_hit"], "hot_image")
                self.assertEqual(env_state["limitations"], ["fallback sqlite"])
                self.assertIsNone(snap)
                self.assertEqual(docker_hot.build_calls, [])
                self.assertEqual(docker_hot.run_calls, [("yasa-validate-demo:cached", "php -v")])
            finally:
                ws1.close()

            # 2. Layer 2: Image missing locally -> deterministic warm Dockerfile rebuild + Verify-on-Load
            ws2 = WorkspaceStore(root / "ws2.sqlite")
            try:
                docker_warm = _CacheDocker(live_images={})
                settings = Settings(
                    docker=DockerSettings(env_cache_mode="auto", env_cache_dir=str(cache_dir))
                )
                ctx = RunContext(settings=settings, model=_FailIfCalledModel(), docker=docker_warm)
                env_state2, snap2 = asyncio.run(
                    _prepare_environment(
                        repository=repo,
                        run_id="run-warm",
                        artifact_dir=root / "art2",
                        env_mode="auto",
                        env_cache_mode="auto",
                        context=ctx,
                        workspace=ws2,
                        usage=UsageRecorder(),
                        docker=docker_warm,
                        model=_FailIfCalledModel(),
                        deadline=1e12,
                        read_cache=ReadCache(),
                        tool_store=ToolResultStore(root / "tr2"),
                        semaphore=asyncio.Semaphore(2),
                    )
                )
                self.assertTrue(env_state2["ready"])
                self.assertEqual(env_state2["cache_hit"], "warm_recipe")
                self.assertIsNone(snap2)
                self.assertEqual(len(docker_warm.build_calls), 1)
                self.assertEqual(docker_warm.run_calls[0][1], "php -v")
            finally:
                ws2.close()

            # 3. LRU prune evicts oldest image while preserving Dockerfile recipe
            fp_old = {**fp, "env_key": "old-key-1111111111111111"}
            store.save(
                fp_old,
                image_tag="yasa-validate-old:latest",
                image_id="sha256:old999",
                dockerfile_content="FROM alpine:3.19\n",
                smoke_command="true",
            )
            # Make old-key older than fp in index
            idx = json.loads(store.index_file.read_text(encoding="utf-8"))
            idx["entries"]["old-key-1111111111111111"]["last_used_at"] = "2020-01-01T00:00:00+00:00"
            store.index_file.write_text(json.dumps(idx), encoding="utf-8")

            docker_prune = _CacheDocker(live_images={"yasa-validate-old:latest": "sha256:old999"})
            pruned = store.prune(docker_prune, max_images=1, ttl_days=30)
            self.assertEqual(len(pruned["removed"]), 1)
            self.assertEqual(pruned["removed"][0]["env_key"], "old-key-1111111111111111")
            self.assertIn("yasa-validate-old:latest", docker_prune.removed)
            # Recipe Dockerfile is preserved even after Docker image eviction
            self.assertTrue(store.dockerfile_path("old-key-1111111111111111").is_file())

    def test_diversity_selection_and_unvalidated_only_batching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(Path(tmp) / "workspace.sqlite")
            try:
                ids: list[str] = []
                # 3 findings in same (file_path, cwe_id) + 2 findings in distinct files/CWEs
                specs = [
                    ("app/A.php", "CWE-863", "high", "A1"),
                    ("app/A.php", "CWE-863", "high", "A2"),
                    ("app/A.php", "CWE-863", "high", "A3"),
                    ("app/B.php", "CWE-79", "medium", "B1"),
                    ("app/C.php", "CWE-918", "low", "C1"),
                ]
                for idx, (fp, cwe, sev, title) in enumerate(specs, start=1):
                    saved = ws.record_finding(
                        title=title,
                        cwe_id=cwe,
                        category="identity_authentication_authorization",
                        severity=sev,
                        file_path=fp,
                        line_start=idx * 10,
                        line_end=idx * 10 + 5,
                        source_sink=[],
                        evidence_refs=[],
                        description=title,
                    )
                    ws.submit_static_verdict(
                        finding_id=saved["finding_id"],
                        verdict="needs_validation",
                        confidence="high",
                        rationale="ok",
                    )
                    ids.append(saved["finding_id"])

                # With max_findings=3, diversity round-robin must pick 1 from A, 1 from B, 1 from C (not 3 from A!)
                batch1, total1, _ = _select_findings(ws, max_findings=3)
                self.assertEqual(total1, 5)
                self.assertEqual({f["file_path"] for f in batch1}, {"app/A.php", "app/B.php", "app/C.php"})

                # Mark batch1 confirmed -> --unvalidated-only must select the remaining 2 deferred findings
                for f in batch1:
                    ws.update_validation(finding_id=f["finding_id"], validation_status="confirmed", payload={})
                batch2, total2, _ = _select_findings(ws, max_findings=3, unvalidated_only=True)
                self.assertEqual(total2, 2)
                self.assertEqual(len(batch2), 2)
                self.assertTrue(all(f["file_path"] == "app/A.php" for f in batch2))
            finally:
                ws.close()

    def test_evaluator_adjacent_authz_cwe_auto_matches_at_exact_primary_lines_and_tracks_env_limited(self) -> None:
        cve = {
            "cve_id": "CVE-2026-62852",
            "cwe_ids": ["CWE-200", "CWE-639", "CWE-862"],
            "yasa_category": "secrets_sensitive_data",
            "vuln_group": "info_leak",
            "vulnerable_locations": [
                {"file_path": "app/Events/RealtimeConvNewThread.php", "line_ranges": [[88, 103]]},
            ],
        }
        finding = {
            "finding_id": "finding-214b",
            "title": "Realtime thread delivery bypasses only-assigned restriction",
            "cwe_id": "CWE-863",
            "category": "identity_authentication_authorization",
            "file_path": "app/Events/RealtimeConvNewThread.php",
            "line_start": 88,
            "line_end": 117,
            "source_sink": [],
            "evidence_refs": ["source:app/Events/RealtimeConvNewThread.php:88-117"],
            "description": "Mailbox-only check",
            "status": "confirmed",
            "validation_status": "inconclusive",
            "blocker_kind": "environment_limited",
        }
        level, score, _ = evaluate_dataset.score_finding_against_cve(finding, cve)
        self.assertEqual(level, "auto_matched")
        self.assertEqual(score, 85)

        res = evaluate_dataset.evaluate_project_findings(
            project={"id": "freescout", "language": "PHP"},
            gt_doc={"project_id": "freescout", "cves": [cve]},
            findings=[finding],
            triage_map={},
            stage_mode="audit_all",
        )
        self.assertEqual(res["matched_cve_tp"], 1)
        self.assertEqual(res["environment_limited_findings"], 1)

    def test_phase3_env_cache_settings_parse_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "VALIDATE_MAX_FINDINGS=12\n"
                "VALIDATE_ENV_CACHE_MODE=refresh\n"
                "VALIDATE_ENV_CACHE_MAX_IMAGES=5\n"
                "VALIDATE_ENV_CACHE_TTL_DAYS=14\n",
                encoding="utf-8",
            )
            settings = load_settings(env_file=env_file, environ={})
            self.assertEqual(settings.docker.max_validate_findings, 12)
            self.assertEqual(settings.docker.env_cache_mode, "refresh")
            self.assertEqual(settings.docker.env_cache_max_images, 5)
            self.assertEqual(settings.docker.env_cache_ttl_days, 14)

    def test_dirty_worktree_and_non_git_source_edits_never_hit_stale_hot_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "demo-app"
            repo.mkdir()
            (repo / "composer.json").write_text('{"require":{"php":">=8.1"}}', encoding="utf-8")
            (repo / "index.php").write_text("<?php echo 'v1';\n", encoding="utf-8")
            cache_dir = root / "env-cache"
            store = EnvCacheStore(cache_dir)

            fp_v1 = compute_env_fingerprint(repo)
            store.save(
                fp_v1,
                image_tag="yasa-validate-demo:v1",
                image_id="sha256:v1",
                dockerfile_content="FROM php:8.1-cli\nCOPY . /app\n",
                smoke_command="php -v",
            )

            # 1. Editing ordinary source file in non-git dir invalidates exact hot key
            (repo / "index.php").write_text("<?php echo 'v2-changed';\n", encoding="utf-8")
            fp_v2 = compute_env_fingerprint(repo)
            self.assertNotEqual(fp_v1["env_key"], fp_v2["env_key"])
            entry, kind = store.lookup(fp_v2)
            self.assertIsNotNone(entry)
            self.assertEqual(kind, "manifest_recipe")  # warm rebuild only, never stale hot_image

            # 2. Dirty git fingerprint with identical env_key MUST NOT return 'exact' hot image
            dirty_fp = {**fp_v1, "dirty": True, "cacheable": False}
            dirty_entry, dirty_kind = store.lookup(dirty_fp)
            self.assertIsNotNone(dirty_entry)
            self.assertEqual(dirty_kind, "manifest_recipe")

    def test_prune_verifies_live_image_id_and_never_deletes_shared_protected_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "env-cache"
            store = EnvCacheStore(cache_dir)
            base_fp = {
                "repo_slug": "demo",
                "repo_commit": "a" * 40,
                "dirty": False,
                "has_manifests": True,
                "manifest_lock_hash": "m1",
                "build_args_hash": "b1",
                "arch": "x86_64",
                "cacheable": True,
            }
            store.save(
                {**base_fp, "env_key": "old-key"},
                image_tag="same:latest",
                image_id="sha256:old111",
                dockerfile_content="FROM alpine:3.19\n",
                smoke_command="true",
            )
            store.save(
                {**base_fp, "env_key": "new-key"},
                image_tag="same:latest",
                image_id="sha256:new222",
                dockerfile_content="FROM alpine:3.19\n",
                smoke_command="true",
            )
            idx = json.loads(store.index_file.read_text(encoding="utf-8"))
            idx["entries"]["old-key"]["last_used_at"] = "2020-01-01T00:00:00+00:00"
            store.index_file.write_text(json.dumps(idx), encoding="utf-8")

            docker = _CacheDocker(live_images={"same:latest": "sha256:new222"})
            pruned = store.prune(docker, max_images=1, ttl_days=30, protect_keys={"new-key"})
            self.assertEqual(len(pruned["removed"]), 1)
            # Must NOT delete the live tag pointing to the protected new image
            self.assertNotIn("same:latest", docker.removed)
            self.assertIn("sha256:old111", docker.removed)
            self.assertEqual(docker.live_images.get("same:latest"), "sha256:new222")

    def test_env_cache_refresh_bypasses_existing_workspace_ready_environment(self) -> None:
        from langchain_core.messages import AIMessage

        class _BuildOnceModel:
            model_name = "deepseek-flash"

            def __init__(self) -> None:
                self.calls = 0

            def bind_tools(self, tools: list[Any]) -> "_BuildOnceModel":
                return self

            def invoke(self, messages: list[Any]) -> AIMessage:
                self.calls += 1
                if self.calls == 1:
                    return AIMessage(
                        content="building refreshed image",
                        tool_calls=[{
                            "id": "b1",
                            "name": "build_docker_image",
                            "args": {"dockerfile_content": "FROM alpine:3.19\n"},
                        }],
                    )
                if self.calls == 2:
                    return AIMessage(
                        content="smoke test",
                        tool_calls=[{"id": "s1", "name": "run_in_container", "args": {"command": "true"}}],
                    )
                return AIMessage(
                    content="ready",
                    tool_calls=[{"id": "r1", "name": "record_environment_ready", "args": {"smoke_summary": "refreshed"}}],
                )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "demo-refresh"
            repo.mkdir()
            (repo / "composer.json").write_text('{"require":{"php":">=8.1"}}', encoding="utf-8")
            ws = WorkspaceStore(root / "ws.sqlite")
            try:
                ws.set_kv(
                    "environment_state",
                    {
                        "ready": True,
                        "image_tag": "old-run:latest",
                        "image_id": "sha256:old-existing",
                        "repo_commit": "",
                        "smoke_summary": "old",
                    },
                )
                docker = _CacheDocker(live_images={"old-run:latest": "sha256:old-existing"})
                settings = Settings(
                    docker=DockerSettings(env_cache_mode="auto", env_cache_dir=str(root / "cache"))
                )
                model = _BuildOnceModel()
                ctx = RunContext(settings=settings, model=model, docker=docker)
                env_state, snap = asyncio.run(
                    _prepare_environment(
                        repository=repo,
                        run_id="run-refresh",
                        artifact_dir=root / "art",
                        env_mode="auto",
                        env_cache_mode="refresh",
                        context=ctx,
                        workspace=ws,
                        usage=UsageRecorder(),
                        docker=docker,
                        model=model,
                        deadline=1e12,
                        read_cache=ReadCache(),
                        tool_store=ToolResultStore(root / "tr"),
                        semaphore=asyncio.Semaphore(2),
                    )
                )
                self.assertTrue(env_state["ready"])
                self.assertIsNotNone(snap)
                self.assertEqual(len(docker.build_calls), 1)
                self.assertNotEqual(env_state["image_tag"], "old-run:latest")
            finally:
                ws.close()


if __name__ == "__main__":
    unittest.main()
