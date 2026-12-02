"""Tests for multi-language repo profiling, security primitives, risk-tiered two-track audit, dedup, and static fallback reporting."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage

from yasa_vulnagent.agent.usage import UsageRecorder
from yasa_vulnagent.agent.workspace import WorkspaceStore
from yasa_vulnagent.config import Settings
from yasa_vulnagent.stages.audit.dedup import cluster_candidate_findings, plan_verifier_chunks
from yasa_vulnagent.stages.audit.node import _plan_audit_batches, run_stage as audit_run_stage
from yasa_vulnagent.stages.init.primitives import compact_primitives_summary, scan_security_primitives
from yasa_vulnagent.stages.init.scanner import scan_repo_profile
from yasa_vulnagent.stages.report.node import run_stage as report_run_stage
from yasa_vulnagent.storage import create_run
from yasa_vulnagent.workflow.state import RunContext


class _SimpleModel:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.model_name = "fake-model"

    def bind_tools(self, tools: Any) -> "_SimpleModel":
        return self

    def invoke(self, messages: list[Any]) -> Any:
        if not self._responses:
            return AIMessage(content="done")
        return self._responses.pop(0)


class AuditArchitectureTests(unittest.TestCase):
    def test_scanner_profile_multi_language_and_total_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src" / "main" / "java" / "org" / "app" / "api" / "resource").mkdir(parents=True)
            (repo / "src" / "main" / "java" / "org" / "app" / "api" / "resource" / "UserResource.java").write_text(
                "class UserResource {}\n", encoding="utf-8"
            )
            (repo / "src" / "main" / "java" / "org" / "app" / "storage").mkdir(parents=True)
            (repo / "src" / "main" / "java" / "org" / "app" / "storage" / "Db.java").write_text(
                "class Db {}\n", encoding="utf-8"
            )
            (repo / "native").mkdir()
            (repo / "native" / "parser.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
            (repo / "build.gradle").write_text(
                "java { toolchain { languageVersion = JavaLanguageVersion.of(17) } }\n"
                "dependencies { implementation 'mysql:mysql-connector-java:8.0.33' }\n",
                encoding="utf-8",
            )

            profile = scan_repo_profile(repo)
            self.assertEqual(profile["total_files"], 3)
            self.assertEqual(profile["languages"]["java"], 2)
            self.assertEqual(profile["languages"]["cpp"], 1)
            self.assertEqual(profile["runtime_hints"]["java_version"], "17")
            self.assertIn("mysql", profile["runtime_hints"]["databases"])
            self.assertIn("entrypoints", profile["architecture_dirs"])

    def test_deterministic_primitives_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "app").mkdir()
            (repo / "app" / "Auth.php").write_text(
                "<?php\n$tok = sha1(uniqid(mt_rand(), true));\nfunction logoutAction() {}\n",
                encoding="utf-8",
            )
            (repo / "app" / "Feed.php").write_text(
                "<?php\n$res = curl_exec($ch);\n$sql = 'DELETE FROM t WHERE ' . $key;\n",
                encoding="utf-8",
            )

            prim = scan_security_primitives(repo)
            self.assertFalse(prim["has_security_headers"])
            self.assertGreaterEqual(prim["families"]["weak_randomness"]["hit_count"], 1)
            self.assertGreaterEqual(prim["families"]["outbound_http_ssrf"]["hit_count"], 1)
            self.assertGreaterEqual(prim["families"]["dynamic_sql_query"]["hit_count"], 1)
            self.assertGreaterEqual(prim["families"]["session_auth_lifecycle"]["hit_count"], 1)

            compact = compact_primitives_summary(prim)
            self.assertIn("app/Auth.php", compact["families"]["weak_randomness"]["top_files"])

    def test_risk_tiered_batch_planning_packs_cli_entries_and_adds_crosscutting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(Path(tmp) / "workspace.sqlite")
            try:
                # 20 local CLI-only scripts
                for idx in range(20):
                    ws.record_entry(
                        path=f"cli/cmd_{idx:02d}.php",
                        line_start=1,
                        line_end=25,
                        name=f"cli/cmd_{idx:02d}",
                        input_origin="argv (CLI only)",
                        registration="cli",
                        activation="php_sapi",
                        input_binding="argv",
                        trust_boundary="local",
                        evidence_refs=[f"source:cli/cmd_{idx:02d}.php:1-25"],
                        entry_kind="job_command",
                        auth_gate="none (CLI only)",
                    )
                # 5 public HTTP entries
                for idx in range(5):
                    ws.record_entry(
                        path="app/Controllers/FeedController.php",
                        line_start=10 + idx * 20,
                        line_end=25 + idx * 20,
                        name=f"feed/action_{idx}",
                        input_origin="GET /feed",
                        registration="router",
                        activation="GET",
                        input_binding="query",
                        trust_boundary="public",
                        evidence_refs=[f"source:app/Controllers/FeedController.php:{10 + idx * 20}-{25 + idx * 20}"],
                        entry_kind="http",
                        auth_gate="none",
                    )

                prim = {"has_security_headers": False, "families": {"weak_randomness": {"hit_count": 2, "top_files": ["a.php"]}}}
                batches = _plan_audit_batches(
                    ws,
                    audit_mode="combined",
                    repo_profile={"total_files": 50},
                    security_primitives=prim,
                )
                cli_batches = [b for b in batches if b["kind"] == "cli_internal"]
                entry_batches = [b for b in batches if b["kind"] == "entries"]
                crosscutting = [b for b in batches if b["kind"] == "crosscutting"]
                shared_sinks = [b for b in batches if b["kind"] == "shared_sinks"]

                self.assertEqual(len(cli_batches), 1)
                self.assertEqual(len(cli_batches[0]["mandatory_entry_ids"]), 20)
                self.assertEqual(len(entry_batches), 1)
                self.assertEqual(len(entry_batches[0]["mandatory_entry_ids"]), 5)
                self.assertEqual(len(crosscutting), 1)
                self.assertEqual(len(shared_sinks), 1)
            finally:
                ws.close()

    def test_root_cause_dedup_and_micro_verifier_chunking(self) -> None:
        candidates = [
            # Cluster A: 3 overlapping findings in same file/category
            {"finding_id": "f1", "file_path": "a.java", "line_start": 100, "line_end": 110, "category": "identity_authentication_authorization", "cwe_id": "CWE-862", "entry_id": "e1", "evidence_refs": ["source:a.java:100-110"]},
            {"finding_id": "f2", "file_path": "a.java", "line_start": 115, "line_end": 125, "category": "identity_authentication_authorization", "cwe_id": "CWE-863", "entry_id": "e1", "evidence_refs": ["source:a.java:115-125"]},
            {"finding_id": "f3", "file_path": "b.java", "line_start": 20, "line_end": 30, "category": "identity_authentication_authorization", "cwe_id": "CWE-862", "entry_id": "e1", "evidence_refs": ["source:b.java:20-30"]},
            # Distinct findings in other files
            {"finding_id": "f4", "file_path": "c.java", "line_start": 10, "line_end": 20, "category": "injection_interpretation", "cwe_id": "CWE-89", "entry_id": "e2", "evidence_refs": ["source:c.java:10-20"]},
            {"finding_id": "f5", "file_path": "d.java", "line_start": 10, "line_end": 20, "category": "network_protocol_boundaries", "cwe_id": "CWE-918", "entry_id": "e3", "evidence_refs": ["source:d.java:10-20"]},
            {"finding_id": "f6", "file_path": "e.java", "line_start": 10, "line_end": 20, "category": "secrets_sensitive_data", "cwe_id": "CWE-200", "entry_id": "e4", "evidence_refs": ["source:e.java:10-20"]},
        ]
        clusters = cluster_candidate_findings(candidates)
        self.assertEqual(len(clusters), 4)
        self.assertEqual({f["finding_id"] for f in clusters[0]}, {"f1", "f2", "f3"})

        chunks = plan_verifier_chunks(candidates, max_per_session=4)
        self.assertEqual(len(chunks), 2)
        for chunk in chunks:
            self.assertLessEqual(len(chunk), 4)

        # Oversized single root-cause cluster (> max_per_session) must strictly obey max_per_session
        oversized = [
            {
                "finding_id": f"dup-{i}",
                "file_path": "same.java",
                "line_start": 10 + i,
                "line_end": 15 + i,
                "category": "identity_authentication_authorization",
                "cwe_id": "CWE-862",
                "entry_id": "e-big",
                "evidence_refs": ["source:same.java:10-20"],
            }
            for i in range(7)
        ]
        big_chunks = plan_verifier_chunks(oversized, max_per_session=4)
        self.assertEqual([len(c) for c in big_chunks], [4, 3])
        self.assertTrue(all(len(c) <= 4 for c in big_chunks))

    def test_low_confidence_confirmed_auto_demotes_and_supports_hardening_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = WorkspaceStore(Path(tmp) / "workspace.sqlite")
            try:
                f1 = ws.record_finding(
                    title="Low conf bug",
                    cwe_id="CWE-200",
                    category="secrets_sensitive_data",
                    severity="low",
                    file_path="a.py",
                    line_start=1,
                    line_end=5,
                    source_sink=["a -> b"],
                    evidence_refs=["source:a.py:1-5"],
                    description="desc",
                )
                f2 = ws.record_finding(
                    title="Missing CSP",
                    cwe_id="CWE-1021",
                    category="configuration_dependency_supply_chain",
                    severity="low",
                    file_path="b.py",
                    line_start=1,
                    line_end=5,
                    source_sink=["resp"],
                    evidence_refs=["source:b.py:1-5"],
                    description="desc",
                )
                f3 = ws.record_finding(
                    title="Dup bug",
                    cwe_id="CWE-200",
                    category="secrets_sensitive_data",
                    severity="low",
                    file_path="a.py",
                    line_start=6,
                    line_end=10,
                    source_sink=["a -> b"],
                    evidence_refs=["source:a.py:6-10"],
                    description="desc",
                )

                verdict_a = ws.submit_static_verdict(
                    finding_id=f1["finding_id"],
                    verdict="confirmed",
                    confidence="low",
                    rationale="uncertain",
                )
                self.assertEqual(verdict_a["status"], "needs_validation")
                self.assertEqual(verdict_a["demoted_from"], "confirmed")

                verdict_b = ws.submit_static_verdict(
                    finding_id=f2["finding_id"],
                    verdict="hardening",
                    confidence="high",
                    rationale="missing frame-ancestors",
                )
                self.assertEqual(verdict_b["status"], "hardening")

                verdict_c = ws.submit_static_verdict(
                    finding_id=f3["finding_id"],
                    verdict="duplicate",
                    confidence="high",
                    rationale="same root cause",
                    duplicate_of=f1["finding_id"],
                )
                self.assertEqual(verdict_c["status"], "duplicate")
                self.assertEqual(verdict_c["duplicate_of"], f1["finding_id"])
            finally:
                ws.close()

    def test_discover_partial_propagates_to_audit_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
            state = create_run(repo, root / "runs", Settings(), audit_mode="discover")
            state["stages"].append(
                {
                    "name": "discover",
                    "status": "partial",
                    "started_at": "2026-01-01T00:00:00Z",
                    "finished_at": "2026-01-01T00:01:00Z",
                    "message": "discover partial",
                    "artifact_dir": str(Path(state["stages_dir"]) / "discover"),
                    "artifact_file": str(Path(state["stages_dir"]) / "discover" / "stage.json"),
                    "details": {},
                }
            )
            ws = WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite")
            try:
                e = ws.record_entry(
                    path="app.py",
                    line_start=1,
                    line_end=2,
                    name="ok",
                    input_origin="http",
                    registration="route",
                    activation="always",
                    input_binding="none",
                    trust_boundary="public",
                    evidence_refs=["source:app.py:1-2"],
                )
                ws.record_coverage(stage="audit", target=e["entry_id"], status="complete", summary="safe")
            finally:
                ws.close()

            model = _SimpleModel([])
            ctx = RunContext(settings=Settings(), model=model, usage=UsageRecorder(), yasa_mcp=None)

            class _RuntimeStub:
                def __init__(self, context: RunContext) -> None:
                    self.context = context

            res = audit_run_stage(state, runtime=_RuntimeStub(ctx))  # type: ignore[arg-type]
            self.assertEqual(res["audit"]["status"], "partial")
            self.assertEqual(res["audit"]["coverage_status"], "partial")

    def test_report_static_fallback_when_validate_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def vuln(): pass\n", encoding="utf-8")
            state = create_run(repo, root / "runs", Settings(), audit_mode="combined")
            state["stages"].extend(
                [
                    {
                        "name": "audit",
                        "status": "partial",
                        "started_at": "2026-01-01T00:00:00Z",
                        "finished_at": "2026-01-01T00:01:00Z",
                        "message": "audit partial",
                        "artifact_dir": str(Path(state["stages_dir"]) / "audit"),
                        "artifact_file": str(Path(state["stages_dir"]) / "audit" / "stage.json"),
                        "details": {},
                    },
                    {
                        "name": "validate",
                        "status": "blocked",
                        "started_at": "2026-01-01T00:01:00Z",
                        "finished_at": "2026-01-01T00:02:00Z",
                        "message": "environment unavailable",
                        "artifact_dir": str(Path(state["stages_dir"]) / "validate"),
                        "artifact_file": str(Path(state["stages_dir"]) / "validate" / "stage.json"),
                        "details": {},
                    },
                ]
            )
            ws = WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite")
            try:
                f = ws.record_finding(
                    title="SQLi in query",
                    cwe_id="CWE-89",
                    category="injection_interpretation",
                    severity="high",
                    file_path="app.py",
                    line_start=1,
                    line_end=1,
                    source_sink=["param -> sql"],
                    evidence_refs=["source:app.py:1-1"],
                    description="desc",
                )
                ws.submit_static_verdict(
                    finding_id=f["finding_id"],
                    verdict="confirmed",
                    confidence="high",
                    rationale="clear sqli",
                )
            finally:
                ws.close()

            ctx = RunContext(settings=Settings(), model=_SimpleModel([]), usage=UsageRecorder())

            class _RuntimeStub:
                def __init__(self, context: RunContext) -> None:
                    self.context = context

            res = report_run_stage(state, runtime=_RuntimeStub(ctx))  # type: ignore[arg-type]
            self.assertEqual(res["report"]["status"], "partial")
            self.assertEqual(res["report"]["report_mode"], "static_fallback")
            self.assertEqual(res["report"]["evidence_tier"], "statically_confirmed")
            static_md = Path(res["report"]["static_report_file"])
            self.assertTrue(static_md.is_file())
            text = static_md.read_text(encoding="utf-8")
            self.assertIn("NOT DYNAMICALLY VALIDATED", text)
            self.assertIn("SQLi in query", text)
            submissions_dir = Path(state["stages_dir"]) / "report" / "submissions"
            self.assertEqual(list(submissions_dir.glob("*.md")), [])

    def test_report_static_fallback_triggers_on_validate_partial_and_preserves_needs_validation_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def vuln(): pass\n", encoding="utf-8")
            state = create_run(repo, root / "runs", Settings(), audit_mode="combined")
            state["stages"].extend(
                [
                    {
                        "name": "audit",
                        "status": "complete",
                        "started_at": "2026-01-01T00:00:00Z",
                        "finished_at": "2026-01-01T00:01:00Z",
                        "message": "audit complete",
                        "artifact_dir": str(Path(state["stages_dir"]) / "audit"),
                        "artifact_file": str(Path(state["stages_dir"]) / "audit" / "stage.json"),
                        "details": {},
                    },
                    {
                        "name": "validate",
                        "status": "partial",
                        "started_at": "2026-01-01T00:01:00Z",
                        "finished_at": "2026-01-01T00:02:00Z",
                        "message": "validate partial: 1/2 terminal",
                        "artifact_dir": str(Path(state["stages_dir"]) / "validate"),
                        "artifact_file": str(Path(state["stages_dir"]) / "validate" / "stage.json"),
                        "details": {},
                    },
                ]
            )
            ws = WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite")
            try:
                f_keep = ws.record_finding(
                    title="Potential SSRF needing runtime check",
                    cwe_id="CWE-918",
                    category="network_protocol_boundaries",
                    severity="high",
                    file_path="app.py",
                    line_start=1,
                    line_end=1,
                    source_sink=["url -> fetch"],
                    evidence_refs=["source:app.py:1-1"],
                    description="desc",
                )
                ws.submit_static_verdict(
                    finding_id=f_keep["finding_id"],
                    verdict="needs_validation",
                    confidence="medium",
                    rationale="needs runtime test",
                )
                ws.update_validation(
                    finding_id=f_keep["finding_id"],
                    validation_status="inconclusive",
                    payload={"blocker_kind": "environment_limited"},
                )

                f_rejected = ws.record_finding(
                    title="Dynamically disproved issue",
                    cwe_id="CWE-79",
                    category="injection_interpretation",
                    severity="medium",
                    file_path="app.py",
                    line_start=1,
                    line_end=1,
                    source_sink=["x -> y"],
                    evidence_refs=["source:app.py:1-1"],
                    description="desc",
                )
                ws.submit_static_verdict(
                    finding_id=f_rejected["finding_id"],
                    verdict="confirmed",
                    confidence="high",
                    rationale="static confirm",
                )
                ws.update_validation(
                    finding_id=f_rejected["finding_id"],
                    validation_status="rejected",
                    payload={"rationale": "not reproducible"},
                )
            finally:
                ws.close()

            ctx = RunContext(settings=Settings(), model=_SimpleModel([]), usage=UsageRecorder())

            class _RuntimeStub:
                def __init__(self, context: RunContext) -> None:
                    self.context = context

            res = report_run_stage(state, runtime=_RuntimeStub(ctx))  # type: ignore[arg-type]
            self.assertEqual(res["report"]["status"], "partial")
            self.assertEqual(res["report"]["report_mode"], "static_fallback")
            self.assertEqual(res["report"]["evidence_tier"], "needs_validation")
            static_text = Path(res["report"]["static_report_file"]).read_text(encoding="utf-8")
            self.assertIn("Potential SSRF needing runtime check", static_text)
            self.assertNotIn("Dynamically disproved issue", static_text)

    def test_audit_evidence_tier_marks_needs_validation_distinct_from_statically_confirmed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
            state = create_run(repo, root / "runs", Settings(), audit_mode="discover")
            ws = WorkspaceStore(Path(state["run_file"]).parent / "workspace.sqlite")
            try:
                e = ws.record_entry(
                    path="app.py",
                    line_start=1,
                    line_end=2,
                    name="ok",
                    input_origin="http",
                    registration="route",
                    activation="always",
                    input_binding="none",
                    trust_boundary="public",
                    evidence_refs=["source:app.py:1-2"],
                )
                ws.record_coverage(stage="audit", target=e["entry_id"], status="complete", summary="checked")
                f = ws.record_finding(
                    title="Uncertain auth check",
                    cwe_id="CWE-863",
                    category="identity_authentication_authorization",
                    severity="medium",
                    file_path="app.py",
                    line_start=1,
                    line_end=2,
                    source_sink=["req -> ok"],
                    evidence_refs=["source:app.py:1-2"],
                    description="desc",
                )
                ws.submit_static_verdict(
                    finding_id=f["finding_id"],
                    verdict="confirmed",
                    confidence="low",
                    rationale="low confidence demotes to needs_validation",
                )
            finally:
                ws.close()

            ctx = RunContext(settings=Settings(), model=_SimpleModel([]), usage=UsageRecorder(), yasa_mcp=None)

            class _RuntimeStub:
                def __init__(self, context: RunContext) -> None:
                    self.context = context

            res = audit_run_stage(state, runtime=_RuntimeStub(ctx))  # type: ignore[arg-type]
            audit_stage = [s for s in res["stages"] if s["name"] == "audit"][-1]
            self.assertEqual(audit_stage["details"]["evidence_tier"], "needs_validation")


if __name__ == "__main__":
    unittest.main()
