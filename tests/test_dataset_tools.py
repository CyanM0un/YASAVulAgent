"""Unit tests for the real-world CVE benchmark dataset tooling under scripts/ and datasets/."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import curate_candidates  # noqa: E402
import dataset_common  # noqa: E402
import evaluate_dataset  # noqa: E402
import fetch_dataset  # noqa: E402
from yasa_vulnagent.agent.workspace import WorkspaceStore  # noqa: E402


def _git(args: list[str], cwd: Path) -> str:
    res = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return res.stdout.strip()


class DatasetCommonTests(unittest.TestCase):
    def test_version_range_evaluation(self) -> None:
        self.assertTrue(dataset_common.version_satisfies_range("v2.16.0", ">= 2.0.0, < 2.17.0"))
        self.assertFalse(dataset_common.version_satisfies_range("v2.17.0", ">= 2.0.0, < 2.17.0"))
        self.assertTrue(dataset_common.version_satisfies_range("release-2.26.1", "<= 2.26.2"))
        self.assertFalse(dataset_common.version_satisfies_range("release-2.27.0", "<= 2.26.2"))

    def test_cwe_classification(self) -> None:
        self.assertEqual(dataset_common.classify_cwe(["CWE-89"]), ("injection_interpretation", "injection"))
        self.assertEqual(dataset_common.classify_cwe(["CWE-200"]), ("secrets_sensitive_data", "info_leak"))
        self.assertEqual(dataset_common.classify_cwe(["CWE-863"]), ("identity_authentication_authorization", "logic_auth"))
        self.assertEqual(dataset_common.classify_cwe(["CWE-918"]), ("network_protocol_boundaries", "logic_auth"))
        self.assertEqual(
            dataset_common.classify_cwe(["CWE-22"], title="Arbitrary file read via path traversal"),
            ("files_paths_archives_uploads", "info_leak"),
        )

    def test_best_coexistence_window(self) -> None:
        tags = [
            {"name": "v2.0.0", "sha": "a" * 40},
            {"name": "v1.5.0", "sha": "b" * 40},
            {"name": "v1.6.0-rc1", "sha": "c" * 40},
        ]
        advs = [
            {"cve_id": "CVE-2026-0001", "vuln_group": "injection", "affected_ranges": ["< 1.6.0"]},
            {"cve_id": "CVE-2026-0002", "vuln_group": "info_leak", "affected_ranges": ["< 2.0.0"]},
            {"cve_id": "CVE-2026-0003", "vuln_group": "logic_auth", "affected_ranges": [">= 1.4.0, < 1.8.0"]},
        ]
        win = curate_candidates.find_best_coexistence_window(tags, advs)
        self.assertIsNotNone(win)
        self.assertEqual(win["tag"], "v1.5.0")
        self.assertEqual(win["count"], 3)
        self.assertEqual(win["vuln_groups"], ["info_leak", "injection", "logic_auth"])


class GitHistoryTruncationTests(unittest.TestCase):
    def test_truncated_clone_strips_future_commits_and_tags_while_keeping_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            upstream = tmp_path / "upstream"
            upstream.mkdir()
            _git(["init", "-q"], upstream)
            _git(["config", "user.email", "bench@example.com"], upstream)
            _git(["config", "user.name", "Bench"], upstream)

            # Commit 1: base
            (upstream / "App.java").write_text("class App { String q(String x) { return x; } }\n", encoding="utf-8")
            _git(["add", "App.java"], upstream)
            _git(["commit", "-q", "-m", "initial commit"], upstream)
            _git(["tag", "v1.0.0"], upstream)

            # Commit 2: vulnerable snapshot
            (upstream / "App.java").write_text("class App { String sql(String x) { return \"SELECT \" + x; } }\n", encoding="utf-8")
            _git(["add", "App.java"], upstream)
            _git(["commit", "-q", "-m", "add query endpoint"], upstream)
            vuln_sha = _git(["rev-parse", "HEAD"], upstream)
            _git(["tag", "v1.1.0"], upstream)

            # Commit 3: future security fix (MUST NOT LEAK)
            (upstream / "App.java").write_text("class App { String sql(String x) { return \"SELECT ?\"; } }\n", encoding="utf-8")
            _git(["add", "App.java"], upstream)
            _git(["commit", "-q", "-m", "fix CVE-2026-99999 SQL injection"], upstream)
            fix_sha = _git(["rev-parse", "HEAD"], upstream)
            _git(["tag", "v1.1.1"], upstream)

            # Build truncated snapshot at vuln_sha
            truncated = tmp_path / "truncated"
            fetch_dataset.build_truncated_clone(str(upstream), truncated, vuln_sha)

            # Verify zero leakage and preserved pre-snapshot history
            info = fetch_dataset.verify_no_leakage(truncated, vuln_sha, [fix_sha])
            self.assertEqual(info["head"], vuln_sha)
            self.assertEqual(info["ancestor_commit_count"], 2)
            self.assertFalse(info["leaked"])

            # Verify historical tags kept and future tag removed
            tags = set(_git(["tag", "-l"], truncated).splitlines())
            self.assertIn("v1.0.0", tags)
            self.assertIn("v1.1.0", tags)
            self.assertNotIn("v1.1.1", tags)

            # Verify leak detector catches a repo that DOES contain the fix commit
            with self.assertRaises(RuntimeError):
                fetch_dataset.verify_no_leakage(upstream, fix_sha, [fix_sha])


class EvaluationHarnessTests(unittest.TestCase):
    def test_evaluate_workspace_findings_with_open_world_triage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run-01"
            (run_dir / "stages" / "audit").mkdir(parents=True)
            (run_dir / "stages" / "audit" / "usage.json").write_text(
                json.dumps({"totals": {"total_tokens": 12345, "cost_usd": 0.42}}),
                encoding="utf-8",
            )

            ws = WorkspaceStore(run_dir / "workspace.sqlite")
            try:
                # Finding 1: exact match for CVE-2026-1001
                f1 = ws.record_finding(
                    title="SQL Injection in ReportController",
                    cwe_id="CWE-89",
                    category="injection_interpretation",
                    severity="high",
                    file_path="src/main/java/app/ReportController.java",
                    line_start=45,
                    line_end=55,
                    source_sink=["src/main/java/app/ReportController.java:45 -> executeQuery"],
                    evidence_refs=["src/main/java/app/ReportController.java:45-55"],
                    description="Unsanitized sort parameter in buildQuery",
                )
                ws.submit_static_verdict(finding_id=f1["finding_id"], verdict="confirmed", confidence="high", rationale="ok")

                # Finding 2: duplicate of CVE-2026-1001 (should count as duplicate, not TP or FP)
                f2 = ws.record_finding(
                    title="Second path to SQL Injection in ReportController",
                    cwe_id="CWE-89",
                    category="injection_interpretation",
                    severity="high",
                    file_path="src/main/java/app/ReportController.java",
                    line_start=48,
                    line_end=52,
                    source_sink=[],
                    evidence_refs=[],
                    description="Same vulnerable buildQuery sink",
                )
                ws.submit_static_verdict(finding_id=f2["finding_id"], verdict="needs_validation", confidence="medium", rationale="ok")

                # Finding 3: unmatched extra real bug (triaged as extra_true_positive)
                f3 = ws.record_finding(
                    title="Unlisted SSRF in WebhookService",
                    cwe_id="CWE-918",
                    category="network_protocol_boundaries",
                    severity="high",
                    file_path="src/main/java/app/WebhookService.java",
                    line_start=12,
                    line_end=20,
                    source_sink=[],
                    evidence_refs=[],
                    description="Unvalidated URL fetch",
                )
                ws.submit_static_verdict(finding_id=f3["finding_id"], verdict="confirmed", confidence="high", rationale="ok")

                # Finding 4: false positive (triaged as false_positive)
                f4 = ws.record_finding(
                    title="Spurious XSS in SafeEscaper",
                    cwe_id="CWE-79",
                    category="injection_interpretation",
                    severity="low",
                    file_path="src/main/java/app/SafeEscaper.java",
                    line_start=5,
                    line_end=10,
                    source_sink=[],
                    evidence_refs=[],
                    description="False alarm",
                )
                ws.submit_static_verdict(finding_id=f4["finding_id"], verdict="confirmed", confidence="low", rationale="fp")
            finally:
                ws.close()

            findings, usage = evaluate_dataset.load_run_findings(run_dir)
            self.assertEqual(len(findings), 4)
            self.assertEqual(usage["tokens"], 12345)

            project = {"id": "demo-java", "language": "Java"}
            gt_doc = {
                "project_id": "demo-java",
                "cves": [
                    {
                        "cve_id": "CVE-2026-1001",
                        "cwe_ids": ["CWE-89"],
                        "yasa_category": "injection_interpretation",
                        "vuln_group": "injection",
                        "vulnerable_locations": [
                            {
                                "file_path": "src/main/java/app/ReportController.java",
                                "functions": ["buildQuery"],
                                "line_ranges": [[40, 60]],
                            }
                        ],
                    },
                    {
                        "cve_id": "CVE-2026-1002",
                        "cwe_ids": ["CWE-200"],
                        "yasa_category": "secrets_sensitive_data",
                        "vuln_group": "info_leak",
                        "vulnerable_locations": [
                            {"file_path": "src/main/java/app/ConfigExport.java", "line_ranges": [[10, 30]]}
                        ],
                    },
                ],
            }
            triage_map = {
                f3["finding_id"]: {"disposition": "extra_true_positive"},
                f4["finding_id"]: {"disposition": "false_positive"},
            }
            res = evaluate_dataset.evaluate_project_findings(
                project=project,
                gt_doc=gt_doc,
                findings=findings,
                triage_map=triage_map,
                stage_mode="audit_all",
            )
            self.assertEqual(res["matched_cve_tp"], 1)
            self.assertEqual(res["cve_fn"], 1)
            self.assertEqual(res["duplicate_findings"], 1)
            self.assertEqual(res["extra_verified_tp"], 1)
            self.assertEqual(res["confirmed_fp"], 1)
            self.assertEqual(res["unreviewed_findings"], 0)
            self.assertAlmostEqual(res["known_cve_recall"], 0.5)
            # Triaged Precision = (1 CVE_TP + 1 Extra_TP) / (1 + 1 + 1 FP) = 2/3
            self.assertAlmostEqual(res["metrics_triaged"]["precision"], round(2 / 3, 4))

            summary = evaluate_dataset.aggregate_reports([res])
            md = evaluate_dataset.render_markdown_report({
                "stage_mode": "audit_all",
                "summary": summary,
                "usage": {"total_tokens": usage["tokens"], "total_cost_usd": usage["cost_usd"]},
                "projects": [res],
            })
            self.assertIn("demo-java", md)
            self.assertIn("CVE-2026-1002", md)

    def test_generic_dispatcher_function_name_does_not_false_match_and_unreviewed_triage(self) -> None:
        cve_merge = {
            "cve_id": "CVE-2026-85744",
            "cwe_ids": ["CWE-863"],
            "yasa_category": "identity_authentication_authorization",
            "vuln_group": "logic_auth",
            "vulnerable_locations": [
                {
                    "file_path": "app/Http/Controllers/ConversationsController.php",
                    "functions": ["ajax"],
                    "line_ranges": [[2260, 2266]],
                }
            ],
        }
        # Distant finding in the same 3400-line controller mentioning '/conversation/ajax' route
        distant_same_cwe = {
            "finding_id": "finding-distant",
            "title": "send_reply validates request mailbox_id in POST /conversation/ajax",
            "cwe_id": "CWE-863",
            "category": "identity_authentication_authorization",
            "file_path": "app/Http/Controllers/ConversationsController.php",
            "line_start": 981,
            "line_end": 995,
            "source_sink": ["POST /conversation/ajax -> send_reply"],
            "evidence_refs": ["app/Http/Controllers/ConversationsController.php:981-995"],
            "description": "Different sub-action 1280 lines away",
            "status": "needs_validation",
            "validation_status": "not_run",
        }
        level, _, _ = evaluate_dataset.score_finding_against_cve(distant_same_cwe, cve_merge)
        self.assertNotEqual(level, "auto_matched")

        # Verify explicit 'unreviewed' triage disposition stays in unreviewed_findings (not FP)
        res = evaluate_dataset.evaluate_project_findings(
            project={"id": "freescout", "language": "PHP"},
            gt_doc={"project_id": "freescout", "cves": [cve_merge]},
            findings=[distant_same_cwe],
            triage_map={"finding-distant": {"disposition": "unreviewed"}},
            stage_mode="audit_all",
        )
        self.assertEqual(res["matched_cve_tp"], 0)
        self.assertEqual(res["confirmed_fp"], 0)
        self.assertEqual(res["unreviewed_findings"], 1)

    def test_ground_truth_validator_rejects_vendor_paths(self) -> None:
        bad_doc = {
            "project_id": "demo",
            "repo": "org/demo",
            "snapshot_tag": "v1.0.0",
            "snapshot_sha": "a" * 40,
            "cves": [
                {
                    "cve_id": "CVE-2026-0001",
                    "published_at": "2026-01-01",
                    "title": "t1",
                    "severity": "high",
                    "cwe_ids": ["CWE-89"],
                    "yasa_category": "injection_interpretation",
                    "vuln_group": "injection",
                    "affected_range": "<1.0.1",
                    "fixed_version": "1.0.1",
                    "fix_commits": ["b" * 40],
                    "vulnerable_locations": [{"file_path": "vendor/pkg/Foo.php"}],
                    "root_cause": "r1",
                    "reference_urls": ["https://example.com/1"],
                },
                {
                    "cve_id": "CVE-2026-0002",
                    "published_at": "2026-01-02",
                    "title": "t2",
                    "severity": "medium",
                    "cwe_ids": ["CWE-79"],
                    "yasa_category": "injection_interpretation",
                    "vuln_group": "injection",
                    "affected_range": "<1.0.1",
                    "fixed_version": "1.0.1",
                    "fix_commits": ["c" * 40],
                    "vulnerable_locations": [{"file_path": "app/Bar.php"}],
                    "root_cause": "r2",
                    "reference_urls": ["https://example.com/2"],
                },
            ],
        }
        errs = dataset_common.validate_ground_truth_doc(bad_doc)
        self.assertTrue(any("third-party path not allowed" in e for e in errs))

    def test_evaluator_binds_file_lines_parses_source_prefix_and_is_order_independent(self) -> None:
        cve_b = {
            "cve_id": "CVE-2026-2001",
            "cwe_ids": ["CWE-89"],
            "yasa_category": "injection_interpretation",
            "vuln_group": "injection",
            "vulnerable_locations": [
                {"file_path": "app/B.php", "line_ranges": [[100, 105]]},
            ],
        }
        # 1. Primary A.php:100 + evidence B.php:700 must NOT combine into a B.php:100 match
        cross_file_finding = {
            "finding_id": "f-cross",
            "title": "SQLi in A",
            "cwe_id": "CWE-89",
            "category": "injection_interpretation",
            "file_path": "app/A.php",
            "line_start": 100,
            "line_end": 105,
            "source_sink": [],
            "evidence_refs": ["app/B.php:700"],
            "description": "Primary in A, distant reference in B",
        }
        level, score, _ = evaluate_dataset.score_finding_against_cve(cross_file_finding, cve_b)
        self.assertEqual(level, "needs_review")
        self.assertEqual(score, 60)

        # 2. Workspace source:<path>:<lines> format must be parsed and bound accurately
        source_prefixed_finding = {
            **cross_file_finding,
            "finding_id": "f-source-prefix",
            "evidence_refs": ["source:app/B.php:100-104"],
        }
        level, score, _ = evaluate_dataset.score_finding_against_cve(source_prefixed_finding, cve_b)
        self.assertEqual(level, "auto_matched")
        self.assertEqual(score, 100)

        # 3. Reordering multiple vulnerable_locations must yield identical score/level
        loc_with_lines = {"file_path": "app/B.php", "line_ranges": [[100, 105]]}
        loc_without_lines = {"file_path": "app/B.php", "functions": ["otherFunc"]}
        cve_order_1 = {**cve_b, "vulnerable_locations": [loc_with_lines, loc_without_lines]}
        cve_order_2 = {**cve_b, "vulnerable_locations": [loc_without_lines, loc_with_lines]}
        res1 = evaluate_dataset.score_finding_against_cve(cross_file_finding, cve_order_1)
        res2 = evaluate_dataset.score_finding_against_cve(cross_file_finding, cve_order_2)
        self.assertEqual(res1[:2], res2[:2])


class RegistryIntegrityTests(unittest.TestCase):
    def test_real_dataset_registry_and_ground_truth_are_valid(self) -> None:
        if not dataset_common.REGISTRY_PATH.is_file():
            self.skipTest("datasets/registry.json not populated yet")
        errors = dataset_common.validate_registry_and_ground_truth()
        self.assertEqual(errors, [], f"Dataset validation errors:\n" + "\n".join(errors))
        registry = json.loads(dataset_common.REGISTRY_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(registry["subsets"]["java"]), 10)
        self.assertEqual(len(registry["subsets"]["php"]), 10)
        self.assertEqual(len(registry["projects"]), 20)


if __name__ == "__main__":
    unittest.main()
