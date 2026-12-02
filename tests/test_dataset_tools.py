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
import fetch_dataset  # noqa: E402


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
