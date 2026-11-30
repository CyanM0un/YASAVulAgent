#!/usr/bin/env python3
"""Shared schema validation, version comparison, and CWE classification helpers for datasets/."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIR = ROOT / "datasets"
REGISTRY_PATH = DATASETS_DIR / "registry.json"
GROUND_TRUTH_DIR = DATASETS_DIR / "ground_truth"
SCHEMA_PATH = DATASETS_DIR / "schema" / "benchmark.schema.json"

VALID_LANGUAGES = {"Java", "PHP"}
VALID_VULN_GROUPS = {"injection", "info_leak", "logic_auth"}
VALID_SEVERITIES = {"critical", "high", "medium", "low"}
VALID_YASA_CATEGORIES = {
    "identity_authentication_authorization",
    "injection_interpretation",
    "files_paths_archives_uploads",
    "network_protocol_boundaries",
    "parsing_deserialization_representation",
    "secrets_sensitive_data",
    "state_workflow_business_logic",
    "resource_exhaustion_availability",
    "configuration_dependency_supply_chain",
    "native_binary_unsafe_memory",
    "open_exploration",
}

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
CWE_RE = re.compile(r"^CWE-[0-9]+$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")

EXCLUDED_DIRS = {
    ".codegraph",
    ".git",
    ".yasa",
    ".yasa-vulnagent",
    ".venv",
    ".uv-cache",
    ".uv-python",
    "node_modules",
    "vendor",
    "third_party",
    "dist",
    "build",
    "target",
}
SOURCE_EXTS = (".java", ".py", ".js", ".ts", ".go", ".php")

# Mapping from CWE numeric ID to (yasa_category, vuln_group)
_INFO_LEAK_CWES = {
    200, 201, 203, 209, 215, 256, 257, 259, 260, 261, 262, 263, 264, 265,
    312, 313, 314, 315, 316, 319, 326, 327, 328, 330, 338, 359, 497, 522,
    532, 538, 540, 548, 552, 668, 798, 1392,
}
_LOGIC_AUTH_CWES = {
    269, 276, 284, 285, 287, 288, 289, 290, 291, 293, 294, 306, 307, 345,
    346, 347, 350, 352, 362, 364, 366, 367, 384, 425, 436, 444, 601, 613,
    636, 639, 640, 644, 732, 840, 841, 842, 843, 844, 862, 863, 915, 918,
    942, 1275, 1385,
}
_DESER_PARSE_CWES = {502, 611}
_FILE_PATH_CWES = {22, 23, 36, 41, 59, 61, 73, 98, 434, 610, 706}
_INJECTION_CWES = {
    20, 74, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 96, 113, 116, 117,
    235, 643, 652, 917, 943, 1236, 1321, 1336,
}


def classify_cwe(cwe_ids: list[str], title: str = "", summary: str = "") -> tuple[str, str]:
    """Map CWE IDs and optional title/summary text to (yasa_category, vuln_group)."""
    nums: list[int] = []
    for raw in cwe_ids:
        m = re.search(r"(\d+)", str(raw))
        if m:
            nums.append(int(m.group(1)))

    text = f"{title} {summary}".lower()

    # Explicit info-disclosure overrides for file-read / secret-leak titles
    if any(n in _INFO_LEAK_CWES for n in nums):
        return "secrets_sensitive_data", "info_leak"
    if any(n in _DESER_PARSE_CWES for n in nums):
        return "parsing_deserialization_representation", "injection"
    if any(n in _INJECTION_CWES for n in nums):
        return "injection_interpretation", "injection"
    if any(n in _FILE_PATH_CWES for n in nums):
        if any(kw in text for kw in ("arbitrary file read", "file disclosure", "information disclosure", "read arbitrary file", "download arbitrary file")):
            return "files_paths_archives_uploads", "info_leak"
        return "files_paths_archives_uploads", "injection"
    if any(n in _LOGIC_AUTH_CWES for n in nums):
        if any(n in {918, 601, 352, 942, 444, 644, 1385} for n in nums):
            return "network_protocol_boundaries", "logic_auth"
        if any(n in {840, 841, 362, 367, 915} for n in nums):
            return "state_workflow_business_logic", "logic_auth"
        return "identity_authentication_authorization", "logic_auth"

    # Text fallback when CWE is missing or generic
    if any(kw in text for kw in ("sql injection", "sqli", "command injection", "rce", "code execution", "ssti", "spel", "xss", "cross-site scripting", "deserializ", "xxe", "arbitrary file write", "file upload")):
        return "injection_interpretation", "injection"
    if any(kw in text for kw in ("information disclosure", "sensitive", "credential", "secret", "leak", "exposure", "private key", "arbitrary file read")):
        return "secrets_sensitive_data", "info_leak"
    if any(kw in text for kw in ("ssrf", "server-side request forgery")):
        return "network_protocol_boundaries", "logic_auth"
    if any(kw in text for kw in ("auth", "bypass", "idor", "privilege", "authorization", "access control", "csrf", "session", "password reset")):
        return "identity_authentication_authorization", "logic_auth"
    return "open_exploration", "logic_auth"


def parse_semver_tuple(version: str) -> tuple[int, ...] | None:
    """Parse a release/version string (e.g., 'v2.19.3', 'release-1.6.1') into an int tuple.

    Pre-release suffixes like -beta, -rc, -alpha are ignored for ordering when clean
    numeric cores exist; returns None if no numeric version can be extracted.
    """
    cleaned = version.strip()
    if not cleaned:
        return None
    # Strip common non-numeric prefixes (e.g., 'v', 'release-', 'async-http-client-project-')
    m = re.search(r"(\d+(?:\.\d+){1,3})", cleaned)
    if not m:
        return None
    parts = [int(p) for p in m.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def is_prerelease(version: str) -> bool:
    return bool(re.search(r"(alpha|beta|rc|snapshot|dev|pre)", version, flags=re.IGNORECASE))


def compare_versions(a: str, b: str) -> int | None:
    ta = parse_semver_tuple(a)
    tb = parse_semver_tuple(b)
    if ta is None or tb is None:
        return None
    # Pad to equal length
    n = max(len(ta), len(tb))
    ta = ta + (0,) * (n - len(ta))
    tb = tb + (0,) * (n - len(tb))
    if ta < tb:
        return -1
    if ta > tb:
        return 1
    pa, pb = is_prerelease(a), is_prerelease(b)
    if pa != pb:
        return -1 if pa else 1
    return 0


def version_satisfies_range(version: str, range_expr: str) -> bool:
    """Evaluate a GHSA/composer/maven-like version range expression (e.g., '>= 2.0.0, < 2.19.3')."""
    if not range_expr or not version:
        return False
    clauses = [c.strip() for c in re.split(r"[,&]+", range_expr) if c.strip()]
    if not clauses:
        return False
    for clause in clauses:
        m = re.match(r"^(<=|>=|<|>|==|=)?\s*(.+)$", clause)
        if not m:
            return False
        op = m.group(1) or "="
        bound = m.group(2).strip()
        cmp_val = compare_versions(version, bound)
        if cmp_val is None:
            return False
        if op == "<" and not (cmp_val < 0):
            return False
        if op == "<=" and not (cmp_val <= 0):
            return False
        if op == ">" and not (cmp_val > 0):
            return False
        if op == ">=" and not (cmp_val >= 0):
            return False
        if op in ("=", "==") and not (cmp_val == 0):
            return False
    return True


def normalize_rel_path(path: str) -> str:
    """Normalize a repository-relative path for cross-tool comparison."""
    cleaned = str(path or "").strip().replace("\\", "/")
    cleaned = re.sub(r"^\./+", "", cleaned)
    cleaned = cleaned.lstrip("/")
    return cleaned


def validate_ground_truth_doc(doc: dict[str, Any], *, expected_project_id: str | None = None) -> list[str]:
    """Validate a single ground_truth/<project_id>.json document and return error strings."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["ground truth document must be a JSON object"]

    for field in ("project_id", "repo", "snapshot_tag", "snapshot_sha", "cves"):
        if field not in doc:
            errors.append(f"missing required top-level field: {field}")

    pid = str(doc.get("project_id") or "")
    if expected_project_id and pid != expected_project_id:
        errors.append(f"project_id {pid!r} != expected {expected_project_id!r}")
    if not SHA40_RE.match(str(doc.get("snapshot_sha") or "")):
        errors.append(f"invalid snapshot_sha: {doc.get('snapshot_sha')!r}")

    cves = doc.get("cves")
    if not isinstance(cves, list) or len(cves) < 2:
        errors.append("cves must be a list with at least 2 entries")
        return errors

    seen_cves: set[str] = set()
    for idx, entry in enumerate(cves):
        prefix = f"cves[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: must be an object")
            continue
        cve_id = str(entry.get("cve_id") or "")
        if not CVE_RE.match(cve_id):
            errors.append(f"{prefix}: invalid cve_id {cve_id!r}")
        elif cve_id in seen_cves:
            errors.append(f"{prefix}: duplicate cve_id {cve_id!r}")
        seen_cves.add(cve_id)

        if not re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}", str(entry.get("published_at") or "")):
            errors.append(f"{prefix} ({cve_id}): invalid published_at {entry.get('published_at')!r}")
        if not str(entry.get("title") or "").strip():
            errors.append(f"{prefix} ({cve_id}): empty title")
        if entry.get("severity") not in VALID_SEVERITIES:
            errors.append(f"{prefix} ({cve_id}): invalid severity {entry.get('severity')!r}")

        cwe_ids = entry.get("cwe_ids")
        if not isinstance(cwe_ids, list) or not cwe_ids:
            errors.append(f"{prefix} ({cve_id}): cwe_ids must be a non-empty list")
        else:
            for cwe in cwe_ids:
                if not CWE_RE.match(str(cwe)):
                    errors.append(f"{prefix} ({cve_id}): invalid cwe_id {cwe!r}")

        if entry.get("yasa_category") not in VALID_YASA_CATEGORIES:
            errors.append(f"{prefix} ({cve_id}): invalid yasa_category {entry.get('yasa_category')!r}")
        if entry.get("vuln_group") not in VALID_VULN_GROUPS:
            errors.append(f"{prefix} ({cve_id}): invalid vuln_group {entry.get('vuln_group')!r}")

        for req_str in ("affected_range", "fixed_version", "root_cause"):
            if not str(entry.get(req_str) or "").strip():
                errors.append(f"{prefix} ({cve_id}): empty {req_str}")

        fix_commits = entry.get("fix_commits")
        if not isinstance(fix_commits, list) or not fix_commits:
            errors.append(f"{prefix} ({cve_id}): fix_commits must be a non-empty list")
        else:
            for sha in fix_commits:
                if not SHA40_RE.match(str(sha)):
                    errors.append(f"{prefix} ({cve_id}): invalid fix_commit {sha!r}")

        locs = entry.get("vulnerable_locations")
        if not isinstance(locs, list) or not locs:
            errors.append(f"{prefix} ({cve_id}): vulnerable_locations must be a non-empty list")
        else:
            for lidx, loc in enumerate(locs):
                if not isinstance(loc, dict) or not str(loc.get("file_path") or "").strip():
                    errors.append(f"{prefix} ({cve_id}).vulnerable_locations[{lidx}]: missing file_path")
                else:
                    norm_loc = normalize_rel_path(str(loc["file_path"]))
                    if norm_loc.startswith(("vendor/", "node_modules/", "third_party/")):
                        errors.append(
                            f"{prefix} ({cve_id}).vulnerable_locations[{lidx}]: third-party path not allowed: {norm_loc}"
                        )

        refs = entry.get("reference_urls")
        if not isinstance(refs, list) or not refs:
            errors.append(f"{prefix} ({cve_id}): reference_urls must be a non-empty list")

    return errors


def validate_registry_and_ground_truth(
    registry_path: Path = REGISTRY_PATH,
    root: Path = ROOT,
) -> list[str]:
    """Validate registry.json and cross-check every referenced ground_truth file."""
    errors: list[str] = []
    if not registry_path.is_file():
        return [f"registry not found: {registry_path}"]
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {registry_path}: {exc}"]

    if registry.get("schema_version") != 1:
        errors.append(f"unsupported schema_version: {registry.get('schema_version')!r}")

    projects = registry.get("projects")
    if not isinstance(projects, list) or not projects:
        errors.append("registry.projects must be a non-empty list")
        return errors

    ids: list[str] = []
    seen_ids: set[str] = set()
    by_lang: dict[str, list[str]] = {"Java": [], "PHP": []}

    for idx, proj in enumerate(projects):
        prefix = f"projects[{idx}]"
        pid = str(proj.get("id") or "")
        if not ID_RE.match(pid):
            errors.append(f"{prefix}: invalid id {pid!r}")
        elif pid in seen_ids:
            errors.append(f"{prefix}: duplicate id {pid!r}")
        seen_ids.add(pid)
        ids.append(pid)

        lang = proj.get("language")
        if lang not in VALID_LANGUAGES:
            errors.append(f"{prefix} ({pid}): invalid language {lang!r}")
        else:
            by_lang[lang].append(pid)

        snap = proj.get("snapshot") or {}
        if not SHA40_RE.match(str(snap.get("pinned_sha") or "")):
            errors.append(f"{prefix} ({pid}): invalid snapshot.pinned_sha")
        if not str(snap.get("tag") or "").strip():
            errors.append(f"{prefix} ({pid}): empty snapshot.tag")

        docker = proj.get("docker") or {}
        if not isinstance(docker.get("has_dockerfile"), bool):
            errors.append(f"{prefix} ({pid}): docker.has_dockerfile must be bool")

        gt_rel = str(proj.get("ground_truth") or "")
        gt_path = root / gt_rel
        if not gt_path.is_file():
            errors.append(f"{prefix} ({pid}): ground_truth file missing: {gt_rel}")
            continue
        try:
            gt_doc = json.loads(gt_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{prefix} ({pid}): invalid JSON in {gt_rel}: {exc}")
            continue

        gt_errors = validate_ground_truth_doc(gt_doc, expected_project_id=pid)
        errors.extend(f"{gt_rel}: {err}" for err in gt_errors)

        if gt_doc.get("snapshot_sha") != snap.get("pinned_sha"):
            errors.append(
                f"{prefix} ({pid}): snapshot_sha mismatch registry={snap.get('pinned_sha')} vs gt={gt_doc.get('snapshot_sha')}"
            )
        if gt_doc.get("repo") != proj.get("repo"):
            errors.append(f"{prefix} ({pid}): repo mismatch registry vs ground_truth")

        cves = gt_doc.get("cves") or []
        if proj.get("cve_count") != len(cves):
            errors.append(f"{prefix} ({pid}): cve_count={proj.get('cve_count')} != actual {len(cves)}")

        expected_groups = {"injection": 0, "info_leak": 0, "logic_auth": 0}
        for c in cves:
            vg = c.get("vuln_group")
            if vg in expected_groups:
                expected_groups[vg] += 1
        if proj.get("vuln_group_counts") != expected_groups:
            errors.append(
                f"{prefix} ({pid}): vuln_group_counts={proj.get('vuln_group_counts')} != actual {expected_groups}"
            )

    subsets = registry.get("subsets") or {}
    for req_subset in ("quick", "java", "php", "full"):
        if req_subset not in subsets or not isinstance(subsets[req_subset], list):
            errors.append(f"missing or invalid subset: {req_subset}")
            continue
        unknown = [item for item in subsets[req_subset] if item not in seen_ids]
        if unknown:
            errors.append(f"subset {req_subset!r} references unknown project ids: {unknown}")

    if set(subsets.get("full") or []) != seen_ids:
        errors.append("subset 'full' must contain exactly all project ids")
    if set(subsets.get("java") or []) != set(by_lang["Java"]):
        errors.append("subset 'java' must match all Java project ids")
    if set(subsets.get("php") or []) != set(by_lang["PHP"]):
        errors.append("subset 'php' must match all PHP project ids")

    return errors
