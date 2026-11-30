#!/usr/bin/env python3
"""Query GitHub Security Advisories and compute co-existing CVE snapshot windows.

Usage:
    .venv/bin/python scripts/curate_candidates.py halo-dev/halo kimai/kimai
    .venv/bin/python scripts/curate_candidates.py --min-year 2024 --json-out /tmp/candidates.json halo-dev/halo
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from dataset_common import (  # noqa: E402
    classify_cwe,
    compare_versions,
    is_prerelease,
    parse_semver_tuple,
    version_satisfies_range,
)


def gh_api(endpoint: str) -> Any | None:
    if shutil.which("gh") is None:
        raise RuntimeError("gh CLI not found in PATH")
    res = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True)
    if res.returncode != 0:
        return None
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError:
        return None


def extract_commit_shas_from_advisory(adv: dict[str, Any], repo: str) -> list[str]:
    """Extract 40-char commit SHAs referencing the target repo from an advisory."""
    shas: list[str] = []
    repo_l = repo.lower()
    urls: list[str] = []
    for ref in adv.get("references") or []:
        if isinstance(ref, str):
            urls.append(ref)
        elif isinstance(ref, dict) and ref.get("url"):
            urls.append(str(ref["url"]))
    for field in ("description", "summary"):
        text = str(adv.get(field) or "")
        urls.extend(re.findall(r"https?://github\.com/[^\s)\]>\"']+", text))

    for url in urls:
        m = re.search(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})", url, flags=re.IGNORECASE)
        if m and m.group(1).lower() == repo_l:
            sha = m.group(2).lower()
            if sha not in shas:
                shas.append(sha)
    return shas


def resolve_commit_files(repo: str, sha: str) -> tuple[str, list[dict[str, Any]]]:
    """Fetch full 40-char SHA and changed source files for a commit."""
    data = gh_api(f"repos/{repo}/commits/{sha}")
    if not isinstance(data, dict) or not data.get("sha"):
        return sha, []
    full_sha = str(data["sha"]).lower()
    files: list[dict[str, Any]] = []
    for f in data.get("files") or []:
        fname = str(f.get("filename") or "")
        patch = str(f.get("patch") or "")
        files.append({"filename": fname, "status": f.get("status", ""), "patch": patch})
    return full_sha, files


def extract_hunk_lines(patch: str) -> list[list[int]]:
    """Extract old-file line ranges touched by a unified diff patch."""
    ranges: list[list[int]] = []
    for m in re.finditer(r"@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@", patch):
        start = int(m.group(1))
        count = int(m.group(2)) if m.group(2) is not None else 1
        end = max(start, start + max(count, 1) - 1)
        ranges.append([start, end])
    return ranges


def find_best_coexistence_window(
    tags: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Given release tags and parsed advisories, find the tag maximizing co-existing CVEs."""
    best: dict[str, Any] | None = None
    for tag_info in tags:
        tag_name = str(tag_info.get("name") or "")
        if not tag_name or is_prerelease(tag_name) or parse_semver_tuple(tag_name) is None:
            continue
        matched = [
            adv
            for adv in advisories
            if any(version_satisfies_range(tag_name, rng) for rng in adv.get("affected_ranges", []))
        ]
        if not matched:
            continue
        groups = {m["vuln_group"] for m in matched}
        # Prefer more co-existing CVEs, higher vuln_group diversity, and newer tag
        score = (len(matched), len(groups), parse_semver_tuple(tag_name) or (0, 0, 0))
        if best is None or score > best["_score"]:
            best = {
                "tag": tag_name,
                "sha": tag_info.get("sha", ""),
                "matched_cves": matched,
                "count": len(matched),
                "vuln_groups": sorted(groups),
                "_score": score,
            }
    if best is not None:
        best.pop("_score", None)
    return best


def inspect_repo(repo: str, *, min_year: int = 2024, resolve_commits: bool = False) -> dict[str, Any]:
    """Query a GitHub repository's metadata, advisories, tags, and optimal CVE overlap window."""
    info = gh_api(f"repos/{repo}")
    if not isinstance(info, dict) or not info.get("full_name"):
        return {"repo": repo, "error": "repo metadata unavailable"}

    raw_advisories = gh_api(f"repos/{repo}/security-advisories?per_page=100")
    if not isinstance(raw_advisories, list):
        raw_advisories = []

    parsed_advs: list[dict[str, Any]] = []
    for adv in raw_advisories:
        cve_id = str(adv.get("cve_id") or "").strip()
        published = str(adv.get("published_at") or "").strip()
        if not cve_id or not published:
            continue
        try:
            pub_year = int(published[:4])
        except ValueError:
            continue
        if pub_year < min_year:
            continue

        cwes = []
        for item in adv.get("cwes") or []:
            cid = item.get("cwe_id") if isinstance(item, dict) else None
            if cid:
                cwes.append(str(cid))
        if not cwes and adv.get("cwe_ids"):
            cwes = [str(c) for c in adv["cwe_ids"]]

        ranges: list[str] = []
        fixed_versions: list[str] = []
        for vuln in adv.get("vulnerabilities") or []:
            rng = str(vuln.get("vulnerable_version_range") or "").strip()
            patched = str(vuln.get("patched_versions") or "").strip()
            if rng:
                ranges.append(rng)
            if patched:
                fixed_versions.append(patched)

        title = str(adv.get("summary") or "")
        desc = str(adv.get("description") or "")
        yasa_cat, vuln_group = classify_cwe(cwes, title=title, summary=desc[:400])
        commit_shas = extract_commit_shas_from_advisory(adv, repo)
        resolved_files: list[dict[str, Any]] = []
        full_shas: list[str] = []
        if resolve_commits and commit_shas:
            for sha in commit_shas[:3]:
                fsha, files = resolve_commit_files(repo, sha)
                full_shas.append(fsha)
                for f in files:
                    if f["filename"].endswith((".java", ".php")):
                        resolved_files.append({
                            "file_path": f["filename"],
                            "line_ranges": extract_hunk_lines(f["patch"]),
                        })

        parsed_advs.append({
            "cve_id": cve_id,
            "ghsa_id": str(adv.get("ghsa_id") or ""),
            "published_at": published[:10],
            "severity": str(adv.get("severity") or "medium").lower(),
            "title": title,
            "cwe_ids": cwes,
            "yasa_category": yasa_cat,
            "vuln_group": vuln_group,
            "affected_ranges": ranges,
            "fixed_versions": fixed_versions,
            "commit_hints": full_shas or commit_shas,
            "resolved_locations": resolved_files,
            "url": str(adv.get("html_url") or ""),
        })

    # Fetch recent tags (up to 2 pages = 200 tags)
    tags: list[dict[str, Any]] = []
    for page in (1, 2):
        batch = gh_api(f"repos/{repo}/tags?per_page=100&page={page}")
        if not isinstance(batch, list) or not batch:
            break
        for t in batch:
            tags.append({
                "name": t.get("name", ""),
                "sha": (t.get("commit") or {}).get("sha", ""),
            })
        if len(batch) < 100:
            break

    # Sort tags newest-first for readable inspection
    tags.sort(
        key=lambda t: (parse_semver_tuple(t["name"]) or (0, 0, 0), t["name"]),
        reverse=True,
    )
    window = find_best_coexistence_window(tags, parsed_advs)

    return {
        "repo": repo,
        "language": info.get("language"),
        "stars": info.get("stargazers_count"),
        "size_kb": info.get("size"),
        "default_branch": info.get("default_branch"),
        "advisories_in_window": len(parsed_advs),
        "best_window": window,
        "all_recent_advisories": parsed_advs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repos", nargs="+", help="GitHub repos in owner/name format")
    parser.add_argument("--min-year", type=int, default=2024, help="Minimum CVE publish year (default: 2024)")
    parser.add_argument("--resolve-commits", action="store_true", help="Resolve commit SHAs and changed .java/.php files")
    parser.add_argument("--json-out", type=Path, help="Optional path to write full JSON output")
    args = parser.parse_args()

    results = []
    for repo in args.repos:
        rec = inspect_repo(repo, min_year=args.min_year, resolve_commits=args.resolve_commits)
        results.append(rec)
        bw = rec.get("best_window")
        if rec.get("error"):
            print(f"[curate] {repo}: ERROR {rec['error']}", flush=True)
        elif bw:
            print(
                f"[curate] {repo}: size={rec['size_kb']}KB lang={rec['language']} "
                f"recent_cves={rec['advisories_in_window']} best_tag={bw['tag']} "
                f"coexisting={bw['count']} groups={bw['vuln_groups']}",
                flush=True,
            )
        else:
            print(
                f"[curate] {repo}: size={rec['size_kb']}KB lang={rec['language']} "
                f"recent_cves={rec['advisories_in_window']} best_tag=NONE",
                flush=True,
            )

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"[curate] wrote {args.json_out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
