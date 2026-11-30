#!/usr/bin/env python3
"""Clone, history-truncate, and verify leakage-free benchmark snapshots from datasets/registry.json.

Unlike targets/fetch_targets.py, benchmark snapshots sit on historical vulnerable commits.
To preserve real pre-snapshot git history for init's security_history scanner while preventing
data leakage of future CVE fixes, this script constructs a truncated local git repository
containing ONLY `pinned_sha` and its ancestors, strips all future commits/tags/branches/remotes,
runs `git gc --prune=now`, and asserts that every `fix_commit` in datasets/ground_truth/<id>.json
is physically absent from `.git`.

Usage:
    .venv/bin/python scripts/fetch_dataset.py --subset quick
    .venv/bin/python scripts/fetch_dataset.py --only halo --only mantisbt
    .venv/bin/python scripts/fetch_dataset.py --check --verify-no-leak
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from dataset_common import (  # noqa: E402
    EXCLUDED_DIRS,
    REGISTRY_PATH,
    SOURCE_EXTS,
)


def log(message: str) -> None:
    print(f"[dataset-fetch] {message}", flush=True)


def git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )


def git_ok(args: list[str], cwd: Path | None = None) -> str:
    res = git(args, cwd=cwd)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed ({res.returncode}): {res.stderr.strip()}")
    return res.stdout.strip()


def compute_source_profile(local: Path) -> dict[str, Any]:
    by_ext = {ext: 0 for ext in SOURCE_EXTS}
    for path in local.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(local).parts
        if any(part in EXCLUDED_DIRS for part in rel):
            continue
        suffix = path.suffix.lower()
        if suffix in by_ext:
            by_ext[suffix] += 1
    by_ext = {ext: count for ext, count in by_ext.items() if count}
    return {"yasa_files": sum(by_ext.values()), "by_ext": by_ext}


def build_truncated_clone(
    source_url_or_path: str,
    target_dir: Path,
    pinned_sha: str,
) -> Path:
    """Create a truncated git repo at target_dir containing ONLY pinned_sha and its ancestors.

    Works with both remote HTTPS/SSH URLs and local git repository paths (for testing).
    """
    with tempfile.TemporaryDirectory(prefix="yasa-ds-src-") as tmp:
        staging = Path(tmp) / "upstream.git"
        # Mirror-like bare clone into temporary staging so we can extract exact ancestor graph
        res = git(["clone", "--bare", "--no-single-branch", source_url_or_path, str(staging)])
        if res.returncode != 0:
            raise RuntimeError(f"bare clone failed for {source_url_or_path}: {res.stderr.strip()}")

        # Verify pinned_sha exists in staging; fetch explicitly if needed
        if git(["cat-file", "-e", f"{pinned_sha}^{{commit}}"], cwd=staging).returncode != 0:
            git(["fetch", "origin", pinned_sha], cwd=staging)
        if git(["cat-file", "-e", f"{pinned_sha}^{{commit}}"], cwd=staging).returncode != 0:
            raise RuntimeError(f"pinned_sha {pinned_sha} not found in {source_url_or_path}")

        # Identify ancestor-only tags to keep (for realistic version metadata without future leaks)
        raw_tags = git_ok(["tag", "-l"], cwd=staging).splitlines()
        ancestor_tags: list[tuple[str, str]] = []
        for tag in raw_tags:
            tag = tag.strip()
            if not tag:
                continue
            check = git(["merge-base", "--is-ancestor", f"{tag}^{{commit}}", pinned_sha], cwd=staging)
            if check.returncode == 0:
                tag_commit = git_ok(["rev-parse", f"{tag}^{{commit}}"], cwd=staging)
                ancestor_tags.append((tag, tag_commit))

        # Rebuild target_dir cleanly from scratch using git fetch of ONLY pinned_sha
        if target_dir.exists():
            shutil.rmtree(target_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        git_ok(["init", "-q"], cwd=target_dir)
        git_ok(["remote", "add", "staging", str(staging)], cwd=target_dir)
        # Fetching a single commit SHA transfers ONLY pinned_sha and its ancestor chain!
        git_ok(["fetch", "--no-tags", "staging", pinned_sha], cwd=target_dir)
        git_ok(["checkout", "--force", "-B", "benchmark", "FETCH_HEAD"], cwd=target_dir)
        git_ok(["remote", "remove", "staging"], cwd=target_dir)

        # Recreate lightweight historical tags that are strict ancestors of pinned_sha
        for tag, tag_commit in ancestor_tags:
            git(["tag", tag, tag_commit], cwd=target_dir)

        # Expire reflogs and prune any unreachable objects
        git(["reflog", "expire", "--expire=now", "--all"], cwd=target_dir)
        git(["gc", "--prune=now", "-q"], cwd=target_dir)

    head = git_ok(["rev-parse", "HEAD"], cwd=target_dir)
    if head != pinned_sha:
        raise RuntimeError(f"truncated repo HEAD {head} != pinned_sha {pinned_sha}")
    return target_dir


def verify_no_leakage(
    repo_dir: Path,
    pinned_sha: str,
    fix_commits: list[str],
) -> dict[str, Any]:
    """Assert that HEAD == pinned_sha, no remotes exist, and NO fix_commit exists in .git."""
    if not (repo_dir / ".git").is_dir():
        raise RuntimeError(f"missing git repository at {repo_dir}")

    head = git_ok(["rev-parse", "HEAD"], cwd=repo_dir)
    if head != pinned_sha:
        raise RuntimeError(f"HEAD {head} != expected pinned_sha {pinned_sha}")

    remotes = [r.strip() for r in git_ok(["remote"], cwd=repo_dir).splitlines() if r.strip()]
    if remotes:
        raise RuntimeError(f"unexpected git remotes present (leak risk): {remotes}")

    # Verify all refs (branches/tags) are ancestors of pinned_sha
    refs_out = git_ok(["for-each-ref", "--format=%(refname) %(objectname)"], cwd=repo_dir).splitlines()
    non_ancestor_refs: list[str] = []
    for line in refs_out:
        parts = line.strip().split()
        if len(parts) != 2:
            continue
        refname, _ = parts
        chk = git(["merge-base", "--is-ancestor", f"{refname}^{{commit}}", pinned_sha], cwd=repo_dir)
        if chk.returncode != 0:
            non_ancestor_refs.append(refname)
    if non_ancestor_refs:
        raise RuntimeError(f"non-ancestor refs found (leak risk): {non_ancestor_refs}")

    # Verify every ground-truth fix commit is physically unreachable in .git
    leaked_commits: list[str] = []
    for sha in fix_commits:
        exists = git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=repo_dir)
        if exists.returncode == 0:
            leaked_commits.append(sha)
    if leaked_commits:
        raise RuntimeError(f"LEAK DETECTED: fix_commits present in .git: {leaked_commits}")

    commit_count = int(git_ok(["rev-list", "--count", "HEAD"], cwd=repo_dir))
    return {
        "head": head,
        "ancestor_commit_count": commit_count,
        "checked_fix_commits": len(fix_commits),
        "leaked": False,
    }


def load_project_fix_commits(project: dict[str, Any], root: Path = ROOT) -> list[str]:
    gt_path = root / project["ground_truth"]
    if not gt_path.is_file():
        return []
    doc = json.loads(gt_path.read_text(encoding="utf-8"))
    shas: list[str] = []
    for cve in doc.get("cves") or []:
        for sha in cve.get("fix_commits") or []:
            if sha and sha not in shas:
                shas.append(sha)
    return shas


def select_projects(
    registry: dict[str, Any],
    *,
    subset: str | None = None,
    only: list[str] | None = None,
) -> list[dict[str, Any]]:
    projects = list(registry.get("projects") or [])
    by_id = {p["id"]: p for p in projects}
    if only:
        missing = [pid for pid in only if pid not in by_id]
        if missing:
            raise ValueError(f"unknown project id(s): {', '.join(missing)}")
        return [by_id[pid] for pid in only]
    if subset:
        subsets = registry.get("subsets") or {}
        if subset not in subsets:
            raise ValueError(f"unknown subset {subset!r}; available: {', '.join(sorted(subsets))}")
        return [by_id[pid] for pid in subsets[subset] if pid in by_id]
    return projects


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY_PATH, help="Path to datasets/registry.json")
    parser.add_argument("--subset", help="Subset name from registry.subsets (quick, java, php, full)")
    parser.add_argument("--only", action="append", dest="only", help="Limit to specific project id(s)")
    parser.add_argument("--check", action="store_true", help="Verify existing clones without modifying them")
    parser.add_argument("--verify-no-leak", action="store_true", help="Assert zero future fix commits in .git")
    parser.add_argument("--force", action="store_true", help="Rebuild existing truncated clones from scratch")
    parser.add_argument("--update-profile", action="store_true", help="Write recomputed source_profile back to registry.json")
    args = parser.parse_args()

    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    try:
        selected = select_projects(registry, subset=args.subset, only=args.only)
    except ValueError as exc:
        log(f"ERROR: {exc}")
        return 2

    failures = 0
    summaries: list[dict[str, Any]] = []
    modified_registry = False

    for proj in selected:
        pid = proj["id"]
        local_dir = ROOT / proj["local_dir"]
        pinned_sha = proj["snapshot"]["pinned_sha"]
        fix_commits = load_project_fix_commits(proj, ROOT)

        try:
            need_fetch = args.force or not (local_dir / ".git").is_dir()
            if not args.check and not need_fetch:
                current_head = git_ok(["rev-parse", "HEAD"], cwd=local_dir)
                if current_head != pinned_sha:
                    need_fetch = True

            if args.check:
                if not (local_dir / ".git").is_dir():
                    raise RuntimeError(f"missing clone at {proj['local_dir']}; run without --check first")
            elif need_fetch:
                log(f"{pid}: cloning and truncating at {pinned_sha[:12]} ({proj['snapshot']['tag']})")
                build_truncated_clone(proj["url"], local_dir, pinned_sha)
            else:
                log(f"{pid}: reusing verified truncated clone at {pinned_sha[:12]}")

            leak_info = verify_no_leakage(local_dir, pinned_sha, fix_commits)
            profile = compute_source_profile(local_dir)
            if args.update_profile and proj.get("source_profile") != profile:
                proj["source_profile"] = profile
                modified_registry = True

            rec = {
                "id": pid,
                "language": proj["language"],
                "tag": proj["snapshot"]["tag"],
                "sha": pinned_sha[:12],
                "ok": True,
                "ancestor_commits": leak_info["ancestor_commit_count"],
                "checked_fix_commits": leak_info["checked_fix_commits"],
                "yasa_files": profile["yasa_files"],
                "by_ext": profile["by_ext"],
            }
            summaries.append(rec)
            log(
                f"{pid}: OK | tag={rec['tag']} sha={rec['sha']} | "
                f"ancestors={rec['ancestor_commits']} | checked_fixes={rec['checked_fix_commits']} (0 leaked) | "
                f"yasa_files={rec['yasa_files']}"
            )
        except Exception as exc:  # noqa: BLE001
            failures += 1
            summaries.append({"id": pid, "ok": False, "error": str(exc)})
            log(f"{pid}: FAILED {exc}")

    if modified_registry and not args.check:
        args.registry.write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        log(f"updated {args.registry.relative_to(ROOT)}")

    print(json.dumps({"projects": summaries, "failures": failures}, ensure_ascii=False, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
