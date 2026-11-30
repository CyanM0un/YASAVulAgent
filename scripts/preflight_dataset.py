#!/usr/bin/env python3
"""Run YASA G1 preflight (init + status + MCP get_function probe) on benchmark dataset snapshots.

Usage:
    .venv/bin/python scripts/preflight_dataset.py --subset quick
    .venv/bin/python scripts/preflight_dataset.py --only halo --only mantisbt
    .venv/bin/python scripts/preflight_dataset.py --subset full --skip-mcp
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from dataset_common import REGISTRY_PATH  # noqa: E402
from fetch_dataset import select_projects  # noqa: E402
from preflight_yasa import binary_hint, ensure_writable_home, seed_binary_config  # noqa: E402
from yasa_vulnagent.config import (  # noqa: E402
    DEFAULT_YASA_INIT_TIMEOUT,
    DEFAULT_YASA_MCP_TIMEOUT,
    DEFAULT_YASA_STATUS_TIMEOUT,
    load_settings,
    resolve_project_path,
)
from yasa_vulnagent.stages.init.yasa.runner import YasaError, YasaRunner  # noqa: E402


def log(message: str) -> None:
    print(f"[dataset-preflight] {message}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY_PATH)
    parser.add_argument("--subset", help="Subset name from registry.subsets (quick, java, php, full)")
    parser.add_argument("--only", action="append", dest="only", help="Limit to specific project id(s)")
    parser.add_argument("--skip-mcp", action="store_true", help="Run init + status only, skip MCP probe")
    args = parser.parse_args()

    ensure_writable_home()
    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    try:
        projects = select_projects(registry, subset=args.subset, only=args.only)
    except ValueError as exc:
        log(f"ERROR: {exc}")
        return 2

    settings = load_settings(ROOT / ".env")
    source_path = resolve_project_path(settings.yasa_source_path)
    bin_path = resolve_project_path(settings.yasa_bin_path)

    executable = binary_hint(bin_path)
    if executable is None:
        log(f"ERROR: no <platform>/yasa/yasa under {bin_path}; run scripts/bootstrap_env.sh first")
        return 1
    seed_binary_config(bin_path)

    runner = YasaRunner(
        source_path=source_path,
        bin_path=bin_path,
        init_timeout=DEFAULT_YASA_INIT_TIMEOUT,
        status_timeout=DEFAULT_YASA_STATUS_TIMEOUT,
        mcp_timeout=DEFAULT_YASA_MCP_TIMEOUT,
    )

    results = []
    failures = 0
    for proj in projects:
        pid = proj["id"]
        local = ROOT / proj["local_dir"]
        rec: dict[str, object] = {"id": pid, "language": proj["language"], "path": proj["local_dir"]}
        started = time.monotonic()
        if not (local / ".git").is_dir():
            rec.update({"ok": False, "error": "snapshot missing; run scripts/fetch_dataset.py first"})
            failures += 1
            results.append(rec)
            log(f"{pid}: FAILED missing clone")
            continue
        try:
            if args.skip_mcp:
                runner.initialize(local)
                status = runner.status(local)
                ok = bool(status.get("valid"))
                rec.update({"ok": ok, "status_valid": ok, "mcp": "skipped"})
            else:
                outcome = runner.run(local)
                ok = bool(outcome.get("status_valid"))
                rec.update({
                    "ok": ok,
                    "status_valid": ok,
                    "mcp_tool": outcome.get("mcp_tool"),
                    "mcp_result_count": outcome.get("mcp_result_count"),
                })
            if not rec["ok"]:
                failures += 1
                log(f"{pid}: FAILED cache invalid")
            else:
                log(f"{pid}: OK ({round(time.monotonic() - started, 1)}s)")
        except (YasaError, Exception) as exc:  # noqa: BLE001
            failures += 1
            rec.update({"ok": False, "error": f"{type(exc).__name__}: {exc}"[:1500]})
            log(f"{pid}: FAILED {type(exc).__name__}: {str(exc)[:300]}")
        finally:
            rec["elapsed_s"] = round(time.monotonic() - started, 1)
        results.append(rec)

    print("[dataset-preflight-json] " + json.dumps({"projects": results, "failures": failures}, ensure_ascii=False))
    log(f"done: {len(results) - failures}/{len(results)} projects OK")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
