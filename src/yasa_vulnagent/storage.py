from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from .agent.artifacts import atomic_write_json
from .agent.usage import aggregate_stage_usage
from .config import Settings
from .workflow.state import STAGE_NAMES, RunState, StageRecord, compute_overall_status


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_run_id() -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{timestamp}-{uuid.uuid4().hex[:8]}"


def create_run(
    repository: Path,
    output_dir: Path | None,
    settings: Settings,
    audit_mode: str | None = None,
) -> RunState:
    repo = repository.expanduser().resolve()
    if not repo.is_dir():
        raise ValueError(f"repository is not a directory: {repo}")

    runs_root = (output_dir or repo / ".yasa-vulnagent" / "runs").expanduser().resolve()
    runs_root.mkdir(parents=True, exist_ok=True)
    run_id = _new_run_id()
    run_dir = runs_root / run_id
    run_dir.mkdir()
    stages_dir = run_dir / "stages"
    stages_dir.mkdir()
    for stage_name in STAGE_NAMES:
        (stages_dir / stage_name).mkdir()

    state: RunState = {
        "run_id": run_id,
        "repository": str(repo),
        "output_dir": str(runs_root),
        "run_file": str(run_dir / "run.json"),
        "stages_dir": str(stages_dir),
        "started_at": utc_now(),
        "status": "running",
        "current_stage": "",
        "stages": [],
        "audit_mode": audit_mode or settings.audit_mode,
        "config": settings.safe_dict(),
    }
    save_state(state)
    return state


def save_state(state: RunState) -> None:
    atomic_write_json(Path(state["run_file"]), state, sort_keys=True)


def save_stage_record(record: StageRecord) -> None:
    atomic_write_json(Path(record["artifact_file"]), record, sort_keys=True)


def load_state(path: Path) -> RunState:
    return cast(RunState, json.loads(path.read_text(encoding="utf-8")))


def mark_failed(state: RunState, error: Exception) -> RunState:
    failed: RunState = {
        **state,
        "status": "failed",
        "finished_at": utc_now(),
        "error": str(error),
    }
    save_state(failed)
    return failed


def finalize_run_state(
    state: RunState,
    update: dict[str, object] | None = None,
    *,
    usage: Any | None = None,
    write_usage_file: bool = True,
) -> RunState:
    """Merge stage updates, clear stale failure errors, and compute cumulative run usage."""
    merged: dict[str, Any] = {**state, **(update or {})}
    merged.pop("error", None)
    typed_merged = cast(RunState, merged)
    typed_merged["status"] = compute_overall_status(typed_merged)
    typed_merged["finished_at"] = utc_now()

    stages_dir_raw = str(typed_merged.get("stages_dir") or "").strip()
    agg = aggregate_stage_usage(Path(stages_dir_raw)) if stages_dir_raw else None
    if agg is not None:
        typed_merged["usage"] = agg["totals"]
        run_file_raw = str(typed_merged.get("run_file") or "").strip()
        if write_usage_file and run_file_raw:
            atomic_write_json(Path(run_file_raw).parent / "usage.json", agg)
    elif usage is not None:
        snap = usage.snapshot()
        typed_merged["usage"] = snap["totals"]
        run_file_raw = str(typed_merged.get("run_file") or "").strip()
        if write_usage_file and run_file_raw:
            atomic_write_json(Path(run_file_raw).parent / "usage.json", snap)

    save_state(typed_merged)
    return typed_merged
