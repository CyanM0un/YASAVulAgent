from __future__ import annotations

from pathlib import Path

from langgraph.runtime import Runtime

from ..agent.usage import UsageRecorder
from ..config import AUDIT_MODES, load_settings
from ..dashboard import RunDashboard, should_enable_dashboard
from ..observability import start_run_logging
from ..stages.audit.node import run_stage as audit_stage
from ..stages.discover.node import run_stage as discover_stage
from ..stages.report.node import run_report
from ..stages.validate.node import run_cleanup, run_environment, run_validate
from ..storage import create_run, finalize_run_state, load_state, mark_failed, save_state, utc_now
from .graph import build_graph
from .state import RunContext, RunState, compute_overall_status


def _persist_standalone(
    state: RunState,
    update: dict[str, object],
    usage: UsageRecorder | None = None,
) -> RunState:
    return finalize_run_state(state, update, usage=usage)


def run(
    repository: Path,
    output_dir: Path | None = None,
    audit_mode: str | None = None,
    *,
    env_cache: str | None = None,
    context_override: RunContext | None = None,
    dashboard: bool = True,
) -> RunState:
    if audit_mode is not None and audit_mode not in AUDIT_MODES:
        raise ValueError(f"audit mode must be one of {', '.join(AUDIT_MODES)}")
    settings = context_override.settings if context_override is not None else load_settings()
    state = create_run(repository, output_dir, settings, audit_mode)
    if env_cache:
        state["validation_env_cache_mode"] = env_cache
        save_state(state)
    run_file = Path(state["run_file"])
    use_dashboard = should_enable_dashboard(dashboard)
    session = start_run_logging(run_file, console_output=not use_dashboard)
    session.progress.start("workflow", run_id=state["run_id"])
    usage = (
        context_override.usage
        if (context_override is not None and context_override.usage is not None)
        else UsageRecorder(
            settings.usage_price_table,
            max_tokens=settings.budget.max_total_tokens,
            max_cost=settings.budget.max_total_cost,
        )
    )
    ctx = (
        RunContext(
            settings=context_override.settings,
            model=context_override.model,
            progress=session.progress,
            usage=usage,
            yasa_mcp=context_override.yasa_mcp,
            docker=context_override.docker,
            skip_yasa_init=context_override.skip_yasa_init,
        )
        if context_override is not None
        else RunContext(settings=settings, progress=session.progress, usage=usage)
    )
    dash = RunDashboard(
        run_file=run_file,
        repository=Path(state["repository"]),
        run_id=state["run_id"],
        model=settings.llm.model,
        usage=usage,
        enabled=use_dashboard,
    )
    try:
        with dash:
            result = build_graph().invoke(state, context=ctx)
            usage.write(run_file.parent / "usage.json")
            final_status = compute_overall_status(result)
            final_state: RunState = {
                **result,
                "status": final_status,
                "finished_at": utc_now(),
                "usage": usage.snapshot()["totals"],
            }
            save_state(final_state)
            session.progress.finish("workflow", status=final_status)
            return final_state
    except Exception as error:
        session.progress.finish("workflow", status="failed", error_type=type(error).__name__)
        try:
            usage.write(run_file.parent / "usage.json")
        except (OSError, TypeError, ValueError):
            pass
        try:
            persisted = load_state(run_file)
            persisted = {**persisted, "usage": usage.snapshot()["totals"]}
            mark_failed(persisted, error)
        except (OSError, TypeError, ValueError):
            pass
        raise
    finally:
        session.close()


def run_discover(run_file: Path) -> RunState:
    resolved = run_file.expanduser().resolve()
    state = load_state(resolved)
    repository = Path(state["repository"])
    if not repository.is_dir():
        raise ValueError(f"repository is not a directory: {repository}")
    init_records = [item for item in state.get("stages", []) if item.get("name") == "init"]
    if not init_records or init_records[-1].get("status") not in {"complete", "partial"}:
        raise ValueError("discover requires an existing run with a completed or partial init stage")
    session = start_run_logging(resolved)
    session.progress.start("workflow.discover_resume", run_file=str(run_file))
    try:
        settings = load_settings()
        usage = UsageRecorder(
            settings.usage_price_table,
            max_tokens=settings.budget.max_total_tokens,
            max_cost=settings.budget.max_total_cost,
        )
        update = discover_stage(
            state,
            runtime=Runtime(context=RunContext(settings=settings, progress=session.progress, usage=usage)),
        )
        final_state = _persist_standalone(state, update, usage)
        session.progress.finish(
            "workflow.discover_resume",
            status=str(update.get("discover", {}).get("status", "partial")),
        )
        return final_state
    except Exception as error:
        session.progress.finish("workflow.discover_resume", status="failed", error_type=type(error).__name__)
        try:
            mark_failed(load_state(resolved), error)
        except (OSError, TypeError, ValueError):
            pass
        raise
    finally:
        session.close()


def run_audit(run_file: Path, mode: str | None = None) -> RunState:
    if mode is not None and mode not in AUDIT_MODES:
        raise ValueError(f"audit mode must be one of {', '.join(AUDIT_MODES)}")
    resolved = run_file.expanduser().resolve()
    state = load_state(resolved)
    repository = Path(state["repository"])
    if not repository.is_dir():
        raise ValueError(f"repository is not a directory: {repository}")
    for name in ("init", "discover"):
        records = [item for item in state.get("stages", []) if item.get("name") == name]
        if not records or records[-1].get("status") not in {"complete", "partial"}:
            raise ValueError(f"audit requires an existing run with a completed or partial {name} stage")
    settings = load_settings()
    selected_mode = mode or str(state.get("audit_mode") or settings.audit_mode)
    state = {**state, "audit_mode": selected_mode}
    save_state(state)
    session = start_run_logging(resolved)
    session.progress.start("workflow.audit_resume", run_file=str(run_file))
    try:
        usage = UsageRecorder(
            settings.usage_price_table,
            max_tokens=settings.budget.max_total_tokens,
            max_cost=settings.budget.max_total_cost,
        )
        update = audit_stage(
            state,
            runtime=Runtime(context=RunContext(settings=settings, progress=session.progress, usage=usage)),
        )
        final_state = _persist_standalone(state, update, usage)
        session.progress.finish(
            "workflow.audit_resume",
            status=str(update.get("audit", {}).get("status", "partial")),
        )
        return final_state
    except Exception as error:
        session.progress.finish("workflow.audit_resume", status="failed", error_type=type(error).__name__)
        try:
            persisted = load_state(resolved)
            mark_failed(persisted, error)
        except (OSError, TypeError, ValueError):
            pass
        raise
    finally:
        session.close()


__all__ = ["run", "run_audit", "run_cleanup", "run_discover", "run_environment", "run_report", "run_validate"]
