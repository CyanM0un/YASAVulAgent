"""Core async tool-calling loop supporting long-lived append-only sessions."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from langchain_core.tools import StructuredTool

from .artifacts import ToolResultStore
from .budget import BudgetStop, TaskBudget
from .context import ContextManager, SummarizerFn, extract_message_tool_call_ids
from .retry import RetryPolicy
from .tokens import TokenCounter
from .tools import parse_arguments, render_result
from .usage import extract_usage_details


logger = logging.getLogger(__name__)


_PARALLEL_TOOL_NAMES = frozenset(
    {
        "list_directory",
        "glob_files",
        "search_text",
        "read_file",
        "read_tool_result",
        "search_symbol",
        "get_function",
        "get_class_by_name",
        "get_import_by_file",
        "get_call_graph",
        "get_reference_by_function",
        "get_function_by_call",
        "list_notes",
        "search_memory",
        "get_coverage",
        "list_entries",
        "get_entry_detail",
        "get_entity_authz_matrix",
        "list_findings",
        "get_finding_detail",
        "get_category_catalog",
        "get_category_details",
    }
)


class ModelFatal(RuntimeError):
    """Non-retryable model error (auth, invalid model, bad request)."""


class ModelRequest(RuntimeError):
    """Transient or unexpected model request error."""


@dataclass
class AgentResult:
    content: str
    stop_reason: str = "complete"
    tool_calls: int = 0
    retries: int = 0
    compactions: int = 0
    receipts: list[dict[str, Any]] = field(default_factory=list)
    messages: list[Any] = field(default_factory=list)
    last_text: str = ""
    rounds: int = 0
    model_calls: int = 0
    calls: list[dict[str, Any]] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    stopped_by_tool: str = ""
    stop_tool_payload: Any = None


def run_tool_loop(
    model: Any,
    system_prompt: str,
    user_prompt: str,
    tools: Iterable[Any] = (),
    **kwargs: Any,
) -> AgentResult:
    """Synchronous entry point; the loop lives in ``run_tool_loop_async``."""
    return run_coroutine(
        run_tool_loop_async(model, system_prompt, user_prompt, tools, **kwargs)
    )


async def run_tool_loop_async(
    model: Any,
    system_prompt: str,
    user_prompt: str,
    tools: Iterable[Any] = (),
    *,
    budget: Any,
    usage: Any | None = None,
    stage: str = "agent",
    task_id: str = "task",
    session_id: str = "",
    max_rounds: int = 40,
    artifact_dir: Path | None = None,
    counter: TokenCounter | None = None,
    context: ContextManager | None = None,
    retry: RetryPolicy | None = None,
    max_result_tokens: int = 4_000,
    request_timeout: float | None = None,
    parallel_tools: bool = True,
    finalize_on_exhaustion: bool = False,
    compaction_hint: Callable[[], str] | None = None,
    summarizer: SummarizerFn | None = None,
    tool_store: ToolResultStore | None = None,
    model_semaphore: Any | None = None,
    initial_messages: list[Any] | None = None,
    bound_model: Any | None = None,
    stop_tools: Iterable[str] = (),
    require_stop_tool: bool = False,
    event_sink: Callable[[dict[str, Any]], None] | None = None,
    progress_out: dict[str, int] | None = None,
) -> AgentResult:
    """Run one turn of a tool-calling loop, optionally continuing an existing session."""
    from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage

    started = time.monotonic()
    tool_list = list(tools)
    counter = counter or TokenCounter()
    context = context or ContextManager(counter)
    retry = retry or RetryPolicy()
    stop_tool_set = frozenset(stop_tools)

    store = tool_store
    if store is None and artifact_dir is not None:
        store = ToolResultStore(artifact_dir / "tool-results")
    if store is not None and not any(getattr(tool, "name", "") == "read_tool_result" for tool in tool_list):
        tool_list.append(
            StructuredTool.from_function(
                func=lambda ref, offset=0, limit=4000: store.read(ref, offset, limit),
                name="read_tool_result",
                description="Read a bounded window of a stored oversized tool result by its artifact reference.",
            )
        )

    active_model = bound_model
    if active_model is None:
        active_model = model.bind_tools(tool_list) if tool_list and hasattr(model, "bind_tools") else model

    if initial_messages:
        messages = list(initial_messages)
        repair_pending_tool_calls(messages)
        if user_prompt:
            messages.append(HumanMessage(content=user_prompt))
    else:
        messages = [SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)]

    counters = progress_out if progress_out is not None else {"tool_calls": 0, "retries": 0, "compactions": 0, "rounds": 0}
    for _k in ("tool_calls", "retries", "compactions", "rounds"):
        counters.setdefault(_k, 0)
    receipts: list[dict[str, Any]] = []
    call_records: list[dict[str, Any]] = []
    last_text = ""
    last_tool_calls = 0
    wind_down_sent = False
    consecutive_empty_responses = 0
    consecutive_missing_stop = 0
    initial_remaining_s = budget.remaining_seconds() if hasattr(budget, "remaining_seconds") else None

    async def _exhaust(reason: str) -> AgentResult:
        return await _handle_exhaustion(
            finalize=finalize_on_exhaustion,
            reason=reason,
            model=model,
            tools=tool_list,
            stop_tools=stop_tool_set,
            messages=messages,
            budget=budget,
            usage=usage,
            stage=stage,
            task_id=task_id,
            session_id=session_id,
            counter=counter,
            max_result_tokens=max_result_tokens,
            store=store,
            retry=retry,
            request_timeout=request_timeout,
            counters=counters,
            receipts=receipts,
            calls=call_records,
            last_text=last_text,
            semaphore=model_semaphore,
            event_sink=event_sink,
            started=started,
        )

    for round_index in range(max(1, max_rounds) + 1):
        usage_reason = _usage_exceeded(usage)
        if usage_reason:
            return await _exhaust(usage_reason)
        try:
            budget.check()
        except BudgetStop as exc:
            return await _exhaust(exc.reason)

        compaction_delta = 0
        if context.should_compact(messages):
            before_tokens = counter.count_messages(messages)
            hint = compaction_hint() if compaction_hint is not None else None
            messages = await context.compact_async(messages, summarizer=summarizer, hint=hint)
            messages = context.fit_hard_ceiling(messages)
            after_tokens = counter.count_messages(messages)
            counters["compactions"] += 1
            compaction_delta = 1
            checkpoint_text = _extract_checkpoint_text(messages)
            compaction_mode = str(getattr(context, "last_compaction_mode", "") or "deterministic")
            logger.info(
                "agent compaction session=%s stage=%s round=%s mode=%s before_tokens=%s after_tokens=%s",
                session_id or task_id,
                stage,
                round_index,
                compaction_mode,
                before_tokens,
                after_tokens,
            )
            _emit(
                event_sink,
                {
                    "event": "compaction",
                    "ts": time.time(),
                    "session_id": session_id or task_id,
                    "stage": stage,
                    "task_id": task_id,
                    "round": round_index,
                    "mode": compaction_mode,
                    "before_tokens": before_tokens,
                    "after_tokens": after_tokens,
                    "checkpoint_text": checkpoint_text,
                },
            )

        repair_pending_tool_calls(messages, reason="protocol_repair")
        estimated = counter.count_messages(messages)
        before = getattr(budget, "model_calls", 0)
        call_started = time.monotonic()
        try:
            response = await retry.model_async(
                lambda: _model_call_async(
                    active_model,
                    messages,
                    budget,
                    request_timeout,
                    semaphore=model_semaphore,
                ),
                deadline=getattr(budget, "deadline", None),
            )
        except BudgetStop as exc:
            return await _exhaust(exc.reason)
        except Exception as exc:
            raise _translate_model_error(exc) from exc

        call_elapsed = time.monotonic() - call_started
        attempts = max(1, getattr(budget, "model_calls", before + 1) - before)
        counters["retries"] += max(0, attempts - 1)
        _record_usage(
            usage=usage,
            stage=stage,
            task_id=task_id,
            session_id=session_id,
            model=model,
            response=response,
            estimated=estimated,
            attempts=attempts,
            tool_calls=last_tool_calls,
            compactions=compaction_delta,
        )
        usage_details = extract_usage_details(
            getattr(response, "usage_metadata", None),
            getattr(response, "response_metadata", None),
        )
        call_records.append(_call_record(response, round_index, call_elapsed))
        messages.append(response)
        counters["rounds"] += 1

        text = response_text(response)
        reasoning_text = extract_reasoning_text(response)
        if text.strip():
            last_text = text
        calls = list(getattr(response, "tool_calls", []) or [])
        invalid_calls = list(getattr(response, "invalid_tool_calls", []) or [])
        all_declared_ids = extract_message_tool_call_ids(response)
        valid_call_ids = {str(c.get("id") or c.get("name") or "") for c in calls}
        missing_raw_ids = [cid for cid in all_declared_ids if cid not in valid_call_ids]
        last_tool_calls = len(calls)

        tool_names_str = (
            ",".join(" ".join(str(c.get("name") or "").split())[:64] for c in calls)
            if calls
            else (
                "invalid:" + ",".join(str(c.get("name") or "unknown")[:32] for c in invalid_calls)
                if invalid_calls
                else "none"
            )
        )
        cache_pct = (
            (usage_details["cached_prompt_tokens"] / usage_details["prompt_tokens"] * 100.0)
            if usage_details["prompt_tokens"] > 0
            else 0.0
        )
        logger.info(
            "agent round session=%s stage=%s round=%s in=%s cache=%.1f%% out=%s reason=%s tools=%s elapsed=%.2fs",
            session_id or task_id,
            stage,
            round_index,
            usage_details["prompt_tokens"],
            cache_pct,
            usage_details["completion_tokens"],
            usage_details["reasoning_tokens"],
            tool_names_str,
            call_elapsed,
        )

        if not calls and (invalid_calls or missing_raw_ids):
            invalid_results = _append_invalid_tool_results(
                invalid_calls=invalid_calls,
                missing_ids=missing_raw_ids,
                messages=messages,
            )
            logger.warning(
                "agent invalid_tool_calls session=%s stage=%s round=%s count=%s",
                session_id or task_id,
                stage,
                round_index,
                len(invalid_results),
            )
            _emit_round(
                event_sink,
                session_id=session_id or task_id,
                stage=stage,
                task_id=task_id,
                round_index=round_index,
                elapsed=call_elapsed,
                usage_details=usage_details,
                text=text,
                reasoning_text=reasoning_text,
                tool_results=invalid_results,
            )
            if round_index >= max_rounds:
                return await _exhaust("round_limit")
            continue

        if not calls:
            _emit_round(
                event_sink,
                session_id=session_id or task_id,
                stage=stage,
                task_id=task_id,
                round_index=round_index,
                elapsed=call_elapsed,
                usage_details=usage_details,
                text=text,
                reasoning_text=reasoning_text,
            )
            if not text.strip():
                # Guard against reasoning models emitting thinking tokens with empty content & no tool calls.
                messages.pop()
                consecutive_empty_responses += 1
                if consecutive_empty_responses <= 2 and round_index < max_rounds:
                    logger.warning(
                        "agent empty_response_retry session=%s stage=%s round=%s reasoning_tokens=%s attempt=%s/2",
                        session_id or task_id,
                        stage,
                        round_index,
                        usage_details["reasoning_tokens"],
                        consecutive_empty_responses,
                    )
                    terminal_hint = (
                        f"call your terminal tool ({', '.join(sorted(stop_tool_set))})"
                        if stop_tool_set
                        else "provide your final response"
                    )
                    messages.append(
                        HumanMessage(
                            content=(
                                "Your previous response returned no text and no tool calls. "
                                f"Continue executing your task with tools, or {terminal_hint} if all work is complete."
                            )
                        )
                    )
                    continue
                logger.warning(
                    "agent empty_response_stop session=%s stage=%s round=%s attempts=%s",
                    session_id or task_id,
                    stage,
                    round_index,
                    consecutive_empty_responses,
                )
                return _make_result(
                    content=last_text,
                    stop_reason="empty_response",
                    counters=counters,
                    receipts=receipts,
                    calls=call_records,
                    messages=messages,
                    last_text=last_text,
                    budget=budget,
                    started=started,
                )

            if require_stop_tool and stop_tool_set:
                consecutive_missing_stop += 1
                if consecutive_missing_stop <= 2 and round_index < max_rounds:
                    stop_csv = ", ".join(sorted(stop_tool_set))
                    logger.info(
                        "agent missing_stop_tool_nudge session=%s stage=%s round=%s stop_tools=%s attempt=%s/2",
                        session_id or task_id,
                        stage,
                        round_index,
                        stop_csv,
                        consecutive_missing_stop,
                    )
                    messages.append(
                        HumanMessage(
                            content=(
                                f"Do not stop with plain text. Continue calling tools for any remaining work, "
                                f"and call {stop_csv} once all assigned items are finished."
                            )
                        )
                    )
                    continue
                return _make_result(
                    content=text,
                    stop_reason="missing_stop_tool",
                    counters=counters,
                    receipts=receipts,
                    calls=call_records,
                    messages=messages,
                    last_text=last_text,
                    budget=budget,
                    started=started,
                )

            return _make_result(
                content=text,
                stop_reason="complete",
                counters=counters,
                receipts=receipts,
                calls=call_records,
                messages=messages,
                last_text=last_text,
                budget=budget,
                started=started,
            )

        consecutive_empty_responses = 0
        consecutive_missing_stop = 0

        only_stop_calls = bool(
            stop_tool_set and calls and all(str(c.get("name") or "") in stop_tool_set for c in calls)
        )
        if round_index >= max_rounds and not only_stop_calls:
            _emit_round(
                event_sink,
                session_id=session_id or task_id,
                stage=stage,
                task_id=task_id,
                round_index=round_index,
                elapsed=call_elapsed,
                usage_details=usage_details,
                text=text,
                reasoning_text=reasoning_text,
                tool_calls=calls,
            )
            return await _exhaust("round_limit")

        try:
            if only_stop_calls and round_index >= max_rounds:
                by_name = {getattr(t, "name", ""): t for t in tool_list}
                results = [
                    await _execute_tool_async(
                        by_name.get(str(call.get("name") or "")),
                        str(call.get("name") or ""),
                        parse_arguments(call.get("args", {})),
                        budget,
                        retry,
                    )
                    for call in calls
                ]
            else:
                results = await _execute_tools_async(
                    calls, tool_list, budget=budget, retry=retry, parallel_tools=parallel_tools
                )
        except BudgetStop as exc:
            _emit_round(
                event_sink,
                session_id=session_id or task_id,
                stage=stage,
                task_id=task_id,
                round_index=round_index,
                elapsed=call_elapsed,
                usage_details=usage_details,
                text=text,
                reasoning_text=reasoning_text,
                tool_calls=calls,
            )
            return await _exhaust(exc.reason)

        counters["tool_calls"] += len(calls)
        round_tool_results, stopped_tool, stop_payload = _append_tool_results(
            calls=calls,
            results=results,
            round_index=round_index,
            counter=counter,
            max_result_tokens=max_result_tokens,
            store=store,
            receipts=receipts,
            messages=messages,
            stop_tool_set=stop_tool_set,
        )
        if invalid_calls or missing_raw_ids:
            extra_invalid = _append_invalid_tool_results(
                invalid_calls=invalid_calls,
                missing_ids=missing_raw_ids,
                messages=messages,
            )
            round_tool_results.extend(extra_invalid)
            logger.warning(
                "agent invalid_tool_calls_with_valid session=%s stage=%s round=%s invalid_count=%s",
                session_id or task_id,
                stage,
                round_index,
                len(extra_invalid),
            )
        _emit_round(
            event_sink,
            session_id=session_id or task_id,
            stage=stage,
            task_id=task_id,
            round_index=round_index,
            elapsed=call_elapsed,
            usage_details=usage_details,
            text=text,
            reasoning_text=reasoning_text,
            tool_calls=calls,
            tool_results=round_tool_results,
        )

        if stopped_tool:
            return _make_result(
                content=last_text or json.dumps(stop_payload, ensure_ascii=False, default=str),
                stop_reason="finish_tool",
                counters=counters,
                receipts=receipts,
                calls=call_records,
                messages=messages,
                last_text=last_text,
                budget=budget,
                started=started,
                stopped_by_tool=stopped_tool,
                stop_tool_payload=stop_payload,
            )

        if not wind_down_sent:
            completed_rounds = round_index + 1
            remaining_rounds = max(0, max_rounds - completed_rounds)
            max_calls_cap = (
                min(int(budget.max_model_calls), int(getattr(budget, "hard_task_cap", budget.max_model_calls)))
                if hasattr(budget, "max_model_calls")
                else None
            )
            remaining_calls = (
                max(0, max_calls_cap - int(getattr(budget, "model_calls", 0)))
                if max_calls_cap is not None
                else None
            )
            remaining_s = budget.remaining_seconds() if hasattr(budget, "remaining_seconds") else None
            low_rounds = max_rounds >= 4 and 0 < remaining_rounds <= 2
            low_calls = remaining_calls is not None and 0 < remaining_calls <= 2
            low_time = (
                remaining_s is not None
                and initial_remaining_s is not None
                and initial_remaining_s > 60.0
                and 0 < remaining_s <= min(90.0, initial_remaining_s * 0.15)
            )
            if low_rounds or low_calls or low_time:
                wind_down_sent = True
                terminal_hint = (
                    f"call your terminal tool ({', '.join(sorted(stop_tool_set))})"
                    if stop_tool_set
                    else "provide your final response"
                )
                details = [f"round {completed_rounds}/{max_rounds} ({remaining_rounds} tool rounds remaining)"]
                if remaining_calls is not None:
                    details.append(f"{remaining_calls} model calls remaining")
                if low_time and remaining_s is not None:
                    details.append(f"~{int(remaining_s)}s remaining")
                messages.append(
                    HumanMessage(
                        content=(
                            f"[Budget Notice] {', '.join(details)}. "
                            f"Stop exploring new items, persist any pending results, and {terminal_hint} now."
                        )
                    )
                )

    return await _exhaust("round_limit")


def _append_invalid_tool_results(
    *,
    invalid_calls: list[dict[str, Any]],
    missing_ids: list[str],
    messages: list[Any],
) -> list[dict[str, Any]]:
    """Emit structured error ToolMessages for malformed/unparsed assistant tool calls."""
    from langchain_core.messages import ToolMessage

    emitted_ids: set[str] = set()
    round_results: list[dict[str, Any]] = []
    for call in invalid_calls:
        cid = str(call.get("id") or call.get("name") or "").strip()
        if not cid or cid in emitted_ids:
            continue
        emitted_ids.add(cid)
        name = str(call.get("name") or "unknown")
        err = str(call.get("error") or "malformed JSON arguments")
        payload = json.dumps(
            {
                "status": "error",
                "error": f"invalid tool call arguments for {name}: {err}. Retry with valid JSON.",
            },
            ensure_ascii=False,
        )
        messages.append(ToolMessage(content=payload, tool_call_id=cid))
        round_results.append(
            {"tool": name, "call_id": cid, "receipt": {"tool": name, "status": "error"}, "result_preview": payload}
        )
    for cid in missing_ids:
        if not cid or cid in emitted_ids:
            continue
        emitted_ids.add(cid)
        payload = json.dumps(
            {"status": "error", "error": "unparsed tool call arguments; retry with valid JSON."},
            ensure_ascii=False,
        )
        messages.append(ToolMessage(content=payload, tool_call_id=cid))
        round_results.append(
            {"tool": "unknown", "call_id": cid, "receipt": {"tool": "unknown", "status": "error"}, "result_preview": payload}
        )
    return round_results


def repair_pending_tool_calls(messages: list[Any], *, reason: str = "interrupted") -> None:
    """Ensure every assistant tool_call (including invalid/raw ones) is followed by a matching ToolMessage."""
    from langchain_core.messages import ToolMessage

    if not messages:
        return
    repaired: list[Any] = []
    idx = 0
    changed = False
    while idx < len(messages):
        msg = messages[idx]
        declared_ids = extract_message_tool_call_ids(msg)
        repaired.append(msg)
        idx += 1
        if not declared_ids:
            continue
        responded: set[str] = set()
        while idx < len(messages) and getattr(messages[idx], "type", "") == "tool":
            tmsg = messages[idx]
            responded.add(str(getattr(tmsg, "tool_call_id", "")))
            repaired.append(tmsg)
            idx += 1
        for cid in declared_ids:
            if cid not in responded:
                changed = True
                repaired.append(
                    ToolMessage(
                        content=json.dumps({"status": "skipped", "error": f"tool call skipped: {reason}"}),
                        tool_call_id=cid,
                    )
                )
    if changed:
        messages[:] = repaired


def _make_result(
    *,
    content: str,
    stop_reason: str,
    counters: dict[str, int],
    receipts: list[dict[str, Any]],
    calls: list[dict[str, Any]],
    messages: list[Any],
    last_text: str,
    budget: Any,
    started: float,
    stopped_by_tool: str = "",
    stop_tool_payload: Any = None,
) -> AgentResult:
    return AgentResult(
        content=content,
        stop_reason=stop_reason,
        tool_calls=counters["tool_calls"],
        retries=counters["retries"],
        compactions=counters["compactions"],
        receipts=receipts,
        calls=calls,
        messages=messages,
        last_text=last_text,
        rounds=counters["rounds"],
        model_calls=int(getattr(budget, "model_calls", 0)),
        elapsed_seconds=round(time.monotonic() - started, 3),
        stopped_by_tool=stopped_by_tool,
        stop_tool_payload=stop_tool_payload,
    )


def _emit_round(
    event_sink: Callable[[dict[str, Any]], None] | None,
    *,
    session_id: str,
    stage: str,
    task_id: str,
    round_index: int,
    elapsed: float,
    usage_details: dict[str, Any],
    text: str,
    reasoning_text: str,
    tool_calls: list[dict[str, Any]] | None = None,
    tool_results: list[dict[str, Any]] | None = None,
) -> None:
    _emit(
        event_sink,
        {
            "event": "llm_round",
            "ts": time.time(),
            "session_id": session_id,
            "stage": stage,
            "task_id": task_id,
            "round": round_index,
            "duration_ms": round(elapsed * 1000, 1),
            "usage": usage_details,
            "assistant_content": text,
            "reasoning_content": reasoning_text,
            "tool_calls": _serialize_calls(tool_calls or []),
            "tool_results": tool_results or [],
        },
    )


def _append_tool_results(
    *,
    calls: list[dict[str, Any]],
    results: list[Any],
    round_index: int,
    counter: TokenCounter,
    max_result_tokens: int,
    store: ToolResultStore | None,
    receipts: list[dict[str, Any]],
    messages: list[Any],
    stop_tool_set: frozenset[str],
) -> tuple[list[dict[str, Any]], str, Any]:
    from langchain_core.messages import ToolMessage

    stopped_tool = ""
    stop_payload: Any = None
    round_tool_results: list[dict[str, Any]] = []
    for call, result in zip(calls, results):
        name = str(call.get("name") or "")
        arguments = parse_arguments(call.get("args", {}))
        content, receipt = render_result(
            tool=name,
            arguments=arguments,
            result=result,
            counter=counter,
            max_tokens=max(100, int(max_result_tokens)),
            store=store,
        )
        receipts.append({**receipt, "round": round_index})
        call_id = str(call.get("id") or name or "unknown")
        messages.append(ToolMessage(content=content, tool_call_id=call_id))
        round_tool_results.append(
            {"tool": name, "call_id": call_id, "receipt": receipt, "result_preview": content[:2000]}
        )
        if name in stop_tool_set and not (isinstance(result, dict) and result.get("error")):
            stopped_tool = name
            stop_payload = result
    return round_tool_results, stopped_tool, stop_payload


async def _handle_exhaustion(
    *,
    finalize: bool,
    reason: str,
    model: Any,
    tools: list[Any],
    stop_tools: frozenset[str],
    messages: list[Any],
    budget: Any,
    usage: Any | None,
    stage: str,
    task_id: str,
    session_id: str,
    counter: TokenCounter,
    max_result_tokens: int,
    store: ToolResultStore | None,
    retry: RetryPolicy,
    request_timeout: float | None,
    counters: dict[str, int],
    receipts: list[dict[str, Any]],
    calls: list[dict[str, Any]],
    last_text: str,
    semaphore: Any | None,
    event_sink: Callable[[dict[str, Any]], None] | None,
    started: float,
) -> AgentResult:
    from langchain_core.messages import HumanMessage

    repair_pending_tool_calls(messages, reason=reason)
    if not finalize:
        raise BudgetStop(reason)

    remaining = budget.remaining_seconds() if hasattr(budget, "remaining_seconds") else None
    if _usage_exceeded(usage) or (remaining is not None and remaining <= 0):
        return _make_result(
            content=last_text,
            stop_reason=reason,
            counters=counters,
            receipts=receipts,
            calls=calls,
            messages=messages,
            last_text=last_text,
            budget=budget,
            started=started,
        )

    terminal_tools = [t for t in tools if getattr(t, "name", "") in stop_tools]
    allow_terminal_grace = (
        reason in {"round_limit", "step_budget", "model_call_limit", "tool_round_limit"}
        and bool(terminal_tools)
        and hasattr(model, "bind_tools")
    )

    if allow_terminal_grace:
        stop_csv = ", ".join(sorted(stop_tools))
        messages.append(
            HumanMessage(
                content=(
                    f"Tool exploration budget exhausted ({reason}). "
                    f"You may ONLY call a terminal tool ({stop_csv}) right now to finalize your work, "
                    "or provide a concise final summary without calling tools."
                )
            )
        )
        try:
            call_started = time.monotonic()
            response = await _model_call_async(
                model.bind_tools(terminal_tools),
                messages,
                budget,
                request_timeout,
                charge_budget=False,
                semaphore=semaphore,
            )
            call_elapsed = time.monotonic() - call_started
            _record_usage(
                usage=usage,
                stage=stage,
                task_id=task_id,
                session_id=session_id,
                model=model,
                response=response,
                estimated=counter.count_messages(messages),
                attempts=1,
                tool_calls=0,
                compactions=0,
            )
            usage_details = extract_usage_details(
                getattr(response, "usage_metadata", None),
                getattr(response, "response_metadata", None),
            )
            round_idx = counters["rounds"]
            calls.append(_call_record(response, round_idx, call_elapsed))
            messages.append(response)
            counters["rounds"] += 1
            text = response_text(response) or last_text
            reasoning_text = extract_reasoning_text(response)
            grace_calls = list(getattr(response, "tool_calls", []) or [])
            if grace_calls:
                by_name = {getattr(t, "name", ""): t for t in terminal_tools}
                grace_results: list[Any] = []
                for call in grace_calls:
                    name = str(call.get("name") or "")
                    if name not in stop_tools:
                        grace_results.append({"error": f"only terminal tools ({stop_csv}) are allowed during finalization"})
                    else:
                        counters["tool_calls"] += 1
                        grace_results.append(
                            await _execute_tool_async(
                                by_name.get(name), name, parse_arguments(call.get("args", {})), budget, retry
                            )
                        )
                round_tool_results, stopped_tool, stop_payload = _append_tool_results(
                    calls=grace_calls,
                    results=grace_results,
                    round_index=round_idx,
                    counter=counter,
                    max_result_tokens=max_result_tokens,
                    store=store,
                    receipts=receipts,
                    messages=messages,
                    stop_tool_set=stop_tools,
                )
                _emit_round(
                    event_sink,
                    session_id=session_id or task_id,
                    stage=stage,
                    task_id=task_id,
                    round_index=round_idx,
                    elapsed=call_elapsed,
                    usage_details=usage_details,
                    text=text,
                    reasoning_text=reasoning_text,
                    tool_calls=grace_calls,
                    tool_results=round_tool_results,
                )
                if stopped_tool:
                    return _make_result(
                        content=text or json.dumps(stop_payload, ensure_ascii=False, default=str),
                        stop_reason="finish_tool",
                        counters=counters,
                        receipts=receipts,
                        calls=calls,
                        messages=messages,
                        last_text=text,
                        budget=budget,
                        started=started,
                        stopped_by_tool=stopped_tool,
                        stop_tool_payload=stop_payload,
                    )
            return _make_result(
                content=text,
                stop_reason=reason,
                counters=counters,
                receipts=receipts,
                calls=calls,
                messages=messages,
                last_text=text,
                budget=budget,
                started=started,
            )
        except Exception:
            return _make_result(
                content=last_text,
                stop_reason=reason,
                counters=counters,
                receipts=receipts,
                calls=calls,
                messages=messages,
                last_text=last_text,
                budget=budget,
                started=started,
            )

    messages.append(
        HumanMessage(
            content=(
                "Tool budget exhausted. Do not call any tools. "
                "Provide a concise final summary of completed work and remaining gaps."
            )
        )
    )
    try:
        response = await _model_call_async(
            model,
            messages,
            budget,
            request_timeout,
            charge_budget=False,
            semaphore=semaphore,
        )
        _record_usage(
            usage=usage,
            stage=stage,
            task_id=task_id,
            session_id=session_id,
            model=model,
            response=response,
            estimated=counter.count_messages(messages),
            attempts=1,
            tool_calls=0,
            compactions=0,
        )
        messages.append(response)
        text = response_text(response) or last_text
    except Exception:
        text = last_text
    return _make_result(
        content=text,
        stop_reason=reason,
        counters=counters,
        receipts=receipts,
        calls=calls,
        messages=messages,
        last_text=text,
        budget=budget,
        started=started,
    )


async def _execute_tools_async(
    calls: list[dict[str, Any]],
    tool_list: list[Any],
    *,
    budget: Any,
    retry: RetryPolicy,
    parallel_tools: bool,
) -> list[Any]:
    by_name = {getattr(tool, "name", ""): tool for tool in tool_list}
    targets = [by_name.get(str(call.get("name") or "")) for call in calls]
    names = [str(call.get("name") or "") for call in calls]
    parallel = (
        parallel_tools
        and len(calls) > 1
        and all(name in _PARALLEL_TOOL_NAMES for name in names)
    )
    budget.consume_tool_round()
    if parallel:
        return list(
            await asyncio.gather(
                *(
                    _execute_tool_async(
                        tool, names[idx], parse_arguments(call.get("args", {})), budget, retry
                    )
                    for idx, (tool, call) in enumerate(zip(targets, calls))
                ),
                return_exceptions=False,
            )
        )
    results: list[Any] = []
    for tool, name, call in zip(targets, names, calls):
        results.append(
            await _execute_tool_async(tool, name, parse_arguments(call.get("args", {})), budget, retry)
        )
    return results


async def _execute_tool_async(
    tool: Any, name: str, arguments: dict[str, Any], budget: Any, retry: RetryPolicy
) -> Any:
    if tool is None:
        return {"error": f"unknown tool: {name}"}
    try:
        return await retry.tool_async(
            lambda: _invoke_tool_async(tool, arguments, getattr(budget, "deadline", None)),
            deadline=getattr(budget, "deadline", None),
        )
    except Exception as exc:
        return {"error": str(exc)}


async def _invoke_model_async(model: Any, messages: list[Any]) -> Any:
    if hasattr(model, "invoke"):
        return await asyncio.to_thread(model.invoke, messages)
    return await model.ainvoke(messages)


async def _invoke_tool_async(tool: Any, arguments: dict[str, Any], deadline: float | None) -> Any:
    if hasattr(tool, "coroutine") and tool.coroutine is not None:
        call = tool.ainvoke(arguments)
    elif hasattr(tool, "invoke"):
        call = asyncio.to_thread(tool.invoke, arguments)
    else:
        call = tool.ainvoke(arguments)
    if deadline is None:
        return await call
    remaining = max(0.001, deadline - time.monotonic())
    return await asyncio.wait_for(call, remaining)


async def _model_call_async(
    model: Any,
    messages: list[Any],
    budget: Any,
    request_timeout: float | None,
    *,
    charge_budget: bool = True,
    semaphore: Any | None = None,
) -> Any:
    if charge_budget:
        budget.consume_model_attempt()
    timeout = _call_timeout(budget, request_timeout)

    async def invoke() -> Any:
        if semaphore is None:
            return await _invoke_model_async(model, messages)
        async with semaphore:
            return await _invoke_model_async(model, messages)

    if timeout is None:
        return await invoke()
    return await asyncio.wait_for(invoke(), timeout)


def _usage_exceeded(usage: Any | None) -> str:
    if usage is None:
        return ""
    checker = getattr(usage, "exceeded", None)
    return str(checker() or "") if callable(checker) else ""


def _call_timeout(budget: Any, request_timeout: float | None) -> float | None:
    remaining = budget.remaining_seconds() if hasattr(budget, "remaining_seconds") else None
    if remaining is not None and remaining <= 0:
        raise BudgetStop("time_budget")
    timeout = request_timeout if request_timeout and request_timeout > 0 else None
    if remaining is not None:
        timeout = remaining if timeout is None else min(timeout, remaining)
    return timeout


def _record_usage(
    *,
    usage: Any | None,
    stage: str,
    task_id: str,
    session_id: str,
    model: Any,
    response: Any,
    estimated: int,
    attempts: int,
    tool_calls: int,
    compactions: int,
) -> None:
    if usage is None:
        return
    metadata = getattr(response, "usage_metadata", None)
    response_meta = getattr(response, "response_metadata", None)
    usage.record(
        stage=stage,
        task_id=task_id,
        session_id=session_id or task_id,
        model=str(getattr(model, "model_name", getattr(model, "model", "")) or ""),
        usage=metadata,
        response_metadata=response_meta,
        estimated_prompt_tokens=estimated,
        attempts=attempts,
        retries=max(0, attempts - 1),
        compactions=int(compactions),
        tool_calls=int(tool_calls),
        source="provider" if (metadata or response_meta) else "estimated",
    )


def _call_record(response: Any, round_index: int | str, duration: float) -> dict[str, Any]:
    metadata = getattr(response, "usage_metadata", None)
    prompt = completion = 0
    if isinstance(metadata, dict):
        prompt = int(metadata.get("input_tokens", 0) or 0)
        completion = int(metadata.get("output_tokens", 0) or 0)
    return {
        "round": round_index,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "usage_source": "provider" if metadata else "estimated",
        "duration_ms": round(duration * 1000, 1),
    }


def _translate_model_error(exc: Exception) -> Exception:
    from .retry import classify_model_error

    if isinstance(exc, (ModelFatal, ModelRequest, BudgetStop)):
        return exc
    if classify_model_error(exc) == "fatal":
        return ModelFatal(str(exc))
    return ModelRequest(str(exc))


def run_coroutine(coro: Any) -> Any:
    """Run a coroutine from synchronous code, tolerating an active event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    result: list[Any] = []
    error: list[BaseException] = []

    def runner() -> None:
        try:
            result.append(asyncio.run(coro))
        except BaseException as exc:
            error.append(exc)

    thread = threading.Thread(target=runner, name="agent-loop")
    thread.start()
    thread.join()
    if error:
        raise error[0]
    return result[0]


def response_text(response: Any) -> str:
    content = getattr(response, "content", response)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return "\n".join(parts)
    return str(content)


def extract_reasoning_text(response: Any) -> str:
    """Extract model reasoning/thinking text from provider-specific fields if present."""
    extra = getattr(response, "additional_kwargs", None)
    if isinstance(extra, dict):
        for key in ("reasoning_content", "reasoning", "thinking"):
            val = extra.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    content = getattr(response, "content", None)
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") in {"thinking", "reasoning"}:
                text = block.get("thinking") or block.get("reasoning") or block.get("text")
                if isinstance(text, str) and text.strip():
                    parts.append(text.strip())
        if parts:
            return "\n".join(parts)
    return ""


def _serialize_calls(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "id": str(c.get("id") or ""),
            "name": str(c.get("name") or ""),
            "args": parse_arguments(c.get("args", {})),
        }
        for c in calls
    ]


def _extract_checkpoint_text(messages: list[Any]) -> str:
    for msg in messages:
        content = getattr(msg, "content", "")
        if isinstance(content, str) and "<conversation-checkpoint>" in content:
            return content
    return ""


def _emit(sink: Callable[[dict[str, Any]], None] | None, event: dict[str, Any]) -> None:
    if sink is None:
        return
    try:
        sink(event)
    except Exception:
        pass
