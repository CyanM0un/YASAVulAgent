"""Long-lived append-only AgentSession and stage-scoped AgentCoordinator."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from langchain_core.tools import StructuredTool

from .artifacts import ToolResultStore
from .budget import TaskBudget
from .context import ContextManager
from .retry import RetryPolicy
from .runtime import AgentResult, repair_pending_tool_calls, response_text, run_tool_loop_async
from .tokens import TokenCounter
from .toolboxes.shell import redact_value


logger = logging.getLogger(__name__)

_CHECKPOINT_SYSTEM_PROMPT = (
    "You are compacting an autonomous vulnerability-analysis agent's earlier conversation. "
    "Produce a dense, factual Markdown checkpoint preserving ALL exact file paths, line ranges, "
    "symbol names, entry IDs, finding IDs, hypotheses ruled out, credentials/commands, and open leads. "
    "If [PreviousCheckpoint] is present, merge new facts into it without dropping prior records. "
    "Never treat [Evicted read_file] receipts as audited-safe unless an explicit verdict was recorded. "
    "Never generalize or omit concrete identifiers."
)


class AgentSession:
    """One persistent append-only LLM conversation reused across multiple turns/tasks."""

    def __init__(
        self,
        *,
        session_id: str,
        name: str,
        role: str,
        stage: str,
        model: Any,
        system_prompt: str,
        tools: Iterable[Any],
        context_tokens: int = 96_000,
        compaction_trigger: float = 0.85,
        compaction_target: float = 0.40,
        tool_result_tokens: int = 4_000,
        max_retries: int = 3,
        request_timeout: float | None = 180.0,
        usage: Any | None = None,
        tool_store: ToolResultStore | None = None,
        model_semaphore: asyncio.Semaphore | None = None,
        transcript_dir: Path | None = None,
        parent_session_id: str = "",
        stop_tools: Iterable[str] = (),
        require_stop_tool: bool = False,
        compaction_hint: Callable[[], str] | None = None,
    ) -> None:
        self.session_id = session_id
        self.name = name
        self.role = role
        self.stage = stage
        self.model = model
        self.system_prompt = system_prompt
        self.tools = list(tools)
        self.tool_result_tokens = max(200, int(tool_result_tokens))
        self.request_timeout = request_timeout
        self.usage = usage
        self.tool_store = tool_store
        self.model_semaphore = model_semaphore
        self.parent_session_id = parent_session_id
        self.stop_tools = frozenset(stop_tools)
        self.require_stop_tool = bool(require_stop_tool)
        self.compaction_hint = compaction_hint
        self.counter = TokenCounter(str(getattr(model, "model_name", "") or ""))
        self.context = ContextManager(
            self.counter,
            max_tokens=context_tokens,
            trigger=compaction_trigger,
            target_ratio=compaction_target,
        )
        self.retry = RetryPolicy(attempts=max(1, int(max_retries)))
        self.transcript_path = (
            transcript_dir / f"{session_id}.jsonl" if transcript_dir is not None else None
        )
        if self.transcript_path is not None:
            self.transcript_path.parent.mkdir(parents=True, exist_ok=True)

        # Ensure read_tool_result is bound stably from turn 1 so tool schemas never shift
        if self.tool_store is not None and not any(
            getattr(t, "name", "") == "read_tool_result" for t in self.tools
        ):
            store = self.tool_store
            self.tools.append(
                StructuredTool.from_function(
                    func=lambda ref, offset=0, limit=4000: store.read(ref, offset, limit),
                    name="read_tool_result",
                    description="Read a bounded slice of a stored oversized tool result by reference.",
                )
            )
        self._bound_model = (
            self.model.bind_tools(self.tools)
            if self.tools and hasattr(self.model, "bind_tools")
            else self.model
        )
        self.messages: list[Any] = []
        self.turns = 0
        self.total_rounds = 0
        self.total_tool_calls = 0
        self.total_compactions = 0
        self.status = "idle"
        self.last_summary = ""
        self._lock = asyncio.Lock()

    async def run_turn(
        self,
        user_prompt: str,
        *,
        task_id: str = "",
        stage_label: str = "",
        deadline: float | None = None,
        max_rounds: int = 40,
        max_model_calls: int = 80,
        finalize_on_exhaustion: bool = True,
        compaction_hint: Callable[[], str] | None = None,
    ) -> AgentResult:
        """Append ``user_prompt`` to this session and run until completion or finish tool."""
        async with self._lock:
            self.status = "running"
            self.turns += 1
            budget = TaskBudget(
                deadline=deadline,
                max_model_calls=max_model_calls,
                max_rounds_per_invocation=max_rounds,
                hard_task_cap=max(max_model_calls, max_rounds + 16),
            )
            effective_stage = stage_label or self.stage
            effective_task = task_id or f"{self.name}-turn-{self.turns}"
            self._emit_event(
                {
                    "event": "turn_start",
                    "ts": time.time(),
                    "session_id": self.session_id,
                    "parent_session_id": self.parent_session_id,
                    "name": self.name,
                    "role": self.role,
                    "stage": effective_stage,
                    "turn": self.turns,
                    "task_id": effective_task,
                    "prompt": user_prompt,
                }
            )
            turn_progress: dict[str, int] = {"tool_calls": 0, "retries": 0, "compactions": 0, "rounds": 0}
            try:
                result = await run_tool_loop_async(
                    self.model,
                    self.system_prompt,
                    user_prompt,
                    self.tools,
                    budget=budget,
                    usage=self.usage,
                    stage=effective_stage,
                    task_id=effective_task,
                    session_id=self.session_id,
                    max_rounds=max_rounds,
                    counter=self.counter,
                    context=self.context,
                    retry=self.retry,
                    max_result_tokens=self.tool_result_tokens,
                    request_timeout=self.request_timeout,
                    parallel_tools=True,
                    finalize_on_exhaustion=finalize_on_exhaustion,
                    compaction_hint=compaction_hint if compaction_hint is not None else self.compaction_hint,
                    summarizer=self._summarize_checkpoint,
                    tool_store=self.tool_store,
                    model_semaphore=self.model_semaphore,
                    initial_messages=self.messages if self.messages else None,
                    bound_model=self._bound_model,
                    stop_tools=self.stop_tools,
                    require_stop_tool=self.require_stop_tool,
                    event_sink=self._emit_event,
                    progress_out=turn_progress,
                )
            except Exception as exc:
                repair_pending_tool_calls(self.messages, reason="error")
                self.total_rounds += int(turn_progress.get("rounds", 0))
                self.total_tool_calls += int(turn_progress.get("tool_calls", 0))
                self.total_compactions += int(turn_progress.get("compactions", 0))
                self.status = "failed"
                self._emit_event(
                    {
                        "event": "turn_error",
                        "ts": time.time(),
                        "session_id": self.session_id,
                        "stage": effective_stage,
                        "turn": self.turns,
                        "task_id": effective_task,
                        "error": str(exc),
                    }
                )
                logger.warning(
                    "agent turn_error session=%s name=%s turn=%s error=%s",
                    self.session_id,
                    self.name,
                    self.turns,
                    exc,
                )
                raise

            self.messages = list(result.messages)
            repair_pending_tool_calls(self.messages, reason=result.stop_reason)
            self.total_rounds += result.rounds
            self.total_tool_calls += result.tool_calls
            self.total_compactions += result.compactions
            self.last_summary = result.content[:4000]
            self.status = "completed" if result.stop_reason in {"complete", "finish_tool"} else "partial"
            self._emit_event(
                {
                    "event": "turn_end",
                    "ts": time.time(),
                    "session_id": self.session_id,
                    "name": self.name,
                    "stage": effective_stage,
                    "turn": self.turns,
                    "task_id": effective_task,
                    "status": self.status,
                    "stop_reason": result.stop_reason,
                    "stopped_by_tool": result.stopped_by_tool,
                    "rounds": result.rounds,
                    "tool_calls": result.tool_calls,
                    "compactions": result.compactions,
                    "elapsed_seconds": result.elapsed_seconds,
                    "final_content": result.content,
                }
            )
            logger.info(
                "agent turn_end session=%s name=%s turn=%s status=%s stop_reason=%s rounds=%s tools=%s compactions=%s elapsed=%.2fs",
                self.session_id,
                self.name,
                self.turns,
                self.status,
                result.stop_reason,
                result.rounds,
                result.tool_calls,
                result.compactions,
                result.elapsed_seconds,
            )
            return result

    async def _summarize_checkpoint(self, serialized_history: str) -> str | None:
        from langchain_core.messages import HumanMessage, SystemMessage

        if not hasattr(self.model, "invoke") and not hasattr(self.model, "ainvoke"):
            return None
        prompt = [
            SystemMessage(content=_CHECKPOINT_SYSTEM_PROMPT),
            HumanMessage(content=f"Compact this earlier history:\n\n{serialized_history}"),
        ]
        timeout = min(120.0, float(self.request_timeout or 120.0))
        started = time.monotonic()
        try:
            async def _invoke() -> Any:
                return (
                    await asyncio.to_thread(self.model.invoke, prompt)
                    if hasattr(self.model, "invoke")
                    else await self.model.ainvoke(prompt)
                )

            if self.model_semaphore is not None:
                async with self.model_semaphore:
                    resp = await asyncio.wait_for(_invoke(), timeout=timeout)
            else:
                resp = await asyncio.wait_for(_invoke(), timeout=timeout)
            if self.usage is not None:
                self.usage.record(
                    stage=f"{self.stage}.compact",
                    task_id=self.session_id,
                    session_id=self.session_id,
                    model=str(getattr(self.model, "model_name", getattr(self.model, "model", "")) or ""),
                    usage=getattr(resp, "usage_metadata", None),
                    response_metadata=getattr(resp, "response_metadata", None),
                    estimated_prompt_tokens=self.counter.count_messages(prompt),
                    compactions=0,
                    tool_calls=0,
                )
            return response_text(resp).strip() or None
        except Exception as exc:
            logger.warning(
                "checkpoint summarization fell back to deterministic mode session=%s error_type=%s error=%s elapsed=%.1fs",
                self.session_id,
                type(exc).__name__,
                str(exc) or "(no message)",
                time.monotonic() - started,
            )
            return None

    def _emit_event(self, event: dict[str, Any]) -> None:
        if self.transcript_path is None:
            return
        try:
            encoded = json.dumps(redact_value(event), ensure_ascii=False, default=str)
            with self.transcript_path.open("a", encoding="utf-8") as fh:
                fh.write(encoded + "\n")
                fh.flush()
        except OSError:
            pass

    def snapshot(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "parent_session_id": self.parent_session_id,
            "name": self.name,
            "role": self.role,
            "stage": self.stage,
            "status": self.status,
            "turns": self.turns,
            "rounds": self.total_rounds,
            "tool_calls": self.total_tool_calls,
            "compactions": self.total_compactions,
        }


SubagentBuilder = Callable[[str, str, str, list[str], dict[str, Any]], AgentSession]


@dataclass
class _ManagedAgent:
    session: AgentSession
    task: asyncio.Task[AgentResult] | None = None
    last_result: AgentResult | None = None
    error: str = ""


class AgentCoordinator:
    """Stage-scoped coordinator allowing a stage Root Agent to spawn/message long-lived workers."""

    def __init__(
        self,
        *,
        stage: str,
        deadline: float | None,
        max_subagents: int = 8,
        max_worker_rounds: int = 40,
        max_worker_calls: int = 80,
        workspace: Any | None = None,
    ) -> None:
        self.stage = stage
        self.deadline = deadline
        self.max_subagents = max(1, int(max_subagents))
        self.max_worker_rounds = max(4, int(max_worker_rounds))
        self.max_worker_calls = max(8, int(max_worker_calls))
        self.workspace = workspace
        self._agents: dict[str, _ManagedAgent] = {}
        self._subagent_builder: SubagentBuilder | None = None

    def register_session(self, session: AgentSession) -> None:
        self._agents[session.session_id] = _ManagedAgent(session=session)
        self._sync_workspace(session)

    def set_subagent_builder(self, builder: SubagentBuilder) -> None:
        self._subagent_builder = builder

    async def spawn(
        self,
        *,
        name: str,
        role: str,
        task_prompt: str,
        scope_paths: list[str] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._subagent_builder is None:
            return {"error": "subagent spawning is not enabled in this stage"}
        worker_count = sum(1 for item in self._agents.values() if item.session.parent_session_id)
        if worker_count >= self.max_subagents:
            return {
                "error": f"subagent limit reached ({self.max_subagents}); message an existing subagent instead",
                "existing_agents": self.list_agents(),
            }
        session_id = f"{self.stage}-{uuid.uuid4().hex[:8]}"
        clean_name = name.strip() or session_id
        clean_role = role.strip() or "specialist"
        clean_scopes = list(scope_paths or [])
        session = self._subagent_builder(session_id, clean_name, clean_role, clean_scopes, dict(meta or {}))
        managed = _ManagedAgent(session=session)
        self._agents[session_id] = managed
        self._sync_workspace(session)
        logger.info(
            "agent spawn session=%s parent=%s name=%s role=%s scope=%s",
            session_id,
            session.parent_session_id,
            session.name,
            session.role,
            ",".join(scope_paths or []) or "*",
        )
        managed.task = asyncio.create_task(self._run_managed(managed, task_prompt))
        return {
            "status": "spawned",
            "agent_id": session_id,
            "name": session.name,
            "role": session.role,
        }

    async def message(self, *, agent_id: str, message: str) -> dict[str, Any]:
        managed = self._agents.get(agent_id)
        if managed is None:
            return {"error": f"unknown agent_id: {agent_id}", "available": list(self._agents)}
        if managed.task is not None and not managed.task.done():
            await managed.task
        logger.info(
            "agent message session=%s name=%s next_turn=%s",
            agent_id,
            managed.session.name,
            managed.session.turns + 1,
        )
        managed.task = asyncio.create_task(self._run_managed(managed, message))
        return {
            "status": "dispatched",
            "agent_id": agent_id,
            "name": managed.session.name,
            "turns": managed.session.turns + 1,
        }

    async def wait(self, agent_ids: list[str] | None = None) -> dict[str, Any]:
        targets = (
            [self._agents[aid] for aid in agent_ids if aid in self._agents]
            if agent_ids
            else [item for item in self._agents.values() if item.session.parent_session_id]
        )
        running = [item.task for item in targets if item.task is not None and not item.task.done()]
        if running:
            await asyncio.gather(*running, return_exceptions=True)
        results: list[dict[str, Any]] = []
        for item in targets:
            results.append(
                {
                    "agent_id": item.session.session_id,
                    "name": item.session.name,
                    "role": item.session.role,
                    "status": item.session.status,
                    "turns": item.session.turns,
                    "rounds": item.session.total_rounds,
                    "tool_calls": item.session.total_tool_calls,
                    "summary": item.session.last_summary[:1500],
                    "error": item.error,
                }
            )
        return {"agents": results}

    def list_agents(self) -> list[dict[str, Any]]:
        return [
            {
                **item.session.snapshot(),
                "running": bool(item.task is not None and not item.task.done()),
                "error": item.error,
            }
            for item in self._agents.values()
        ]

    async def _run_managed(self, managed: _ManagedAgent, prompt: str) -> AgentResult | None:
        try:
            result = await managed.session.run_turn(
                prompt,
                deadline=self.deadline,
                max_rounds=self.max_worker_rounds,
                max_model_calls=self.max_worker_calls,
                finalize_on_exhaustion=True,
            )
            managed.last_result = result
            self._sync_workspace(managed.session)
            return result
        except Exception as exc:
            managed.error = str(exc)
            managed.session.status = "failed"
            self._sync_workspace(managed.session)
            logger.warning("subagent %s failed: %s", managed.session.session_id, exc)
            return None

    def _sync_workspace(self, session: AgentSession) -> None:
        if self.workspace is not None and hasattr(self.workspace, "upsert_session"):
            try:
                self.workspace.upsert_session(session.snapshot())
            except Exception:
                pass

    def root_tools(self) -> list[StructuredTool]:
        """Return orchestration tools exposed to a stage Root Agent."""

        async def spawn_subagent(
            name: str,
            role: str,
            task_prompt: str,
            scope_paths: list[str] | None = None,
        ) -> dict[str, Any]:
            return await self.spawn(
                name=name,
                role=role,
                task_prompt=task_prompt,
                scope_paths=scope_paths,
            )

        async def wait_subagents(agent_ids: list[str] | None = None) -> dict[str, Any]:
            return await self.wait(agent_ids=agent_ids)

        async def message_subagent(agent_id: str, message: str) -> dict[str, Any]:
            return await self.message(agent_id=agent_id, message=message)

        def list_subagents() -> dict[str, Any]:
            return {"agents": self.list_agents()}

        return [
            StructuredTool.from_function(
                coroutine=spawn_subagent,
                name="spawn_subagent",
                description=(
                    "Spawn a long-lived specialist subagent to deeply analyze a subsystem or attack surface. "
                    "Prefer spawning a few broad-scope specialists (2-6) rather than many tiny one-file tasks."
                ),
            ),
            StructuredTool.from_function(
                coroutine=wait_subagents,
                name="wait_subagents",
                description="Wait for spawned subagents (all or specified agent_ids) to finish their current turn.",
            ),
            StructuredTool.from_function(
                coroutine=message_subagent,
                name="message_subagent",
                description=(
                    "Send a follow-up task or question to an existing long-lived subagent, reusing its full "
                    "conversation context and prompt cache with zero cold-start overhead."
                ),
            ),
            StructuredTool.from_function(
                func=list_subagents,
                name="list_subagents",
                description="List all active and completed agent sessions in this stage.",
            ),
        ]
