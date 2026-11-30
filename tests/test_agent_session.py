from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage, SystemMessage
from langchain_core.tools import StructuredTool

from yasa_vulnagent.agent.context import assert_valid_pairing
from yasa_vulnagent.agent.session import AgentCoordinator, AgentSession
from yasa_vulnagent.agent.usage import UsageRecorder


class _ScriptedModel:
    """Fake LangChain-compatible model returning scripted AIMessages while recording seen prefixes."""

    def __init__(self, responses: list[AIMessage]) -> None:
        self.model_name = "deepseek-flash"
        self._responses = list(responses)
        self.seen_message_counts: list[int] = []
        self.seen_system_prompts: list[str] = []

    def bind_tools(self, tools: list[Any]) -> "_ScriptedModel":
        return self

    def invoke(self, messages: list[Any]) -> AIMessage:
        self.seen_message_counts.append(len(messages))
        if messages and isinstance(messages[0], SystemMessage):
            self.seen_system_prompts.append(str(messages[0].content))
        if not self._responses:
            return AIMessage(content="done")
        return self._responses.pop(0)


class TestAgentSessionAndCoordinator(unittest.TestCase):
    def test_session_preserves_append_only_prefix_across_turns(self) -> None:
        log: list[str] = []

        def ping(msg: str) -> dict[str, Any]:
            log.append(msg)
            return {"ok": True, "echo": msg}

        def finish(summary: str) -> dict[str, Any]:
            return {"summary": summary}

        model = _ScriptedModel(
            [
                AIMessage(
                    content="Calling ping",
                    additional_kwargs={"reasoning_content": "Need to probe ping tool first."},
                    tool_calls=[{"id": "c1", "name": "ping", "args": {"msg": "turn1"}}],
                    usage_metadata={"input_tokens": 1000, "output_tokens": 50, "total_tokens": 1050},
                ),
                AIMessage(
                    content="Finishing turn 1",
                    tool_calls=[{"id": "c2", "name": "finish", "args": {"summary": "t1 ok"}}],
                    usage_metadata={
                        "input_tokens": 1200,
                        "output_tokens": 40,
                        "total_tokens": 1240,
                        "input_token_details": {"cache_read": 1000},
                    },
                ),
                # Turn 2 continues the exact same session
                AIMessage(
                    content="Finishing turn 2",
                    tool_calls=[{"id": "c3", "name": "finish", "args": {"summary": "t2 ok"}}],
                    usage_metadata={
                        "input_tokens": 1500,
                        "output_tokens": 30,
                        "total_tokens": 1530,
                        "input_token_details": {"cache_read": 1200},
                    },
                ),
            ]
        )

        usage = UsageRecorder()
        with tempfile.TemporaryDirectory() as tmp:
            session = AgentSession(
                session_id="sess-1",
                name="Worker 1",
                role="specialist",
                stage="audit.specialist",
                model=model,
                system_prompt="Fixed system prompt.",
                tools=[
                    StructuredTool.from_function(func=ping, name="ping", description="Echo"),
                    StructuredTool.from_function(func=finish, name="finish", description="Finish"),
                ],
                usage=usage,
                transcript_dir=Path(tmp),
                stop_tools=("finish",),
            )

            r1 = asyncio.run(session.run_turn("First task"))
            self.assertEqual(r1.stop_reason, "finish_tool")
            self.assertEqual(r1.stopped_by_tool, "finish")
            r2 = asyncio.run(session.run_turn("Second task"))
            self.assertEqual(r2.stop_reason, "finish_tool")

            # Prefix grows monotonically (2 -> 4 -> 7 messages) and system prompt never duplicates
            self.assertEqual(model.seen_message_counts, [2, 4, 7])
            self.assertEqual(sum(1 for m in session.messages if isinstance(m, SystemMessage)), 1)
            assert_valid_pairing(session.messages)
            self.assertEqual(log, ["turn1"])
            transcript_file = Path(tmp) / "sess-1.jsonl"
            self.assertTrue(transcript_file.is_file())
            events = [json.loads(line) for line in transcript_file.read_text(encoding="utf-8").splitlines()]
            event_types = [e["event"] for e in events]
            self.assertIn("turn_start", event_types)
            self.assertIn("llm_round", event_types)
            self.assertIn("turn_end", event_types)
            first_round = next(e for e in events if e["event"] == "llm_round")
            self.assertEqual(first_round["reasoning_content"], "Need to probe ping tool first.")
            self.assertEqual(first_round["tool_calls"][0]["name"], "ping")
            self.assertEqual(first_round["tool_results"][0]["tool"], "ping")
            snap = usage.snapshot()
            self.assertIn("sess-1", snap["by_session"])
            self.assertEqual(snap["by_session"]["sess-1"]["cached_prompt_tokens"], 2200)

    def test_coordinator_spawn_wait_and_warm_message(self) -> None:
        worker_model = _ScriptedModel(
            [
                AIMessage(content="worker initial done"),
                AIMessage(content="worker followup done"),
            ]
        )
        coord = AgentCoordinator(stage="audit", deadline=None, max_subagents=2)

        def builder(
            sid: str,
            name: str,
            role: str,
            scope: list[str],
            meta: dict[str, Any] | None = None,
        ) -> AgentSession:
            return AgentSession(
                session_id=sid,
                name=name,
                role=role,
                stage="audit.specialist",
                model=worker_model,
                system_prompt="Worker prompt",
                tools=[],
                parent_session_id="audit-root",
            )

        coord.set_subagent_builder(builder)

        async def scenario() -> None:
            spawned = await coord.spawn(name="Auth Spec", role="specialist", task_prompt="Check auth")
            aid = spawned["agent_id"]
            waited1 = await coord.wait([aid])
            self.assertEqual(waited1["agents"][0]["turns"], 1)
            self.assertEqual(waited1["agents"][0]["summary"], "worker initial done")

            await coord.message(agent_id=aid, message="Now check CSRF too")
            waited2 = await coord.wait([aid])
            self.assertEqual(waited2["agents"][0]["turns"], 2)
            self.assertEqual(waited2["agents"][0]["summary"], "worker followup done")
            # Warm message reused the exact same session (2 messages -> 4 messages)
            self.assertEqual(worker_model.seen_message_counts, [2, 4])

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
