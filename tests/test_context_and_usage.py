from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from yasa_vulnagent.agent.context import ContextManager, assert_valid_pairing
from yasa_vulnagent.agent.tokens import TokenCounter
from yasa_vulnagent.agent.usage import UsageRecorder


class TestContextManager(unittest.TestCase):
    def _build_conversation(self, turns: int, payload_words: int = 900) -> list:
        msgs: list = [SystemMessage(content="You are a security agent."), HumanMessage(content="Start audit.")]
        for i in range(turns):
            cid = f"call_{i}"
            msgs.append(
                AIMessage(
                    content=f"Inspecting item {i}",
                    tool_calls=[{"id": cid, "name": "read_file", "args": {"path": f"f{i}.py"}}],
                )
            )
            body = " ".join(f"sym_{i}_{w}" for w in range(payload_words))
            msgs.append(ToolMessage(content=f"file-{i}: {body}", tool_call_id=cid))
        return msgs

    def test_hysteresis_prevents_back_to_back_compaction_thrashing(self) -> None:
        counter = TokenCounter()
        ctx = ContextManager(
            counter,
            max_tokens=10_000,
            trigger=0.80,
            target_ratio=0.40,
            min_savings_ratio=0.20,
        )
        msgs = self._build_conversation(turns=6, payload_words=900)
        self.assertTrue(ctx.should_compact(msgs))
        compacted = ctx.compact(msgs)
        assert_valid_pairing(compacted)
        self.assertLess(counter.count_messages(compacted), ctx.trigger_tokens())
        # Adding one moderate exchange must NOT immediately re-trigger compaction
        compacted.append(
            AIMessage(content="Next", tool_calls=[{"id": "c_next", "name": "read_file", "args": {}}])
        )
        compacted.append(ToolMessage(content="short read result ok", tool_call_id="c_next"))
        self.assertFalse(ctx.should_compact(compacted))

    def test_async_checkpoint_summarizer_used_and_valid_pairing_preserved(self) -> None:
        counter = TokenCounter()
        ctx = ContextManager(counter, max_tokens=10_000, trigger=0.80, target_ratio=0.40)
        msgs = self._build_conversation(turns=6, payload_words=900)

        async def fake_summarizer(serialized: str) -> str:
            self.assertIn("read_file", serialized)
            return "## Checkpoint\n- Read f0.py..f5.py; no SQLi in f0.py."

        compacted = asyncio.run(ctx.compact_async(msgs, summarizer=fake_summarizer))
        assert_valid_pairing(compacted)
        joined = "\n".join(str(m.content) for m in compacted)
        self.assertIn("<conversation-checkpoint>", joined)
        self.assertIn("Read f0.py..f5.py", joined)


class TestUsageRecorder(unittest.TestCase):
    def test_cache_hit_reasoning_session_and_cost_budget(self) -> None:
        recorder = UsageRecorder(max_cost=0.05)
        recorder.record(
            stage="audit.specialist",
            task_id="spec-1",
            session_id="audit-spec-1",
            model="deepseek-flash",
            usage={
                "input_tokens": 50_000,
                "output_tokens": 1_000,
                "total_tokens": 51_000,
                "input_token_details": {"cache_read": 45_000},
                "output_token_details": {"reasoning": 400},
            },
            tool_calls=3,
        )
        snap = recorder.snapshot()
        totals = snap["totals"]
        self.assertEqual(totals["cached_prompt_tokens"], 45_000)
        self.assertEqual(totals["uncached_prompt_tokens"], 5_000)
        self.assertEqual(totals["reasoning_tokens"], 400)
        self.assertAlmostEqual(totals["cache_hit_ratio"], 0.9)
        self.assertIn("audit-spec-1", snap["by_session"])
        # 5k * 2/1M (0.01) + 45k * 0.2/1M (0.009) + 1k * 3/1M (0.003) = 0.022 < 0.05
        self.assertAlmostEqual(totals["cost"], 0.022, places=4)
        self.assertEqual(recorder.exceeded(), "")

        # Record a second call via DeepSeek raw response_metadata format that crosses 0.05 CNY
        recorder.record(
            stage="audit.specialist",
            task_id="spec-1",
            session_id="audit-spec-1",
            model="deepseek-flash",
            usage=None,
            response_metadata={
                "token_usage": {
                    "prompt_tokens": 20_000,
                    "completion_tokens": 5_000,
                    "prompt_cache_hit_tokens": 10_000,
                    "completion_tokens_details": {"reasoning_tokens": 2_000},
                }
            },
        )
        self.assertEqual(recorder.exceeded(), "cost_budget")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "usage.json"
            recorder.write(out)
            self.assertTrue(out.is_file())


if __name__ == "__main__":
    unittest.main()
