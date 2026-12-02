"""Cache-first high-watermark context compaction with hysteresis anti-thrashing."""

from __future__ import annotations

import copy
import json
from typing import Any, Awaitable, Callable, Iterable

from .tokens import TokenCounter


_CHECKPOINT_PREFIX = "<conversation-checkpoint>\n"
_CHECKPOINT_SUFFIX = "\n</conversation-checkpoint>"

SummarizerFn = Callable[[str], Awaitable[str | None]]


class ContextManager:
    """High-watermark compaction that protects KV/Prefix Cache stability.

    Compaction runs only when the conversation crosses ``trigger * max_tokens``
    and there is meaningful reclaimable history (or when crossing the hard
    ceiling ``0.95 * max_tokens``). When triggered, it reduces history down to
    ``target_ratio * max_tokens`` in one shot so the next dozens of turns stay
    strictly append-only and preserve 95%+ prefix cache hit rate.
    """

    def __init__(
        self,
        counter: TokenCounter,
        *,
        max_tokens: int = 96_000,
        trigger: float = 0.85,
        target_ratio: float = 0.40,
        min_savings_ratio: float = 0.18,
        keep_recent_exchanges: int = 4,
    ) -> None:
        self.counter = counter
        self.max_tokens = max(8_000, int(max_tokens))
        self.trigger = min(0.95, max(0.50, float(trigger)))
        self.target_ratio = min(self.trigger - 0.15, max(0.20, float(target_ratio)))
        self.min_savings_ratio = min(0.40, max(0.05, float(min_savings_ratio)))
        self.keep_recent_exchanges = max(1, int(keep_recent_exchanges))
        self._last_compacted_tokens: int = 0
        self.last_compaction_mode: str = ""

    def trigger_tokens(self) -> int:
        return int(self.max_tokens * self.trigger)

    def target_tokens(self) -> int:
        return int(self.max_tokens * self.target_ratio)

    def hard_ceiling_tokens(self) -> int:
        return int(self.max_tokens * 0.95)

    def should_compact(self, messages: list[Any]) -> bool:
        used = self.counter.count_messages(messages)
        if used <= self.trigger_tokens():
            return False
        if used >= self.hard_ceiling_tokens():
            return len(messages) >= 2
        # Hysteresis guard: require meaningful growth since last compaction so we
        # never enter a per-turn compaction thrashing loop that destroys prefix cache.
        if self._last_compacted_tokens > 0:
            growth = used - self._last_compacted_tokens
            if growth < int(self.max_tokens * self.min_savings_ratio):
                return False
        _, units = self._split_head_and_units(messages)
        return len(units) >= 2

    def fit_hard_ceiling(self, messages: list[Any]) -> list[Any]:
        """Last-resort guard when even a 2-message or post-compaction payload exceeds hard ceiling."""
        from langchain_core.messages import HumanMessage, ToolMessage
        from .artifacts import truncate_text

        if self.counter.count_messages(messages) <= self.hard_ceiling_tokens():
            return messages
        budget_per_msg = max(1_024, self.target_tokens() // max(1, len(messages) - 1))
        fitted: list[Any] = []
        for idx, msg in enumerate(messages):
            if idx == 0 and _is_system(msg):
                fitted.append(msg)
                continue
            content = getattr(msg, "content", None)
            if isinstance(content, str) and self.counter.count_text(content) > budget_per_msg:
                clipped, _ = truncate_text(content, self.counter, budget_per_msg)
                if _is_tool_message(msg):
                    fitted.append(ToolMessage(content=clipped, tool_call_id=msg.tool_call_id))
                    continue
                if _is_human(msg):
                    fitted.append(HumanMessage(content=clipped))
                    continue
            fitted.append(msg)
        assert_valid_pairing(fitted)
        return fitted

    def compact(self, messages: list[Any], *, hint: str | None = None) -> list[Any]:
        """Synchronous deterministic compaction down to ``target_tokens``."""
        return self._compact_with_summary(messages, summary_text=None, hint=hint)

    async def compact_async(
        self,
        messages: list[Any],
        *,
        summarizer: SummarizerFn | None = None,
        hint: str | None = None,
    ) -> list[Any]:
        """Compact history, optionally using an LLM checkpoint summarizer."""
        head, units = self._split_head_and_units(messages)
        if len(units) < 2:
            return messages
        drop_units, _keep_units = self._partition_units(head, units)
        if not drop_units:
            return messages

        summary_text: str | None = None
        if summarizer is not None:
            serialized = _serialize_units_for_summary(drop_units, max_chars=48_000)
            try:
                candidate = await summarizer(serialized)
                if candidate and candidate.strip():
                    summary_text = candidate.strip()
            except Exception:
                summary_text = None
        return self._compact_with_summary(messages, summary_text=summary_text, hint=hint)

    def _compact_with_summary(
        self,
        messages: list[Any],
        *,
        summary_text: str | None,
        hint: str | None = None,
    ) -> list[Any]:
        from langchain_core.messages import HumanMessage, ToolMessage
        from .artifacts import truncate_text

        head, units = self._split_head_and_units(messages)
        if not units:
            return messages

        drop_units, keep_units = self._partition_units(head, units)
        if not drop_units:
            return messages

        self.last_compaction_mode = "llm" if summary_text else "deterministic"
        checkpoint_body = summary_text or _deterministic_checkpoint(drop_units)
        if hint and hint.strip():
            # Replace any stale Active Notes section so live workspace state stays authoritative.
            marker = "\n\n## Active Notes\n"
            if marker in checkpoint_body:
                checkpoint_body = checkpoint_body.split(marker, 1)[0].rstrip()
            checkpoint_body = f"{checkpoint_body}{marker}{hint.strip()}"
        checkpoint_msg = HumanMessage(
            content=f"{_CHECKPOINT_PREFIX}{checkpoint_body[:24_000]}{_CHECKPOINT_SUFFIX}"
        )

        compacted: list[Any] = [*head, checkpoint_msg]
        for unit in keep_units:
            compacted.extend(unit)

        # If still above trigger (e.g., a huge recent tool output), clip oversized ToolMessages
        if self.counter.count_messages(compacted) > self.trigger_tokens():
            per_tool_budget = max(512, self.target_tokens() // max(2, len(keep_units) * 2))
            trimmed: list[Any] = []
            for msg in compacted:
                if _is_tool_message(msg) and isinstance(getattr(msg, "content", None), str):
                    clipped, did_clip = truncate_text(msg.content, self.counter, per_tool_budget)
                    if did_clip:
                        trimmed.append(
                            ToolMessage(content=clipped, tool_call_id=msg.tool_call_id)
                        )
                        continue
                trimmed.append(msg)
            compacted = trimmed

        assert_valid_pairing(compacted)
        self._last_compacted_tokens = self.counter.count_messages(compacted)
        return compacted

    def _split_head_and_units(self, messages: list[Any]) -> tuple[list[Any], list[list[Any]]]:
        """Keep SystemMessage and (when bounded) the initial task HumanMessage pinned in head."""
        if not messages:
            return [], []
        head: list[Any] = []
        idx = 0
        if _is_system(messages[0]):
            head.append(messages[0])
            idx = 1
        if (
            idx < len(messages)
            and _is_human(messages[idx])
            and _CHECKPOINT_PREFIX not in _text(messages[idx])
        ):
            pin_budget = max(2_000, int(self.target_tokens() * 0.5))
            if self.counter.count_messages([messages[idx]]) <= pin_budget:
                head.append(messages[idx])
                idx += 1
        return head, _group_units(messages[idx:])

    def _partition_units(
        self, head: list[Any], units: list[list[Any]]
    ) -> tuple[list[list[Any]], list[list[Any]]]:
        """Keep the newest units fitting inside ``target_tokens``."""
        head_tokens = self.counter.count_messages(head)
        # Reserve ~4K tokens for the checkpoint message itself
        keep_budget = max(2_000, self.target_tokens() - head_tokens - 4_000)
        kept: list[list[Any]] = []
        used = 0
        for unit in reversed(units):
            unit_tokens = self.counter.count_messages(unit)
            if kept and (used + unit_tokens > keep_budget or len(kept) >= self.keep_recent_exchanges * 2):
                break
            kept.append(unit)
            used += unit_tokens
        kept.reverse()
        split_idx = len(units) - len(kept)
        if split_idx <= 0 and len(units) >= 2:
            # Always drop at least the oldest unit when compaction was demanded
            split_idx = max(1, len(units) - 1)
            kept = units[split_idx:]
        return units[:split_idx], kept


def extract_message_tool_call_ids(message: Any) -> list[str]:
    """Collect all tool_call IDs declared on an assistant message, including invalid/raw calls."""
    ids: list[str] = []
    seen: set[str] = set()
    for attr in ("tool_calls", "invalid_tool_calls"):
        for call in getattr(message, attr, None) or []:
            if isinstance(call, dict):
                cid = str(call.get("id") or call.get("name") or "").strip()
            else:
                cid = str(getattr(call, "id", "") or getattr(call, "name", "") or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                ids.append(cid)
    additional = getattr(message, "additional_kwargs", None)
    if isinstance(additional, dict):
        for raw_call in additional.get("tool_calls") or []:
            if isinstance(raw_call, dict):
                fn = raw_call.get("function") or {}
                cid = str(raw_call.get("id") or (fn.get("name") if isinstance(fn, dict) else "") or "").strip()
                if cid and cid not in seen:
                    seen.add(cid)
                    ids.append(cid)
    return ids


def assert_valid_pairing(messages: list[Any]) -> None:
    """Raise when a tool message has no matching assistant tool call (or vice versa)."""
    pending: set[str] = set()
    for message in messages:
        call_ids = extract_message_tool_call_ids(message)
        if call_ids:
            pending.update(call_ids)
            continue
        if _is_tool_message(message):
            call_id = str(getattr(message, "tool_call_id", ""))
            if call_id not in pending:
                raise AssertionError(f"tool message {call_id!r} has no preceding tool call")
            pending.discard(call_id)
    if pending:
        raise AssertionError(f"tool calls without results: {sorted(pending)}")


def compact_json(
    value: Any,
    limit: int,
    *,
    drop_keys: Iterable[str] = (),
) -> str:
    """Serialize ``value`` compactly under ``limit`` chars without breaking JSON."""
    limit = max(1, int(limit))
    current = copy.deepcopy(value)
    text = _dumps(current)
    truncated = False
    for path in drop_keys:
        if len(text) <= limit:
            break
        if _drop_path(current, path):
            truncated = True
            text = _dumps(current)
    if len(text) > limit:
        current = _shrink_strings(current, limit)
        truncated = True
        text = _dumps(current)
    if not truncated:
        return text
    base = current if isinstance(current, dict) else {"items": current}
    marker = {**base, "_truncated": True}
    text = _dumps(marker)
    if len(text) > limit:
        text = _dumps(_shrink_strings(marker, max(1, limit - 30)))
    return text


def _split_head_and_units(messages: list[Any]) -> tuple[list[Any], list[list[Any]]]:
    if not messages:
        return [], []
    head = [messages[0]] if _is_system(messages[0]) else []
    rest = messages[len(head) :]
    return head, _group_units(rest)


def _history_units(messages: list[Any]) -> list[list[Any]]:
    _, units = _split_head_and_units(messages)
    return units


def _group_units(messages: list[Any]) -> list[list[Any]]:
    """Group messages into atomic units that never split assistant tool_calls from ToolMessages."""
    units: list[list[Any]] = []
    index = 0
    while index < len(messages):
        msg = messages[index]
        call_ids = extract_message_tool_call_ids(msg)
        if call_ids:
            unit = [msg]
            index += 1
            while index < len(messages) and _is_tool_message(messages[index]):
                unit.append(messages[index])
                index += 1
            units.append(unit)
            continue
        units.append([msg])
        index += 1
    return units


def _deterministic_checkpoint(units: list[list[Any]]) -> str:
    lines: list[str] = [
        f"Compacted {len(units)} earlier conversation turns to preserve context budget.",
    ]
    notes: list[str] = []
    receipts: list[str] = []
    for unit in units:
        for msg in unit:
            if _is_tool_message(msg):
                receipts.append(_tool_receipt_line(msg))
            elif _is_human(msg):
                text = _text(msg)
                if _CHECKPOINT_PREFIX in text:
                    inner = text.replace(_CHECKPOINT_PREFIX, "").replace(_CHECKPOINT_SUFFIX, "").strip()
                    notes.append(_short(inner, 1600))
                elif text:
                    notes.append(f"Task: {_short(' '.join(text.split()), 240)}")
            else:
                text = _text(msg)
                if text:
                    notes.append(f"Reasoning: {_short(' '.join(text.split()), 240)}")
    if notes:
        lines.append("## Earlier Context & Reasoning")
        lines.extend(f"- {item}" for item in list(dict.fromkeys(notes))[-16:])
    if receipts:
        lines.append("## Earlier Tool Receipts")
        lines.extend(f"- {item}" for item in list(dict.fromkeys(receipts))[-32:])
    return "\n".join(lines)


def _serialize_units_for_summary(units: list[list[Any]], *, max_chars: int) -> str:
    prior_checkpoints: list[str] = []
    parts: list[str] = []
    for unit in units:
        for msg in unit:
            role = msg.__class__.__name__
            text = _text(msg)
            calls = getattr(msg, "tool_calls", None) or []
            if calls:
                call_desc = ", ".join(
                    f"{c.get('name')}({_short(json.dumps(c.get('args', {}), ensure_ascii=False), 200)})"
                    for c in calls
                )
                parts.append(f"[{role}] {text[:600]} | tools: {call_desc}")
            elif _is_tool_message(msg):
                parts.append(_format_tool_for_summary(msg))
            elif _is_human(msg) and _CHECKPOINT_PREFIX in text:
                inner = text.replace(_CHECKPOINT_PREFIX, "").replace(_CHECKPOINT_SUFFIX, "").strip()
                prior_checkpoints.append(_short(inner, 14_000))
            else:
                parts.append(f"[{role}] {_short(text, 2_000)}")

    header = ""
    if prior_checkpoints:
        # Preserve the latest prior checkpoint intact so successive compactions merge incrementally.
        header = f"[PreviousCheckpoint — PRESERVE AND MERGE NEW FACTS]\n{prior_checkpoints[-1]}\n\n[NewHistorySinceCheckpoint]\n"

    remaining = max(4_000, max_chars - len(header))
    body = "\n".join(parts)
    if len(body) > remaining:
        half = remaining // 2
        body = body[:half] + "\n...[omitted]...\n" + body[-half:]
    return f"{header}{body}"


def _format_tool_for_summary(message: Any) -> str:
    text = _text(message)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        # Evict raw source dumps from read_file as structured receipts instead of misleading 10-line snippets.
        if (
            "path" in parsed
            and "start_line" in parsed
            and "end_line" in parsed
            and "text" in parsed
            and len(str(parsed.get("text") or "")) > 1_200
        ):
            total = parsed.get("total_lines", "?")
            return (
                f"[Evicted read_file] path={parsed['path']} "
                f"lines={parsed['start_line']}-{parsed['end_line']}/{total} "
                "(raw source evicted; re-read narrow slice if needed)"
            )
    return f"[ToolResult] {_short(text, 2_000)}"


def _tool_receipt_line(message: Any) -> str:
    content = getattr(message, "content", "")
    if isinstance(content, str):
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            fields = [
                f"{k}={parsed[k]}"
                for k in ("tool", "path", "start_line", "end_line", "status", "finding_id", "entry_id", "artifact_ref")
                if k in parsed and parsed[k] not in (None, "", [])
            ]
            if fields:
                return "; ".join(fields)
    return _short(" ".join(str(content).split()), 200)


def _text(message: Any) -> str:
    content = getattr(message, "content", "")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        return " ".join(
            block.get("text", "")
            for block in content
            if isinstance(block, dict) and isinstance(block.get("text"), str)
        ).strip()
    return str(content).strip()


def _is_tool_message(message: Any) -> bool:
    return message.__class__.__name__ == "ToolMessage"


def _is_human(message: Any) -> bool:
    return message.__class__.__name__ == "HumanMessage"


def _is_system(message: Any) -> bool:
    return message.__class__.__name__ == "SystemMessage"


def _short(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "..."


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _drop_path(value: Any, path: str) -> bool:
    parts = [part for part in str(path).split(".") if part]
    if not parts:
        return False
    node = value
    for part in parts[:-1]:
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    if isinstance(node, dict) and parts[-1] in node:
        del node[parts[-1]]
        return True
    return False


def _string_leaves(value: Any, parent: Any = None, key: Any = None) -> list[tuple[Any, Any, str]]:
    leaves: list[tuple[Any, Any, str]] = []
    if isinstance(value, str):
        if parent is not None:
            leaves.append((parent, key, value))
    elif isinstance(value, dict):
        for child_key, child in value.items():
            leaves.extend(_string_leaves(child, value, child_key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            leaves.extend(_string_leaves(child, value, index))
    return leaves


def _shrink_strings(value: Any, limit: int) -> Any:
    for _ in range(32):
        current_len = len(_dumps(value))
        if current_len <= limit:
            break
        leaves = _string_leaves(value)
        shrinkable = [item for item in leaves if len(item[2]) > 80]
        if not shrinkable:
            break
        excess = current_len - limit
        shrinkable.sort(key=lambda item: len(item[2]), reverse=True)
        total_reducible = sum(len(item[2]) - 80 for item in shrinkable)
        if total_reducible <= 0:
            break
        ratio = min(1.0, (excess * 1.1) / total_reducible)
        changed = False
        for parent, key, text in shrinkable:
            reducible = len(text) - 80
            cut = max(1, int(reducible * ratio))
            keep = max(80, len(text) - cut)
            if keep < len(text):
                head = keep // 2
                tail = keep - head
                parent[key] = text[:head] + "\n[...truncated...]\n" + text[-tail:]
                changed = True
        if not changed:
            break
    return value
