"""Thread-safe usage accounting with cache hit, reasoning token, session, and cost telemetry."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any


# Built-in reference pricing (CNY per 1M tokens) for common DeepSeek models when no
# custom price table is supplied. Custom price_table files override these defaults.
_BUILTIN_PRICES: dict[str, dict[str, float]] = {
    "deepseek-chat": {
        "input_per_million": 2.0,
        "cache_hit_per_million": 0.2,
        "output_per_million": 3.0,
    },
    "deepseek-reasoner": {
        "input_per_million": 2.0,
        "cache_hit_per_million": 0.2,
        "output_per_million": 3.0,
    },
    "deepseek-flash": {
        "input_per_million": 2.0,
        "cache_hit_per_million": 0.2,
        "output_per_million": 3.0,
    },
}


class UsageRecorder:
    """Thread-safe token and cost accounting across sessions and stages."""

    def __init__(
        self,
        price_table: Path | None = None,
        *,
        max_tokens: int = 0,
        max_cost: float = 0.0,
    ) -> None:
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []
        self._prices: dict[str, dict[str, Any]] = {**_BUILTIN_PRICES, **_load_prices(price_table)}
        self._max_tokens = max(0, int(max_tokens))
        self._max_cost = max(0.0, float(max_cost))
        self._totals: dict[str, float | int] = _empty_totals()

    def configure_limits(
        self,
        *,
        max_tokens: int | None = None,
        max_cost: float | None = None,
    ) -> None:
        with self._lock:
            if max_tokens is not None:
                if int(max_tokens) < 0:
                    raise ValueError("max_tokens must be non-negative")
                self._max_tokens = int(max_tokens)
            if max_cost is not None:
                if float(max_cost) < 0:
                    raise ValueError("max_cost must be non-negative")
                self._max_cost = float(max_cost)

    def exceeded(self) -> str:
        """Return the first exhausted budget limit, or an empty string."""
        with self._lock:
            return self._exceeded_locked()

    def record(
        self,
        *,
        stage: str,
        task_id: str,
        model: str,
        usage: Any,
        response_metadata: Any = None,
        session_id: str = "",
        estimated_prompt_tokens: int = 0,
        attempts: int = 1,
        retries: int = 0,
        compactions: int = 0,
        tool_calls: int = 0,
        source: str = "provider",
    ) -> None:
        details = extract_usage_details(usage, response_metadata)
        prompt = details["prompt_tokens"]
        cached = details["cached_prompt_tokens"]
        uncached = details["uncached_prompt_tokens"]
        completion = details["completion_tokens"]
        reasoning = details["reasoning_tokens"]
        total = details["total_tokens"]
        estimated = int(estimated_prompt_tokens)
        if total <= 0 and estimated > 0:
            prompt = estimated
            uncached = estimated
            cached = 0
            total = estimated
            if source == "provider":
                source = "estimated"

        record: dict[str, Any] = {
            "stage": stage,
            "task_id": task_id,
            "session_id": session_id or task_id,
            "model": model,
            "prompt_tokens": prompt,
            "cached_prompt_tokens": cached,
            "uncached_prompt_tokens": uncached,
            "completion_tokens": completion,
            "reasoning_tokens": reasoning,
            "total_tokens": total,
            "estimated_prompt_tokens": estimated,
            "attempts": int(attempts),
            "retries": int(retries),
            "compactions": int(compactions),
            "tool_calls": int(tool_calls),
            "usage_source": source,
        }
        record["cost"] = self._cost(record)
        with self._lock:
            self._records.append(record)
            self._totals["calls"] += 1
            for key in (
                "prompt_tokens",
                "cached_prompt_tokens",
                "uncached_prompt_tokens",
                "completion_tokens",
                "reasoning_tokens",
                "total_tokens",
                "estimated_prompt_tokens",
                "attempts",
                "retries",
                "compactions",
                "tool_calls",
            ):
                self._totals[key] += int(record[key])
            self._totals["cost"] = round(
                float(self._totals["cost"]) + float(record["cost"] or 0.0), 8
            )

    def snapshot(self, stage_prefix: str | None = None) -> dict[str, Any]:
        with self._lock:
            records = [
                dict(item)
                for item in self._records
                if stage_prefix is None or str(item["stage"]).startswith(stage_prefix)
            ]
            limits = self._limits()
            exceeded = self._exceeded_locked()
        return _summarize(records, limits=limits, exceeded=exceeded)

    def write(
        self,
        path: Path,
        stage_prefix: str | None = None,
        *,
        merge_existing: bool = False,
    ) -> None:
        from .artifacts import atomic_write_json

        payload = self.snapshot(stage_prefix=stage_prefix)
        if merge_existing and path.is_file():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = None
            if isinstance(existing, dict) and isinstance(existing.get("records"), list):
                prior_records = [r for r in existing["records"] if isinstance(r, dict)]
                combined = prior_records + list(payload.get("records") or [])
                payload = _summarize(
                    combined,
                    limits=payload.get("limits"),
                    exceeded=str(payload.get("exceeded") or ""),
                )
        atomic_write_json(path, payload)

    def _limits(self) -> dict[str, Any]:
        return {
            "max_total_tokens": self._max_tokens,
            "max_total_cost": self._max_cost,
            "cost_enforced": bool(self._prices),
        }

    def _exceeded_locked(self) -> str:
        if self._max_tokens > 0 and self._totals["total_tokens"] >= self._max_tokens:
            return "token_budget"
        if self._max_cost > 0 and self._prices and float(self._totals["cost"]) >= self._max_cost:
            return "cost_budget"
        return ""

    def _cost(self, record: dict[str, Any]) -> float | None:
        price = _match_price(self._prices, str(record.get("model") or ""))
        if not price:
            return None
        input_rate = float(price.get("input_per_million", 0.0))
        cache_rate = float(price.get("cache_hit_per_million", input_rate))
        output_rate = float(price.get("output_per_million", 0.0))
        cost = (
            record["uncached_prompt_tokens"] / 1_000_000 * input_rate
            + record["cached_prompt_tokens"] / 1_000_000 * cache_rate
            + record["completion_tokens"] / 1_000_000 * output_rate
        )
        return round(cost, 8)


def extract_usage_details(usage: Any, response_metadata: Any = None) -> dict[str, int]:
    prompt = completion = total = cached = reasoning = 0
    if isinstance(usage, dict):
        prompt = int(usage.get("input_tokens", usage.get("prompt_tokens", 0)) or 0)
        completion = int(usage.get("output_tokens", usage.get("completion_tokens", 0)) or 0)
        total = int(usage.get("total_tokens", prompt + completion) or 0)
        in_details = usage.get("input_token_details") or {}
        if isinstance(in_details, dict):
            cached = int(in_details.get("cache_read", in_details.get("cached_tokens", 0)) or 0)
        out_details = usage.get("output_token_details") or {}
        if isinstance(out_details, dict):
            reasoning = int(out_details.get("reasoning", out_details.get("reasoning_tokens", 0)) or 0)
    elif usage is not None:
        prompt = int(getattr(usage, "input_tokens", 0) or 0)
        completion = int(getattr(usage, "output_tokens", 0) or 0)
        total = int(getattr(usage, "total_tokens", prompt + completion) or 0)

    if isinstance(response_metadata, dict):
        raw = response_metadata.get("token_usage") or {}
        if isinstance(raw, dict):
            if not prompt:
                prompt = int(raw.get("prompt_tokens", 0) or 0)
            if not completion:
                completion = int(raw.get("completion_tokens", 0) or 0)
            if not total:
                total = int(raw.get("total_tokens", prompt + completion) or 0)
            if not cached:
                prompt_details = raw.get("prompt_tokens_details") or {}
                cached = int(
                    raw.get("prompt_cache_hit_tokens", 0)
                    or (prompt_details.get("cached_tokens", 0) if isinstance(prompt_details, dict) else 0)
                    or 0
                )
            if not reasoning:
                comp_details = raw.get("completion_tokens_details") or {}
                if isinstance(comp_details, dict):
                    reasoning = int(comp_details.get("reasoning_tokens", 0) or 0)

    prompt = max(0, prompt)
    completion = max(0, completion)
    cached = min(max(0, cached), prompt)
    uncached = prompt - cached
    reasoning = max(0, reasoning)
    total = max(total, prompt + completion)
    return {
        "prompt_tokens": prompt,
        "cached_prompt_tokens": cached,
        "uncached_prompt_tokens": uncached,
        "completion_tokens": completion,
        "reasoning_tokens": reasoning,
        "total_tokens": total,
    }


def _empty_totals() -> dict[str, float | int]:
    return {
        "calls": 0,
        "prompt_tokens": 0,
        "cached_prompt_tokens": 0,
        "uncached_prompt_tokens": 0,
        "completion_tokens": 0,
        "reasoning_tokens": 0,
        "total_tokens": 0,
        "estimated_prompt_tokens": 0,
        "attempts": 0,
        "retries": 0,
        "compactions": 0,
        "tool_calls": 0,
        "cost": 0.0,
    }


def _summarize(
    records: list[dict[str, Any]],
    *,
    limits: dict[str, Any] | None = None,
    exceeded: str = "",
) -> dict[str, Any]:
    totals = _empty_totals()
    totals["calls"] = len(records)
    for key in (
        "prompt_tokens",
        "cached_prompt_tokens",
        "uncached_prompt_tokens",
        "completion_tokens",
        "reasoning_tokens",
        "total_tokens",
        "estimated_prompt_tokens",
        "attempts",
        "retries",
        "compactions",
        "tool_calls",
    ):
        totals[key] = sum(int(item.get(key, 0)) for item in records)
    totals["cost"] = round(sum(float(item.get("cost") or 0.0) for item in records), 6)
    prompt_total = int(totals["prompt_tokens"])
    totals["cache_hit_ratio"] = (
        round(int(totals["cached_prompt_tokens"]) / prompt_total, 4) if prompt_total > 0 else 0.0
    )

    by_stage: dict[str, dict[str, Any]] = {}
    by_session: dict[str, dict[str, Any]] = {}
    for item in records:
        for bucket, key in (
            (by_stage, str(item["stage"])),
            (by_session, str(item.get("session_id") or item["task_id"])),
        ):
            target = bucket.setdefault(
                key,
                {
                    "calls": 0,
                    "prompt_tokens": 0,
                    "cached_prompt_tokens": 0,
                    "uncached_prompt_tokens": 0,
                    "completion_tokens": 0,
                    "reasoning_tokens": 0,
                    "total_tokens": 0,
                    "compactions": 0,
                    "tool_calls": 0,
                    "cost": 0.0,
                },
            )
            target["calls"] += 1
            for field in (
                "prompt_tokens",
                "cached_prompt_tokens",
                "uncached_prompt_tokens",
                "completion_tokens",
                "reasoning_tokens",
                "total_tokens",
                "compactions",
                "tool_calls",
            ):
                target[field] += int(item.get(field, 0))
            target["cost"] = round(target["cost"] + float(item.get("cost") or 0.0), 6)

    for bucket in (by_stage, by_session):
        for entry in bucket.values():
            p = int(entry["prompt_tokens"])
            entry["cache_hit_ratio"] = (
                round(int(entry["cached_prompt_tokens"]) / p, 4) if p > 0 else 0.0
            )

    return {
        "totals": totals,
        "limits": dict(limits or {}),
        "exceeded": exceeded,
        "by_stage": by_stage,
        "by_session": by_session,
        "records": records,
    }


def aggregate_stage_usage(
    stages_dir: Path,
    *,
    stage_names: tuple[str, ...] = ("init", "discover", "audit", "validate", "report"),
) -> dict[str, Any] | None:
    """Aggregate cumulative usage across all persisted stages/*/usage.json files."""
    if not stages_dir.is_dir():
        return None
    all_records: list[dict[str, Any]] = []
    fallback_totals = _empty_totals()
    found_any = False
    used_fallback = False

    for stage_name in stage_names:
        ufile = stages_dir / stage_name / "usage.json"
        if not ufile.is_file():
            continue
        try:
            data = json.loads(ufile.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        found_any = True
        recs = data.get("records")
        if isinstance(recs, list) and recs:
            all_records.extend(r for r in recs if isinstance(r, dict))
        elif isinstance(data.get("totals"), dict):
            used_fallback = True
            t = data["totals"]
            for key in (
                "calls",
                "prompt_tokens",
                "cached_prompt_tokens",
                "uncached_prompt_tokens",
                "completion_tokens",
                "reasoning_tokens",
                "total_tokens",
                "estimated_prompt_tokens",
                "attempts",
                "retries",
                "compactions",
                "tool_calls",
            ):
                fallback_totals[key] = int(fallback_totals[key]) + int(t.get(key, 0) or 0)
            fallback_totals["cost"] = round(
                float(fallback_totals["cost"]) + float(t.get("cost") or 0.0), 6
            )

    if not found_any:
        return None
    summary = _summarize(all_records)
    if used_fallback:
        totals = summary["totals"]
        for key in (
            "calls",
            "prompt_tokens",
            "cached_prompt_tokens",
            "uncached_prompt_tokens",
            "completion_tokens",
            "reasoning_tokens",
            "total_tokens",
            "estimated_prompt_tokens",
            "attempts",
            "retries",
            "compactions",
            "tool_calls",
        ):
            totals[key] = int(totals[key]) + int(fallback_totals[key])
        totals["cost"] = round(float(totals["cost"]) + float(fallback_totals["cost"]), 6)
        p = int(totals["prompt_tokens"])
        totals["cache_hit_ratio"] = (
            round(int(totals["cached_prompt_tokens"]) / p, 4) if p > 0 else 0.0
        )
    return summary


def _match_price(prices: dict[str, dict[str, Any]], model: str) -> dict[str, Any] | None:
    if not model:
        return None
    if model in prices:
        return prices[model]
    short = model.rsplit("/", 1)[-1]
    if short in prices:
        return prices[short]
    for key, value in prices.items():
        if short.startswith(key):
            return value
    return None


def _load_prices(path: Path | None) -> dict[str, dict[str, Any]]:
    if path is None or not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    values: dict[str, dict[str, Any]] = {}
    items = payload if isinstance(payload, list) else [payload]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("model"), str):
            values[item["model"]] = item
    return values
