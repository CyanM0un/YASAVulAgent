"""Single-owner-task YASA MCP lifecycle manager and LangChain tool wrappers.

Running enter/exit of the anyio stdio_client inside one dedicated owner Task
guarantees we never raise ``Attempted to exit cancel scope in a different task``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from langchain_core.tools import StructuredTool

from ...config import (
    DEFAULT_YASA_BIN_PATH,
    DEFAULT_YASA_MCP_TIMEOUT,
    DEFAULT_YASA_SOURCE_PATH,
    resolve_project_path,
)


logger = logging.getLogger(__name__)


def _environment(source_path: Path, bin_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    src = str(source_path / "src")
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = src if not existing else src + os.pathsep + existing
    env["YASA_MCP_BIN_DIR"] = str(bin_path)
    return env


def _runtime_cwd(bin_path: Path) -> Path:
    if not bin_path.is_dir():
        return bin_path
    for platform_root in sorted(bin_path.iterdir()):
        candidate = platform_root / "yasa"
        if (candidate / "node_modules").is_dir():
            return candidate
    return bin_path


class YasaMcpManager:
    """Async context manager that owns a single YASA MCP stdio session in one task."""

    def __init__(self, settings: Any, repository: Path) -> None:
        self.settings = settings
        self.repository = repository.expanduser().resolve()
        self.session: Any | None = None
        self.available_tools: set[str] = set()
        self._owner_task: asyncio.Task[None] | None = None
        self._ready = asyncio.Event()
        self._stop = asyncio.Event()
        self._error: Exception | None = None

    async def __aenter__(self) -> "YasaMcpManager":
        self._owner_task = asyncio.create_task(self._lifecycle_owner(), name="yasa-mcp-owner")
        await self._ready.wait()
        return self

    async def __aexit__(self, *_: Any) -> None:
        self._stop.set()
        if self._owner_task is not None:
            try:
                await asyncio.wait_for(self._owner_task, timeout=15.0)
            except asyncio.TimeoutError:
                self._owner_task.cancel()
                try:
                    await self._owner_task
                except BaseException:
                    pass
            except BaseException as exc:
                logger.warning("YASA MCP owner teardown error: %s", exc)
        self.session = None

    async def _lifecycle_owner(self) -> None:
        source_path = resolve_project_path(
            getattr(self.settings, "yasa_source_path", DEFAULT_YASA_SOURCE_PATH)
        ).expanduser().resolve()
        bin_path = resolve_project_path(
            getattr(self.settings, "yasa_bin_path", DEFAULT_YASA_BIN_PATH)
        ).expanduser().resolve()
        if not (source_path / "src" / "yasa_mcp").is_dir() or not bin_path.is_dir():
            logger.info("YASA MCP unavailable source=%s bin=%s", source_path, bin_path)
            self._ready.set()
            return
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except ImportError:
            logger.warning("YASA MCP unavailable: Python mcp package is missing")
            self._ready.set()
            return

        server = StdioServerParameters(
            command=sys.executable,
            args=["-m", "yasa_mcp", "server", "--transport", "stdio", "--bin", str(bin_path)],
            env=_environment(source_path, bin_path),
            cwd=str(_runtime_cwd(bin_path)),
        )
        try:
            async with stdio_client(server) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    timeout = DEFAULT_YASA_MCP_TIMEOUT
                    await asyncio.wait_for(session.initialize(), timeout=timeout)
                    listed = await asyncio.wait_for(session.list_tools(), timeout=timeout)
                    self.available_tools = {t.name for t in listed.tools}
                    self.session = session
                    logger.info(
                        "YASA MCP ready repository=%s tools=%s",
                        self.repository,
                        len(self.available_tools),
                    )
                    self._ready.set()
                    await self._stop.wait()
        except Exception as exc:
            self._error = exc
            logger.warning("YASA MCP failed: %s", exc)
            self.session = None
            self._ready.set()


class YasaToolbox:
    """Expose YASA MCP structural code-graph queries aligned to yasa_mcp server schemas."""

    def __init__(self, session: Any | None, repository: Path, *, timeout: float = 45.0) -> None:
        self.session = session
        self.repository = repository.expanduser().resolve()
        self.timeout = max(5.0, float(timeout))

    def build_payload(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Build the exact server-schema payload for a YASA MCP tool."""
        return {"project_path": str(self.repository), **arguments}

    async def _call(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if self.session is None:
            return {"error": "YASA MCP is unavailable; use read_file/search_text instead"}
        payload = self.build_payload(tool_name, arguments)
        try:
            result = await asyncio.wait_for(
                self.session.call_tool(tool_name, payload), timeout=self.timeout
            )
        except Exception as exc:
            return {"error": f"YASA {tool_name} failed: {exc}"}
        parts: list[str] = []
        for item in getattr(result, "content", []) or []:
            text = getattr(item, "text", None)
            if isinstance(text, str):
                parts.append(text)
        joined = "\n".join(parts).strip()
        if getattr(result, "isError", False):
            return {"error": joined or f"YASA {tool_name} returned an error"}
        try:
            parsed = json.loads(joined)
            return parsed if isinstance(parsed, dict) else {"result": parsed}
        except json.JSONDecodeError:
            return {"text": joined}

    def langchain_tools(self) -> list[StructuredTool]:
        if self.session is None:
            return []

        async def search_symbol(
            query: str,
            kind: str = "",
            limit: int = 20,
            detail_level: str = "summary",
        ) -> dict[str, Any]:
            args: dict[str, Any] = {
                "search": query,
                "max_results": max(1, int(limit)),
                "detail_level": detail_level if detail_level in {"summary", "full"} else "summary",
                "max_output_tokens": 3000,
            }
            if kind and kind.strip():
                args["kind"] = kind.strip()
            return await self._call("search_symbol", args)

        async def get_function(
            name: str = "",
            file_path: str = "",
            detail_level: str = "summary",
            max_results: int = 10,
        ) -> dict[str, Any]:
            clean_name = name.strip() if name else ""
            clean_file = file_path.strip().lstrip("./").replace("\\", "/") if file_path else ""
            req_limit = max(1, int(max_results))
            args: dict[str, Any] = {
                "detail_level": detail_level if detail_level in {"summary", "full"} else "summary",
                # Fetch a wider batch when both name and file_path are given because yasa-mcp routes
                # by name first and ignores file_path; we filter precisely by file_path below.
                "max_results": max(req_limit, 30) if (clean_name and clean_file) else req_limit,
                "max_output_tokens": 3000,
            }
            if clean_name:
                args["name"] = clean_name
            if clean_file:
                args["file_path"] = clean_file
            result = await self._call("get_function", args)
            if clean_name and clean_file and isinstance(result, dict) and isinstance(result.get("results"), list):
                raw_results = result["results"]
                filtered = [
                    item
                    for item in raw_results
                    if _matches_file_path(item, clean_file)
                ][:req_limit]
                return {
                    **result,
                    "results": filtered,
                    "total_count": len(filtered),
                    "filtered_file_path": clean_file,
                }
            return result

        async def get_class_by_name(name: str, include_methods: bool = True, max_results: int = 10) -> dict[str, Any]:
            return await self._call(
                "get_class_by_name",
                {
                    "name": name,
                    "include_methods": bool(include_methods),
                    "max_results": max(1, int(max_results)),
                    "max_output_tokens": 3000,
                },
            )

        async def get_import_by_file(file_path: str, max_results: int = 50) -> dict[str, Any]:
            return await self._call(
                "get_import_by_file",
                {
                    "file_path": file_path,
                    "max_results": max(1, int(max_results)),
                    "max_output_tokens": 3000,
                },
            )

        async def get_call_graph(name: str, file_path: str = "", depth: int = 3) -> dict[str, Any]:
            args: dict[str, Any] = {
                "name": name,
                "depth": max(1, min(6, int(depth))),
                "max_output_tokens": 3000,
            }
            if file_path and file_path.strip():
                args["file_path"] = file_path.strip()
            return await self._call("get_call_graph", args)

        async def get_reference_by_function(name: str, file_path: str = "", max_results: int = 20) -> dict[str, Any]:
            args: dict[str, Any] = {
                "name": name,
                "max_results": max(1, int(max_results)),
                "max_output_tokens": 3000,
            }
            if file_path and file_path.strip():
                args["file_path"] = file_path.strip()
            return await self._call("get_reference_by_function", args)

        async def get_function_by_call(
            function_call: str,
            file_path: str = "",
            line: int = 0,
            max_results: int = 10,
        ) -> dict[str, Any]:
            args: dict[str, Any] = {
                "function_call": function_call.strip(),
                "max_results": max(1, int(max_results)),
                "max_output_tokens": 3000,
            }
            if file_path and file_path.strip():
                args["file_path"] = file_path.strip()
            if line and int(line) > 0:
                args["line"] = int(line)
            return await self._call("get_function_by_call", args)

        return [
            StructuredTool.from_function(
                coroutine=search_symbol,
                name="search_symbol",
                description=(
                    "Search indexed functions, classes, and symbols across the repository via YASA code graph "
                    "(prefer over search_text when locating definitions)."
                ),
            ),
            StructuredTool.from_function(
                coroutine=get_function,
                name="get_function",
                description=(
                    "Query function definitions via YASA (default detail_level='summary' returns names + line ranges). "
                    "Pass file_path alone to list all functions/line ranges in a large file instead of paging with read_file; "
                    "pass name (optionally with file_path) to locate a specific function."
                ),
            ),
            StructuredTool.from_function(
                coroutine=get_class_by_name,
                name="get_class_by_name",
                description="Look up a class definition and its method index via YASA code graph.",
            ),
            StructuredTool.from_function(
                coroutine=get_import_by_file,
                name="get_import_by_file",
                description="Inspect imports and module dependencies for a file via YASA.",
            ),
            StructuredTool.from_function(
                coroutine=get_call_graph,
                name="get_call_graph",
                description="Trace outbound call graph (callees up to depth hops) from a function via YASA.",
            ),
            StructuredTool.from_function(
                coroutine=get_reference_by_function,
                name="get_reference_by_function",
                description=(
                    "Find all callers and call-site line numbers of a function across the repository via YASA "
                    "(prefer over search_text when tracing sink-to-source callers)."
                ),
            ),
            StructuredTool.from_function(
                coroutine=get_function_by_call,
                name="get_function_by_call",
                description="Resolve a call expression at a call site (function_call + optional file_path/line) to its callee definition via YASA.",
            ),
        ]


def _matches_file_path(item: Any, target_file: str) -> bool:
    if not isinstance(item, dict):
        return False
    loc = item.get("location") if isinstance(item.get("location"), dict) else {}
    raw = str(item.get("file_path") or loc.get("file_path") or "").strip().lstrip("./").replace("\\", "/")
    if not raw:
        return False
    return raw == target_file or raw.endswith("/" + target_file) or target_file.endswith("/" + raw)
