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
            }
            if kind and kind.strip():
                args["kind"] = kind.strip()
            return await self._call("search_symbol", args)

        async def get_function(
            name: str = "",
            file_path: str = "",
            detail_level: str = "full",
            max_results: int = 10,
        ) -> dict[str, Any]:
            args: dict[str, Any] = {
                "detail_level": detail_level if detail_level in {"summary", "full"} else "full",
                "max_results": max(1, int(max_results)),
            }
            if name and name.strip():
                args["name"] = name.strip()
            if file_path and file_path.strip():
                args["file_path"] = file_path.strip()
            return await self._call("get_function", args)

        async def get_class_by_name(name: str, include_methods: bool = True, max_results: int = 10) -> dict[str, Any]:
            return await self._call(
                "get_class_by_name",
                {"name": name, "include_methods": bool(include_methods), "max_results": max(1, int(max_results))},
            )

        async def get_import_by_file(file_path: str, max_results: int = 50) -> dict[str, Any]:
            return await self._call(
                "get_import_by_file",
                {"file_path": file_path, "max_results": max(1, int(max_results))},
            )

        async def get_call_graph(name: str, file_path: str = "", depth: int = 3) -> dict[str, Any]:
            args: dict[str, Any] = {"name": name, "depth": max(1, min(6, int(depth)))}
            if file_path and file_path.strip():
                args["file_path"] = file_path.strip()
            return await self._call("get_call_graph", args)

        async def get_reference_by_function(name: str, file_path: str = "", max_results: int = 20) -> dict[str, Any]:
            args: dict[str, Any] = {"name": name, "max_results": max(1, int(max_results))}
            if file_path and file_path.strip():
                args["file_path"] = file_path.strip()
            return await self._call("get_reference_by_function", args)

        return [
            StructuredTool.from_function(
                coroutine=search_symbol,
                name="search_symbol",
                description="Search indexed functions, classes, and symbols using YASA code graph.",
            ),
            StructuredTool.from_function(
                coroutine=get_function,
                name="get_function",
                description="Look up a function definition by name or file_path via YASA.",
            ),
            StructuredTool.from_function(
                coroutine=get_class_by_name,
                name="get_class_by_name",
                description="Look up a class definition and its methods via YASA.",
            ),
            StructuredTool.from_function(
                coroutine=get_import_by_file,
                name="get_import_by_file",
                description="Inspect imports and module dependencies for a file via YASA.",
            ),
            StructuredTool.from_function(
                coroutine=get_call_graph,
                name="get_call_graph",
                description="Trace outbound call graph from a function up to depth hops via YASA.",
            ),
            StructuredTool.from_function(
                coroutine=get_reference_by_function,
                name="get_reference_by_function",
                description="Find callers and references to a function across the repository via YASA.",
            ),
        ]
