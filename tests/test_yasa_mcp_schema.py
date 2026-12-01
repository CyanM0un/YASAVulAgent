from __future__ import annotations

import ast
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from yasa_vulnagent.agent.toolboxes.yasa import YasaToolbox


def _load_yasa_server_tool_schemas() -> dict[str, dict[str, set[str]]]:
    """Extract @mcp.tool() parameter schemas directly from tools/yasa-mcp/src/yasa_mcp/server.py."""
    repo_root = Path(__file__).resolve().parents[1]
    server_path = repo_root / "tools" / "yasa-mcp" / "src" / "yasa_mcp" / "server.py"
    tree = ast.parse(server_path.read_text(encoding="utf-8"), filename=str(server_path))
    schemas: dict[str, dict[str, set[str]]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_tool = False
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "tool":
                is_tool = True
            elif isinstance(dec, ast.Attribute) and dec.attr == "tool":
                is_tool = True
        if not is_tool:
            continue
        pos_args = [arg.arg for arg in node.args.args if arg.arg != "ctx"]
        kwonly_args = [arg.arg for arg in node.args.kwonlyargs if arg.arg != "ctx"]
        all_params = set(pos_args) | set(kwonly_args)
        full_pos = [arg.arg for arg in node.args.args]
        required_pos = [
            name for name in full_pos[: len(full_pos) - len(node.args.defaults)] if name != "ctx"
        ]
        required_kw = [
            arg.arg
            for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults)
            if default is None and arg.arg != "ctx"
        ]
        schemas[node.name] = {
            "all": all_params,
            "required": set(required_pos) | set(required_kw),
        }
    return schemas


class _RecordingMcpSession:
    def __init__(self, *, is_error: bool = False, text: str = '{"ok": true}') -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.is_error = is_error
        self.text = text

    async def call_tool(self, tool_name: str, payload: dict[str, Any]) -> Any:
        self.calls.append((tool_name, dict(payload)))
        return SimpleNamespace(
            isError=self.is_error,
            content=[SimpleNamespace(text=self.text)],
        )


class TestYasaMcpSchemaContract(unittest.TestCase):
    def test_all_toolbox_calls_match_real_yasa_mcp_server_signatures(self) -> None:
        schemas = _load_yasa_server_tool_schemas()
        self.assertIn("search_symbol", schemas)
        self.assertIn("get_function", schemas)
        self.assertIn("get_class_by_name", schemas)
        self.assertIn("get_import_by_file", schemas)
        self.assertIn("get_call_graph", schemas)
        self.assertIn("get_reference_by_function", schemas)
        self.assertIn("get_function_by_call", schemas)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            session = _RecordingMcpSession()
            toolbox = YasaToolbox(session, repo)
            tools = {tool.name: tool for tool in toolbox.langchain_tools()}

            self.assertEqual(
                set(tools.keys()),
                {
                    "search_symbol",
                    "get_function",
                    "get_class_by_name",
                    "get_import_by_file",
                    "get_call_graph",
                    "get_reference_by_function",
                    "get_function_by_call",
                },
            )

            sample_inputs: dict[str, dict[str, Any]] = {
                "search_symbol": {"query": "fetch_webhook", "kind": "function", "limit": 15, "detail_level": "summary"},
                "get_function": {"name": "fetch_webhook", "file_path": "app/views.py", "detail_level": "full", "max_results": 5},
                "get_class_by_name": {"name": "WebhookController", "include_methods": True, "max_results": 5},
                "get_import_by_file": {"file_path": "app/views.py", "max_results": 25},
                "get_call_graph": {"name": "fetch_webhook", "file_path": "app/views.py", "depth": 3},
                "get_reference_by_function": {"name": "fetch_webhook", "file_path": "app/views.py", "max_results": 10},
                "get_function_by_call": {"function_call": "Helper::checkPort($host, $port)", "file_path": "app/Http/Controllers/MailboxesController.php", "line": 733},
            }

            async def _invoke_all() -> None:
                for name, kwargs in sample_inputs.items():
                    result = await tools[name].ainvoke(kwargs)
                    self.assertEqual(result, {"ok": True})

            asyncio.run(_invoke_all())

            self.assertEqual(len(session.calls), len(sample_inputs))
            for tool_name, payload in session.calls:
                self.assertIn(tool_name, schemas)
                server_schema = schemas[tool_name]
                # Must pass project_path, NEVER project_root
                self.assertEqual(payload.get("project_path"), str(repo))
                self.assertNotIn("project_root", payload)
                # Every required server parameter must be present
                missing = server_schema["required"] - set(payload.keys())
                self.assertFalse(missing, f"{tool_name} missing required params: {missing}")
                # Every emitted key must be accepted by the real server tool
                extra = set(payload.keys()) - server_schema["all"]
                self.assertFalse(extra, f"{tool_name} sent unsupported params: {extra}")

            # Verify search_symbol specifically maps query -> search and limit -> max_results
            search_payload = dict(session.calls)["search_symbol"]
            self.assertEqual(search_payload["search"], "fetch_webhook")
            self.assertEqual(search_payload["max_results"], 15)
            self.assertNotIn("query", search_payload)
            self.assertNotIn("limit", search_payload)

    def test_is_error_response_is_surfaced_as_error_dict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            session = _RecordingMcpSession(
                is_error=True,
                text=json.dumps({"error": "validation failed: project_path missing"}),
            )
            toolbox = YasaToolbox(session, repo)
            tools = {tool.name: tool for tool in toolbox.langchain_tools()}
            result = asyncio.run(tools["search_symbol"].ainvoke({"query": "foo"}))
            self.assertIn("error", result)
            self.assertIn("validation failed", result["error"])

    def test_get_function_filters_by_file_path_and_defaults_to_summary(self) -> None:
        from yasa_vulnagent.agent.runtime import _PARALLEL_TOOL_NAMES

        mixed_results = json.dumps(
            {
                "results": [
                    {"function_fqn": "App::AfterAppUpdate::handle", "file_path": "app/Console/Commands/AfterAppUpdate.php"},
                    {"function_fqn": "App::SendAlert::handle", "file_path": "app/Jobs/SendAlert.php"},
                ],
                "total_count": 2,
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            session = _RecordingMcpSession(text=mixed_results)
            toolbox = YasaToolbox(session, repo)
            tools = {tool.name: tool for tool in toolbox.langchain_tools()}

            res = asyncio.run(
                tools["get_function"].ainvoke({"name": "handle", "file_path": "app/Jobs/SendAlert.php"})
            )
            self.assertEqual(len(res["results"]), 1)
            self.assertEqual(res["results"][0]["file_path"], "app/Jobs/SendAlert.php")
            # Default detail_level must be summary, and max_output_tokens must be set
            _, payload = session.calls[0]
            self.assertEqual(payload["detail_level"], "summary")
            self.assertEqual(payload["max_output_tokens"], 3000)

        # Parallel tool whitelist must include real YASA read tools and no bogus get_callers
        self.assertNotIn("get_callers", _PARALLEL_TOOL_NAMES)
        for name in ("get_call_graph", "get_reference_by_function", "get_function_by_call"):
            self.assertIn(name, _PARALLEL_TOOL_NAMES)


if __name__ == "__main__":
    unittest.main()
