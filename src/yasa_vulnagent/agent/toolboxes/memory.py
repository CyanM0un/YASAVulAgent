"""Shared workspace memory & coverage tools for cross-session coordination."""

from __future__ import annotations

from typing import Any

from langchain_core.tools import StructuredTool

from ..workspace import WorkspaceStore


class MemoryToolbox:
    def __init__(self, workspace: WorkspaceStore, *, stage: str, session_id: str = "") -> None:
        self.workspace = workspace
        self.stage = stage
        self.session_id = session_id

    def langchain_tools(self) -> list[StructuredTool]:
        def save_note(scope: str, key: str, content: str) -> dict[str, Any]:
            return self.workspace.save_note(
                stage=self.stage,
                scope=scope.strip() or "global",
                key=key.strip() or "note",
                content=content,
                session_id=self.session_id,
            )

        def list_notes(stage: str = "", scope: str = "", limit: int = 20) -> dict[str, Any]:
            return {"notes": self.workspace.list_notes(stage=stage, scope=scope, limit=limit)}

        def search_memory(query: str, limit: int = 12) -> dict[str, Any]:
            return {"results": self.workspace.search_notes(query, limit=limit)}

        def record_coverage(target: str, status: str, summary: str) -> dict[str, Any]:
            return self.workspace.record_coverage(
                stage=self.stage,
                target=target.strip(),
                status=status.strip() or "reviewed",
                summary=summary,
                session_id=self.session_id,
            )

        def get_coverage(stage: str = "") -> dict[str, Any]:
            return {"coverage": self.workspace.list_coverage(stage=stage or self.stage)}

        return [
            StructuredTool.from_function(
                func=save_note,
                name="save_note",
                description=(
                    "Save a concise structured note to shared cross-stage memory (auth rules, "
                    "framework middleware, ruled-out leads, container ports, etc.)."
                ),
            ),
            StructuredTool.from_function(
                func=list_notes,
                name="list_notes",
                description="List recent notes from shared memory, optionally filtered by stage or scope.",
            ),
            StructuredTool.from_function(
                func=search_memory,
                name="search_memory",
                description="Full-text search across notes recorded by earlier stages or peer agents.",
            ),
            StructuredTool.from_function(
                func=record_coverage,
                name="record_coverage",
                description="Record that a module, file, or CWE area has been reviewed.",
            ),
            StructuredTool.from_function(
                func=get_coverage,
                name="get_coverage",
                description="Inspect what modules/files have already been covered in this stage.",
            ),
        ]
