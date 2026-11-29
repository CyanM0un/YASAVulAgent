"""Unified run-scoped SQLite workspace for all five V2 stages."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stable_id(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


class WorkspaceStore:
    """Thread-safe SQLite store shared across init, discover, audit, validate, and report."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "WorkspaceStore":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;

                CREATE TABLE IF NOT EXISTS kv (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS documents (
                    doc_id TEXT PRIMARY KEY,
                    path TEXT NOT NULL UNIQUE,
                    category TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_history (
                    commit_sha TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    category TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    files_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS entries (
                    entry_id TEXT PRIMARY KEY,
                    path TEXT NOT NULL,
                    line_start INTEGER NOT NULL,
                    line_end INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    input_origin TEXT NOT NULL,
                    registration TEXT NOT NULL,
                    activation TEXT NOT NULL,
                    input_binding TEXT NOT NULL,
                    trust_boundary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'confirmed',
                    session_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    cwe_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    entry_id TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL,
                    line_start INTEGER NOT NULL,
                    line_end INTEGER NOT NULL,
                    source_sink_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'candidate',
                    static_verdict TEXT NOT NULL DEFAULT '',
                    static_confidence TEXT NOT NULL DEFAULT '',
                    static_rationale TEXT NOT NULL DEFAULT '',
                    counterevidence TEXT NOT NULL DEFAULT '',
                    needs_dynamic_validation INTEGER NOT NULL DEFAULT 0,
                    validation_status TEXT NOT NULL DEFAULT 'not_run',
                    validation_json TEXT NOT NULL DEFAULT '{}',
                    advisory_json TEXT NOT NULL DEFAULT '{}',
                    session_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS notes (
                    note_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    stage TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    key TEXT NOT NULL,
                    content TEXT NOT NULL,
                    session_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
                    stage, scope, key, content, content='notes', content_rowid='note_id'
                );

                CREATE TRIGGER IF NOT EXISTS notes_ai AFTER INSERT ON notes BEGIN
                    INSERT INTO notes_fts(rowid, stage, scope, key, content)
                    VALUES (new.note_id, new.stage, new.scope, new.key, new.content);
                END;

                CREATE TABLE IF NOT EXISTS coverage (
                    coverage_key TEXT PRIMARY KEY,
                    stage TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    session_id TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    parent_session_id TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    status TEXT NOT NULL,
                    turns INTEGER NOT NULL DEFAULT 0,
                    rounds INTEGER NOT NULL DEFAULT 0,
                    tool_calls INTEGER NOT NULL DEFAULT 0,
                    compactions INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    # -- KV store -------------------------------------------------------------

    def set_kv(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO kv(key, value_json, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                """,
                (key, json.dumps(value, ensure_ascii=False, default=str), _utc_now()),
            )
            self._conn.commit()

    def get_kv(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM kv WHERE key = ?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value_json"])
        except json.JSONDecodeError:
            return default

    # -- Documents & Security History -----------------------------------------

    def save_document(
        self,
        *,
        path: str,
        category: str,
        summary: str,
        evidence_refs: list[str] | None = None,
    ) -> dict[str, Any]:
        doc_id = _stable_id("doc", path)
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO documents(doc_id, path, category, summary, evidence_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    category=excluded.category,
                    summary=excluded.summary,
                    evidence_json=excluded.evidence_json,
                    created_at=excluded.created_at
                """,
                (doc_id, path, category, summary, json.dumps(list(evidence_refs or []), ensure_ascii=False), now),
            )
            self._conn.commit()
        return {"doc_id": doc_id, "path": path, "category": category}

    def list_documents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM documents ORDER BY path").fetchall()
        return [
            {
                "doc_id": r["doc_id"],
                "path": r["path"],
                "category": r["category"],
                "summary": r["summary"],
                "evidence_refs": json.loads(r["evidence_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def save_security_patch(
        self,
        *,
        commit_sha: str,
        subject: str,
        category: str,
        summary: str,
        files: list[str] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO security_history(commit_sha, subject, category, summary, files_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(commit_sha) DO UPDATE SET
                    subject=excluded.subject,
                    category=excluded.category,
                    summary=excluded.summary,
                    files_json=excluded.files_json
                """,
                (commit_sha, subject, category, summary, json.dumps(list(files or []), ensure_ascii=False), now),
            )
            self._conn.commit()
        return {"commit_sha": commit_sha, "category": category}

    def list_security_history(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM security_history ORDER BY created_at").fetchall()
        return [
            {
                "commit_sha": r["commit_sha"],
                "subject": r["subject"],
                "category": r["category"],
                "summary": r["summary"],
                "files": json.loads(r["files_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # -- Attack Surface Entries -----------------------------------------------

    def record_entry(
        self,
        *,
        path: str,
        line_start: int,
        line_end: int,
        name: str,
        input_origin: str,
        registration: str,
        activation: str,
        input_binding: str,
        trust_boundary: str,
        evidence_refs: list[str],
        status: str = "confirmed",
        session_id: str = "",
    ) -> dict[str, Any]:
        entry_id = _stable_id("entry", path, str(line_start), name)
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO entries(
                    entry_id, path, line_start, line_end, name,
                    input_origin, registration, activation, input_binding, trust_boundary,
                    evidence_json, status, session_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(entry_id) DO UPDATE SET
                    line_end=excluded.line_end,
                    input_origin=excluded.input_origin,
                    registration=excluded.registration,
                    activation=excluded.activation,
                    input_binding=excluded.input_binding,
                    trust_boundary=excluded.trust_boundary,
                    evidence_json=excluded.evidence_json,
                    status=excluded.status
                """,
                (
                    entry_id,
                    path,
                    int(line_start),
                    int(line_end),
                    name,
                    input_origin,
                    registration,
                    activation,
                    input_binding,
                    trust_boundary,
                    json.dumps(list(evidence_refs), ensure_ascii=False),
                    status,
                    session_id,
                    now,
                ),
            )
            self._conn.commit()
        logger.info(
            "workspace entry_recorded id=%s path=%s:%s-%s name=%s session=%s",
            entry_id,
            path,
            line_start,
            line_end,
            name,
            session_id,
        )
        return {"entry_id": entry_id, "path": path, "line_start": line_start, "line_end": line_end, "status": status}

    def list_entries(self, *, status: str | None = None, path_prefix: str = "") -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if path_prefix:
            clauses.append("path LIKE ?")
            params.append(f"{path_prefix}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM entries {where} ORDER BY path, line_start", params
            ).fetchall()
        return [
            {
                "entry_id": r["entry_id"],
                "path": r["path"],
                "line_start": r["line_start"],
                "line_end": r["line_end"],
                "name": r["name"],
                "input_origin": r["input_origin"],
                "registration": r["registration"],
                "activation": r["activation"],
                "input_binding": r["input_binding"],
                "trust_boundary": r["trust_boundary"],
                "evidence_refs": json.loads(r["evidence_json"]),
                "status": r["status"],
                "session_id": r["session_id"],
            }
            for r in rows
        ]

    # -- Findings (Audit -> Validate -> Report) -------------------------------

    def record_finding(
        self,
        *,
        title: str,
        cwe_id: str,
        category: str,
        severity: str,
        file_path: str,
        line_start: int,
        line_end: int,
        source_sink: list[str],
        evidence_refs: list[str],
        description: str,
        entry_id: str = "",
        session_id: str = "",
    ) -> dict[str, Any]:
        finding_id = _stable_id("finding", cwe_id, file_path, str(line_start), title[:60])
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO findings(
                    finding_id, title, cwe_id, category, severity, entry_id,
                    file_path, line_start, line_end, source_sink_json, evidence_json,
                    description, status, session_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    title=excluded.title,
                    severity=excluded.severity,
                    source_sink_json=excluded.source_sink_json,
                    evidence_json=excluded.evidence_json,
                    description=excluded.description,
                    updated_at=excluded.updated_at
                """,
                (
                    finding_id,
                    title,
                    cwe_id,
                    category,
                    severity,
                    entry_id,
                    file_path,
                    int(line_start),
                    int(line_end),
                    json.dumps(list(source_sink), ensure_ascii=False),
                    json.dumps(list(evidence_refs), ensure_ascii=False),
                    description,
                    session_id,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        logger.info(
            "workspace finding_recorded id=%s cwe=%s severity=%s location=%s:%s-%s title=%s session=%s",
            finding_id,
            cwe_id,
            severity,
            file_path,
            line_start,
            line_end,
            title[:80],
            session_id,
        )
        return {"finding_id": finding_id, "status": "candidate", "cwe_id": cwe_id, "file_path": file_path}

    def submit_static_verdict(
        self,
        *,
        finding_id: str,
        verdict: str,
        confidence: str,
        rationale: str,
        counterevidence: str = "",
        needs_dynamic_validation: bool = False,
    ) -> dict[str, Any]:
        if verdict not in {"confirmed", "needs_validation", "rejected"}:
            return {"error": f"invalid verdict {verdict!r}; use confirmed, needs_validation, or rejected"}
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE findings SET
                    status = ?,
                    static_verdict = ?,
                    static_confidence = ?,
                    static_rationale = ?,
                    counterevidence = ?,
                    needs_dynamic_validation = ?,
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    verdict,
                    verdict,
                    confidence,
                    rationale,
                    counterevidence,
                    1 if (needs_dynamic_validation or verdict == "needs_validation") else 0,
                    now,
                    finding_id,
                ),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return {"error": f"unknown finding_id: {finding_id}"}
        logger.info(
            "workspace static_verdict id=%s verdict=%s confidence=%s needs_dynamic=%s",
            finding_id,
            verdict,
            confidence,
            bool(needs_dynamic_validation or verdict == "needs_validation"),
        )
        return {"finding_id": finding_id, "status": verdict, "confidence": confidence}

    def update_validation(
        self,
        *,
        finding_id: str,
        validation_status: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE findings SET
                    validation_status = ?,
                    validation_json = ?,
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    validation_status,
                    json.dumps(payload, ensure_ascii=False, default=str),
                    now,
                    finding_id,
                ),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return {"error": f"unknown finding_id: {finding_id}"}
        logger.info("workspace validation_update id=%s status=%s", finding_id, validation_status)
        return {"finding_id": finding_id, "validation_status": validation_status}

    def update_advisory(self, *, finding_id: str, advisory: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE findings SET advisory_json = ?, updated_at = ?
                WHERE finding_id = ?
                """,
                (json.dumps(advisory, ensure_ascii=False, default=str), now, finding_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return {"error": f"unknown finding_id: {finding_id}"}
        return {"finding_id": finding_id, "advisory_saved": True}

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return _row_to_finding(row) if row is not None else None

    def list_findings(
        self,
        *,
        statuses: tuple[str, ...] | None = None,
        validation_status: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            clauses.append(f"status IN ({placeholders})")
            params.extend(statuses)
        if validation_status:
            clauses.append("validation_status = ?")
            params.append(validation_status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM findings {where} ORDER BY created_at", params
            ).fetchall()
        return [_row_to_finding(r) for r in rows]

    # -- Shared Notes (FTS5) & Coverage ---------------------------------------

    def save_note(
        self,
        *,
        stage: str,
        scope: str,
        key: str,
        content: str,
        session_id: str = "",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO notes(stage, scope, key, content, session_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (stage, scope, key, content[:4000], session_id, now),
            )
            self._conn.commit()
            note_id = cur.lastrowid
        return {"note_id": note_id, "stage": stage, "scope": scope, "key": key}

    def list_notes(self, *, stage: str = "", scope: str = "", limit: int = 30) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if stage:
            clauses.append("stage = ?")
            params.append(stage)
        if scope:
            clauses.append("scope = ?")
            params.append(scope)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(100, int(limit))))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM notes {where} ORDER BY note_id DESC LIMIT ?", params
            ).fetchall()
        return [dict(r) for r in rows]

    def search_notes(self, query: str, *, limit: int = 15) -> list[dict[str, Any]]:
        cleaned = "".join(ch if ch.isalnum() or ch in "_-." else " " for ch in str(query)).strip()
        if not cleaned:
            return []
        terms = " OR ".join(f'"{tok}"' for tok in cleaned.split()[:8])
        with self._lock:
            try:
                rows = self._conn.execute(
                    """
                    SELECT notes.* FROM notes_fts
                    JOIN notes ON notes.note_id = notes_fts.rowid
                    WHERE notes_fts MATCH ?
                    ORDER BY bm25(notes_fts) LIMIT ?
                    """,
                    (terms, max(1, min(50, int(limit)))),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = self._conn.execute(
                    "SELECT * FROM notes WHERE content LIKE ? OR key LIKE ? ORDER BY note_id DESC LIMIT ?",
                    (f"%{cleaned}%", f"%{cleaned}%", max(1, min(50, int(limit)))),
                ).fetchall()
        return [dict(r) for r in rows]

    def record_coverage(
        self,
        *,
        stage: str,
        target: str,
        status: str,
        summary: str,
        session_id: str = "",
    ) -> dict[str, Any]:
        cov_key = f"{stage}:{target}"
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO coverage(coverage_key, stage, target, status, summary, session_id, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(coverage_key) DO UPDATE SET
                    status=excluded.status, summary=excluded.summary, updated_at=excluded.updated_at
                """,
                (cov_key, stage, target, status, summary[:1500], session_id, now),
            )
            self._conn.commit()
        return {"coverage_key": cov_key, "status": status}

    def list_coverage(self, *, stage: str = "") -> list[dict[str, Any]]:
        with self._lock:
            if stage:
                rows = self._conn.execute(
                    "SELECT * FROM coverage WHERE stage = ? ORDER BY target", (stage,)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM coverage ORDER BY stage, target").fetchall()
        return [dict(r) for r in rows]

    # -- Sessions -------------------------------------------------------------

    def upsert_session(self, snapshot: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sessions(
                    session_id, parent_session_id, name, role, stage, status,
                    turns, rounds, tool_calls, compactions, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    status=excluded.status,
                    turns=excluded.turns,
                    rounds=excluded.rounds,
                    tool_calls=excluded.tool_calls,
                    compactions=excluded.compactions,
                    updated_at=excluded.updated_at
                """,
                (
                    str(snapshot.get("session_id", "")),
                    str(snapshot.get("parent_session_id", "")),
                    str(snapshot.get("name", "")),
                    str(snapshot.get("role", "")),
                    str(snapshot.get("stage", "")),
                    str(snapshot.get("status", "")),
                    int(snapshot.get("turns", 0)),
                    int(snapshot.get("rounds", 0)),
                    int(snapshot.get("tool_calls", 0)),
                    int(snapshot.get("compactions", 0)),
                    _utc_now(),
                ),
            )
            self._conn.commit()

    def list_sessions(self, *, stage: str = "") -> list[dict[str, Any]]:
        with self._lock:
            if stage:
                rows = self._conn.execute(
                    "SELECT * FROM sessions WHERE stage = ? ORDER BY updated_at", (stage,)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM sessions ORDER BY updated_at").fetchall()
        return [dict(r) for r in rows]


def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "finding_id": row["finding_id"],
        "title": row["title"],
        "cwe_id": row["cwe_id"],
        "category": row["category"],
        "severity": row["severity"],
        "entry_id": row["entry_id"],
        "file_path": row["file_path"],
        "line_start": row["line_start"],
        "line_end": row["line_end"],
        "source_sink": json.loads(row["source_sink_json"]),
        "evidence_refs": json.loads(row["evidence_json"]),
        "description": row["description"],
        "status": row["status"],
        "static_verdict": row["static_verdict"],
        "static_confidence": row["static_confidence"],
        "static_rationale": row["static_rationale"],
        "counterevidence": row["counterevidence"],
        "needs_dynamic_validation": bool(row["needs_dynamic_validation"]),
        "validation_status": row["validation_status"],
        "validation": json.loads(row["validation_json"] or "{}"),
        "advisory": json.loads(row["advisory_json"] or "{}"),
        "session_id": row["session_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
