"""Lightweight pure-Python rich.live real-time dashboard for YASAVulAgent V2."""

from __future__ import annotations

import json
import logging
import sqlite3
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from .agent.usage import UsageRecorder
from .workflow.state import STAGE_NAMES


def should_enable_dashboard(requested: bool = True) -> bool:
    """Enable live dashboard only when requested, rich is importable, and stderr is a TTY."""
    if not requested:
        return False
    if not getattr(sys.stderr, "isatty", lambda: False)():
        return False
    try:
        import rich.live  # noqa: F401
    except ImportError:
        return False
    return True


class _DashboardLogHandler(logging.Handler):
    def __init__(self, sink: deque[str], lock: threading.Lock) -> None:
        super().__init__(level=logging.INFO)
        self._sink = sink
        self._lock = lock

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = record.getMessage()
            ts = time.strftime("%H:%M:%S", time.localtime(record.created))
            line = f"{ts} {msg}"
            with self._lock:
                self._sink.append(line[:180])
        except Exception:
            pass


class RunDashboard:
    """Context manager rendering a live 2Hz Rich terminal dashboard for a run.

    Safe no-op when disabled or when not running on an interactive TTY.
    """

    def __init__(
        self,
        *,
        run_file: Path,
        repository: Path,
        run_id: str,
        model: str,
        usage: UsageRecorder | None = None,
        enabled: bool = True,
        refresh_hz: float = 2.0,
    ) -> None:
        self.run_file = run_file.expanduser().resolve()
        self.workspace_db = self.run_file.parent / "workspace.sqlite"
        self.repository = repository
        self.run_id = run_id
        self.model = model
        self.usage = usage
        self.enabled = bool(enabled)
        self.refresh_hz = max(0.5, float(refresh_hz))
        self._started = time.monotonic()
        self._events: deque[str] = deque(maxlen=8)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._live: Any | None = None
        self._log_handler: _DashboardLogHandler | None = None
        self._active = False

    @property
    def active(self) -> bool:
        return self._active

    def push_event(self, text: str) -> None:
        ts = time.strftime("%H:%M:%S")
        with self._lock:
            self._events.append(f"{ts} {text[:180]}")

    def __enter__(self) -> "RunDashboard":
        if not should_enable_dashboard(self.enabled):
            return self
        from rich.console import Console
        from rich.live import Live

        self._log_handler = _DashboardLogHandler(self._events, self._lock)
        logging.getLogger("yasa_vulnagent").addHandler(self._log_handler)
        console = Console(stderr=True)
        self._live = Live(
            self.render(),
            console=console,
            refresh_per_second=self.refresh_hz,
            transient=False,
        )
        self._live.__enter__()
        self._active = True
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._refresh_loop,
            name="yasa-dashboard",
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        if self._live is not None:
            try:
                self._live.update(self.render(), refresh=True)
            except Exception:
                pass
            self._live.__exit__(*exc_info)
            self._live = None
        if self._log_handler is not None:
            logging.getLogger("yasa_vulnagent").removeHandler(self._log_handler)
            self._log_handler.close()
            self._log_handler = None
        self._active = False

    def _refresh_loop(self) -> None:
        interval = 1.0 / self.refresh_hz
        while not self._stop.wait(interval):
            if self._live is not None:
                try:
                    self._live.update(self.render(), refresh=True)
                except Exception:
                    pass

    def render(self) -> Any:
        from rich.console import Group
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text

        elapsed = max(0.0, time.monotonic() - self._started)
        mins, secs = divmod(int(elapsed), 60)
        usage_snap = self.usage.snapshot() if self.usage is not None else {"totals": {}, "by_session": {}}
        totals = usage_snap.get("totals") or {}
        by_session = usage_snap.get("by_session") or {}
        stages_map = self._read_stage_statuses()
        ws_stats = self._read_workspace_stats()

        # 1. Header & Cost/Cache Banner
        calls = int(totals.get("calls", 0))
        in_tok = int(totals.get("prompt_tokens", 0))
        cache_pct = float(totals.get("cache_hit_ratio", 0.0)) * 100.0
        out_tok = int(totals.get("completion_tokens", 0))
        reason_tok = int(totals.get("reasoning_tokens", 0))
        compactions = int(totals.get("compactions", 0))
        cost = float(totals.get("cost", 0.0))

        header_text = Text()
        header_text.append(f"Target: {self.repository.name}  ", style="bold cyan")
        header_text.append(f"Run: {self.run_id}  ", style="dim")
        header_text.append(f"Model: {self.model}  ", style="magenta")
        header_text.append(f"Elapsed: {mins:02d}:{secs:02d}\n", style="bold yellow")
        header_text.append(
            f"Calls: {calls}  |  Input: {in_tok:,} (Cache Hit: {cache_pct:.1f}%)  |  "
            f"Output: {out_tok:,} (Reasoning: {reason_tok:,})  |  "
            f"Compactions: {compactions}  |  Est. Cost: ¥{cost:.3f}",
            style="bold white",
        )
        header_panel = Panel(header_text, title="YASAVulAgent V2 Live Dashboard", border_style="cyan")

        # 2. 5-Stage Pipeline Strip
        stage_table = Table(expand=True, box=None, show_header=False)
        for _ in STAGE_NAMES:
            stage_table.add_column(justify="center")
        cells = [_stage_badge(name, stages_map.get(name, "pending")) for name in STAGE_NAMES]
        stage_table.add_row(*cells)
        stage_panel = Panel(stage_table, title="Pipeline Stages", border_style="blue")

        # 3. Active & Completed Sessions Table
        sess_table = Table(expand=True, show_lines=False)
        sess_table.add_column("Session", style="cyan", overflow="ellipsis")
        sess_table.add_column("Stage", style="dim", no_wrap=True)
        sess_table.add_column("Status", no_wrap=True)
        sess_table.add_column("Calls", justify="right", no_wrap=True)
        sess_table.add_column("Cache %", justify="right", no_wrap=True)
        sess_table.add_column("Output", justify="right", no_wrap=True)
        sess_table.add_column("Compact", justify="right", no_wrap=True)

        sessions = ws_stats["sessions"]
        seen_ids: set[str] = set()
        rows_added = 0
        for s in sessions[-8:]:
            sid = str(s.get("session_id", ""))
            seen_ids.add(sid)
            su = by_session.get(sid) or {}
            sess_table.add_row(
                f"{s.get('name') or sid}",
                str(s.get("stage", "")),
                _status_style(str(s.get("status", ""))),
                str(su.get("calls", 0)),
                f"{float(su.get('cache_hit_ratio', 0.0)) * 100:.1f}%",
                f"{int(su.get('completion_tokens', 0)):,}",
                str(int(su.get("compactions", s.get("compactions", 0)))),
            )
            rows_added += 1
        for sid, su in list(by_session.items())[-6:]:
            if sid in seen_ids or rows_added >= 8:
                continue
            sess_table.add_row(
                sid,
                "-",
                "[yellow]running[/yellow]",
                str(su.get("calls", 0)),
                f"{float(su.get('cache_hit_ratio', 0.0)) * 100:.1f}%",
                f"{int(su.get('completion_tokens', 0)):,}",
                str(int(su.get("compactions", 0))),
            )
            rows_added += 1
        if rows_added == 0:
            sess_table.add_row("[dim]Waiting for first agent session...[/dim]", "-", "-", "0", "0.0%", "0", "0")

        # 4. Workspace Counters + Live Event Tail
        findings_bar = (
            f"Entries: [bold]{ws_stats['entries']}[/bold]  |  "
            f"Findings: [bold]{ws_stats['findings_total']}[/bold] "
            f"([green]confirmed={ws_stats['confirmed']}[/green], "
            f"[yellow]needs_val={ws_stats['needs_validation']}[/yellow], "
            f"[dim]rejected={ws_stats['rejected']}[/dim], "
            f"candidate={ws_stats['candidate']})  |  "
            f"Validated Confirmed: [bold green]{ws_stats['validated_confirmed']}[/bold green]"
        )
        with self._lock:
            event_lines = list(self._events)
        events_body = "\n".join(event_lines) if event_lines else "(waiting for live events...)"
        events_panel = Panel(
            f"{findings_bar}\n\n{events_body}",
            title="Findings & Live Events",
            border_style="green",
        )

        return Group(header_panel, stage_panel, Panel(sess_table, title="Agent Sessions", border_style="magenta"), events_panel)

    def _read_stage_statuses(self) -> dict[str, str]:
        result: dict[str, str] = {}
        if not self.run_file.is_file():
            return result
        try:
            data = json.loads(self.run_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return result
        for rec in data.get("stages", []):
            if isinstance(rec, dict) and rec.get("name"):
                result[str(rec["name"])] = str(rec.get("status", "pending"))
        return result

    def _read_workspace_stats(self) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "entries": 0,
            "findings_total": 0,
            "confirmed": 0,
            "needs_validation": 0,
            "rejected": 0,
            "candidate": 0,
            "validated_confirmed": 0,
            "sessions": [],
        }
        if not self.workspace_db.is_file():
            return stats
        try:
            conn = sqlite3.connect(f"file:{self.workspace_db}?mode=ro", uri=True, timeout=0.5)
            conn.row_factory = sqlite3.Row
            try:
                stats["entries"] = int(conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0])
                for row in conn.execute("SELECT status, COUNT(*) AS cnt FROM findings GROUP BY status"):
                    st = str(row["status"])
                    cnt = int(row["cnt"])
                    stats["findings_total"] += cnt
                    if st in stats:
                        stats[st] = cnt
                stats["validated_confirmed"] = int(
                    conn.execute("SELECT COUNT(*) FROM findings WHERE validation_status = 'confirmed'").fetchone()[0]
                )
                stats["sessions"] = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT session_id, name, stage, status, turns, rounds, compactions FROM sessions ORDER BY updated_at"
                    ).fetchall()
                ]
            finally:
                conn.close()
        except sqlite3.Error:
            pass
        return stats


def _stage_badge(name: str, status: str) -> str:
    icons = {
        "complete": ("[green]✓[/green]", "green"),
        "running": ("[bold yellow]▶[/bold yellow]", "bold yellow"),
        "partial": ("[yellow]◐[/yellow]", "yellow"),
        "blocked": ("[red]⛔[/red]", "red"),
        "failed": ("[bold red]✗[/bold red]", "bold red"),
    }
    icon, color = icons.get(status, ("[dim]·[/dim]", "dim"))
    return f"{icon} [{color}]{name}[/{color}] ({status})"


def _status_style(status: str) -> str:
    colors = {
        "completed": "green",
        "running": "bold yellow",
        "partial": "yellow",
        "failed": "bold red",
    }
    color = colors.get(status, "dim")
    return f"[{color}]{status or 'idle'}[/{color}]"
