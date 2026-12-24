"""Lifecycle of the scans that do not go through the orchestrator (cloud audit, internal AD audit).

Keeps in one place the rules both must follow: a stopped scan is never revived, findings are saved as soon as
they exist, and an AI or webhook failure never turns a finished scan into a failed one.
"""

import asyncio
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional

from backend.ai_engine import analyze_findings
from backend.database import (
    compute_risk, get_db_connection, get_organization_by_id, get_scan_by_id, get_settings, insert_findings,
    severity_counts,
)
from backend.notifier import notify_scan_finished
from backend.scanners.common import EngineStatus


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(os.environ.get(name, ""))))
    except ValueError:
        return default


_SLOTS = threading.BoundedSemaphore(_env_int("URIELSCAN_MAX_SIDE_SCANS", 2, 1, 16))


_PASS_ENV = (
    "PATH", "LANG", "LC_ALL", "TZ", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT",
    "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
)


def isolated_env(work: Path) -> Dict[str, str]:
    """Environment for a third-party tool, built from scratch.

    No secret of this server gets in, and what the tool writes to its home or temp folder (credential
    databases, tickets, logs) disappears with ``work``.
    """
    env = {k: os.environ[k] for k in _PASS_ENV if os.environ.get(k)}
    home, tmp = work / "home", work / "tmp"
    home.mkdir(mode=0o700, exist_ok=True)
    tmp.mkdir(mode=0o700, exist_ok=True)
    env.update({
        "HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home), "LOCALAPPDATA": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
        "TMPDIR": str(tmp), "TEMP": str(tmp), "TMP": str(tmp),
        "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1", "NO_COLOR": "1",
    })
    return env


class ScanStopped(Exception):
    """The user stopped the scan: leave quietly, the row already says so."""


class ScanRun:
    """Progress, log and result writer for one row of ``scans``. Use from a single thread."""

    def __init__(self, scan_id: int) -> None:
        self.scan_id = int(scan_id)
        self.conn = get_db_connection()
        self.scan = get_scan_by_id(self.scan_id)
        self.logs: List[Dict[str, str]] = []
        self._stopped = False
        self._last_check = 0.0

    def close(self) -> None:
        self.conn.close()

    def stopped(self) -> bool:
        """Cheap enough to be polled: the row is read at most once per second."""
        now = time.monotonic()
        if not self._stopped and now - self._last_check >= 1.0:
            self._last_check = now
            row = self.conn.execute("SELECT status FROM scans WHERE id = ?;", (self.scan_id,)).fetchone()
            self._stopped = row is None or row["status"] == "stopped"
        return self._stopped

    def check_stop(self) -> None:
        self._last_check = 0.0
        if self.stopped():
            raise ScanStopped()

    def log(self, level: str, msg: str) -> None:
        self.logs.append({"time": datetime.now(timezone.utc).strftime("%H:%M:%S"), "level": level, "msg": str(msg)[:2000]})
        del self.logs[:-250]
        try:
            with self.conn:
                self.conn.execute("UPDATE scans SET logs_json = ? WHERE id = ?;", (json.dumps(self.logs), self.scan_id))
        except Exception as exc:
            print(f"[SCAN #{self.scan_id}] log not saved: {type(exc).__name__}")

    def progress(self, pct: int, task: str) -> None:
        try:
            with self.conn:
                self.conn.execute(
                    "UPDATE scans SET progress = ?, current_task = ?, status = 'running' WHERE id = ? AND status != 'stopped';",
                    (int(pct), task, self.scan_id),
                )
        except Exception as exc:
            print(f"[SCAN #{self.scan_id}] progress not saved: {type(exc).__name__}")

    def save_findings(self, findings: List[Dict[str, Any]], engine: str) -> None:
        """Replace the findings of this scan (called after every phase: nothing collected is lost later)."""
        with self.conn:
            self.conn.execute("DELETE FROM findings WHERE scan_id = ?;", (self.scan_id,))
            insert_findings(self.conn, self.scan_id, self.scan["org_id"], findings, engine)

    async def finish(
        self,
        findings: List[Dict[str, Any]],
        hosts: List[Dict[str, Any]],
        summary: Dict[str, Any],
        engine_status: Dict[str, EngineStatus],
        done_task: str,
    ) -> None:
        """Write the outcome. ``failed`` only when no engine produced anything usable."""
        statuses = {name: st.as_dict() for name, st in engine_status.items()}
        usable = any(st["status"] in ("ok", "partial") for st in statuses.values())
        incomplete = any(st["status"] != "ok" for st in statuses.values())
        counts = severity_counts(findings)
        full = {
            **summary,
            **counts,
            "total_findings": len(findings),
            **compute_risk(counts),
            "engine_status": statuses,
            "incomplete": incomplete,
        }

        ai_result: Optional[Dict[str, Any]] = None
        if usable and not self.stopped():
            self.progress(94, "Generazione analisi AI...")
            try:
                ai_result = await analyze_findings(
                    scan=self.scan,
                    findings=findings,
                    org=get_organization_by_id(self.scan["org_id"]) or {},
                    scanner_settings=get_settings(),
                    mode="purple",
                    engine_status=statuses,
                )
            except Exception as exc:
                self.log("WARN", f"[AI] Analisi non disponibile: {type(exc).__name__}")

        status = "completed" if usable else "failed"
        if usable:
            task = done_task + (" (parziale: vedi stato dei motori)" if incomplete else "")
        else:
            reasons = "; ".join(st["reason"] for st in statuses.values() if st["reason"])
            task = f"Errore: {reasons or 'nessun motore ha prodotto risultati'}"[:200]
        with self.conn:
            cur = self.conn.execute(
                """
                UPDATE scans SET status = ?, progress = ?, current_task = ?, completed_at = ?,
                    hosts_json = ?, summary_json = ?, ai_analysis_json = COALESCE(?, ai_analysis_json)
                WHERE id = ? AND status != 'stopped';
                """,
                (
                    status, 100 if usable else 0, task, datetime.now(timezone.utc).isoformat(),
                    json.dumps(hosts), json.dumps(full), json.dumps(ai_result) if ai_result else None, self.scan_id,
                ),
            )
        if cur.rowcount:
            notify_scan_finished(self.scan_id)

    def fail(self, message: str) -> None:
        self.log("ERROR", message)
        with self.conn:
            cur = self.conn.execute(
                "UPDATE scans SET status = 'failed', current_task = ?, completed_at = ? WHERE id = ? AND status != 'stopped';",
                (f"Errore: {message}"[:200], datetime.now(timezone.utc).isoformat(), self.scan_id),
            )
        if cur.rowcount:
            notify_scan_finished(self.scan_id)


def start_in_background(scan_id: int, pipeline: Callable[[ScanRun], Awaitable[None]]) -> threading.Thread:
    """Run ``pipeline(run)`` on its own thread and loop, a few scans at a time."""

    def _worker() -> None:
        with _SLOTS:
            run = ScanRun(scan_id)
            try:
                if not run.scan:
                    return
                run.check_stop()
                asyncio.run(pipeline(run))
            except ScanStopped:
                run.log("WARN", "Scansione interrotta dall'utente.")
            except Exception as exc:
                run.fail(f"{type(exc).__name__}: {exc}"[:400])
            finally:
                run.close()

    thread = threading.Thread(target=_worker, daemon=True, name=f"side-scan-{scan_id}")
    thread.start()
    return thread
