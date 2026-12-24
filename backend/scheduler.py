import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from backend.database import fail_orphaned_probe_scans, get_agent_by_id, get_db_connection

scheduler = AsyncIOScheduler()

FREQUENCIES = ("hourly", "daily", "weekly", "monthly", "cron")
DEFAULT_ENGINES = ["native_net", "native_web", "nmap", "nuclei"]
# A run missed while the server was off or busy still starts if it is at most this late
_MISFIRE_GRACE_SEC = 3600
_POSIX_DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


def _posix_dow_to_names(expr: str) -> str:
    """Cron counts days from Sunday=0 (7 is Sunday too), APScheduler from Monday=0: use names, which are unambiguous."""

    def number(token: str) -> int:
        if token.isdigit() and int(token) <= 7:
            return int(token)
        if token in _POSIX_DAYS:
            return _POSIX_DAYS.index(token)
        raise ValueError(f"invalid day of week '{token}'")

    days = set()
    for part in expr.strip().lower().split(","):
        body, slash, step_txt = part.partition("/")
        if slash and (not step_txt.isdigit() or int(step_txt) < 1):
            raise ValueError(f"invalid day of week step '{part}'")
        step = int(step_txt) if slash else 1
        if body == "*":
            first, last = 0, 6
        elif "-" in body:
            first, last = (number(t) for t in body.split("-", 1))
            if last < first:
                last += 7
        else:
            first = number(body)
            last = 6 if slash else first
        days.update(d % 7 for d in range(first, last + 1, step))
    if len(days) == 7:
        return "*"
    return ",".join(_POSIX_DAYS[d] for d in sorted(days))


def _cron_trigger(expr: str) -> CronTrigger:
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("a cron expression has 5 fields: minute hour day month weekday")
    minute, hour, day, month, dow = parts
    return CronTrigger(minute=minute, hour=hour, day=day, month=month, day_of_week=_posix_dow_to_names(dow))


def build_trigger(sched: Dict[str, Any]) -> CronTrigger:
    """Trigger of a schedule. Raises ValueError with a readable reason when it cannot be honoured."""
    freq = str(sched.get("frequency") or "weekly").strip().lower()
    if freq not in FREQUENCIES:
        raise ValueError(f"Frequenza non supportata / Unsupported frequency: '{freq}'")
    try:
        if freq == "cron":
            return _cron_trigger(str(sched.get("cron_expr") or ""))

        match = re.fullmatch(r"(\d{1,2}):(\d{2})", str(sched.get("time_of_day") or "02:00").strip())
        if not match or int(match[1]) > 23 or int(match[2]) > 59:
            raise ValueError(f"invalid time '{sched.get('time_of_day')}' (HH:MM)")
        hour, minute = int(match[1]), int(match[2])
        if freq == "hourly":
            return CronTrigger(minute=minute)
        if freq == "daily":
            return CronTrigger(hour=hour, minute=minute)
        if freq == "weekly":
            return CronTrigger(day_of_week=_posix_dow_to_names(str(sched.get("day_of_week") or "mon")), hour=hour, minute=minute)
        day = int(sched.get("day_of_month") or 1)
        if not 1 <= day <= 28:
            raise ValueError("day of month must be between 1 and 28")
        return CronTrigger(day=day, hour=hour, minute=minute)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Pianificazione non valida / Invalid schedule: {exc}") from exc


def init_scheduler() -> None:
    if not scheduler.running:
        scheduler.start()
    scheduler.add_job(
        fail_orphaned_probe_scans, IntervalTrigger(minutes=15), id="maintenance_probe_watchdog",
        replace_existing=True, max_instances=1, coalesce=True,
    )
    reload_schedules()


def shutdown_scheduler() -> None:
    if scheduler.running:
        scheduler.shutdown(wait=False)


def reload_schedules() -> None:
    for job in scheduler.get_jobs():
        if job.id.startswith("sched_"):
            scheduler.remove_job(job.id)

    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM schedules;").fetchall()
    conn.close()
    for r in rows:
        # One bad row must not stop the others, let alone the server
        try:
            next_run = _add_schedule_job(dict(r)) if r["enabled"] else None
        except Exception as exc:
            print(f"[SCHEDULER] Schedule #{r['id']} skipped: {exc}")
            next_run = None
        _store_next_run(r["id"], next_run)


def _store_next_run(schedule_id: int, next_run: Optional[str]) -> None:
    conn = get_db_connection()
    with conn:
        conn.execute("UPDATE schedules SET next_run = ? WHERE id = ?;", (next_run, schedule_id))
    conn.close()


def _add_schedule_job(sched: Dict[str, Any]) -> Optional[str]:
    job = scheduler.add_job(
        _execute_scheduled_scan,
        trigger=build_trigger(sched),
        id=f"sched_{sched['id']}",
        args=[sched["id"]],
        replace_existing=True,
        max_instances=1,
        coalesce=True,
        misfire_grace_time=_MISFIRE_GRACE_SEC,
    )
    # A job added before the scheduler starts has no next run yet
    next_run = getattr(job, "next_run_time", None)
    return next_run.isoformat() if next_run else None


def _launch(sched: Dict[str, Any], label: str) -> int:
    """Create the scan of a schedule and start it here, or queue it for the probe the schedule is assigned to."""
    from backend.scanners.orchestrator import start_scan_in_background

    now = datetime.now(timezone.utc).isoformat()
    cfg = json.loads(sched["scan_config_json"] or "{}")
    agent_id = cfg.get("agent_id")
    if agent_id and not get_agent_by_id(int(agent_id)):
        raise ValueError("La probe remota assegnata non esiste più / The assigned remote probe no longer exists.")

    conn = get_db_connection()
    with conn:
        scan_id = conn.execute(
            """
            INSERT INTO scans (org_id, name, targets, scan_profile, engines_json, config_json, status, progress,
                               current_task, started_at, agent_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?);
            """,
            (
                sched["org_id"],
                f"[{label}] {sched['name']} - {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                sched["targets"],
                cfg.get("profile") or "standard",
                json.dumps(cfg.get("engines") or DEFAULT_ENGINES),
                json.dumps(cfg),
                "queued" if agent_id else "running",
                "Queued for remote probe..." if agent_id else "Avvio schedulazione...",
                None if agent_id else now,
                int(agent_id) if agent_id else None,
            ),
        ).lastrowid
        conn.execute("UPDATE schedules SET last_run = ? WHERE id = ?;", (now, sched["id"]))
    conn.close()
    if not agent_id:
        start_scan_in_background(scan_id)
    return scan_id


def _load(schedule_id: int) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM schedules WHERE id = ?;", (schedule_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


async def _execute_scheduled_scan(schedule_id: int) -> None:
    sched = _load(schedule_id)
    if not sched or not sched["enabled"]:
        return
    job = scheduler.get_job(f"sched_{schedule_id}")
    if job and job.next_run_time:
        _store_next_run(schedule_id, job.next_run_time.isoformat())

    # Do not pile up runs on the same organization and targets
    conn = get_db_connection()
    active = conn.execute(
        "SELECT id FROM scans WHERE org_id = ? AND targets = ? AND status IN ('running', 'queued') LIMIT 1;",
        (sched["org_id"], sched["targets"]),
    ).fetchone()
    conn.close()
    if active:
        print(f"[SCHEDULER] Schedule #{schedule_id} skipped: scan #{active['id']} on the same targets is still active.")
        return
    try:
        _launch(sched, "Schedulato")
    except ValueError as exc:
        print(f"[SCHEDULER] Schedule #{schedule_id} not started: {exc}")


async def trigger_schedule_now(schedule_id: int) -> int:
    sched = _load(schedule_id)
    if not sched:
        raise LookupError(f"Schedulazione ID {schedule_id} non trovata.")
    return _launch(sched, "Manuale Rapido")
