"""Background continuous monitoring scheduler for ContractWatch."""

from __future__ import annotations

import concurrent.futures
import datetime
import threading
from typing import Set

from . import logger
from .alerts import AlertDispatcher
from .checker import run_check
from .config import Config
from .db import Database


def _parse_iso(ts: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))


class MonitorScheduler:
    """Polls due monitors in a background daemon thread and runs checks concurrently."""

    def __init__(self, db: Database, config: Config, dispatcher: AlertDispatcher) -> None:
        self.db = db
        self.config = config
        self.dispatcher = dispatcher
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._in_flight: Set[str] = set()
        self._in_flight_lock = threading.Lock()
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=config.max_workers,
            thread_name_prefix="cw-check",
        )

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="cw-scheduler", daemon=True
        )
        self._thread.start()
        logger.info(
            "scheduler",
            f"Started background monitor scheduler (tick={self.config.scheduler_tick_seconds}s, workers={self.config.max_workers})",
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._pool.shutdown(wait=False, cancel_futures=True)
        logger.info("scheduler", "Stopped background monitor scheduler")

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._tick()
            except Exception as exc:
                logger.error("scheduler", f"Scheduler tick error: {exc}")
            self._stop_event.wait(self.config.scheduler_tick_seconds)

    def _tick(self) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        monitors = self.db.list_monitors()
        for mon in monitors:
            if not mon.get("enabled"):
                continue
            mid = mon["id"]
            last = mon.get("last_checked_at")
            due = False
            if not last:
                due = True
            else:
                try:
                    elapsed = (now - _parse_iso(last)).total_seconds()
                    due = elapsed >= int(mon["interval_sec"])
                except Exception:
                    due = True
            if not due:
                continue

            with self._in_flight_lock:
                if mid in self._in_flight:
                    continue
                self._in_flight.add(mid)

            self._pool.submit(self._run_one, mid)

    def _run_one(self, monitor_id: str) -> None:
        try:
            mon = self.db.get_monitor(monitor_id)
            if mon and mon.get("enabled"):
                run_check(self.db, self.config, mon, dispatcher=self.dispatcher)
        except Exception as exc:
            logger.error("scheduler", f"Check failed for {monitor_id}: {exc}")
        finally:
            with self._in_flight_lock:
                self._in_flight.discard(monitor_id)
