"""Scan orchestration engine (in-process asyncio).

Design:
  * one asyncio.Task per scan, bounded by a semaphore (max concurrent scans)
  * modules execute sequentially inside a scan, each in a worker thread
    (`asyncio.to_thread`) with a hard await-timeout
  * every module is isolated: exceptions/timeouts mark only that module failed;
    the scan continues and completes
  * cancellation: queued scans are cancelled immediately; running scans set
    `cancel_requested` and stop between modules (the in-flight module finishes
    or hits its timeout)
  * on server startup stale `queued`/`running` scans are reconciled to `failed`
  * NOTE: a Python thread cannot be killed. On module timeout the scan moves on
    while the stale worker thread finishes in the background; runners must
    enforce their own subprocess timeouts as well.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from ..db.models import Scan, ScanLog, ScanModule, utcnow
from ..modules import registry
from ..modules.base import ModuleContext, ModuleResult
from .settings import get_settings
from .validation import TargetInfo, validate_target

log = logging.getLogger("reconx.orchestrator")
scan_log = logging.getLogger("reconx.scan")


@dataclass(frozen=True)
class ScanJobContext:
    """Immutable tenant/user context carried by a background scan job."""
    scan_id: int
    client_id: int
    project_id: int
    initiated_by_user_id: int


class Orchestrator:
    def __init__(self, session_factory: sessionmaker, max_concurrency: int = 2) -> None:
        self._sf = session_factory
        self._max = max(1, min(int(max_concurrency or 1), 16))
        self._sem: asyncio.Semaphore | None = None
        self._tasks: dict[int, asyncio.Task] = {}
        self._jobs: dict[int, ScanJobContext] = {}
        self._stopping = False
        self.started_at: float | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    # ------------------------------------------------------------------ lifecycle
    async def startup(self) -> int:
        """Initialise concurrency limits and reconcile scans interrupted by a restart."""
        self._sem = asyncio.Semaphore(self._max)
        self._stopping = False
        self.started_at = time.time()
        self._loop = asyncio.get_running_loop()
        recovered = 0
        with self._sf() as db:
            stale = db.scalars(
                select(Scan).where(Scan.status.in_(("queued", "running")))
            ).all()
            now = utcnow()
            for s in stale:
                recovered += 1
                s.status = "failed"
                s.error = "Interrupted by server restart"
                s.finished_at = now
                mods = db.scalars(
                    select(ScanModule).where(
                        ScanModule.scan_id == s.id,
                        ScanModule.status.in_(("pending", "running")),
                    )
                ).all()
                for m in mods:
                    m.status = "failed" if m.status == "running" else "skipped"
                    m.error = "Interrupted by server restart"
                    m.finished_at = now
            if stale:
                db.commit()
                log.warning("Reconciled %d interrupted scan(s) from a previous run", recovered)
        return recovered

    async def shutdown(self) -> None:
        self._stopping = True
        tasks = [t for t in self._tasks.values() if not t.done()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        self._jobs.clear()

    # ------------------------------------------------------------------ public API
    def submit(self, job: ScanJobContext | int) -> None:
        """Schedule a scan carrying an immutable tenant/user context.

        The API always constructs ScanJobContext from the authenticated request and
        persisted scan row. Passing an int is retained for internal/backward tests
        and resolves the context once from the database (never from request headers).
        """
        if self._stopping:
            raise RuntimeError("Orchestrator is shutting down")
        if not isinstance(job, ScanJobContext):
            with self._sf() as db:
                s = db.get(Scan, int(job))
                if s is None:
                    raise RuntimeError(f"Scan {job} not found")
                job = ScanJobContext(scan_id=s.id, client_id=s.client_id,
                                     project_id=s.project_id,
                                     initiated_by_user_id=s.created_by_user_id)
        if not job.client_id or not job.project_id or not job.initiated_by_user_id:
            raise RuntimeError("Scan job is missing immutable tenant/user context")
        loop = self._loop
        if loop is None or loop.is_closed():
            raise RuntimeError("Orchestrator is not running")
        self._jobs[job.scan_id] = job
        loop.call_soon_threadsafe(self._spawn_task, job)

    def _verify_job(self, job: ScanJobContext) -> bool:
        with self._sf() as db:
            s = db.get(Scan, job.scan_id)
            if s is None:
                return False
            return (s.client_id == job.client_id and s.project_id == job.project_id
                    and s.created_by_user_id == job.initiated_by_user_id)

    def _job_for(self, scan_id: int) -> ScanJobContext | None:
        job = self._jobs.get(scan_id)
        if job is not None:
            return job
        with self._sf() as db:
            s = db.get(Scan, scan_id)
            if s is None:
                return None
            return ScanJobContext(scan_id=s.id, client_id=s.client_id,
                                  project_id=s.project_id,
                                  initiated_by_user_id=s.created_by_user_id)

    def _spawn_task(self, job: ScanJobContext) -> None:
        if self._stopping:
            return
        if self._sem is None:  # safety when submit happens before startup
            self._sem = asyncio.Semaphore(self._max)
        task = asyncio.get_running_loop().create_task(
            self._run_guarded(job), name=f"reconx-scan-{job.scan_id}"
        )
        self._tasks[job.scan_id] = task
        task.add_done_callback(lambda _t, sid=job.scan_id: self._tasks.pop(sid, None))

    def request_cancel(self, scan_id: int, *, client_id: int | None = None,
                       project_id: int | None = None) -> str | None:
        """Request cancellation only for the expected tenant context when supplied."""
        task_to_cancel: asyncio.Task | None = None
        with self._sf() as db:
            s = db.get(Scan, scan_id)
            if s is None:
                return None
            if client_id is not None and (s.client_id != int(client_id) or s.project_id != int(project_id or 0)):
                return None
            if s.status in ("completed", "failed", "cancelled"):
                return s.status
            s.cancel_requested = True
            if s.status == "queued":
                now = utcnow()
                s.status = "cancelled"
                s.finished_at = now
                s.error = "Cancelled before start"
                for m in db.scalars(
                    select(ScanModule).where(
                        ScanModule.scan_id == scan_id, ScanModule.status == "pending"
                    )
                ):
                    m.status = "cancelled"
                    m.finished_at = now
                    m.summary = "Scan cancelled before start"
                db.commit()
                task_to_cancel = self._tasks.get(scan_id)
                result = "cancelled"
            else:
                db.commit()
                result = s.status
        if task_to_cancel is not None:
            loop = self._loop
            if loop is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(task_to_cancel.cancel)
                except RuntimeError:
                    pass
            else:
                task_to_cancel.cancel()
        return result

    @property
    def active_scans(self) -> int:
        return sum(1 for t in self._tasks.values() if not t.done())

    # ------------------------------------------------------------------ internals
    async def _run_guarded(self, job: ScanJobContext) -> None:
        assert self._sem is not None
        scan_id = job.scan_id
        try:
            async with self._sem:
                await self._execute(job)
        except asyncio.CancelledError:
            self._mark_scan_cancelled(scan_id)
            raise
        except Exception as exc:  # orchestration-level failure (should be rare)
            log.exception("Scan %s crashed", scan_id)
            with self._sf() as db:
                s = db.get(Scan, scan_id)
                if (s is not None and s.client_id == job.client_id
                        and s.project_id == job.project_id
                        and s.status in ("queued", "running")):
                    s.status = "failed"
                    s.error = f"{type(exc).__name__}: {exc}"
                    s.finished_at = utcnow()
                    db.commit()

    async def _execute(self, job: ScanJobContext) -> None:
        scan_id = job.scan_id
        if not self._verify_job(job):
            log.error("Refusing scan %s: immutable job ownership no longer matches database", scan_id)
            return
        with self._sf() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status not in ("queued", "running"):
                return
            if (scan.client_id != job.client_id or scan.project_id != job.project_id
                    or scan.created_by_user_id != job.initiated_by_user_id):
                log.error("Refusing scan %s: tenant/user context mismatch", scan_id)
                return
            scan.status = "running"
            scan.started_at = scan.started_at or utcnow()
            db.commit()
            target = validate_target(scan.target_value)
            settings = get_settings(db)
            mode, profile, authorized = scan.mode, scan.profile, scan.authorized
            modules = [
                (m.id, m.name)
                for m in db.scalars(
                    select(ScanModule)
                    .where(ScanModule.scan_id == scan_id,
                           ScanModule.client_id == job.client_id,
                           ScanModule.project_id == job.project_id)
                    .order_by(ScanModule.order_index, ScanModule.id)
                )
            ]

        completed = 0
        failed = 0
        for module_id, name in modules:
            if not self._verify_job(job):
                log.error("Stopping scan %s: immutable job ownership changed mid-run", scan_id)
                self._finalize(job, "failed", error="Tenant ownership verification failed")
                return
            if self._is_cancel_requested(scan_id):
                self._mark_remaining(scan_id, message="Scan cancelled by user")
                self._finalize(job, "cancelled", error="Cancelled by user")
                return

            spec = registry.get_spec(name)
            if spec is None:
                self._finish_module(
                    scan_id, module_id, "skipped",
                    summary="Skipped: module not registered in this build",
                )
                continue

            self._start_module(scan_id, module_id, name)
            t0 = time.monotonic()
            timeout = float(spec.timeout_s or settings.get("scan.module_timeout_s", 120) or 120)

            try:
                result = await asyncio.wait_for(
                    asyncio.to_thread(
                        self._run_in_thread, job, name, target, mode, profile,
                        authorized, settings,
                    ),
                    timeout=timeout,
                )
                if not isinstance(result, ModuleResult):
                    result = ModuleResult()
                duration_ms = int((time.monotonic() - t0) * 1000)
                self._finish_module(
                    scan_id, module_id, result.status,
                    summary=result.summary, duration_ms=duration_ms,
                    details=result.details, counts=result.counts,
                    error=None if result.status != "failed" else (result.summary or "Module reported failure"),
                )
                if result.status == "failed":
                    failed += 1
                else:
                    completed += 1
            except asyncio.TimeoutError:
                duration_ms = int((time.monotonic() - t0) * 1000)
                msg = f"Timed out after {timeout:g}s"
                self._finish_module(scan_id, module_id, "failed", error=msg, summary=msg,
                                    duration_ms=duration_ms)
                self._log(scan_id, name, "ERROR", f"Module timed out after {timeout:g}s")
                failed += 1
            except Exception as exc:
                duration_ms = int((time.monotonic() - t0) * 1000)
                msg = f"{type(exc).__name__}: {exc}"
                self._finish_module(scan_id, module_id, "failed", error=msg,
                                    summary="Module failed", duration_ms=duration_ms)
                self._log(scan_id, name, "ERROR", f"Module failed: {msg}")
                failed += 1

        if self._is_cancel_requested(scan_id):
            self._mark_remaining(scan_id, message="Scan cancelled by user")
            self._finalize(job, "cancelled", error="Cancelled by user")
            return

        if completed == 0 and failed > 0:
            self._finalize(job, "failed", error="All modules failed")
        else:
            self._finalize(job, "completed")

    def _run_in_thread(
        self,
        job: ScanJobContext,
        name: str,
        target: TargetInfo,
        mode: str,
        profile: str,
        authorized: bool,
        settings: dict[str, Any],
    ) -> ModuleResult:
        """Executed in a worker thread: own DB session, isolated transaction."""
        runner = registry.get_runner(name)
        if runner is None:
            return ModuleResult(status="skipped", summary="Module runner missing")
        db = self._sf()
        try:
            ctx = ModuleContext(
                scan_id=job.scan_id,
                client_id=job.client_id,
                project_id=job.project_id,
                initiated_by_user_id=job.initiated_by_user_id,
                module_name=name,
                target=target,
                mode=mode,
                profile=profile,
                authorized=authorized,
                db=db,
                settings=settings,
                log_sink=self._log,
            )
            res = runner(ctx)
            db.commit()
            return res if isinstance(res, ModuleResult) else ModuleResult()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    # ------------------------------------------------------------------ state helpers
    def _is_cancel_requested(self, scan_id: int) -> bool:
        with self._sf() as db:
            row = db.execute(
                select(Scan.cancel_requested, Scan.status).where(Scan.id == scan_id)
            ).first()
            if row is None:
                return False
            return bool(row[0] or row[1] == "cancelled")

    def _start_module(self, scan_id: int, module_id: int, name: str = "") -> None:
        with self._sf() as db:
            m = db.get(ScanModule, module_id)
            if m is None:
                return
            m.status = "running"
            m.started_at = utcnow()
            db.commit()
        self._log(scan_id, name, "INFO", "Module started")

    def _finish_module(
        self,
        scan_id: int,
        module_id: int,
        status: str,
        *,
        summary: str | None = None,
        error: str | None = None,
        duration_ms: int | None = None,
        details: dict | None = None,
        counts: dict | None = None,
    ) -> None:
        with self._sf() as db:
            m = db.get(ScanModule, module_id)
            if m is None:
                return
            m.status = status
            m.finished_at = utcnow()
            m.duration_ms = duration_ms
            m.summary = (summary or "")[:2000] if summary is not None else None
            m.error = error
            payload = dict(details or {})
            if counts:
                payload["counts"] = counts
            m.details_json = payload or None
            db.commit()
            name = m.name
        self._log(scan_id, name, "INFO" if status != "failed" else "ERROR",
                  f"Module finished: status={status} duration_ms={duration_ms}"
                  + (f" error={error}" if error else ""))

    def _mark_remaining(self, scan_id: int, *, message: str) -> None:
        with self._sf() as db:
            now = utcnow()
            for m in db.scalars(
                select(ScanModule).where(
                    ScanModule.scan_id == scan_id,
                    ScanModule.status.in_(("pending", "running")),
                )
            ):
                m.status = "cancelled"
                m.summary = message
                m.finished_at = now
            db.commit()

    def _finalize(self, job: ScanJobContext | int, status: str, error: str | None = None) -> None:
        job_ctx = self._job_for(job.scan_id) if isinstance(job, ScanJobContext) else self._job_for(int(job))
        scan_id = job.scan_id if isinstance(job, ScanJobContext) else int(job)
        with self._sf() as db:
            s = db.get(Scan, scan_id)
            if s is None:
                return
            if isinstance(job, ScanJobContext) and (
                    s.client_id != job.client_id or s.project_id != job.project_id
                    or s.created_by_user_id != job.initiated_by_user_id):
                return
            if s.status in ("completed", "failed", "cancelled"):
                return
            s.status = status
            s.error = error
            s.finished_at = utcnow()
            db.commit()
        self._log(scan_id, "", "INFO" if status == "completed" else "WARNING",
                  f"Scan finished: status={status}")

    def _mark_scan_cancelled(self, scan_id: int) -> None:
        try:
            job = self._job_for(scan_id)
            self._mark_remaining(scan_id, message="Cancelled")
            self._finalize(job if job is not None else scan_id, "cancelled", error="Cancelled")
        except Exception:  # pragma: no cover - best effort on shutdown
            log.exception("Failed to mark scan %s cancelled", scan_id)

    def _log(self, scan_id: int, module: str, level: str, message: str) -> None:
        try:
            with self._sf() as db:
                db.add(ScanLog(scan_id=scan_id, module=module or None, level=level,
                               message=message[:4000]))
                db.commit()
        except Exception:  # pragma: no cover - logging must never break a scan
            log.exception("Failed to persist scan log for scan %s", scan_id)
        lvl = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "WARNING": logging.WARNING,
               "ERROR": logging.ERROR}.get(level.upper(), logging.INFO)
        scan_log.log(lvl, "scan_id=%s module=%s %s", scan_id, module or "-", message)
