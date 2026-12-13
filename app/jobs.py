"""Single-flight in-process worker; persisted reports remain authoritative."""

import os
import time
from collections import OrderedDict
from threading import Lock, Thread
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.demo import DemoService
from app.events import RunEvent
from app.labs import LabManager
from app.service import RunRequest, RunResult, RunService


class Job(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    job_id: str
    strategy: Literal["red", "blue"] = "red"
    run_id: str | None = None
    selected_methods: list[str] = Field(default_factory=list)
    started_at: float | None = None
    duration_ms: int | None = None
    status: Literal[
        "queued", "running", "completed", "completed_with_warnings", "failed"
    ] = "queued"
    events: list[RunEvent] = Field(default_factory=list)
    result: RunResult | None = None
    error: str | None = None
    demo_progress: list[dict] = Field(default_factory=list)
    demo_total: int = 0
    demo_completed: int = 0
    demo_target: str | None = None


class JobManager:
    def __init__(self, service: RunService, labs: LabManager | None = None):
        self.service = service
        self.labs = (
            labs
            if labs is not None
            else (
                LabManager(service.runs_dir)
                if os.environ.get("LAB_CONTROL_ENABLED") == "1"
                else None
            )
        )
        self._lock = Lock()
        self._jobs: OrderedDict[str, Job] = OrderedDict()
        self._active: str | None = None

    def start(self, request: RunRequest) -> Job:
        self.service.resolve(request)
        with self._lock:
            if self._active is not None:
                raise ValueError("scan_already_running")
            job = Job(
                job_id=uuid4().hex,
                strategy=request.strategy,
                selected_methods=request.method_ids or [],
            )
            self._active = job.job_id
            self._jobs[job.job_id] = job
            while len(self._jobs) > 50:
                self._jobs.popitem(last=False)
            snapshot = job.model_copy(deep=True)
        try:
            Thread(
                target=self._execute, args=(job.job_id, request), daemon=True
            ).start()
        except RuntimeError:
            with self._lock:
                job.status, job.error, self._active = (
                    "failed",
                    "worker_unavailable",
                    None,
                )
            raise ValueError("worker_unavailable") from None
        return snapshot

    def get(self, job_id: str) -> Job:
        with self._lock:
            if job_id not in self._jobs:
                raise ValueError("job_not_found")
            return self._jobs[job_id].model_copy(deep=True)

    def start_demo(self, *, llm_enabled: bool = False) -> Job:
        plan = DemoService(self.service, self.labs).plan()
        with self._lock:
            if self._active is not None:
                raise ValueError("scan_already_running")
            job = Job(
                job_id=uuid4().hex,
                selected_methods=sorted({m for step in plan for m in step.method_ids}),
                demo_total=len(plan),
            )
            self._active = job.job_id
            self._jobs[job.job_id] = job
            while len(self._jobs) > 50:
                self._jobs.popitem(last=False)
            snapshot = job.model_copy(deep=True)
        try:
            Thread(
                target=self._execute_demo, args=(job.job_id, llm_enabled), daemon=True
            ).start()
        except RuntimeError:
            with self._lock:
                job.status, job.error, self._active = (
                    "failed",
                    "worker_unavailable",
                    None,
                )
            raise ValueError("worker_unavailable") from None
        return snapshot

    def _execute_demo(self, job_id: str, llm_enabled: bool) -> None:
        def progress(update: dict) -> None:
            with self._lock:
                job = self._jobs[job_id]
                job.demo_target = update["target"]
                if update["event"] == "completed":
                    job.demo_completed = update["index"]
                job.demo_progress.append(update)
                job.demo_progress = job.demo_progress[-50:]

        with self._lock:
            self._jobs[job_id].status = "running"
            self._jobs[job_id].started_at = time.time()
        result = None
        try:
            result = DemoService(self.service, self.labs).run(
                llm_enabled=llm_enabled, progress=progress
            )
        except Exception:
            pass
        with self._lock:
            job = self._jobs[job_id]
            job.result = result
            job.run_id = result.run_id if result else None
            job.status = result.status if result else "failed"
            job.error = None if result else "demo_run_failed"
            job.duration_ms = max(0, int((time.time() - job.started_at) * 1000))
            self._active = None

    def _execute(self, job_id: str, request: RunRequest) -> None:
        def observe(event: RunEvent):
            with self._lock:
                job = self._jobs[job_id]
                job.run_id = event.run_id
                if event.event == "plan_ready":
                    job.selected_methods = event.method_ids
                job.events.append(event)
                job.events = job.events[-100:]

        with self._lock:
            self._jobs[job_id].status = "running"
            self._jobs[job_id].started_at = time.time()
        lab_id = None
        session = None
        result = None
        error = None
        release_error = None
        try:
            benchmark, mode, _, _ = self.service.resolve(request)
            if (
                self.labs
                and benchmark
                and mode != "sast"
                and benchmark.id != "juice-shop"
            ):
                lab_id = benchmark.id
                session = self.labs.ensure(lab_id)
            result = self.service.run(request, observer=observe)
        except Exception as exc:
            error = (
                str(exc)
                if str(exc) in {"lab_start_failed", "lab_manager_unavailable"}
                else "run_failed"
            )
        finally:
            if self.labs and lab_id:
                try:
                    self.labs.release(lab_id, session)
                except (OSError, ValueError):
                    release_error = "lab_stop_failed"
            with self._lock:
                job = self._jobs[job_id]
                job.result = result
                job.run_id = result.run_id if result else job.run_id
                job.status = (
                    "completed_with_warnings"
                    if result and release_error and result.status == "completed"
                    else result.status
                    if result
                    else "failed"
                )
                job.error = error or release_error
                job.duration_ms = (
                    max(0, int((time.time() - started_at) * 1000))
                    if (started_at := job.started_at) is not None
                    else None
                )
                self._active = None
