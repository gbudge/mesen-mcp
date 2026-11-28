"""Bounded instruction-trace lifecycle, artifacts, pagination and cancellation."""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .. import contracts
from ..errors import AnalysisError
from .backend import TraceBackend

_TRACE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_MEMORY_NAME = re.compile(r"^[A-Za-z0-9_]*$")
DEFAULT_CAPACITY = 256
DEFAULT_MAX_ACCESSES = 16
DEFAULT_MAX_BYTES = 8
DEFAULT_MAX_STEPS = 64
DEFAULT_MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_EVENTS = 1024
DEFAULT_RECENT_EVENTS = 128


@dataclass
class _TraceRecord:
    trace_id: str
    cpu: str
    memory_type: str
    capacity: int
    max_accesses: int
    max_bytes: int
    artifact_path: Path
    temp_path: Path
    started_at: float = field(default_factory=time.time)
    active: bool = True
    cancelled: threading.Event = field(default_factory=threading.Event)
    sequence: int = 0
    events_written: int = 0
    dropped_events: int = 0
    truncated: bool = False
    bytes_written: int = 0
    digest: Any = field(default_factory=hashlib.sha256)
    recent: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=DEFAULT_RECENT_EVENTS))
    handle: Any = None
    finalized: bool = False
    backend_info: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "cpu": self.cpu,
            "memory_type": self.memory_type,
            "active": self.active,
            "cancelled": self.cancelled.is_set(),
            "sequence": self.sequence,
            "events_written": self.events_written,
            "dropped_events": self.dropped_events,
            "truncated": self.truncated,
            "artifact_bytes": self.bytes_written,
            "capacity": self.capacity,
            "max_accesses": self.max_accesses,
            "max_bytes": self.max_bytes,
            "finalized": self.finalized,
            "started_at": self.started_at,
            "limitations": sorted(set(self.limitations)),
        }


class TraceManager:
    """Own bounded instruction traces and their JSONL artifacts."""

    def __init__(
        self,
        backend: TraceBackend,
        state_dir: str | Path,
        *,
        max_traces: int = 8,
        max_events: int = DEFAULT_MAX_EVENTS,
        max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
        recent_events: int = DEFAULT_RECENT_EVENTS,
    ) -> None:
        if max_traces < 1 or max_events < 1 or max_artifact_bytes < 1 or recent_events < 1:
            raise contracts.ContractError("trace limits must be positive")
        self._backend = backend
        self._root = Path(state_dir).expanduser().resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        self._artifact_dir = self._root / "instr-traces"
        if self._artifact_dir.is_symlink():
            raise AnalysisError(
                "invalid_arguments", "managed trace artifact directory must not be a symlink"
            )
        self._artifact_dir.mkdir(parents=True, exist_ok=True)
        self._max_traces = max_traces
        self._max_events = max_events
        self._max_artifact_bytes = max_artifact_bytes
        self._recent_events = recent_events
        self._traces: dict[str, _TraceRecord] = {}
        self._lock = threading.RLock()

    def _record(self, trace_id: str) -> _TraceRecord:
        record = self._traces.get(trace_id)
        if record is None:
            raise AnalysisError("invalid_arguments", f"unknown instruction trace: {trace_id}")
        return record

    @staticmethod
    def _validate_start(
        trace_id: str, cpu: str, memory_type: str,
        capacity: int, max_accesses: int, max_bytes: int,
    ) -> None:
        if not isinstance(trace_id, str) or not _TRACE_ID.fullmatch(trace_id):
            raise contracts.ContractError("trace_id must be 1-64 safe characters")
        if cpu not in (contracts.CPU_SNES, contracts.CPU_SPC):
            raise AnalysisError("unsupported_cpu", "instruction tracing supports snes and spc only")
        if not isinstance(memory_type, str) or not _MEMORY_NAME.fullmatch(memory_type):
            raise contracts.ContractError("memory_type must be a safe region name")
        if not isinstance(capacity, int) or isinstance(capacity, bool) or not 1 <= capacity <= 1024:
            raise contracts.ContractError("capacity must be 1..1024")
        if not isinstance(max_accesses, int) or isinstance(max_accesses, bool) or not 0 <= max_accesses <= 64:
            raise contracts.ContractError("max_accesses must be 0..64")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= 8:
            raise contracts.ContractError("max_bytes must be 1..8")

    def start(
        self,
        trace_id: str,
        cpu: str = contracts.CPU_SNES,
        memory_type: str = "",
        capacity: int = DEFAULT_CAPACITY,
        max_accesses: int = DEFAULT_MAX_ACCESSES,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> dict[str, Any]:
        self._validate_start(trace_id, cpu, memory_type, capacity, max_accesses, max_bytes)
        with self._lock:
            if trace_id in self._traces:
                raise AnalysisError("invalid_arguments", f"instruction trace already exists: {trace_id}")
            if len(self._traces) >= self._max_traces:
                raise AnalysisError("resource_limit_exceeded", "at most 8 instruction traces may be active")
            artifact = self._artifact_dir / f"{trace_id}.jsonl"
            temp = self._artifact_dir / f"{trace_id}.jsonl.tmp"
            if artifact.exists() or temp.exists():
                raise AnalysisError("resource_limit_exceeded", "trace artifact name is already in use")
            try:
                handle = open(temp, "x", encoding="utf-8")
            except OSError as exc:
                raise AnalysisError("backend_failure", f"cannot create trace artifact: {exc}") from exc
            record = _TraceRecord(
                trace_id=trace_id, cpu=cpu, memory_type=memory_type or "cpu-default",
                capacity=capacity, max_accesses=max_accesses, max_bytes=max_bytes,
                artifact_path=artifact, temp_path=temp, handle=handle,
                recent=deque(maxlen=self._recent_events),
            )
            try:
                info = self._backend.start(trace_id, cpu, memory_type, capacity, max_accesses, max_bytes)
            except Exception:
                handle.close()
                try:
                    temp.unlink()
                except OSError:
                    pass
                raise
            record.backend_info = dict(info)
            record.limitations = [str(item) for item in (info.get("limitations") or [])]
            self._traces[trace_id] = record
            data = record.summary()
            data["backend"] = info
            return contracts.tool_result(
                data, limitations=record.limitations + ["bounded JSONL artifact is written incrementally"]
            )

    def step(self, trace_id: str, count: int = 1) -> dict[str, Any]:
        if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= DEFAULT_MAX_STEPS:
            raise contracts.ContractError(f"count must be 1..{DEFAULT_MAX_STEPS}")
        with self._lock:
            record = self._record(trace_id)
            if record.cancelled.is_set():
                raise AnalysisError("cancellation", f"instruction trace was cancelled: {trace_id}")
            if not record.active or record.finalized:
                raise AnalysisError("invalid_arguments", f"instruction trace is not active: {trace_id}")
            events: list[dict[str, Any]] = []
            steps = 0
            for _ in range(count):
                if record.cancelled.is_set():
                    raise AnalysisError("cancellation", f"instruction trace was cancelled: {trace_id}")
                response = self._backend.step(trace_id)
                steps += 1
                if response.get("schema") != "InstrTraceStep" or not isinstance(response.get("event"), Mapping):
                    raise AnalysisError("backend_failure", "bridge returned an invalid instruction step")
                raw_event = dict(response["event"])
                raw_event.setdefault("memory_type", record.memory_type)
                event = self._backend.parse_event(raw_event)
                record.sequence = max(record.sequence, int(event["sequence"]))
                backend_dropped = int(response.get("dropped_events", 0))
                if backend_dropped > record.dropped_events:
                    record.dropped_events = backend_dropped
                if bool(response.get("truncated")):
                    record.truncated = True
                line = contracts.json_dumps(event) + "\n"
                encoded = line.encode("utf-8")
                if (record.events_written >= self._max_events
                        or record.bytes_written + len(encoded) > self._max_artifact_bytes):
                    record.truncated = True
                    record.dropped_events += 1
                    break
                assert record.handle is not None
                record.handle.write(line)
                record.handle.flush()
                record.digest.update(encoded)
                record.bytes_written += len(encoded)
                record.events_written += 1
                record.recent.append(event)
                events.append(event)
                raw_step = event.get("step") or {}
                if raw_step.get("bytes_truncated") or raw_step.get("dropped_accesses", 0):
                    record.truncated = True
            data = {
                "trace_id": trace_id,
                "steps": steps,
                "events": events[:self._recent_events],
                "truncated": record.truncated,
                "dropped_events": record.dropped_events,
                "sequence": record.sequence,
                "artifact_bytes": record.bytes_written,
            }
            return contracts.tool_result(
                data,
                partial=record.truncated,
                limitations=record.limitations + ["events are contract records; decoding is deferred to CPU specialists"],
            )

    def _finalize(self, record: _TraceRecord) -> None:
        if record.finalized:
            return
        if record.handle is not None:
            record.handle.flush()
            os.fsync(record.handle.fileno())
            record.handle.close()
            record.handle = None
        try:
            os.replace(record.temp_path, record.artifact_path)
        except OSError as exc:
            raise AnalysisError("backend_failure", f"cannot publish trace artifact: {exc}") from exc
        record.finalized = True

    def stop(self, trace_id: str) -> dict[str, Any]:
        with self._lock:
            record = self._record(trace_id)
            if record.active:
                info = self._backend.stop(trace_id)
                record.backend_info = dict(info)
            record.active = False
            record.cancelled.set()
            self._finalize(record)
            data = record.summary()
            return contracts.tool_result(data, partial=record.truncated, limitations=record.limitations)

    def cancel(self, trace_id: str) -> dict[str, Any]:
        with self._lock:
            record = self._record(trace_id)
            record.cancelled.set()
            if record.active:
                try:
                    info = self._backend.stop(trace_id)
                    record.backend_info = dict(info)
                except AnalysisError:
                    # Cancellation is local and cooperative; a backend that is
                    # already gone must not hide the cancellation flag.
                    pass
            record.active = False
            self._finalize(record)
            data = record.summary()
            data["cancelled"] = True
            return contracts.tool_result(data, limitations=record.limitations)

    def status(self, trace_id: str = "*") -> dict[str, Any]:
        with self._lock:
            if trace_id == "*":
                backend = self._backend.status("*")
                summaries = [record.summary() for record in
                             sorted(self._traces.values(), key=lambda item: item.trace_id)]
                data = {"traces": summaries, "backend": backend}
                return contracts.tool_result(data)
            record = self._record(trace_id)
            data = record.summary()
            data["backend"] = self._backend.status(trace_id)
            return contracts.tool_result(data, partial=record.truncated, limitations=record.limitations)

    def list(self) -> dict[str, Any]:
        return self.status("*")

    def get(self, trace_id: str, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        with self._lock:
            record = self._record(trace_id)
            page = contracts.paginate(list(record.recent), offset, limit)
            data = {"trace_id": trace_id, "page": page,
                    "truncated": record.truncated, "dropped_events": record.dropped_events}
            return contracts.tool_result(
                data, partial=record.truncated,
                limitations=record.limitations + ["get() exposes only the bounded recent window; use export() for the full artifact"],
            )

    def export(self, trace_id: str) -> dict[str, Any]:
        with self._lock:
            record = self._record(trace_id)
            if record.active:
                raise AnalysisError("incomplete_analysis", "stop the instruction trace before export")
            self._finalize(record)
            digest = hashlib.sha256()
            size = 0
            with open(record.artifact_path, "rb") as source:
                for block in iter(lambda: source.read(65536), b""):
                    digest.update(block)
                    size += len(block)
            relative = str(record.artifact_path.relative_to(self._root)).replace(os.sep, "/")
            artifact = contracts.artifact_ref(
                artifact_id=record.trace_id, kind="instruction_trace",
                media_type="application/x-ndjson", relative_path=relative,
                sha256=digest.hexdigest(), size=size,
                metadata=record.summary(),
            )
            return contracts.tool_result(
                {"artifact": artifact, "trace_id": trace_id},
                partial=record.truncated, limitations=record.limitations,
            )

    def delete(self, trace_id: str) -> dict[str, Any]:
        with self._lock:
            record = self._traces.pop(trace_id, None)
            if record is None:
                raise AnalysisError("invalid_arguments", f"unknown instruction trace: {trace_id}")
            if record.active:
                try:
                    self._backend.stop(trace_id)
                except AnalysisError:
                    pass
            if record.handle is not None:
                record.handle.close()
                record.handle = None
            for path in (record.temp_path, record.artifact_path):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            return contracts.tool_result({"trace_id": trace_id, "deleted": True})
