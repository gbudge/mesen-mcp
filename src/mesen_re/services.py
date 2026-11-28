"""Service facade joining the MCP registry to analysis, trace and storage backends.

This module is the only place that knows both the emulator plugin and the
reverse-engineering packages.  It never writes to stdout, never accepts a
client-supplied filesystem path for an export, and keeps all derived state
keyed by analysis project or emulator session.  Results are contract
``ToolResult`` records; failures are ``AnalysisError`` records with explicit
codes from the shared contract.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
import queue
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import contracts
from .analysis import coverage as coverage_module
from .analysis import disassembly as disassembly_module
from .analysis import functions as functions_module
from .analysis import graphs, xrefs
from .errors import AnalysisError
from .ir import decompile as decompile_module
from .ir import lift as lift_module
from .mapping import header as mapping_header
from .mapping import rules as mapping_rules
from .mcp import capabilities, get_tool_names
from .mcp.schema import MAX_EXPORT_BYTES, SAFE_NAME_PATTERN
from .storage import (
    SYMBOL_EDIT_FIELDS,
    SYMBOL_ENVELOPE_FIELDS,
    ProjectStore,
)
from .trace.backend import LuaBridgeBackend
from .trace.manager import DEFAULT_MAX_EVENTS, TraceManager

_MAX_PROJECT_BYTES = 32 * 1024 * 1024
_MAX_JOB_PROJECTS = 200
_MAX_JOB_LOOKUP = 1000
_MAX_PROJECT_LOOKUP = 1000
_MAX_SYMBOL_IMPORT_BYTES = 1024 * 1024
_MAX_ACTIVE_JOBS = 4
_MAX_QUEUED_JOBS = 64
_MAX_RETAINED_JOB_INDEX = 1000
_JOB_DEADLINE_SECONDS = 30.0
_EXPORT_NAME_RE = re.compile(SAFE_NAME_PATTERN)
_UNSUPPORTED_CPUS = frozenset({"nes", "pce", "gba"})
_JobTask = tuple[str, str, str, Callable[[Callable[[], None]], dict[str, Any]], float]


def _contract_error(exc: Exception) -> AnalysisError:
    if isinstance(exc, AnalysisError):
        return exc
    if isinstance(exc, contracts.ContractError):
        return AnalysisError("invalid_arguments", str(exc))
    code = "backend_failure"
    text = str(exc)
    lowered = text.lower()
    if "session" in lowered and ("no managed" in lowered or "unknown session" in lowered):
        code = "missing_session"
    if "writes are disabled" in lowered:
        code = "unsupported_emulator_capability"
    return AnalysisError(code, text)


def _address(value: Any) -> int:
    try:
        return contracts.parse_address(value)
    except contracts.ContractError as exc:
        raise AnalysisError("invalid_arguments", str(exc)) from exc


def _mapping_error(record: Any) -> None:
    if isinstance(record, Mapping) and isinstance(record.get("error"), Mapping):
        error = record["error"]
        code = str(error.get("code", "unresolved_target"))
        if code not in contracts.ERROR_CODES:
            code = "unresolved_target"
        raise AnalysisError(code, str(error.get("message", "address could not be resolved")), details=dict(error.get("details") or {}))


def _payload_limitations(data: Any) -> list[str]:
    if isinstance(data, Mapping):
        return [str(item) for item in (data.get("limitations") or [])]
    return []


def _payload_partial(data: Any) -> bool:
    if not isinstance(data, Mapping):
        return False
    return bool(data.get("partial", False) or data.get("truncated", False))


@dataclass
class _AnalysisState:
    """Derived state for one analysis project; never shared across projects."""

    project_id: str
    rom_bytes: bytes | None = None
    rom_sha256: str | None = None
    cart: dict[str, Any] | None = None
    disassembly: dict[str, Any] | None = None
    instructions: list[dict[str, Any]] = field(default_factory=list)
    functions: list[dict[str, Any]] = field(default_factory=list)
    xrefs: dict[str, Any] | None = None
    call_graph: dict[str, Any] | None = None
    cfg_by_function: dict[str, dict[str, Any]] = field(default_factory=dict)
    ir_by_function: dict[str, dict[str, Any]] = field(default_factory=dict)
    decompile_by_function: dict[str, dict[str, Any]] = field(default_factory=dict)
    coverage: dict[str, Any] | None = None
    trace_events: list[dict[str, Any]] = field(default_factory=list)
    lock: threading.RLock = field(default_factory=threading.RLock)


class ServiceFacade:
    """Bound callables for every reverse-engineering tool."""

    def __init__(self, plugin: Any) -> None:
        self.plugin = plugin
        state_dir = Path(getattr(plugin, "state_dir", ".")).expanduser().resolve()
        state_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir = state_dir
        self.store = ProjectStore(state_dir / "analysis")
        self.export_dir = state_dir / "exports"
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self._analyses_lock = threading.RLock()
        self._analyses: dict[str, _AnalysisState] = {}
        self._traces_lock = threading.RLock()
        self._traces: dict[str, tuple[str, TraceManager]] = {}
        self._trace_managers: dict[str, TraceManager] = {}
        self._session_info: dict[str, dict[str, Any]] = {}
        self._jobs_lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._job_queue: queue.Queue[_JobTask] = queue.Queue(maxsize=_MAX_QUEUED_JOBS)
        self._job_workers_started = False
        self._methods = self._build_methods()

    # ------------------------------------------------------------------ plumbing

    def _build_methods(self) -> dict[str, Callable[..., Any]]:
        return {name: getattr(self, name) for name in get_tool_names()}

    def services(self) -> dict[str, Callable[..., Any]]:
        return dict(self._methods)

    def _plugin_call(self, method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        except Exception as exc:  # server.MesenError is deliberately not imported
            raise _contract_error(exc) from exc

    def _session(self, args: Mapping[str, Any]) -> Any:
        return self._plugin_call(self.plugin._session_for, dict(args))

    def _analysis(self, analysis_id: Any) -> tuple[dict[str, Any], _AnalysisState]:
        identifier = str(analysis_id)
        project = self.store.get_project(identifier)
        with self._analyses_lock:
            state = self._analyses.get(identifier)
            if state is None:
                state = _AnalysisState(
                    project_id=identifier,
                    rom_sha256=project.get("rom_sha256"),
                )
                self._analyses[identifier] = state
        return project, state

    def _require_state(self, analysis_id: Any) -> _AnalysisState:
        return self._analysis(analysis_id)[1]

    def _safe_name(self, value: Any, default: str) -> Path:
        name = str(value or default)
        if name in {".", ".."} or not _EXPORT_NAME_RE.fullmatch(name):
            raise AnalysisError("invalid_arguments", "output_name must be a safe filename")
        target = (self.export_dir / name).resolve()
        if target.parent != self.export_dir:
            raise AnalysisError("invalid_arguments", "output_name must stay inside the state directory")
        return target

    def _export_text(self, output_name: Any, default: str, content: str, media_type: str) -> dict[str, Any]:
        target = self._safe_name(output_name, default)
        data = content.encode("utf-8")
        if len(data) > MAX_EXPORT_BYTES:
            raise AnalysisError(
                "resource_limit_exceeded",
                f"export exceeds the {MAX_EXPORT_BYTES} byte managed-export limit",
            )
        handle = open(target, "xb")
        with handle:
            handle.write(data)
            handle.flush()
        relative = target.relative_to(self.state_dir).as_posix()
        return {
            "schema": "ManagedExport",
            "schema_version": contracts.SCHEMA_VERSION,
            "relative_path": relative,
            "media_type": media_type,
            "size": len(data),
            "sha256": contracts.hash_bytes(data),
        }

    def _page(self, items: Sequence[Any], args: Mapping[str, Any]) -> dict[str, Any]:
        return contracts.paginate(items, int(args.get("offset", 0)), int(args.get("limit", 100)))

    def _result(
        self,
        data: Any,
        *,
        evidence_records: Sequence[Mapping[str, Any]] | None = None,
        partial: bool = False,
        limitations: Sequence[str] | None = None,
        warnings: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        provenance = list(evidence_records or [])
        if not provenance:
            provenance = [contracts.evidence(
                "unknown", "service_facade",
                detail="No backend supplied provenance; treat this result as presentation metadata.",
            )]
        return contracts.tool_result(
            data,
            provenance=provenance,
            partial=bool(partial or _payload_partial(data)),
            limitations=list(limitations) + _payload_limitations(data) if limitations else _payload_limitations(data),
            warnings=warnings,
        )

    def _source_evidence(self, args: Mapping[str, Any], source: str) -> dict[str, Any]:
        session = args.get("session")
        return contracts.evidence(
            "unknown", source,
            detail=f"Result derived from {source}; no emulator observation was claimed.",
            session=str(session) if isinstance(session, str) and session != "*" else None,
        )

    # -------------------------------------------------------------- source data

    def _read_rom(self, path: Any) -> bytes:
        validated, _console = self._plugin_call(self.plugin._validate_rom, str(path))
        try:
            size = validated.stat().st_size
            if size > _MAX_PROJECT_BYTES:
                raise AnalysisError(
                    "resource_limit_exceeded",
                    f"ROM exceeds the {_MAX_PROJECT_BYTES} byte analysis limit",
                )
            data = validated.read_bytes()
        except OSError as exc:
            raise AnalysisError("backend_failure", f"cannot read ROM: {exc}") from exc
        return data

    def _rom_bytes(self, args: Mapping[str, Any], state: _AnalysisState | None = None) -> bytes:
        if state is not None and state.rom_bytes is not None:
            return state.rom_bytes
        rom_path = args.get("rom_path")
        if isinstance(rom_path, str) and rom_path:
            return self._read_rom(rom_path)
        session = self._session(args)
        return self._read_rom(session.rom)

    def _session_metadata(self, session: Any, *, refresh: bool = False) -> dict[str, Any]:
        key = session.id
        if not refresh and key in self._session_info:
            return dict(self._session_info[key])
        info: dict[str, Any] = {"session": key, "console": session.console}
        try:
            runtime = self._plugin_call(self.plugin.runtime_info, {"session": key})
            info.update(runtime.get("runtime", runtime) if isinstance(runtime, Mapping) else {})
            rom_info = self._plugin_call(self.plugin.rom_info, {"session": key})
            details = rom_info.get("rom_info", {})
            if isinstance(details, Mapping):
                info.update(details)
            info["configured_rom_path"] = rom_info.get("configured_rom_path")
        except AnalysisError:
            info["limitations"] = ["emulator metadata was unavailable; mapping relies on header analysis"]
        self._session_info[key] = info
        return dict(info)

    def _cart(
        self,
        args: Mapping[str, Any],
        state: _AnalysisState | None = None,
        rom_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        if state is not None and state.cart is not None:
            return dict(state.cart)
        requested = args.get("mapping")
        override = None
        if isinstance(requested, str) and requested and requested != "auto":
            if requested not in ("lorom", "hirom", "exlorom", "exhirom"):
                raise AnalysisError(
                    "unsupported_cartridge_mapping",
                    f"mapping {requested!r} has no verified translation rules",
                )
            override = {"mapper": requested}
        data = rom_bytes if rom_bytes is not None else self._rom_bytes(args, state)
        verified = None
        session_value = args.get("session")
        if session_value is not None and session_value != "*":
            metadata = self._session_metadata(self._session(args))
            if metadata.get("mapping") or metadata.get("mapper"):
                verified = metadata
        try:
            cart = mapping_header.detect_cartridge(data, override, verified_mapping=verified)
        except AnalysisError:
            raise
        except Exception as exc:
            raise _contract_error(exc) from exc
        if state is not None:
            with state.lock:
                state.rom_bytes = data
                state.rom_sha256 = contracts.hash_bytes(data)
                state.cart = cart
        return cart

    def _memory_bytes(self, args: Mapping[str, Any], memory_type: str, address: int, length: int) -> tuple[bytes, int]:
        session = self._session(args)
        result = self._plugin_call(
            self.plugin.memory_dump,
            {"session": session.id, "memory_type": memory_type, "address": address, "length": length},
        )
        raw = base64.b64decode(str(result.get("data_base64", "")), validate=True)
        if len(raw) != length:
            raise AnalysisError("backend_failure", "memory dump length did not match the request")
        return raw, session.id

    def _cdl(self, args: Mapping[str, Any]) -> dict[str, Any] | None:
        session_value = args.get("session")
        if session_value is None:
            return None
        try:
            return self._plugin_call(
                self.plugin.cdl_get,
                {"session": session_value, "memory_type": None, "offset": 0, "length": 4096},
            )
        except AnalysisError:
            return None

    def _traces_for_analysis(self, state: _AnalysisState) -> list[dict[str, Any]]:
        events = list(state.trace_events)
        return events

    def _symbols_for_analysis(self, analysis_id: str) -> list[dict[str, Any]]:
        page = self.store.list_symbols(analysis_id, offset=0, limit=1000)
        return list(page.get("items", []))

    def _require_instructions(self, state: _AnalysisState, analysis_id: str) -> list[dict[str, Any]]:
        with state.lock:
            if not state.instructions and state.disassembly is not None:
                state.instructions = list(state.disassembly.get("instructions", []))
            if not state.instructions:
                raise AnalysisError(
                    "incomplete_analysis",
                    "no decoded instructions are available; call disassemble or disassemble_rom first",
                )
            return list(state.instructions)

    def _require_functions(self, state: _AnalysisState) -> list[dict[str, Any]]:
        with state.lock:
            if not state.functions:
                raise AnalysisError(
                    "incomplete_analysis",
                    "no functions are available; call function_discover first",
                )
            return list(state.functions)

    def _function(self, function_id: Any) -> tuple[_AnalysisState, dict[str, Any]]:
        for _identifier, state in list(self._analyses.items()):
            with state.lock:
                for record in state.functions:
                    if record.get("id") == function_id:
                        return state, dict(record)
        raise AnalysisError("missing_analysis_project", f"unknown function: {function_id}")

    def _analysis_call(self, method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        except AnalysisError:
            raise
        except Exception as exc:  # analysis modules use ValueError/TypeError as well
            raise _contract_error(exc) from exc

    def _project_ids(self) -> list[str]:
        projects = self.store.list_projects(offset=0, limit=_MAX_PROJECT_LOOKUP).get("items", [])
        return sorted(str(item["id"]) for item in projects if isinstance(item, Mapping) and "id" in item)

    def _symbol(self, symbol_id: Any) -> tuple[str, dict[str, Any]]:
        identifier = str(symbol_id)
        for project_id in self._project_ids():
            try:
                return project_id, self.store.get_symbol(project_id, identifier)
            except AnalysisError:
                continue
        raise AnalysisError("invalid_arguments", f"unknown symbol: {identifier}")

    def _normalise_evidence(
        self,
        records: Sequence[Mapping[str, Any]] | None,
        source: str,
        *,
        preserve_user_source: bool = True,
    ) -> list[dict[str, Any]]:
        """Normalise caller evidence without letting it claim runtime observation."""
        normalised: list[dict[str, Any]] = []
        for index, raw in enumerate(records or []):
            if not isinstance(raw, Mapping):
                raise AnalysisError("invalid_arguments", f"evidence[{index}] must be an object")
            # Caller-supplied records stay user_supplied even if they claim a
            # stronger kind; preserving their source does not promote them.
            kind = "user_supplied"
            evidence_source = str(raw.get("source") or source)
            record = contracts.evidence(
                kind,
                evidence_source if preserve_user_source else source,
                detail=str(raw["detail"]) if raw.get("detail") is not None else None,
                session=str(raw["session"]) if raw.get("session") is not None else None,
                snapshot_id=str(raw["snapshot_id"]) if raw.get("snapshot_id") is not None else None,
                frame=int(raw["frame"]) if isinstance(raw.get("frame"), int) and not isinstance(raw.get("frame"), bool) else None,
                sequence=int(raw["sequence"]) if isinstance(raw.get("sequence"), int) and not isinstance(raw.get("sequence"), bool) else None,
            )
            normalised.append(record)
        return normalised

    @staticmethod
    def _confidence_hundredths(value: Any) -> int:
        try:
            return int(round(float(value) * 100))
        except (TypeError, ValueError):
            return 0

    def _function_instructions(
        self,
        state: _AnalysisState,
        function: Mapping[str, Any],
        *,
        max_instructions: int | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Select decoded instructions covered by one function's exact ranges."""
        instructions = self._require_instructions(state, state.project_id)
        intervals: list[tuple[int, int]] = []
        for raw in function.get("ranges") or []:
            if not isinstance(raw, Mapping) or "start" not in raw or "end" not in raw:
                continue
            try:
                intervals.append((_address(raw["start"]), _address(raw["end"])))
            except AnalysisError:
                continue
        if not intervals and function.get("entry") is not None:
            entry = _address(function["entry"])
            intervals.append((entry, entry))
        selected = [
            dict(item)
            for item in instructions
            if any(lo <= _address(item.get("address", 0)) <= hi for lo, hi in intervals)
        ]
        selected.sort(key=lambda item: (_address(item.get("address", 0)), str(item.get("id", ""))))
        truncated = max_instructions is not None and len(selected) > max_instructions
        if truncated:
            selected = selected[:max_instructions]
        return selected, truncated

    def _analysis_for_job(self, job_id: Any, analysis_id: Any = None) -> tuple[str, dict[str, Any]]:
        job_key = str(job_id)
        if analysis_id:
            project_id = str(analysis_id)
            return project_id, self.store.get_job(project_id, job_key)
        with self._jobs_lock:
            remembered = self._jobs.get(job_key)
            if remembered:
                project_id = str(remembered["project_id"])
                return project_id, self.store.get_job(project_id, job_key)
        projects = self.store.list_projects(offset=0, limit=_MAX_JOB_PROJECTS).get("items", [])
        for project in projects:
            try:
                return str(project["id"]), self.store.get_job(str(project["id"]), job_key)
            except AnalysisError:
                continue
        raise AnalysisError("missing_analysis_project", f"unknown job: {job_key}")

    # ------------------------------------------------------------------- jobs

    def _start_job_workers(self) -> None:
        with self._jobs_lock:
            if self._job_workers_started:
                return
            self._job_workers_started = True
        for index in range(_MAX_ACTIVE_JOBS):
            thread = threading.Thread(
                target=self._job_worker_loop,
                name=f"re-job-worker-{index}",
                daemon=True,
            )
            thread.start()

    def _job_worker_loop(self) -> None:
        while True:
            project_id, job_id, kind, work, submitted_at = self._job_queue.get()
            try:
                self._run_job(project_id, job_id, kind, work, submitted_at)
            except Exception:
                pass
            finally:
                self._job_queue.task_done()

    def _remember_job(self, job_id: str, project_id: str, kind: str) -> None:
        with self._jobs_lock:
            entry = self._jobs.get(job_id)
            if entry is None:
                self._jobs[job_id] = {
                    "project_id": project_id, "kind": kind,
                    "active": False, "queued": True,
                }
            else:
                entry["project_id"] = project_id
                entry["kind"] = kind
            if len(self._jobs) > _MAX_RETAINED_JOB_INDEX:
                for key, candidate in list(self._jobs.items()):
                    if (
                        not candidate.get("active")
                        and not candidate.get("queued")
                        and key != job_id
                    ):
                        self._jobs.pop(key, None)
                        if len(self._jobs) <= _MAX_RETAINED_JOB_INDEX:
                            break

    def _run_job(
        self,
        project_id: str,
        job_id: str,
        kind: str,
        work: Callable[[Callable[[], None]], dict[str, Any]],
        submitted_at: float,
    ) -> None:
        """Run one job under a deadline that starts at submission, not dequeue.

        The deadline is a cooperative checkpoint: ``check_cancel`` is called by
        the work function at bounded intervals and once after it returns.  It
        cannot preempt a single long call, but queue wait now counts against the
        same deadline instead of being invisible.  A timed-out job gets its own
        terminal status so it is not confused with an ordinary failure.
        """
        execution_started = time.monotonic()
        queue_wait_seconds = max(0.0, execution_started - submitted_at)

        def check_cancel() -> None:
            if self.store.is_cancelled(project_id, job_id):
                raise AnalysisError("cancellation", "job was cancelled")
            if time.monotonic() - submitted_at > _JOB_DEADLINE_SECONDS:
                raise AnalysisError("timeout", "job exceeded its submission deadline")

        self._remember_job(job_id, project_id, kind)
        with self._jobs_lock:
            entry = self._jobs[job_id]
            entry["active"] = True
            entry["queued"] = False
        try:
            check_cancel()
            self.store.update_job(project_id, job_id, status="running", payload={
                "progress": 10, "events": ["started"],
                "deadline_seconds": _JOB_DEADLINE_SECONDS,
                "queue_wait_seconds": round(queue_wait_seconds, 3),
            })
            result = work(check_cancel)
            check_cancel()
            self.store.update_job(project_id, job_id, status="succeeded", result=result, payload={
                "progress": 100, "events": ["completed"],
                "elapsed_seconds": round(time.monotonic() - submitted_at, 3),
                "execution_seconds": round(time.monotonic() - execution_started, 3),
                "queue_wait_seconds": round(queue_wait_seconds, 3),
            })
        except Exception as exc:
            cancelled = getattr(exc, "code", None) == "cancellation" or self.store.is_cancelled(project_id, job_id)
            timed_out = getattr(exc, "code", None) == "timeout"
            error = _contract_error(exc).as_dict()
            status = "cancelled" if cancelled else "timeout" if timed_out else "failed"
            events = ["cancelled" if cancelled else "timed_out" if timed_out else "failed"]
            self.store.update_job(
                project_id, job_id,
                status=status,
                error=error,
                payload={
                    "progress": 100 if cancelled else 10,
                    "events": events,
                    "elapsed_seconds": round(time.monotonic() - submitted_at, 3),
                    "execution_seconds": round(time.monotonic() - execution_started, 3),
                    "queue_wait_seconds": round(queue_wait_seconds, 3),
                },
            )
        finally:
            with self._jobs_lock:
                current = self._jobs.get(job_id)
                if current is not None:
                    current["active"] = False

    def _submit_job(
        self,
        project_id: str,
        kind: str,
        work: Callable[[Callable[[], None]], dict[str, Any]],
    ) -> dict[str, Any]:
        submitted_at = time.monotonic()
        job = self.store.create_job(project_id, kind=kind, payload={
            "progress": 0, "events": ["queued"],
            "deadline_seconds": _JOB_DEADLINE_SECONDS,
        })
        job_id = str(job["id"])
        self._remember_job(job_id, project_id, kind)
        self._start_job_workers()
        try:
            self._job_queue.put_nowait((project_id, job_id, kind, work, submitted_at))
        except queue.Full as exc:
            with self._jobs_lock:
                entry = self._jobs.get(job_id)
                if entry is not None:
                    entry["queued"] = False
            self.store.update_job(
                project_id, job_id,
                status="failed",
                error=_contract_error(
                    AnalysisError(
                        "resource_limit_exceeded",
                        f"job queue is full ({_MAX_QUEUED_JOBS})",
                    )
                ).as_dict(),
                payload={"progress": 0, "events": ["queue_full"]},
            )
            raise AnalysisError(
                "resource_limit_exceeded", f"job queue is full ({_MAX_QUEUED_JOBS})"
            ) from exc
        return job

    def _job_result(self, job: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "job_id": job.get("id"),
            "analysis_id": job.get("project_id"),
            "kind": job.get("kind"),
            "status": job.get("status"),
            "revision": job.get("revision"),
            "payload": job.get("payload"),
            "result": job.get("result"),
            "error": job.get("error"),
            "cancel_requested": job.get("cancel_requested"),
            "created_at": job.get("created_at"),
            "updated_at": job.get("updated_at"),
        }

    # ------------------------------------------------------------ capabilities

    def capabilities_get(
        self,
        *,
        include_unsupported: bool = True,
        refresh: bool = False,
        session: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del include_unsupported, _
        info: dict[str, Any] = {
            "console": "unknown",
            "version": "unknown",
            "region": "unknown",
            "frame": None,
        }
        if session is not None and session != "*":
            info = self._session_metadata(self._session({"session": session}), refresh=refresh)
        backends: dict[str, dict[str, Any]] = {
            "python-decoder-snes": {
                "version": "1.0.0",
                "cpus": ["snes"],
                "mappings": ["lorom", "hirom", "exlorom", "exhirom"],
                "features": {
                    "disassemble": True,
                    "function_discovery": True,
                    "ir_generate": True,
                    "decompile": True,
                    "coverage_merge": True,
                    "symbol_import": True,
                    "instruction_trace": False,
                },
                "limitations": ["Disassembly is independent Python output, not canonical Mesen text."],
            },
            "python-decoder-spc": {
                "version": "1.0.0",
                "cpus": ["spc"],
                "mappings": [],
                "features": {
                    "disassemble": True,
                    "function_discovery": False,
                    "ir_generate": False,
                    "decompile": False,
                    "coverage_merge": False,
                    "symbol_import": False,
                    "instruction_trace": False,
                },
                "limitations": ["ARAM banking and DSP semantics are not inferred."],
            },
            "mesen-lua-instruction-trace": {
                "version": "2.2.1",
                "cpus": ["snes", "spc"],
                "mappings": [],
                "features": {
                    "instruction_trace": True,
                    "disassemble": False,
                    "function_discovery": False,
                    "ir_generate": False,
                    "decompile": False,
                    "coverage_merge": False,
                    "symbol_import": False,
                },
                "trace": {
                    "supported": True,
                    "max_events": DEFAULT_MAX_EVENTS,
                    "bounded_ring": True,
                    "before_after_state": True,
                    "frame_clock_cycle_markers": True,
                    "drop_policy": "fail_closed",
                },
                "limitations": [
                    "Requires a live managed session and emu.step(stepType.step).",
                    "SPC stepping is implemented but only SNES was exercised on real hardware.",
                    "Decoded mnemonics are produced by Python, not Mesen.",
                ],
            },
        }
        for cpu in sorted(_UNSUPPORTED_CPUS):
            backends[f"unsupported-{cpu}"] = {
                "version": None, "cpus": [], "mappings": [], "features": {},
                "limitations": [f"{cpu} analysis backend is not implemented; the legacy emulator tools remain available."],
            }
        return capabilities.build_capabilities(backends, info)

    # --------------------------------------------------------------- projects

    def analysis_create(
        self,
        *,
        name: str,
        rom_path: str | None = None,
        cpu: str | None = None,
        mapping: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        evidence: Sequence[Mapping[str, Any]] | None = None,
        session: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        session_obj = None
        if session is not None and session != "*":
            session_obj = self._session({"session": session})
        if not rom_path:
            if session_obj is None:
                raise AnalysisError(
                    "missing_analysis_project",
                    "analysis_create requires rom_path or a live session to identify the ROM",
                )
            rom_path = session_obj.rom
        data = self._read_rom(rom_path)
        digest = contracts.hash_bytes(data)
        console = session_obj.console if session_obj is not None else "Snes"
        meta: dict[str, Any] = dict(metadata or {})
        meta.update({
            "name": name,
            "cpu": cpu,
            "mapping": mapping,
            "session": session_obj.id if session_obj is not None else None,
        })
        project = self.store.create_project(digest, console=console, metadata=meta)
        state = _AnalysisState(project_id=str(project["id"]), rom_bytes=data, rom_sha256=digest)
        with self._analyses_lock:
            self._analyses[str(project["id"])] = state
        return self._result(
            project,
            evidence_records=[contracts.evidence(
                "user_supplied", "analysis_create", detail="Project metadata supplied by the client.",
                session=session_obj.id if session_obj is not None else None,
            )] + [dict(item) for item in (evidence or [])],
            limitations=["Project identity is the ROM SHA-256; metadata is not evidence."],
        )

    def analysis_status(
        self,
        *,
        analysis_id: str,
        include_jobs: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project = self.store.get_project(analysis_id)
        data = dict(project)
        if include_jobs:
            data["jobs"] = [
                self._job_result(item)
                for item in self.store.list_jobs(
                    analysis_id, offset=0, limit=50, filters={"status": None} if False else None
                ).get("items", [])
            ]
        return self._result(data, evidence_records=[self._source_evidence({}, "analysis_status")])

    def analysis_list(
        self,
        *,
        state: str | None = None,
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        projects = self.store.list_projects(offset=offset, limit=limit).get("items", [])
        if state is not None:
            projects = [item for item in projects if dict(item.get("state") or {}).get("phase") == state]
        page = contracts.paginate(projects, 0, limit)
        return self._result(page, evidence_records=[self._source_evidence({}, "analysis_list")])

    def analysis_snapshot(
        self,
        *,
        analysis_id: str,
        label: str,
        inputs: Mapping[str, Any] | None = None,
        note: str | None = None,
        force: bool = False,
        evidence: Sequence[Mapping[str, Any]] | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project, state = self._analysis(analysis_id)
        selected = dict(inputs or {})
        if not selected:
            selected = disassembly_module.analysis_snapshot_inputs(
                rom_bytes=state.rom_bytes,
                rom_sha256=state.rom_sha256,
                cpu=str((project.get("metadata") or {}).get("cpu") or "snes"),
                start=0,
                end=max(len(state.rom_bytes or b"") - 1, 0),
                cart=state.cart,
            )
        baseline = dict((project.get("state") or {}).get("inputs") or {})
        stale = bool(baseline) and contracts.hash_canonical(baseline) != contracts.hash_canonical(selected)
        if stale and not force:
            raise AnalysisError("stale_snapshot", "current inputs differ from the project baseline")
        record = self.store.create_snapshot(analysis_id, selected, evidence, note)
        if not baseline:
            self.store.update_project_state(analysis_id, {"phase": "ready", "inputs": selected, "label": label})
        data = dict(record)
        data["label"] = label
        data["stale_inputs_overridden"] = bool(stale and force)
        return self._result(
            data,
            evidence_records=[dict(item) for item in (evidence or [])] or [self._source_evidence({}, "analysis_snapshot")],
            limitations=["Snapshots are immutable input hashes, not execution proofs."],
        )

    def analysis_compare(
        self,
        *,
        left_id: str,
        right_id: str,
        kind: str = "snapshots",
        offset: int = 0,
        limit: int = 50,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        if kind == "snapshots":
            project = self.store.get_project(left_id) if left_id.startswith("proj_") else None
            project_id = str((project or {}).get("id") or "")
            if not project_id:
                projects = self.store.list_projects(offset=0, limit=_MAX_JOB_PROJECTS).get("items", [])
                for candidate in projects:
                    try:
                        self.store.get_snapshot(str(candidate["id"]), left_id)
                        project_id = str(candidate["id"])
                        break
                    except AnalysisError:
                        continue
            if not project_id:
                raise AnalysisError("missing_analysis_project", "left snapshot was not found")
            data = self.store.compare_snapshots(project_id, left_id, right_id)
        elif kind == "analyses":
            left = self.store.get_project(left_id)
            right = self.store.get_project(right_id)
            data = {
                "schema": "AnalysisComparison", "schema_version": contracts.SCHEMA_VERSION,
                "left": left, "right": right,
                "same_rom": left["rom_sha256"] == right["rom_sha256"],
                "same_state": contracts.hash_canonical(left["state"]) == contracts.hash_canonical(right["state"]),
            }
        elif kind == "functions":
            left_state, left_fn = self._function(left_id)
            right_state, right_fn = self._function(right_id)
            data = {
                "schema": "FunctionComparison", "schema_version": contracts.SCHEMA_VERSION,
                "left": left_fn, "right": right_fn,
                "same_project": left_state.project_id == right_state.project_id,
                "same_entry": left_fn.get("entry") == right_fn.get("entry"),
                "same_ranges": contracts.hash_canonical(left_fn.get("ranges")) == contracts.hash_canonical(right_fn.get("ranges")),
            }
        elif kind == "coverage":
            left_state = self._require_state(left_id)
            right_state = self._require_state(right_id)
            data = {
                "schema": "CoverageComparison", "schema_version": contracts.SCHEMA_VERSION,
                "left": left_state.coverage, "right": right_state.coverage,
                "same_coverage": contracts.hash_canonical(left_state.coverage) == contracts.hash_canonical(right_state.coverage),
            }
        else:
            raise AnalysisError("invalid_arguments", f"unsupported comparison kind: {kind}")
        return self._result(
            self._page([data] if isinstance(data, Mapping) else list(data), {"offset": offset, "limit": limit}),
            evidence_records=[self._source_evidence({}, "analysis_compare")],
        )

    def analysis_export(
        self,
        *,
        analysis_id: str,
        output_name: str = "analysis",
        format: str = "json",
        include_evidence: bool = True,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project = self.store.get_project(analysis_id)
        state = self._require_state(analysis_id)
        document: dict[str, Any] = {
            "schema": "AnalysisExport", "schema_version": contracts.SCHEMA_VERSION,
            "contract_version": contracts.CONTRACT_VERSION,
            "project": project, "functions": list(state.functions),
            "coverage": state.coverage, "call_graph": state.call_graph,
        }
        if not include_evidence:
            for function in document["functions"]:
                function.pop("evidence", None)
            document["project"].pop("metadata", None)
        text = contracts.json_dumps(document)
        if format == "jsonl":
            text = "\n".join(contracts.json_dumps(item) for item in (
                project, *state.functions, state.coverage, state.call_graph
            ) if item is not None) + "\n"
        export = self._export_text(output_name, "analysis", text, "application/json" if format == "json" else "application/x-ndjson")
        export["analysis_id"] = analysis_id
        return self._result(export, evidence_records=[self._source_evidence({}, "analysis_export")])

    def analysis_delete(
        self,
        *,
        analysis_id: str,
        confirm: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        if not confirm:
            raise AnalysisError("invalid_arguments", "analysis_delete requires confirm=true")
        result = self.store.delete_project(analysis_id)
        with self._analyses_lock:
            self._analyses.pop(analysis_id, None)
        return self._result(result, evidence_records=[self._source_evidence({}, "analysis_delete")])

    def analysis_job_status(
        self,
        *,
        job_id: str,
        analysis_id: str | None = None,
        include_events: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project_id, job = self._analysis_for_job(job_id, analysis_id)
        data = self._job_result(job)
        if include_events:
            data["events"] = list(dict(job.get("payload") or {}).get("events") or [])
        return self._result(data, evidence_records=[self._source_evidence({}, "analysis_job_status")])

    def analysis_job_cancel(
        self,
        *,
        job_id: str,
        reason: str = "",
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project_id, _job = self._analysis_for_job(job_id)
        updated = self.store.request_cancel(project_id, job_id)
        data = self._job_result(updated)
        data["reason"] = reason
        data["cancellation"] = AnalysisError("cancellation", reason or "job cancelled by client").as_dict()
        return self._result(data, evidence_records=[self._source_evidence({}, "analysis_job_cancel")])

    # -------------------------------------------------------------- mapping

    def address_translate(
        self,
        *,
        address: int | str,
        analysis_id: str | None = None,
        cpu: str | None = None,
        space: str = "logical",
        direction: str = "logical_to_physical",
        mapping: str | None = None,
        session: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state = self._require_state(analysis_id) if analysis_id else None
        args = {"session": session, "mapping": mapping}
        cart = self._cart(args, state)
        directions = {"logical_to_physical", "physical_to_logical"}
        if direction not in directions:
            raise AnalysisError(
                "unsupported_emulator_capability",
                f"direction {direction!r} has no verified translation backend; use logical_to_physical or physical_to_logical",
            )
        if space in {"file", "rom", "ram"} and direction in directions:
            raise AnalysisError(
                "unsupported_emulator_capability",
                f"space {space!r} cannot be translated without a verified address-space rule; use logical or physical",
            )
        translated = mapping_rules.translate(cart, address, direction, cpu=cpu)
        _mapping_error(translated)
        return self._result(
            translated,
            evidence_records=list(translated.get("evidence") or []) or [self._source_evidence({}, "address_translate")],
            limitations=list(translated.get("limitations") or []),
        )

    def memory_map(
        self,
        *,
        analysis_id: str | None = None,
        cpu: str | None = None,
        include_aliases: bool = True,
        include_hardware: bool = True,
        offset: int = 0,
        limit: int = 50,
        session: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _, cpu
        state = self._require_state(analysis_id) if analysis_id else None
        cart = self._cart({"session": session}, state)
        regions = mapping_rules.build_memory_map(cart)
        selected = []
        for region in regions:
            kind = str(region.get("kind") or region.get("region") or "")
            if not include_aliases and "alias" in kind:
                continue
            if not include_hardware and ("register" in kind or "hardware" in kind):
                continue
            selected.append(region)
        data = self._page(selected, {"offset": offset, "limit": limit})
        data["mapping_source"] = cart.get("mapping_source")
        return self._result(
            data,
            evidence_records=list(cart.get("evidence") or []) or [self._source_evidence({}, "memory_map")],
        )

    # ------------------------------------------------------------ disassembly

    def _decode(
        self,
        args: Mapping[str, Any],
        *,
        address: int | str,
        length: int,
        cpu: str | None,
        state_arg: Mapping[str, Any] | None = None,
        resolve_targets: bool = True,
        include_evidence: bool = True,
        offset: int = 0,
        limit: int = 100,
        entry_points: Sequence[int | str] | None = None,
        project_state: _AnalysisState | None = None,
    ) -> dict[str, Any]:
        cpu_name = (cpu or "snes").lower()
        if cpu_name in _UNSUPPORTED_CPUS:
            raise AnalysisError("unsupported_cpu", f"no decoder backend for {cpu_name}")
        start = _address(address)
        if cpu_name == "spc":
            if project_state is not None and project_state.rom_bytes is not None:
                data = project_state.rom_bytes
            else:
                data, _session_id = self._memory_bytes(args, "spcRam", start & 0xFFFF, length)
            decoded = disassembly_module.disassemble_aram(
                data, start=start & 0xFFFF, end=(start & 0xFFFF) + length - 1,
                state=state_arg, cdl=self._cdl(args), max_instructions=limit,
                end_exclusive=False,
            )
        else:
            cart = self._cart(args, project_state)
            data = self._rom_bytes(args, project_state)
            mapper = disassembly_module.AddressMapper(disassembly_module.mapping_segments(cart)[0])
            file_start = mapper.file(start)
            end = min(file_start + length - 1, len(data) - 1)
            decoded = disassembly_module.disassemble(
                data, cart=cart, start=file_start, end=end, cpu=cpu_name,
                state=state_arg, cdl=self._cdl(args),
                entry_points=entry_points, max_instructions=limit,
            )
        instructions = list(decoded.get("instructions") or [])
        if not resolve_targets:
            for instruction in instructions:
                if instruction.get("target") is not None:
                    instruction["target_resolution"] = "suppressed_by_request"
        if not include_evidence:
            for instruction in instructions:
                instruction.pop("evidence", None)
            decoded.pop("evidence", None)
        page = contracts.paginate(instructions, offset, limit)
        page.update({
            "schema": "DisassemblyPage", "schema_version": contracts.SCHEMA_VERSION,
            "source": decoded,
        })
        if project_state is not None:
            with project_state.lock:
                project_state.disassembly = decoded
                project_state.instructions = list(instructions)
        return self._result(
            page,
            evidence_records=list(decoded.get("evidence") or []) or [self._source_evidence(args, "disassemble")],
            partial=bool(decoded.get("partial")),
            limitations=list(decoded.get("limitations") or []),
        )

    def disassemble(
        self,
        *,
        address: int | str,
        session: str | None = None,
        analysis_id: str | None = None,
        cpu: str | None = None,
        length: int = 256,
        state: Mapping[str, Any] | None = None,
        resolve_targets: bool = True,
        include_evidence: bool = True,
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project_state = self._require_state(analysis_id) if analysis_id else None
        processor_state = dict(state or {}) if state else None
        if processor_state is None and session is not None and cpu in (None, "snes"):
            cpu_state = self._plugin_call(self.plugin.cpu_state, {"session": session, "cpu_type": "snes"})
            raw = dict(cpu_state.get("state") or cpu_state)
            processor_state = {
                "e": raw.get("e", raw.get("E")),
                "p": raw.get("p", raw.get("P")),
                "pb": raw.get("pb", raw.get("PB", raw.get("k"))),
                "db": raw.get("db", raw.get("DB", raw.get("dbr"))),
                "dp": raw.get("dp", raw.get("D")),
            }
            processor_state = {key: value for key, value in processor_state.items() if value is not None} or None
        return self._decode(
            {"session": session}, address=address, length=length, cpu=cpu,
            state_arg=processor_state, resolve_targets=resolve_targets,
            include_evidence=include_evidence, offset=offset, limit=limit,
            project_state=project_state,
        )

    def disassemble_rom(
        self,
        *,
        analysis_id: str | None = None,
        cpu: str | None = None,
        mapping: str | None = None,
        offset: int = 0,
        length: int = 4096,
        entry_points: Sequence[int | str] | None = None,
        state: Mapping[str, Any] | None = None,
        exact_boundaries_only: bool = True,
        page_offset: int = 0,
        limit: int = 100,
        session: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        # A10 uses the same ``offset`` name for the file offset and paging;
        # the validator applies one value, so the file offset is authoritative.
        del kwargs
        del exact_boundaries_only
        project_state = self._require_state(analysis_id) if analysis_id else None
        processor_state = dict(state or {}) if state else None
        data = self._rom_bytes({"session": session, "mapping": mapping}, project_state)
        if offset >= len(data):
            raise AnalysisError("invalid_arguments", "ROM offset exceeds the supplied ROM size")
        args = {"session": session, "mapping": mapping}
        cart = self._cart(args, project_state, rom_bytes=data)
        segments, mapping_notes = disassembly_module.mapping_segments(cart)
        mapper = disassembly_module.AddressMapper(segments)
        logical_start = mapper.logical(offset)
        decoded = disassembly_module.disassemble(
            data, cart=cart, start=offset, end=min(offset + length - 1, len(data) - 1),
            cpu=(cpu or "snes").lower(), state=processor_state,
            entry_points=entry_points, max_instructions=limit,
        )
        page = contracts.paginate(list(decoded.get("instructions") or []), page_offset, limit)
        page.update({
            "schema": "DisassemblyPage", "schema_version": contracts.SCHEMA_VERSION,
            "source": decoded, "file_offset": offset, "logical_start": f"0x{logical_start:X}",
        })
        if project_state is not None:
            with project_state.lock:
                project_state.disassembly = decoded
                project_state.instructions = list(decoded.get("instructions") or [])
        return self._result(
            page,
            evidence_records=list(decoded.get("evidence") or []) or [self._source_evidence({}, "disassemble_rom")],
            partial=bool(decoded.get("partial")),
            limitations=list(decoded.get("limitations") or []) + list(mapping_notes) + [
                "The offset field is a ROM file offset; page_offset controls result paging."
            ],
        )

    def disassemble_spc(
        self,
        *,
        address: int | str,
        analysis_id: str | None = None,
        length: int = 256,
        dsp_state: Mapping[str, Any] | None = None,
        resolve_targets: bool = True,
        offset: int = 0,
        limit: int = 100,
        session: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _, dsp_state
        state = self._require_state(analysis_id) if analysis_id else None
        start = _address(address) & 0xFFFF
        if state is not None and state.rom_bytes is not None:
            data = state.rom_bytes
        else:
            data, _session_id = self._memory_bytes({"session": session}, "spcRam", start, length)
        decoded = disassembly_module.disassemble_aram(
            data, start=start, end=start + length - 1, max_instructions=limit,
        )
        page = contracts.paginate(list(decoded.get("instructions") or []), offset, limit)
        page.update({"schema": "DisassemblyPage", "schema_version": contracts.SCHEMA_VERSION, "source": decoded})
        # ARAM decoding is returned to the caller only; storing it would replace
        # the analysis project's SNES disassembly and instruction cache.
        return self._result(
            page,
            evidence_records=list(decoded.get("evidence") or []) or [self._source_evidence({}, "disassemble_spc")],
            partial=bool(decoded.get("partial")),
            limitations=list(decoded.get("limitations") or []) + [
                "DSP-state integration is not implemented; dsp_state is recorded but not inferred."
            ],
        )

    def disassembly_export(
        self,
        *,
        analysis_id: str | None = None,
        cpu: str | None = None,
        address: int | str | None = None,
        length: int = 4096,
        output_name: str = "disassembly",
        format: str = "jsonl",
        include_evidence: bool = True,
        session: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state = self._require_state(analysis_id) if analysis_id else None
        if state is None or not state.instructions:
            raise AnalysisError("incomplete_analysis", "no decoded instructions to export")
        instructions = list(state.instructions)
        if cpu is not None:
            instructions = [item for item in instructions if item.get("cpu") == cpu]
        if address is not None:
            start = _address(address)
            instructions = [
                item for item in instructions
                if start <= _address(item.get("address", 0)) < start + length
            ]
        if not include_evidence:
            for item in instructions:
                item.pop("evidence", None)
        if format == "json":
            text = contracts.json_dumps(instructions) + "\n"
            media = "application/json"
        elif format == "txt":
            text = "\n".join(str(item.get("text", contracts.json_dumps(item))) for item in instructions) + "\n"
            media = "text/plain"
        else:
            text = "\n".join(contracts.json_dumps(item) for item in instructions) + "\n"
            media = "application/x-ndjson"
        export = self._export_text(output_name, "disassembly", text, media)
        export["instruction_count"] = len(instructions)
        if session is not None:
            export["session"] = session
        return self._result(export, evidence_records=[self._source_evidence({}, "disassembly_export")])

    # ---------------------------------------------------- instruction tracing

    def _trace_command(self, session: Any) -> Callable[[str, str], Any]:
        def command(name: str, payload: str) -> Any:
            # Trace RPCs must use the same per-session lock as every other
            # emulator tool.  The stdio registry lock is never held across
            # bridge I/O, so status and other sessions stay independent.
            with self.plugin._locked_session({"session": session.id}) as managed_session:
                result = self.plugin._resume_and_call(managed_session, name, payload)
                if name == "INSTR_TRACE_STEP":
                    session.frame_break_waiting = True
                return result
        return command

    def _trace_manager(self, session: Any) -> TraceManager:
        key = session.id
        with self._traces_lock:
            manager = self._trace_managers.get(key)
            if manager is None:
                manager = TraceManager(
                    LuaBridgeBackend(self._trace_command(session)),
                    self.state_dir / "sessions" / key,
                )
                self._trace_managers[key] = manager
            return manager

    def release_session(self, session_id: str) -> dict[str, Any]:
        """Drop cached trace state when a managed emulator session is stopped.

        Without this hook a reused session id could inherit a stale
        ``TraceManager`` and its in-memory trace index.  Active traces are
        cancelled and their managed artifacts are deleted, matching the legacy
        shutdown contract.
        """
        with self._traces_lock:
            trace_ids = [
                trace_id for trace_id, (owner, _manager) in self._traces.items()
                if owner == session_id
            ]
            manager = self._trace_managers.pop(session_id, None)
            for trace_id in trace_ids:
                self._traces.pop(trace_id, None)
        deleted: list[str] = []
        if manager is not None:
            summary = manager.status("*")
            data = dict(summary.get("data") or summary)
            known = {
                str(item.get("trace_id"))
                for item in data.get("traces", [])
                if isinstance(item, Mapping)
            }
            for trace_id in sorted(known | set(trace_ids)):
                try:
                    manager.delete(trace_id)
                    deleted.append(trace_id)
                except AnalysisError:
                    continue
        return {"session": session_id, "released": manager is not None, "traces_deleted": deleted}

    def instruction_trace_start(
        self,
        *,
        session: str | None = None,
        analysis_id: str | None = None,
        cpu: str | None = None,
        label: str = "trace",
        trigger: str = "immediate",
        trigger_address: int | str | None = None,
        frames: int = 1,
        max_events: int = DEFAULT_MAX_EVENTS,
        include_state: bool = True,
        include_memory_access: bool = False,
        drop_policy: str = "fail_closed",
        **_: Any,
    ) -> dict[str, Any]:
        del _, include_state
        session_obj = self._session({"session": session})
        if trigger != "immediate":
            raise AnalysisError(
                "unsupported_emulator_capability",
                f"{trigger} triggers are not implemented; use trigger='immediate'",
            )
        if drop_policy != "fail_closed":
            raise AnalysisError(
                "unsupported_emulator_capability",
                "only fail_closed drop policy is implemented; no event may be silently discarded",
            )
        if (not isinstance(max_events, int) or isinstance(max_events, bool)
                or not 1 <= max_events <= DEFAULT_MAX_EVENTS):
            raise AnalysisError(
                "invalid_arguments",
                f"max_events must be an integer in 1..{DEFAULT_MAX_EVENTS}",
            )
        trace_id = f"it_{hashlib.sha256(f'{session_obj.id}:{label}:{time.time_ns()}'.encode()).hexdigest()[:16]}"
        capacity = min(max_events, max(frames * 64, 16), DEFAULT_MAX_EVENTS)
        manager = self._trace_manager(session_obj)
        result = manager.start(
            trace_id, cpu=cpu or "snes", capacity=capacity,
            max_accesses=8 if include_memory_access else 0, max_bytes=8,
        )
        with self._traces_lock:
            self._traces[trace_id] = (session_obj.id, manager)
        remaining = frames
        while remaining > 0:
            step_count = min(remaining, 64)
            result = manager.step(trace_id, step_count)
            remaining -= step_count
        data = dict(result.get("data") or result)
        data["trace_id"] = trace_id
        data["frames_requested"] = frames
        data["analysis_id"] = analysis_id
        data["trigger_address"] = trigger_address
        return self._result(
            data,
            evidence_records=[item for item in (result.get("provenance") or []) if isinstance(item, Mapping)]
            or [self._source_evidence({"session": session_obj.id}, "instruction_trace_start")],
            partial=bool(result.get("status") == "partial" or result.get("partial")),
            limitations=list(result.get("limitations") or []),
        )

    def instruction_trace_stop(
        self,
        *,
        trace_id: str,
        reason: str = "",
        **_: Any,
    ) -> dict[str, Any]:
        del _, reason
        _session_id, manager = self._trace(trace_id)
        result = manager.stop(trace_id)
        data = dict(result.get("data") or result)
        data["trace_id"] = trace_id
        return self._result(
            data,
            evidence_records=[item for item in (result.get("provenance") or []) if isinstance(item, Mapping)]
            or [self._source_evidence({}, "instruction_trace_stop")],
            partial=bool(result.get("status") == "partial"),
            limitations=list(result.get("limitations") or []),
        )

    def _trace(self, trace_id: str) -> tuple[str, TraceManager]:
        with self._traces_lock:
            entry = self._traces.get(trace_id)
        if entry is None:
            # Recover a manager created by a previous call in this process.
            for session_id, manager in list(self._trace_managers.items()):
                try:
                    manager.status(trace_id)
                except AnalysisError:
                    continue
                self._traces[trace_id] = (session_id, manager)
                return session_id, manager
            raise AnalysisError("invalid_arguments", f"unknown instruction trace: {trace_id}")
        return entry

    def instruction_trace_list(
        self,
        *,
        analysis_id: str | None = None,
        state: str | None = None,
        offset: int = 0,
        limit: int = 50,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        records: list[dict[str, Any]] = []
        with self._traces_lock:
            sessions = list(self._trace_managers.items())
        for session_id, manager in sessions:
            status = manager.status("*")
            summary = dict(status.get("data") or status)
            for item in summary.get("traces", []):
                record = dict(item)
                record["session"] = session_id
                if state is None or record.get("active") == (state == "recording"):
                    records.append(record)
        page = self._page(sorted(records, key=lambda item: str(item.get("trace_id"))), {"offset": offset, "limit": limit})
        page["analysis_id"] = analysis_id
        return self._result(page, evidence_records=[self._source_evidence({}, "instruction_trace_list")])

    def instruction_trace_get(
        self,
        *,
        trace_id: str,
        cpu: str | None = None,
        include_raw: bool = True,
        include_evidence: bool = True,
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        _session_id, manager = self._trace(trace_id)
        result = manager.get(trace_id, offset, limit)
        data = dict(result.get("data") or result)
        events = list(data.get("items") or data.get("events") or [])
        if cpu is not None:
            events = [item for item in events if item.get("cpu") == cpu]
        if not include_raw:
            for item in events:
                item.pop("bytes_b64", None)
                item.pop("bytes_hex", None)
                raw = dict(item.get("raw") or {})
                raw.pop("bytes", None)
                if raw:
                    item["raw"] = raw
        if not include_evidence:
            for item in events:
                item.pop("evidence", None)
        data["items"] = events
        return self._result(
            data,
            evidence_records=[item for item in (result.get("provenance") or []) if isinstance(item, Mapping)]
            or [self._source_evidence({}, "instruction_trace_get")],
            partial=bool(result.get("status") == "partial"),
            limitations=list(result.get("limitations") or []),
        )

    def instruction_trace_export(
        self,
        *,
        trace_id: str,
        output_name: str = "trace",
        format: str = "jsonl",
        include_evidence: bool = True,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        _session_id, manager = self._trace(trace_id)
        result = manager.export(trace_id)
        data = dict(result.get("data") or result)
        data["format"] = format
        data["include_evidence"] = include_evidence
        data["trace_id"] = trace_id
        return self._result(
            data,
            evidence_records=[item for item in (result.get("provenance") or []) if isinstance(item, Mapping)]
            or [self._source_evidence({}, "instruction_trace_export")],
            partial=bool(result.get("status") == "partial"),
            limitations=list(result.get("limitations") or []),
        )

    def instruction_trace_delete(
        self,
        *,
        trace_id: str,
        confirm: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        if not confirm:
            raise AnalysisError("invalid_arguments", "instruction_trace_delete requires confirm=true")
        _session_id, manager = self._trace(trace_id)
        result = manager.delete(trace_id)
        with self._traces_lock:
            self._traces.pop(trace_id, None)
        data = dict(result.get("data") or result)
        data["trace_id"] = trace_id
        return self._result(data, evidence_records=[self._source_evidence({}, "instruction_trace_delete")])


    # -------------------------------------------------------------- functions

    def function_discover(
        self,
        *,
        analysis_id: str,
        session: str | None = None,
        cpu: str | None = None,
        sources: Sequence[str] | None = None,
        entry_points: Sequence[int | str] | None = None,
        max_functions: int = 1000,
        confidence_min: int = 40,
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project, state = self._analysis(analysis_id)
        cpu_name = str(cpu or (project.get("metadata") or {}).get("cpu") or "snes").lower()
        if cpu_name in _UNSUPPORTED_CPUS:
            raise AnalysisError("unsupported_cpu", f"no function discovery backend for {cpu_name}")
        instructions = self._require_instructions(state, analysis_id)
        selected = list(sources or ["cdl", "entry_points"])
        cdl = self._cdl({"session": session}) if "cdl" in selected else None
        trace = self._traces_for_analysis(state) if "emulation" in selected else None
        supplied_entries = [_address(value) for value in (entry_points or [])] if "entry_points" in selected else []
        symbols = self._symbols_for_analysis(analysis_id)
        if "call_graph" in selected:
            symbols = list(symbols) + [
                {"kind": "function", "name": str(item.get("id")), "address": item.get("entry")}
                for item in state.functions
                if isinstance(item, Mapping) and item.get("entry") is not None
            ]
        cart = self._cart({"session": session}, state)
        discovered = self._analysis_call(
            functions_module.discover_functions,
            instructions,
            cdl=cdl,
            trace=trace,
            entry_points=supplied_entries,
            cpu=cpu_name,
            symbols=symbols,
            cart=cart,
        )
        candidates = [
            dict(item) for item in discovered.get("functions", [])
            if self._confidence_hundredths(item.get("confidence")) >= confidence_min
        ]
        truncated = len(candidates) > max_functions
        candidates = candidates[:max_functions]
        discovered["functions"] = candidates
        discovered["candidates"] = candidates
        discovered["counts"]["functions"] = len(candidates)
        discovered["counts"]["truncated_by_max_functions"] = truncated
        with state.lock:
            state.functions = candidates
        page = self._page(candidates, {"offset": offset, "limit": limit})
        page["analysis_id"] = analysis_id
        page["source"] = discovered
        limitations = list(discovered.get("limitations") or [])
        if "heuristic" not in selected:
            limitations.append(
                "Instruction-derived control-flow targets remain heuristic candidates even when 'heuristic' is not selected; they cannot be disabled by a source filter."
            )
        if truncated:
            limitations.append(f"Candidate list was capped at {max_functions} functions.")
        if "call_graph" in selected:
            limitations.append(
                "Prior candidates were reused as user-supplied entry hints; no prior heuristic was promoted to observed evidence."
            )
        evidence = [
            dict(item)
            for function in candidates[:16]
            for item in (function.get("evidence") or [])[:2]
            if isinstance(item, Mapping)
        ]
        return self._result(
            page,
            evidence_records=evidence or [self._source_evidence({}, "function_discover")],
            partial=bool(discovered.get("partial")) or truncated,
            limitations=limitations,
        )

    def function_list(
        self,
        *,
        analysis_id: str,
        cpu: str | None = None,
        confidence_min: int = 0,
        sort: str = "address",
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        _project, state = self._analysis(analysis_id)
        functions = [
            dict(item) for item in self._require_functions(state)
            if (cpu is None or str(item.get("cpu")) == cpu)
            and self._confidence_hundredths(item.get("confidence")) >= confidence_min
        ]
        if sort == "confidence":
            functions.sort(key=lambda item: (-float(item.get("confidence") or 0), str(item.get("id"))))
        elif sort == "name":
            functions.sort(key=lambda item: (str(item.get("id")), str(item.get("entry"))))
        else:
            functions.sort(key=lambda item: (_address(item.get("entry", 0)), str(item.get("id"))))
        page = self._page(functions, {"offset": offset, "limit": limit})
        page["analysis_id"] = analysis_id
        return self._result(page, evidence_records=[self._source_evidence({}, "function_list")])

    def function_get(
        self,
        *,
        function_id: str,
        include_evidence: bool = True,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)
        data = dict(function)
        if not include_evidence:
            data.pop("evidence", None)
        data["analysis_id"] = state.project_id
        evidence = [dict(item) for item in (function.get("evidence") or []) if isinstance(item, Mapping)]
        return self._result(
            data,
            evidence_records=evidence or [self._source_evidence({}, "function_get")],
        )

    def function_disassemble(
        self,
        *,
        function_id: str,
        include_bytes: bool = True,
        resolve_targets: bool = True,
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)
        instructions, truncated = self._function_instructions(state, function)
        if not resolve_targets:
            for item in instructions:
                if item.get("target") is not None:
                    item["target_resolution"] = "suppressed_by_request"
        if not include_bytes:
            for item in instructions:
                item.pop("bytes_hex", None)
                item.pop("bytes_b64", None)
        page = self._page(instructions, {"offset": offset, "limit": limit})
        page["function_id"] = function_id
        page["analysis_id"] = state.project_id
        evidence = [
            dict(record)
            for instruction in instructions[:16]
            for record in (instruction.get("evidence") or [])[:2]
            if isinstance(record, Mapping)
        ]
        return self._result(
            page,
            evidence_records=evidence or [self._source_evidence({}, "function_disassemble")],
            partial=truncated or bool(page.get("partial")),
            limitations=["Function ranges are candidates unless backed by observed call or entry evidence."],
        )

    def function_analyse(
        self,
        *,
        function_id: str,
        levels: Sequence[str] | None = None,
        max_instructions: int = 1000,
        create_job: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)
        selected = list(levels or ["cfg", "stack"])
        instructions, truncated = self._function_instructions(state, function, max_instructions=max_instructions)
        xref_index = self._analysis_call(
            xrefs.build_cross_references,
            instructions,
            functions=[function],
            cart=state.cart,
        )

        def work(check: Callable[[], None]) -> dict[str, Any]:
            check()
            summary = self._analysis_call(
                functions_module.function_summary,
                function,
                instructions,
                list(xref_index.get("references") or []),
                cart=state.cart,
            )
            data: dict[str, Any] = {
                "schema": "FunctionAnalysis", "schema_version": contracts.SCHEMA_VERSION,
                "analysis_id": state.project_id, "function_id": function_id,
                "levels": selected, "instruction_count": len(instructions),
            }
            check()
            if "cfg" in selected:
                data["cfg"] = self._analysis_call(
                    graphs.build_cfg, instructions, functions=[function],
                    cpu=str(function.get("cpu") or "snes"),
                )
            for level, key in (
                ("stack", "stack_usage"), ("registers", "registers"),
                ("memory", "memory_dependencies"), ("hardware", "hardware_interactions"),
            ):
                if level in selected:
                    data[key] = summary.get(key)
            data["coverage"] = summary.get("coverage")
            data["limitations"] = list(summary.get("limitations") or []) + (
                [f"Instruction cap {max_instructions} truncated this function."] if truncated else []
            )
            data["partial"] = bool(summary.get("partial")) or truncated
            return data

        if create_job:
            job = self._submit_job(state.project_id, "function_analyse", work)
            return self._result(
                self._job_result(job),
                evidence_records=[self._source_evidence({}, "function_analyse")],
                limitations=["Analysis runs asynchronously; poll analysis_job_status for the result."],
            )
        data = work(lambda: None)
        return self._result(
            data,
            evidence_records=[self._source_evidence({}, "function_analyse")],
            partial=bool(data.get("partial")),
            limitations=list(data.get("limitations") or []),
        )

    # ------------------------------------------------------------------ graphs

    def control_flow_graph(
        self,
        *,
        function_id: str,
        format: str = "json",
        include_evidence: bool = False,
        offset: int = 0,
        limit: int = 50,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)
        instructions, truncated = self._function_instructions(state, function)
        graph = self._analysis_call(
            graphs.build_cfg, instructions, functions=[function],
            cpu=str(function.get("cpu") or "snes"),
        )
        with state.lock:
            state.cfg_by_function[function_id] = graph
        blocks = [dict(item) for item in graph.get("basic_blocks") or []]
        edges = [dict(item) for item in graph.get("edges") or []]
        if not include_evidence:
            for item in blocks + edges:
                item.pop("evidence", None)
            graph = {key: value for key, value in graph.items() if key not in {"basic_blocks", "edges"}}
        else:
            graph = dict(graph)
            graph.pop("basic_blocks", None)
            graph.pop("edges", None)
        data: dict[str, Any] = {
            "schema": "ControlFlowGraphResult", "schema_version": contracts.SCHEMA_VERSION,
            "analysis_id": state.project_id, "function_id": function_id,
            "format": format, "graph": graph,
        }
        if format == "json":
            data["basic_blocks"] = self._page(blocks, {"offset": offset, "limit": limit})
            data["edges"] = self._page(edges, {"offset": offset, "limit": limit})
        else:
            selected_blocks = blocks[:limit]
            selected_ids = {str(item.get("id")) for item in selected_blocks}
            selected_edges = [
                item for item in edges
                if str(item.get("source")) in selected_ids and str(item.get("target")) in selected_ids
            ][:limit]
            text = self._analysis_call(
                graphs.export_graph,
                {"basic_blocks": selected_blocks, "edges": selected_edges},
                format,
            )
            data.update({"text": text, "node_count": len(selected_blocks), "edge_count": len(selected_edges)})
        evidence = [
            dict(record)
            for edge in edges[:16]
            for record in (edge.get("evidence") or [])[:2]
            if isinstance(record, Mapping)
        ]
        return self._result(
            data,
            evidence_records=evidence or [self._source_evidence({}, "control_flow_graph")],
            partial=truncated or bool(data.get("partial")),
            limitations=[
                "Indirect and computed targets remain unresolved; no numeric target is inferred.",
                "Graph rendering is bounded by the page limit.",
            ],
        )

    def call_graph(
        self,
        *,
        analysis_id: str,
        root_function_id: str | None = None,
        depth: int = 2,
        direction: str = "both",
        offset: int = 0,
        limit: int = 50,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        _project, state = self._analysis(analysis_id)
        functions = self._require_functions(state)
        instructions = self._require_instructions(state, analysis_id)
        graph = self._analysis_call(
            graphs.build_call_graph, functions, instructions,
            trace=self._traces_for_analysis(state) or None,
        )
        nodes = [dict(item) for item in graph.get("nodes") or []]
        edges = [dict(item) for item in graph.get("edges") or []]
        node_ids = {str(item.get("id")) for item in nodes}
        if root_function_id is not None:
            if root_function_id not in node_ids:
                raise AnalysisError("invalid_arguments", f"unknown root function: {root_function_id}")
            visited = {root_function_id}
            frontier = {root_function_id}
            for _step in range(max(0, depth)):
                following: set[str] = set()
                for edge in edges:
                    source = str(edge.get("source"))
                    target = str(edge.get("target"))
                    if direction in {"callees", "both"} and source in frontier and target not in visited:
                        following.add(target)
                    if direction in {"callers", "both"} and target in frontier and source not in visited:
                        following.add(source)
                if not following:
                    break
                visited.update(following)
                frontier = following
            nodes = [item for item in nodes if str(item.get("id")) in visited]
            edges = [item for item in edges if str(item.get("source")) in visited and str(item.get("target")) in visited]
        else:
            depth = 0
        nodes.sort(key=lambda item: str(item.get("id")))
        edges.sort(key=lambda item: (str(item.get("source")), str(item.get("target")), str(item.get("label"))))
        with state.lock:
            state.call_graph = graph
        data: dict[str, Any] = {
            "schema": "CallGraphResult", "schema_version": contracts.SCHEMA_VERSION,
            "analysis_id": analysis_id, "root_function_id": root_function_id,
            "depth": depth, "direction": direction,
            "summary": {key: value for key, value in graph.items() if key not in {"nodes", "edges"}},
            "nodes": self._page(nodes, {"offset": offset, "limit": limit}),
            "edges": self._page(edges, {"offset": offset, "limit": limit}),
        }
        return self._result(
            data,
            evidence_records=[self._source_evidence({}, "call_graph")],
            limitations=[
                "Return edges without observed trace targets remain heuristic.",
                "Traversal and output are bounded by depth and page limits.",
            ],
        )

    # --------------------------------------------------------------- xrefs

    def cross_references(
        self,
        *,
        analysis_id: str,
        target: int | str | None = None,
        cpu: str | None = None,
        access: str | None = None,
        include_unresolved: bool = True,
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        _project, state = self._analysis(analysis_id)
        instructions = self._require_instructions(state, analysis_id)
        pointers = (state.disassembly or {}).get("pointers") if state.disassembly is not None else None
        index = self._analysis_call(
            xrefs.build_cross_references, instructions,
            functions=state.functions,
            memory_reads=[item.get("reads") for item in state.trace_events if item.get("reads")] or None,
            pointers=pointers if isinstance(pointers, list) else None,
            cart=state.cart,
        )
        queried = self._analysis_call(
            xrefs.query_cross_references, index,
            address=target, cpu=cpu, access=access, offset=0, limit=1000,
        )
        references = list(queried.get("items") or [])
        if not include_unresolved:
            references = [
                item for item in references
                if isinstance(item, Mapping) and item.get("target") is not None
                and not item.get("unresolved_expression")
            ]
        page = self._page(references, {"offset": offset, "limit": limit})
        page["analysis_id"] = analysis_id
        page["index_summary"] = {
            key: value for key, value in index.items() if key not in {"references"}
        }
        evidence = [
            dict(item) for item in references[:16] for item in (item.get("evidence") or [])[:2]
            if isinstance(item, Mapping)
        ]
        return self._result(
            page,
            evidence_records=evidence or [self._source_evidence({}, "cross_references")],
            partial=bool(queried.get("partial")) or bool(queried.get("total", 0)) > 1000,
            limitations=[
                "Cross-references are derived from supplied records; computed addresses stay unresolved.",
                "The query examines at most 1000 matching references before paging.",
            ],
        )


    # ---------------------------------------------------------------- symbols

    def symbol_create(
        self,
        *,
        analysis_id: str,
        kind: str,
        name: str,
        address: int | str | None = None,
        cpu: str | None = None,
        space: str | None = None,
        value: int | str | bool | None = None,
        comment: str | None = None,
        evidence: Sequence[Mapping[str, Any]] | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        self._analysis(analysis_id)
        normalised = self._normalise_evidence(evidence, "symbol_create")
        record = self.store.create_symbol(
            analysis_id,
            kind=kind, name=name, address=address, cpu=cpu, space=space,
            value=value, comment=comment, evidence_records=normalised,
            metadata={"source": "symbol_create"}, origin="user",
        )
        data = dict(record)
        data["analysis_id"] = analysis_id
        return self._result(
            data,
            evidence_records=normalised or [self._source_evidence({}, "symbol_create")],
            limitations=["User symbols are annotations; they are not promoted to observed facts."],
        )

    def symbol_get(
        self,
        *,
        symbol_id: str,
        include_evidence: bool = True,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project_id, record = self._symbol(symbol_id)
        data = dict(record)
        data["analysis_id"] = project_id
        evidence = [dict(item) for item in (record.get("evidence") or []) if isinstance(item, Mapping)]
        if not include_evidence:
            data.pop("evidence", None)
        return self._result(
            data,
            evidence_records=evidence or [self._source_evidence({}, "symbol_get")],
        )

    def symbol_update(
        self,
        *,
        symbol_id: str,
        expected_revision: int,
        kind: str | None = None,
        name: str | None = None,
        address: int | str | None = None,
        value: int | str | bool | None = None,
        comment: str | None = None,
        evidence: Sequence[Mapping[str, Any]] | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project_id, _current = self._symbol(symbol_id)
        changes: dict[str, Any] = {}
        for key, field_value in (
            ("kind", kind), ("name", name), ("value", value), ("comment", comment)
        ):
            if field_value is not None:
                changes[key] = field_value
        if address is not None:
            changes["address"] = _address(address)
        if evidence is not None:
            changes["evidence_records"] = self._normalise_evidence(evidence, "symbol_update")
        if not changes:
            raise AnalysisError("invalid_arguments", "symbol_update requires at least one changed field")
        record = self.store.update_symbol(
            project_id, symbol_id, expected_revision, changes=changes, origin="user"
        )
        data = dict(record)
        data["analysis_id"] = project_id
        data["changed_fields"] = sorted(changes)
        return self._result(
            data,
            evidence_records=[self._source_evidence({}, "symbol_update")],
            limitations=["Revision checking is enforced; stale updates fail with revision_conflict."],
        )

    def symbol_delete(
        self,
        *,
        symbol_id: str,
        expected_revision: int,
        confirm: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        if not confirm:
            raise AnalysisError("invalid_arguments", "symbol_delete requires confirm=true")
        project_id, _current = self._symbol(symbol_id)
        record = self.store.delete_symbol(project_id, symbol_id, expected_revision)
        data = dict(record)
        data["analysis_id"] = project_id
        return self._result(data, evidence_records=[self._source_evidence({}, "symbol_delete")])

    def symbol_list(
        self,
        *,
        analysis_id: str,
        kind: str | None = None,
        cpu: str | None = None,
        name_prefix: str | None = None,
        offset: int = 0,
        limit: int = 100,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        self._analysis(analysis_id)
        filters: dict[str, Any] = {}
        if kind is not None:
            filters["kind"] = kind
        if cpu is not None:
            filters["cpu"] = cpu
        if name_prefix:
            filters["name_contains"] = name_prefix
        records = list(self.store.list_symbols(analysis_id, filters=filters, offset=0, limit=1000).get("items", []))
        if name_prefix:
            records = [item for item in records if str(item.get("name", "")).startswith(name_prefix)]
        page = contracts.paginate(records, offset, limit)
        page["analysis_id"] = analysis_id
        return self._result(page, evidence_records=[self._source_evidence({}, "symbol_list")])

    def _parse_symbol_import(
        self,
        format_name: str,
        payload: bytes,
        *,
        analysis_id: str,
        strict: bool,
    ) -> tuple[dict[str, Any], bool]:
        """Return a canonical bundle and whether revisions came from the document."""
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AnalysisError("invalid_arguments", "symbol import must be UTF-8") from exc
        if len(payload) > _MAX_SYMBOL_IMPORT_BYTES:
            raise AnalysisError("resource_limit_exceeded", "symbol import exceeds 1 MiB")
        formatter = format_name.lower()
        records: list[dict[str, Any]] = []
        revisions_supplied = False
        if formatter == "json":
            try:
                parsed = json.loads(text)
            except (ValueError, TypeError) as exc:
                raise AnalysisError("invalid_arguments", "symbol import is not valid JSON") from exc
            if isinstance(parsed, Mapping):
                if parsed.get("schema", "SymbolBundle") != "SymbolBundle":
                    raise AnalysisError("invalid_arguments", "unsupported symbol import schema")
                raw_records = parsed.get("symbols")
                if not isinstance(raw_records, list):
                    raise AnalysisError("invalid_arguments", "SymbolBundle.symbols must be an array")
            elif isinstance(parsed, list):
                raw_records = parsed
            else:
                raise AnalysisError("invalid_arguments", "symbol import must be an object or array")
            records = [dict(item) for item in raw_records if isinstance(item, Mapping)]
            revisions_supplied = any("revision" in item for item in records)
        elif formatter == "jsonl":
            for line in text.splitlines():
                if not line.strip():
                    continue
                try:
                    parsed = json.loads(line)
                except ValueError as exc:
                    raise AnalysisError("invalid_arguments", "symbol import contains an invalid JSONL line") from exc
                if not isinstance(parsed, Mapping):
                    raise AnalysisError("invalid_arguments", "JSONL symbol records must be objects")
                records.append(dict(parsed))
            revisions_supplied = any("revision" in item for item in records)
        elif formatter == "csv":
            reader = csv.DictReader(io.StringIO(text))
            if not reader.fieldnames:
                raise AnalysisError("invalid_arguments", "CSV symbol import needs a header row")
            for index, row in enumerate(reader):
                if index >= 1000:
                    raise AnalysisError("resource_limit_exceeded", "CSV import exceeds 1000 symbols")
                record: dict[str, Any] = {}
                for key, value in row.items():
                    if value is None or value == "":
                        continue
                    if key == "evidence":
                        try:
                            record["evidence"] = json.loads(str(value))
                        except ValueError as exc:
                            raise AnalysisError("invalid_arguments", "CSV evidence must be JSON") from exc
                    elif key in {"value"}:
                        record[key] = str(value)
                    else:
                        record[key] = str(value)
                records.append(record)
        elif formatter == "sym":
            for index, line in enumerate(text.splitlines()):
                stripped = line.strip()
                if not stripped or stripped.startswith(";"):
                    continue
                if index >= 1000:
                    raise AnalysisError("resource_limit_exceeded", "SYM import exceeds 1000 symbols")
                if "=" in stripped:
                    name, address = stripped.split("=", 1)
                else:
                    parts = stripped.split()
                    if len(parts) != 2:
                        raise AnalysisError("invalid_arguments", f"invalid SYM line: {stripped!r}")
                    address, name = parts
                records.append({"name": name.strip(), "address": address.strip(), "kind": "label"})
        else:
            raise AnalysisError("invalid_arguments", f"unsupported symbol import format: {format_name}")
        if len(records) > 1000:
            raise AnalysisError("resource_limit_exceeded", "symbol import exceeds 1000 symbols")
        permitted = SYMBOL_EDIT_FIELDS | SYMBOL_ENVELOPE_FIELDS | {"id", "revision", "origin", "manual_fields"}
        prepared: list[dict[str, Any]] = []
        for index, record in enumerate(records):
            if not strict:
                record = {key: value for key, value in record.items() if key in permitted}
            if "id" not in record:
                record = dict(record)
                record["id"] = f"sym_{contracts.hash_canonical({'analysis_id': analysis_id, 'index': index, 'record': record})[:16]}"
            prepared.append(record)
        bundle = {
            "schema": "SymbolBundle", "schema_version": contracts.SCHEMA_VERSION,
            "project_id": analysis_id, "symbols": prepared,
        }
        return bundle, revisions_supplied

    def symbol_import(
        self,
        *,
        analysis_id: str,
        symbols: Sequence[Mapping[str, Any]] | None = None,
        content_b64: str | None = None,
        format: str = "json",
        strict: bool = True,
        dry_run: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        project, _state = self._analysis(analysis_id)
        if symbols is not None and content_b64 is not None:
            raise AnalysisError("invalid_arguments", "supply symbols or content_b64, not both")
        if symbols is not None:
            try:
                payload = contracts.json_dumps(list(symbols)).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise AnalysisError("invalid_arguments", f"inline symbols are not JSON-compatible: {exc}") from exc
            revisions_supplied = False
        elif content_b64 is not None:
            try:
                payload = base64.b64decode(content_b64, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise AnalysisError("invalid_arguments", "content_b64 is not valid base64") from exc
            bundle, revisions_supplied = self._parse_symbol_import(
                format, payload, analysis_id=analysis_id, strict=strict
            )
        else:
            raise AnalysisError("invalid_arguments", "symbol_import requires symbols or content_b64")
        if symbols is not None:
            bundle, revisions_supplied = self._parse_symbol_import(
                format, payload, analysis_id=analysis_id, strict=strict
            )
        on_conflict = "update" if revisions_supplied else "skip"
        if dry_run:
            with tempfile.TemporaryDirectory(prefix="symbol-import-", dir=self.state_dir) as temporary:
                check_store = ProjectStore(Path(temporary))
                check_store.create_project(
                    str(project["rom_sha256"]),
                    console=str(project.get("console") or "Snes"),
                )
                result = check_store.import_symbols(
                    check_store.list_projects(offset=0, limit=1)["items"][0]["id"],
                    bundle, origin="user", on_conflict=on_conflict,
                )
            result["dry_run"] = True
        else:
            result = self.store.import_symbols(
                analysis_id, bundle, origin="user", on_conflict=on_conflict
            )
        data = dict(result)
        data.update({
            "analysis_id": analysis_id,
            "format": format,
            "strict": strict,
            "on_conflict": on_conflict,
            "dry_run": dry_run,
        })
        return self._result(
            data,
            evidence_records=[self._source_evidence({}, "symbol_import")],
            limitations=[
                "Imported revisions are checked; records without explicit revisions are skipped when they already exist.",
                "Non-JSON formats cannot carry full evidence or metadata and are lossy.",
            ],
        )

    def symbol_export(
        self,
        *,
        analysis_id: str,
        output_name: str = "symbols",
        format: str = "json",
        include_evidence: bool = False,
        offset: int = 0,
        limit: int = 50,
        **_: Any,
    ) -> dict[str, Any]:
        del offset, _, limit
        self._analysis(analysis_id)
        bundle = json.loads(self.store.export_symbols(analysis_id))
        records = list(bundle.get("symbols") or [])
        if not include_evidence:
            for record in records:
                record.pop("evidence", None)
                record.pop("evidence_records", None)
        formatter = format.lower()
        media = "application/json"
        if formatter == "json":
            text = contracts.json_dumps(bundle) + "\n"
        elif formatter == "jsonl":
            text = "".join(contracts.json_dumps(item) + "\n" for item in records)
            media = "application/x-ndjson"
        elif formatter == "csv":
            buffer = io.StringIO(newline="")
            fieldnames = ["id", "kind", "name", "address", "cpu", "space", "value", "comment", "revision", "origin"]
            writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n")
            writer.writeheader()
            for record in records:
                writer.writerow({
                    key: contracts.json_dumps(record.get(key)) if isinstance(record.get(key), (dict, list)) else record.get(key, "")
                    for key in fieldnames
                })
            text = buffer.getvalue()
            media = "text/csv"
        elif formatter == "sym":
            text = "".join(
                f"{record.get('address')} {record.get('name')}\n"
                for record in records if record.get("address")
            )
            media = "text/plain"
        else:
            raise AnalysisError("invalid_arguments", f"unsupported symbol export format: {format}")
        export = self._export_text(output_name, "symbols", text, media)
        export.update({
            "analysis_id": analysis_id,
            "format": formatter,
            "symbol_count": len(records),
        })
        return self._result(
            data=export,
            evidence_records=[self._source_evidence({}, "symbol_export")],
            limitations=[
                "CSV and SYM exports are lossy; use JSON for full revisions and evidence.",
            ],
        )


    # -------------------------------------------------------------------- IR

    def _ir_for(
        self,
        state: _AnalysisState,
        function: Mapping[str, Any],
        *,
        level: str = "canonical",
        max_nodes: int = 1000,
        unresolved_policy: str = "mark",
    ) -> tuple[dict[str, Any], list[str], bool]:
        function_id = str(function["id"])
        with state.lock:
            cached = state.ir_by_function.get(function_id)
        limitations: list[str] = []
        if level != "canonical":
            limitations.append(
                f"IR level {level!r} is not implemented; canonical IR is returned without invented types or SSA form."
            )
        if cached is not None:
            ir = dict(cached)
        else:
            instructions, truncated = self._function_instructions(state, function)
            cfg = state.cfg_by_function.get(function_id)
            if cfg is None:
                cfg = self._analysis_call(
                    graphs.build_cfg, instructions, functions=[function],
                    cpu=str(function.get("cpu") or "snes"),
                )
            ir = self._analysis_call(
                lift_module.generate_ir,
                instructions,
                cpu=str(function.get("cpu") or "snes"),
                function_id=function_id,
                entry=_address(function["entry"]) if function.get("entry") is not None else None,
                cfg=cfg,
            )
            with state.lock:
                state.ir_by_function[function_id] = ir
        if len(ir.get("nodes") or []) > max_nodes:
            raise AnalysisError(
                "resource_limit_exceeded",
                f"IR has more than the requested {max_nodes} nodes",
                details={"nodes": len(ir.get("nodes") or [])},
            )
        if unresolved_policy == "fail" and ir.get("unresolved"):
            raise AnalysisError(
                "unresolved_target",
                "IR contains unresolved operations and unresolved_policy='fail'",
                details={"unresolved": list(ir["unresolved"])[:16]},
            )
        limitations.append("IR is a static lifting of decoded instructions; no source-level equivalence is claimed.")
        return ir, limitations, False

    def ir_generate(
        self,
        *,
        function_id: str,
        level: str = "canonical",
        max_nodes: int = 1000,
        unresolved_policy: str = "mark",
        create_job: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)

        def work(check: Callable[[], None]) -> dict[str, Any]:
            check()
            ir, limitations, _truncated = self._ir_for(
                state, function, level=level, max_nodes=max_nodes,
                unresolved_policy=unresolved_policy,
            )
            return {
                "schema": "IRGenerationResult", "schema_version": contracts.SCHEMA_VERSION,
                "analysis_id": state.project_id, "function_id": function_id,
                "level": level, "ir": ir, "node_count": len(ir.get("nodes") or []),
                "unresolved_count": len(ir.get("unresolved") or []),
                "limitations": limitations,
            }

        if create_job:
            job = self._submit_job(state.project_id, "ir_generate", work)
            return self._result(
                self._job_result(job),
                evidence_records=[self._source_evidence({}, "ir_generate")],
                limitations=["Lifting runs asynchronously; poll analysis_job_status for the IR."],
            )
        data = work(lambda: None)
        evidence = [
            contracts.evidence(
                "static_deduction", "ir_generate",
                detail=f"IR node provenance: {node.get('id')} <- {node.get('provenance')}",
            )
            for node in (data["ir"].get("nodes") or [])[:8]
        ]
        return self._result(
            data,
            evidence_records=evidence or [self._source_evidence({}, "ir_generate")],
            limitations=list(data.get("limitations") or []),
        )

    def ir_export(
        self,
        *,
        function_id: str,
        output_name: str = "ir",
        format: str = "json",
        include_evidence: bool = True,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)
        ir, limitations, _truncated = self._ir_for(state, function)
        nodes = [dict(item) for item in (ir.get("nodes") or [])]
        if len(nodes) > 5000:
            raise AnalysisError("resource_limit_exceeded", "IR export exceeds 5000 nodes")
        export_ir = dict(ir)
        if not include_evidence:
            export_ir = json.loads(contracts.json_dumps(export_ir))
            for node in export_ir.get("nodes") or []:
                node.pop("provenance", None)
        formatter = format.lower()
        media = "application/json"
        if formatter == "json":
            text = contracts.json_dumps(export_ir) + "\n"
        elif formatter == "jsonl":
            text = "".join(contracts.json_dumps(item) + "\n" for item in nodes)
            media = "application/x-ndjson"
        elif formatter == "graphviz":
            lines = ["digraph ir {", "  rankdir=TB;", "  node [shape=box];"]
            for node in nodes:
                label = str(node.get("op", "unknown")).replace('"', "'")
                lines.append(f'  "{node.get("id")}" [label="{label}"];')
            for node in nodes:
                for operand in node.get("operands") or []:
                    if isinstance(operand, Mapping) and operand.get("kind") == "ref":
                        lines.append(f'  "{node.get("id")}" -> "{operand.get("value")}";')
            lines.append("}")
            text = "\n".join(lines) + "\n"
            media = "text/plain"
        else:
            raise AnalysisError("invalid_arguments", f"unsupported IR export format: {format}")
        export = self._export_text(output_name, "ir", text, media)
        export.update({
            "analysis_id": state.project_id, "function_id": function_id,
            "format": formatter, "node_count": len(nodes),
        })
        return self._result(
            export,
            evidence_records=[self._source_evidence({}, "ir_export")],
            limitations=limitations + ["Graphviz export shows IR value references only; control flow is in the CFG."],
        )

    # --------------------------------------------------------- decompilation

    def _decompile_for(
        self,
        state: _AnalysisState,
        function: Mapping[str, Any],
        *,
        language: str = "c",
        max_lines: int = 5000,
        unresolved_policy: str = "annotate",
    ) -> tuple[dict[str, Any], list[str]]:
        function_id = str(function["id"])
        key = f"{function_id}:{language}"
        with state.lock:
            cached = state.decompile_by_function.get(key)
        if cached is None:
            ir, ir_limitations, _truncated = self._ir_for(state, function)
            result = self._analysis_call(
                decompile_module.decompile_function, ir,
                language=language, symbols=self._symbols_for_analysis(state.project_id),
            )
            result["limitations"] = list(result.get("limitations") or []) + ir_limitations
            with state.lock:
                state.decompile_by_function[key] = result
            cached = result
        result = dict(cached)
        lines = len(str(result.get("code") or "").splitlines())
        if lines > max_lines:
            raise AnalysisError(
                "resource_limit_exceeded",
                f"decompilation exceeds the requested {max_lines} line limit",
                details={"lines": lines},
            )
        if unresolved_policy == "fail" and (result.get("unresolved") or result.get("opaque")):
            raise AnalysisError(
                "unresolved_target",
                "decompilation contains unresolved or opaque operations and unresolved_policy='fail'",
                details={
                    "unresolved": list(result.get("unresolved") or [])[:16],
                    "opaque": list(result.get("opaque") or [])[:16],
                },
            )
        limitations = list(result.get("limitations") or [])
        limitations.append(
            f"MCP dialect was mapped to backend language {language!r}; pseudocode is not recovered source."
        )
        return result, limitations

    def decompile_function(
        self,
        *,
        function_id: str,
        language: str = "pseudo",
        max_lines: int = 500,
        unresolved_policy: str = "annotate",
        create_job: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)
        mapped = "c" if language in {"c_like", "pseudo"} else language
        if mapped not in decompile_module.LANGUAGES:
            raise AnalysisError("invalid_arguments", f"unsupported decompiler dialect: {language}")

        def work(check: Callable[[], None]) -> dict[str, Any]:
            check()
            result, limitations = self._decompile_for(
                state, function, language=mapped, max_lines=max_lines,
                unresolved_policy=unresolved_policy,
            )
            return {
                "schema": "DecompilationResult", "schema_version": contracts.SCHEMA_VERSION,
                "analysis_id": state.project_id, "function_id": function_id,
                "dialect": language, "backend_language": mapped,
                "code": result.get("code"), "result": result,
                "unresolved_count": len(result.get("unresolved") or []),
                "limitations": limitations,
            }

        if create_job:
            job = self._submit_job(state.project_id, "decompile_function", work)
            return self._result(
                self._job_result(job),
                evidence_records=[self._source_evidence({}, "decompile_function")],
                limitations=["Decompilation runs asynchronously; poll analysis_job_status for the result."],
            )
        data = work(lambda: None)
        return self._result(
            data,
            evidence_records=[self._source_evidence({}, "decompile_function")],
            limitations=list(data.get("limitations") or []),
        )

    def decompile_export(
        self,
        *,
        function_id: str,
        output_name: str = "decompile",
        format: str = "txt",
        include_ir: bool = False,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        state, function = self._function(function_id)
        result, limitations = self._decompile_for(state, function, language="c", max_lines=5000)
        formatter = format.lower()
        media = "text/plain"
        if formatter == "txt":
            text = str(result.get("code") or "")
        elif formatter == "md":
            text = (
                f"# Function {function_id}\n\n"
                "Pseudocode rendered from IR; parameter and return types are unknown.\n\n"
                f"```c\n{result.get('code') or ''}```\n"
            )
            media = "text/markdown"
        elif formatter == "json":
            exported = dict(result)
            if not include_ir:
                exported.pop("ir", None)
            text = contracts.json_dumps(exported) + "\n"
            media = "application/json"
        else:
            raise AnalysisError("invalid_arguments", f"unsupported decompilation export format: {format}")
        export = self._export_text(output_name, "decompile", text, media)
        export.update({
            "analysis_id": state.project_id, "function_id": function_id,
            "format": formatter, "include_ir": include_ir,
        })
        return self._result(
            export,
            evidence_records=[self._source_evidence({}, "decompile_export")],
            limitations=limitations,
        )

    # -------------------------------------------------------------- coverage

    def _coverage_inputs(
        self,
        args: Mapping[str, Any],
        state: _AnalysisState,
        source: str,
    ) -> tuple[Any, Any]:
        cdl = self._cdl(args) if source in {"cdl", "merged"} else None
        trace = self._traces_for_analysis(state) if source in {"trace", "merged"} else None
        return cdl, trace

    def _coverage_report_for(
        self,
        args: Mapping[str, Any],
        state: _AnalysisState,
        *,
        source: str,
        cpu: str,
    ) -> dict[str, Any]:
        cdl, trace = self._coverage_inputs(args, state, source)
        if not state.instructions and state.disassembly is None and cdl is None and not trace:
            raise AnalysisError(
                "incomplete_analysis",
                "no disassembly, CDL, or trace data is available for coverage",
            )
        report = self._analysis_call(
            coverage_module.coverage_report,
            disassembly=state.disassembly,
            instructions=state.instructions or None,
            cart=state.cart,
            cdl=cdl, trace=trace, cpu=cpu, input_hash=state.rom_sha256,
        )
        if source == "merged":
            with state.lock:
                state.coverage = report
        return report

    def _coverage_records(
        self,
        args: Mapping[str, Any],
        state: _AnalysisState,
        *,
        source: str,
        cpu: str | None,
        kind: str | None,
    ) -> list[dict[str, Any]]:
        cdl, trace = self._coverage_inputs(args, state, source)
        records: list[dict[str, Any]] = []

        def add(record_kind: str, record_source: str, address: Any, end: Any,
                evidence_records: Sequence[Mapping[str, Any]], detail: str) -> None:
            if kind is not None and kind != record_kind:
                return
            records.append({
                "schema": "CoverageRecord", "schema_version": contracts.SCHEMA_VERSION,
                "analysis_id": state.project_id, "kind": record_kind,
                "source": record_source, "address": contracts.hex_addr(_address(address)),
                "end": contracts.hex_addr(_address(end) if end is not None else _address(address)),
                "cpu": cpu, "detail": detail,
                "evidence": [dict(item) for item in evidence_records],
            })

        if source in {"cdl", "merged"} and cdl is not None:
            entries, notes = disassembly_module._cdl_entries(cdl)
            for entry in entries[:4096]:
                flags = list(entry.get("flags") or [])
                add(
                    "covered_bytes", "cdl", entry.get("offset"), entry.get("end"),
                    [contracts.evidence(
                        "cdl_metadata", "mesen.cdl",
                        detail=f"CDL flags {flags}; metadata is not execution proof.",
                    )],
                    f"cdl flags: {', '.join(flags) if flags else 'none'}",
                )
            if notes:
                records.append({
                    "schema": "CoverageRecord", "schema_version": contracts.SCHEMA_VERSION,
                    "analysis_id": state.project_id, "kind": "covered_bytes",
                    "source": "cdl", "address": None, "end": None, "cpu": cpu,
                    "detail": "; ".join(notes), "evidence": [],
                })
        if source in {"trace", "merged"} and trace:
            for event in trace:
                if not isinstance(event, Mapping):
                    continue
                event_cpu = str(event.get("cpu") or "")
                if cpu is not None and event_cpu != cpu:
                    continue
                evidence = [dict(item) for item in (event.get("evidence") or []) if isinstance(item, Mapping)]
                add(
                    "executed", "trace", event.get("address", 0), event.get("address", 0),
                    evidence, "instruction boundary observed by one emu.step call",
                )
                for access_kind, key, output_kind in (
                    ("data_read", "reads", "data_read"), ("data_write", "writes", "data_write")
                ):
                    for access in event.get(key) or []:
                        if not isinstance(access, Mapping):
                            continue
                        add(
                            output_kind, "trace", access.get("address", 0), access.get("address", 0),
                            [dict(item) for item in (access.get("evidence") or []) if isinstance(item, Mapping)],
                            f"{access_kind} at {access.get('attribution', 'unattributed')} attribution",
                        )
        return records

    def coverage_get(
        self,
        *,
        analysis_id: str,
        session: str | None = None,
        cpu: str | None = None,
        kind: str = "executed",
        source: str = "merged",
        include_regions: bool = True,
        offset: int = 0,
        limit: int = 50,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        _project, state = self._analysis(analysis_id)
        args = {"session": session}
        cpu_name = str(cpu or "snes").lower()
        report = self._coverage_report_for(args, state, source=source, cpu=cpu_name)
        records = self._coverage_records(args, state, source=source, cpu=cpu, kind=kind)
        page = self._page(records, {"offset": offset, "limit": limit})
        summary = dict(report)
        if not include_regions:
            summary.pop("classifications", None)
        data: dict[str, Any] = {
            "schema": "CoverageResult", "schema_version": contracts.SCHEMA_VERSION,
            "analysis_id": analysis_id, "source": source, "kind": kind,
            "records": page, "report": summary,
        }
        evidence = [
            dict(item) for item in records[:16] for item in (item.get("evidence") or [])[:2]
            if isinstance(item, Mapping)
        ]
        limitations = list(report.get("limitations") or [])
        if not records:
            limitations.append(
                f"No {kind} coverage records were available from the selected source(s); zero records is not zero execution."
            )
        return self._result(
            data,
            evidence_records=evidence or [self._source_evidence({}, "coverage_get")],
            partial=bool(report.get("partial")) or bool(page.get("partial")),
            limitations=limitations,
        )

    def coverage_merge(
        self,
        *,
        analysis_id: str,
        session: str | None = None,
        sources: Sequence[str] | None = None,
        mode: str = "union",
        snapshot_ids: Sequence[str] | None = None,
        create_job: bool = False,
        note: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        del _
        _project, state = self._analysis(analysis_id)
        selected = list(sources or ["cdl", "trace"])
        if mode == "weighted":
            raise AnalysisError(
                "unsupported_emulator_capability",
                "weighted coverage requires explicit weights; this tool exposes none. Use union or intersection.",
            )
        for snapshot_id in snapshot_ids or []:
            self.store.get_snapshot(analysis_id, str(snapshot_id))
        args = {"session": session}

        def work(check: Callable[[], None]) -> dict[str, Any]:
            per_source: dict[str, set[int]] = {}
            records_by_source: dict[str, list[dict[str, Any]]] = {}
            for source in selected:
                check()
                if source == "user":
                    user_records = [
                        {
                            "schema": "CoverageRecord", "schema_version": contracts.SCHEMA_VERSION,
                            "address": contracts.hex_addr(_address(item["address"])),
                            "evidence": [contracts.evidence("user_supplied", "symbols", detail="user annotation")],
                        }
                        for item in self._symbols_for_analysis(analysis_id)
                        if isinstance(item, Mapping) and item.get("address") is not None
                    ]
                    records_by_source[source] = user_records
                else:
                    records_by_source[source] = self._coverage_records(
                        args, state, source=source, cpu=None, kind=None
                    )
                per_source[source] = {
                    _address(item["address"]) for item in records_by_source[source]
                    if isinstance(item, Mapping) and item.get("address") is not None
                }
            if mode == "intersection":
                address_sets = list(per_source.values())
                addresses = set(address_sets[0]) if address_sets else set()
                for addresses_other in address_sets[1:]:
                    addresses &= addresses_other
            else:
                addresses = set().union(*per_source.values()) if per_source else set()
            ordered = sorted(addresses)
            document = {
                "schema": "CoverageMerge", "schema_version": contracts.SCHEMA_VERSION,
                "analysis_id": analysis_id, "sources": selected, "mode": mode,
                "snapshot_ids": list(snapshot_ids or []), "note": note,
                "addresses": [contracts.hex_addr(value) for value in ordered],
                "counts": {source: len(values) for source, values in per_source.items()},
                "merged_count": len(ordered),
                "input_hash": contracts.hash_canonical({
                    "analysis_id": analysis_id, "sources": selected, "mode": mode,
                    "snapshots": list(snapshot_ids or []), "addresses": ordered,
                    "rom_sha256": state.rom_sha256,
                }),
                "limitations": [
                    "CDL covered bytes are metadata, not executed-instruction counts.",
                    "User symbols are annotations and never become observed coverage.",
                    "Intersection is computed over explicit record addresses only.",
                ],
            }
            encoded = contracts.json_dumps(document).encode("utf-8")
            if len(encoded) > MAX_EXPORT_BYTES:
                raise AnalysisError(
                    "resource_limit_exceeded",
                    f"coverage merge exceeds the {MAX_EXPORT_BYTES} byte artifact limit",
                )
            artifact = self.store.write_artifact(
                analysis_id, "coverage_merge", encoded,
                media_type="application/json", metadata={"mode": mode},
            )
            document["artifact"] = artifact
            return document

        if create_job:
            job = self._submit_job(analysis_id, "coverage_merge", work)
            return self._result(
                self._job_result(job),
                evidence_records=[self._source_evidence({}, "coverage_merge")],
                limitations=["Merge runs asynchronously; poll analysis_job_status for the result."],
            )
        data = work(lambda: None)
        return self._result(
            data,
            evidence_records=[self._source_evidence({}, "coverage_merge")],
            limitations=list(data.get("limitations") or []),
        )


def build_services(plugin: Any) -> dict[str, Callable[..., Any]]:
    """Return validated-tool-name callables bound to one emulator plugin."""
    return ServiceFacade(plugin).services()
