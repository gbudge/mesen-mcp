"""Transport and contract conversion for genuine instruction-level traces.

This module deliberately has no socket dependency: callers supply a callable
that issues one tab-delimited bridge command and returns its decoded JSON
response.  The callable may be backed by the MCP server's existing bridge, a
mock, or another owned transport.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

from .. import contracts
from ..errors import AnalysisError

BridgeCallable = Callable[[str, str], Any]

_NODE = "mesen.lua.instruction_step"
_BACKEND_VERSION = "MesenCE-2.2.1"


@runtime_checkable
class TraceBackend(Protocol):
    """Minimal command surface required by :class:`TraceManager`."""

    def start(
        self,
        trace_id: str,
        cpu: str,
        memory_type: str,
        capacity: int,
        max_accesses: int,
        max_bytes: int,
    ) -> dict[str, Any]: ...

    def step(self, trace_id: str) -> dict[str, Any]: ...

    def stop(self, trace_id: str) -> dict[str, Any]: ...

    def status(self, trace_id: str = "*") -> dict[str, Any]: ...

    def read(self, trace_id: str, offset: int, limit: int) -> dict[str, Any]: ...

    def parse_event(self, raw: Mapping[str, Any]) -> dict[str, Any]: ...


def _safe_field(value: Any) -> str:
    text = str(value)
    if "\t" in text or "\n" in text or "\r" in text:
        raise contracts.ContractError("trace command fields must not contain separators")
    return text


def _map_bridge_error(message: str) -> AnalysisError:
    lowered = message.lower()
    if "unsupported cpu" in lowered or "unknown cpu type" in lowered:
        code = "unsupported_cpu"
    elif "unsupported_emulator_capability" in lowered:
        code = "unsupported_emulator_capability"
    elif "ambiguous_processor_state" in lowered:
        code = "ambiguous_processor_state"
    elif "at most" in lowered or "resource" in lowered or "budget" in lowered:
        code = "resource_limit_exceeded"
    elif "authentication failed" in lowered:
        code = "backend_failure"
    else:
        code = "backend_failure"
    return AnalysisError(code, message, details={"bridge_error": message}, recoverable=False)


def _scalar_state(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {}
    return {str(key): value for key, value in raw.items()
            if isinstance(value, (bool, int, str)) and not isinstance(value, float)}


def _cpu_state(
    *,
    cpu: str,
    raw: Any,
    boundary: str,
    frame: int | None,
    cycle: int | None,
    master_clock: int | None,
) -> dict[str, Any]:
    scalars = _scalar_state(raw)
    registers: dict[str, Any] = {}
    flags: dict[str, bool] = {}
    for key, value in scalars.items():
        lowered = key.lower()
        if isinstance(value, bool):
            flags[lowered] = value
        else:
            registers[lowered] = value
    pc: Any = None
    if isinstance(raw, Mapping):
        for key in ("pc", "PC", "P"):
            if isinstance(raw.get(key), int) and not isinstance(raw.get(key), bool):
                pc = raw[key]
                break
    return contracts.cpu_state(
        cpu=cpu, registers=registers, flags=flags, pc=pc, frame=frame,
        cycle=cycle, master_clock=master_clock, boundary=boundary, raw=scalars,
    )


def _access(
    item: Mapping[str, Any], *, kind: str, frame: int | None, sequence: int
) -> dict[str, Any]:
    address = contracts.parse_address(item.get("address", 0))
    value = item.get("value", 0)
    return {
        "kind": kind,
        "address": contracts.hex_addr(address),
        "value": int(value) if isinstance(value, int) and not isinstance(value, bool) else 0,
        "memory_type": item.get("memory_type"),
        "attribution": item.get("attribution", "unattributed"),
        "evidence_kind": item.get("evidence_kind", "emulator_metadata"),
        "window": item.get("window", "single_instruction_step"),
        "evidence": [contracts.evidence(
            "emulator_metadata", "mesen.lua.addMemoryCallback",
            detail="Callback fired inside the one-instruction step window; instruction attribution is not proven.",
            frame=frame, sequence=sequence, backend_version=_BACKEND_VERSION,
        )],
    }


class LuaBridgeBackend:
    """Issue INSTR_TRACE_* commands through a generic callable."""

    def __init__(self, command: BridgeCallable) -> None:
        if not callable(command):
            raise contracts.ContractError("bridge command callable is required")
        self._command = command
        self.commands: list[tuple[str, str]] = []

    def _call(self, name: str, *fields: Any) -> dict[str, Any]:
        payload = "\t".join(_safe_field(field) for field in fields)
        self.commands.append((name, payload))
        result = self._command(name, payload)
        if isinstance(result, str) and result.startswith("ERR\t"):
            raise _map_bridge_error(result[4:])
        if not isinstance(result, Mapping):
            raise AnalysisError(
                "backend_failure", f"{name} returned a non-object bridge response",
                details={"command": name},
            )
        return dict(result)

    def start(
        self,
        trace_id: str,
        cpu: str,
        memory_type: str,
        capacity: int,
        max_accesses: int,
        max_bytes: int,
    ) -> dict[str, Any]:
        return self._call("INSTR_TRACE_START", trace_id, cpu, memory_type,
                          capacity, max_accesses, max_bytes)

    def step(self, trace_id: str) -> dict[str, Any]:
        return self._call("INSTR_TRACE_STEP", trace_id)

    def stop(self, trace_id: str) -> dict[str, Any]:
        return self._call("INSTR_TRACE_STOP", trace_id)

    def status(self, trace_id: str = "*") -> dict[str, Any]:
        return self._call("INSTR_TRACE_STATUS", trace_id)

    def read(self, trace_id: str, offset: int, limit: int) -> dict[str, Any]:
        return self._call("INSTR_TRACE_READ", trace_id, offset, limit)

    def parse_event(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        """Convert one raw bridge event into a shared ``TraceEvent`` contract."""
        if not isinstance(raw, Mapping):
            raise AnalysisError("backend_failure", "instruction trace event is not an object")
        sequence = int(raw.get("sequence", 0))
        cpu = str(raw.get("cpu", ""))
        address = contracts.parse_address(raw.get("address", 0))
        byte_values = raw.get("bytes", [])
        if not isinstance(byte_values, Sequence) or isinstance(byte_values, (str, bytes)):
            byte_values = []
        data = bytes(int(value) & 255 for value in byte_values
                     if isinstance(value, int) and not isinstance(value, bool))
        frame_value = raw.get("frame")
        frame = int(frame_value) if isinstance(frame_value, int) and not isinstance(frame_value, bool) else None
        cycle_before = raw.get("cycle_before")
        cycle_after = raw.get("cycle_after")
        master_clock = raw.get("master_clock")
        limitations = [str(item) for item in (raw.get("limitations") or [])]
        decoded = contracts.instruction(
            cpu=cpu, address_value=address, raw=data,
            opcode=data[0] if data else 0,
            mnemonic="unknown", operands=[], address_mode="unknown",
            length=len(data),
            state_context={
                "source": "emu.read at pre-execution PC",
                "memory_type": raw.get("memory_type"),
                "no_static_decode": True,
                "limitations": limitations,
            },
            evidence_records=[contracts.evidence(
                "emulator_metadata", "mesen.lua.emu.read",
                detail="Raw bytes read from the selected memory region at the pre-step PC; mnemonic is intentionally undecoded.",
                frame=frame, sequence=sequence, backend_version=_BACKEND_VERSION,
            )],
            ambiguous=bool(raw.get("bytes_truncated")),
        )
        reads = [_access(item, kind="read", frame=frame, sequence=sequence)
                 for item in (raw.get("reads") or []) if isinstance(item, Mapping)]
        writes = [_access(item, kind="write", frame=frame, sequence=sequence)
                  for item in (raw.get("writes") or []) if isinstance(item, Mapping)]
        event = contracts.trace_event(
            sequence=sequence, cpu=cpu, address_value=address, raw=data,
            decoded=decoded,
            before=_cpu_state(
                cpu=cpu, raw=raw.get("before_state"), boundary="pre_execution",
                frame=raw.get("before_frame"), cycle=cycle_before,
                master_clock=raw.get("before_master_clock"),
            ),
            after=_cpu_state(
                cpu=cpu, raw=raw.get("after_state"), boundary="post_execution",
                frame=raw.get("after_frame"), cycle=cycle_after,
                master_clock=raw.get("after_master_clock"),
            ),
            frame=frame,
            cycle_before=cycle_before if isinstance(cycle_before, int) else None,
            cycle_after=cycle_after if isinstance(cycle_after, int) else None,
            master_clock=master_clock if isinstance(master_clock, int) else None,
            reads=reads, writes=writes,
            evidence_records=[contracts.evidence(
                "observed_runtime", _NODE,
                detail="One emu.step(1, stepType.step, cpuType) boundary; pre/post states are sampled around that step.",
                frame=frame, sequence=sequence, backend_version=_BACKEND_VERSION,
            )],
        )
        event["step"] = {
            "boundary": raw.get("step_boundary", "unknown"),
            "bytes_truncated": bool(raw.get("bytes_truncated")),
            "dropped_accesses": int(raw.get("dropped_accesses", 0)),
            "limitations": limitations,
        }
        return event
