"""Versioned shared contracts for deterministic reverse-engineering results.

Every new tool and analysis module uses these encodings so that results from an
emulator session, offline analysis, SQLite persistence and MCP presentation stay
machine-readable and unambiguous.  The contract deliberately distinguishes
observed facts from deductions and heuristics.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from typing import Any, Iterable, Mapping, Sequence

CONTRACT_VERSION = "1.0.0"
SCHEMA_VERSION = 1

CPU_SNES = "snes"
CPU_SPC = "spc"

EVIDENCE_KINDS = (
    "observed_runtime",
    "emulator_metadata",
    "cdl_metadata",
    "static_deduction",
    "heuristic",
    "user_supplied",
    "unknown",
)

DEFAULT_CONFIDENCE: dict[str, float] = {
    "observed_runtime": 1.0,
    "emulator_metadata": 1.0,
    "cdl_metadata": 0.9,
    "static_deduction": 0.8,
    "heuristic": 0.4,
    "user_supplied": 1.0,
    "unknown": 0.0,
}

CONTROL_FLOW_KINDS = (
    "sequential", "conditional_branch", "unconditional_branch", "call",
    "return", "interrupt", "indirect_jump", "computed", "halt", "unknown",
)

EDGE_KINDS = ("static", "dynamic", "heuristic", "unresolved")

ACCESS_KINDS = ("read", "write", "exec", "read_write")

ERROR_CODES = (
    "invalid_arguments",
    "unsupported_cpu",
    "unsupported_cartridge_mapping",
    "unsupported_emulator_capability",
    "ambiguous_processor_state",
    "unmapped_address",
    "unresolved_target",
    "invalid_instruction_boundary",
    "stale_snapshot",
    "missing_session",
    "missing_analysis_project",
    "resource_limit_exceeded",
    "trace_overflow",
    "timeout",
    "cancellation",
    "revision_conflict",
    "backend_failure",
    "incomplete_analysis",
    "internal_error",
)


class ContractError(ValueError):
    """Raised when a caller supplies data that violates a shared contract."""


def hex_addr(value: int | str, width: int = 0) -> str:
    """Canonical address encoding, e.g. ``0x008000``."""
    number = parse_address(value)
    digits = max(width, 1)
    return f"0x{number:0{digits}X}"


def parse_address(value: int | str) -> int:
    """Parse an integer or 0x-prefixed string address without bool coercion."""
    if isinstance(value, bool):
        raise ContractError("boolean is not an address")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            number = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError as exc:
            raise ContractError(f"invalid address: {value!r}") from exc
    else:
        raise ContractError(f"invalid address type: {type(value).__name__}")
    if number < 0 or number > 0xFFFFFFFFFFFFFFFF:
        raise ContractError("address is outside the 64-bit unsigned range")
    return number


def normalize_bytes(value: bytes | bytearray | memoryview | str | Mapping[str, Any]) -> bytes:
    """Accept raw bytes, hex strings, or a {'b64'/'hex'} contract object."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value.replace("_", " ").replace("0x", ""))
    if isinstance(value, Mapping):
        if "b64" in value:
            try:
                return base64.b64decode(value["b64"], validate=True)
            except (binascii.Error, TypeError) as exc:
                raise ContractError("invalid base64 byte encoding") from exc
        if "hex" in value:
            return normalize_bytes(str(value["hex"]))
    raise ContractError("bytes must be raw, hex, or a b64/hex object")


def bytes_b64(value: bytes | bytearray | memoryview | str | Mapping[str, Any]) -> str:
    return base64.b64encode(normalize_bytes(value)).decode("ascii")


def bytes_hex(value: bytes | bytearray | memoryview | str | Mapping[str, Any]) -> str:
    return normalize_bytes(value).hex()


def hash_bytes(value: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(bytes(value)).hexdigest()


def _confidence(kind: str, confidence: float | None) -> float:
    if kind not in EVIDENCE_KINDS:
        raise ContractError(f"unknown evidence kind: {kind}")
    value = DEFAULT_CONFIDENCE[kind] if confidence is None else float(confidence)
    if not 0.0 <= value <= 1.0:
        raise ContractError("confidence must be between 0 and 1")
    return round(value, 4)


def evidence(
    kind: str,
    source: str,
    *,
    confidence: float | None = None,
    detail: str | None = None,
    session: str | None = None,
    snapshot_id: str | None = None,
    frame: int | None = None,
    sequence: int | None = None,
    backend_version: str | None = None,
) -> dict[str, Any]:
    """Create an evidence record.  Never invent a source or observation."""
    if not source:
        raise ContractError("evidence source is required")
    record: dict[str, Any] = {
        "schema": "Evidence",
        "schema_version": SCHEMA_VERSION,
        "kind": kind,
        "source": source,
        "confidence": _confidence(kind, confidence),
    }
    optional = {
        "detail": detail,
        "session": session,
        "snapshot_id": snapshot_id,
        "frame": frame,
        "sequence": sequence,
        "backend_version": backend_version,
    }
    record.update({key: value for key, value in optional.items() if value is not None})
    return record


def address(
    *,
    cpu: str | None = None,
    space: str | None = None,
    logical: int | str | None = None,
    physical: int | str | None = None,
    region: str | None = None,
    aliases: Sequence[str] | None = None,
    mapping_source: str = "inferred",
    confidence: float | None = None,
    note: str | None = None,
    evidence_records: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {"schema": "Address", "schema_version": SCHEMA_VERSION}
    if cpu is not None:
        result["cpu"] = cpu
    if space is not None:
        result["space"] = space
    if logical is not None:
        result["logical"] = hex_addr(parse_address(logical))
    if physical is not None:
        result["physical"] = hex_addr(parse_address(physical))
    if region is not None:
        result["region"] = region
    if aliases is not None:
        result["aliases"] = sorted({hex_addr(parse_address(item)) for item in aliases})
    if mapping_source not in ("verified_emulator", "header_inferred", "user_override", "unknown"):
        raise ContractError("invalid mapping source")
    result["mapping_source"] = mapping_source
    result["confidence"] = _confidence(
        "emulator_metadata" if mapping_source == "verified_emulator" else "static_deduction",
        confidence,
    )
    if note is not None:
        result["note"] = note
    if evidence_records:
        result["evidence"] = list(evidence_records)
    return result


def cpu_state(
    *,
    cpu: str,
    registers: Mapping[str, int | str | bool],
    flags: Mapping[str, bool] | None = None,
    pc: int | str | None = None,
    frame: int | None = None,
    cycle: int | None = None,
    master_clock: int | None = None,
    boundary: str = "unknown",
    raw: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if boundary not in ("pre_execution", "post_execution", "unknown"):
        raise ContractError("invalid state boundary")
    result: dict[str, Any] = {
        "schema": "CpuState",
        "schema_version": SCHEMA_VERSION,
        "cpu": cpu,
        "registers": dict(registers),
        "flags": dict(flags or {}),
        "boundary": boundary,
    }
    if pc is not None:
        result["pc"] = hex_addr(parse_address(pc))
    if frame is not None:
        result["frame"] = frame
    if cycle is not None:
        result["cycle"] = cycle
    if master_clock is not None:
        result["master_clock"] = master_clock
    if raw is not None:
        result["raw"] = dict(raw)
    return result


def instruction(
    *,
    cpu: str,
    address_value: int | str,
    raw: bytes | str | Mapping[str, Any],
    opcode: int,
    mnemonic: str,
    operands: Sequence[str] | str | None = None,
    address_mode: str | None = None,
    length: int | None = None,
    state_context: Mapping[str, Any] | None = None,
    effects: Mapping[str, Any] | None = None,
    control_flow: str = "sequential",
    targets: Mapping[str, Any] | None = None,
    memory_access: Sequence[Mapping[str, Any]] | None = None,
    disassembly: str | None = None,
    evidence_records: Sequence[dict[str, Any]] | None = None,
    ambiguous: bool = False,
) -> dict[str, Any]:
    if control_flow not in CONTROL_FLOW_KINDS:
        raise ContractError(f"invalid control-flow classification: {control_flow}")
    data = normalize_bytes(raw)
    if not 0 <= opcode <= 255:
        raise ContractError("opcode must be a byte")
    if length is None:
        length = len(data)
    if length < 0 or length > 8:
        raise ContractError("instruction length must be between 0 and 8")
    result: dict[str, Any] = {
        "schema": "Instruction",
        "schema_version": SCHEMA_VERSION,
        "cpu": cpu,
        "address": hex_addr(parse_address(address_value)),
        "bytes_b64": bytes_b64(data),
        "bytes_hex": data.hex(),
        "opcode": opcode,
        "mnemonic": mnemonic,
        "address_mode": address_mode or "unknown",
        "length": length,
        "control_flow": control_flow,
        "ambiguous": bool(ambiguous),
        "state_context": dict(state_context or {}),
        "effects": dict(effects or {}),
        "targets": dict(targets or {"resolved": [], "unresolved": []}),
        "memory_access": [dict(item) for item in (memory_access or [])],
        "evidence": [dict(item) for item in (evidence_records or [])],
    }
    if operands is None:
        result["operands"] = []
    elif isinstance(operands, str):
        result["operands"] = [operands]
    else:
        result["operands"] = list(operands)
    if disassembly is not None:
        result["disassembly"] = disassembly
    return result


def trace_event(
    *,
    sequence: int,
    cpu: str,
    address_value: int | str,
    raw: bytes | str | Mapping[str, Any],
    decoded: Mapping[str, Any] | None = None,
    before: Mapping[str, Any] | None = None,
    after: Mapping[str, Any] | None = None,
    frame: int | None = None,
    cycle_before: int | None = None,
    cycle_after: int | None = None,
    master_clock: int | None = None,
    reads: Sequence[Mapping[str, Any]] | None = None,
    writes: Sequence[Mapping[str, Any]] | None = None,
    control_target: Mapping[str, Any] | None = None,
    interrupt: Mapping[str, Any] | None = None,
    evidence_records: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sequence < 0:
        raise ContractError("trace sequence must be non-negative")
    result: dict[str, Any] = {
        "schema": "TraceEvent",
        "schema_version": SCHEMA_VERSION,
        "sequence": sequence,
        "cpu": cpu,
        "address": hex_addr(parse_address(address_value)),
        "bytes_b64": bytes_b64(raw),
        "bytes_hex": bytes_hex(raw),
        "before": dict(before or {"boundary": "pre_execution"}),
        "after": dict(after or {"boundary": "post_execution"}),
        "reads": [dict(item) for item in (reads or [])],
        "writes": [dict(item) for item in (writes or [])],
        "evidence": [dict(item) for item in (evidence_records or [])],
    }
    optional = {
        "decoded": decoded,
        "frame": frame,
        "cycle_before": cycle_before,
        "cycle_after": cycle_after,
        "master_clock": master_clock,
        "control_target": control_target,
        "interrupt": interrupt,
    }
    result.update({key: value for key, value in optional.items() if value is not None})
    return result


def function(
    *,
    id: str,
    cpu: str,
    entry: int | str,
    evidence_records: Sequence[dict[str, Any]] | None = None,
    confidence: float | None = None,
    ranges: Sequence[Mapping[str, Any]] | None = None,
    callers: Sequence[str] | None = None,
    callees: Sequence[str] | None = None,
    flags: Sequence[str] | None = None,
    registers: Sequence[str] | None = None,
    stack_usage: Mapping[str, Any] | None = None,
    memory_dependencies: Sequence[Mapping[str, Any]] | None = None,
    hardware_interactions: Sequence[Mapping[str, Any]] | None = None,
    execution_frequency: int | None = None,
    coverage: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": "Function",
        "schema_version": SCHEMA_VERSION,
        "id": id,
        "cpu": cpu,
        "entry": hex_addr(parse_address(entry)),
        "confidence": _confidence("heuristic", confidence),
        "ranges": [dict(item) for item in (ranges or [])],
        "callers": sorted(set(callers or [])),
        "callees": sorted(set(callees or [])),
        "flags": sorted(set(flags or [])),
        "registers": sorted(set(registers or [])),
        "stack_usage": dict(stack_usage or {}),
        "memory_dependencies": [dict(item) for item in (memory_dependencies or [])],
        "hardware_interactions": [dict(item) for item in (hardware_interactions or [])],
        "execution_frequency": execution_frequency,
        "coverage": dict(coverage or {}),
        "evidence": [dict(item) for item in (evidence_records or [])],
    }


def basic_block(
    *,
    id: str,
    function_id: str | None,
    start: int | str,
    end: int | str,
    instructions: Sequence[int | str] | None = None,
    successors: Sequence[str] | None = None,
    predecessors: Sequence[str] | None = None,
    cpu_state_in: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": "BasicBlock",
        "schema_version": SCHEMA_VERSION,
        "id": id,
        "function_id": function_id,
        "start": hex_addr(parse_address(start)),
        "end": hex_addr(parse_address(end)),
        "instructions": [hex_addr(parse_address(item)) for item in (instructions or [])],
        "successors": sorted(set(successors or [])),
        "predecessors": sorted(set(predecessors or [])),
        "cpu_state_in": dict(cpu_state_in or {}),
    }


def graph_edge(
    *,
    source: str,
    target: str,
    kind: str,
    evidence_records: Sequence[dict[str, Any]] | None = None,
    label: str | None = None,
    unresolved: bool = False,
) -> dict[str, Any]:
    if kind not in EDGE_KINDS:
        raise ContractError(f"invalid graph edge kind: {kind}")
    result: dict[str, Any] = {
        "schema": "GraphEdge",
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "target": target,
        "kind": kind,
        "unresolved": bool(unresolved),
        "evidence": [dict(item) for item in (evidence_records or [])],
    }
    if label is not None:
        result["label"] = label
    return result


def cross_reference(
    *,
    source: int | str,
    target: int | str | None,
    access: str,
    cpu: str,
    function_id: str | None = None,
    evidence_records: Sequence[dict[str, Any]] | None = None,
    unresolved_expression: str | None = None,
    space: str | None = None,
) -> dict[str, Any]:
    if access not in ACCESS_KINDS:
        raise ContractError(f"invalid access kind: {access}")
    result: dict[str, Any] = {
        "schema": "CrossReference",
        "schema_version": SCHEMA_VERSION,
        "source": hex_addr(parse_address(source)),
        "target": hex_addr(parse_address(target)) if target is not None else None,
        "access": access,
        "cpu": cpu,
        "function_id": function_id,
        "evidence": [dict(item) for item in (evidence_records or [])],
    }
    if unresolved_expression is not None:
        result["unresolved_expression"] = unresolved_expression
    if space is not None:
        result["space"] = space
    return result


def symbol(
    *,
    id: str,
    kind: str,
    name: str,
    cpu: str | None = None,
    address_value: int | str | None = None,
    space: str | None = None,
    value: str | int | bool | None = None,
    comment: str | None = None,
    evidence_records: Sequence[dict[str, Any]] | None = None,
    revision: int = 1,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": "Symbol",
        "schema_version": SCHEMA_VERSION,
        "id": id,
        "kind": kind,
        "name": name,
        "revision": revision,
        "evidence": [dict(item) for item in (evidence_records or [])],
        "metadata": dict(metadata or {}),
    }
    optional = {
        "cpu": cpu,
        "address": hex_addr(parse_address(address_value)) if address_value is not None else None,
        "space": space,
        "value": value,
        "comment": comment,
    }
    result.update({key: item for key, item in optional.items() if item is not None})
    return result


def memory_region(
    *,
    name: str,
    cpu: str,
    start: int | str,
    end: int | str,
    space: str,
    aliases: Sequence[str] | None = None,
    hardware: bool = False,
    mapping_source: str = "inferred",
    note: str | None = None,
) -> dict[str, Any]:
    start_value, end_value = parse_address(start), parse_address(end)
    if end_value < start_value:
        raise ContractError("region end precedes start")
    result: dict[str, Any] = {
        "schema": "MemoryRegion",
        "schema_version": SCHEMA_VERSION,
        "name": name,
        "cpu": cpu,
        "start": hex_addr(start_value),
        "end": hex_addr(end_value),
        "size": end_value - start_value + 1,
        "space": space,
        "hardware": bool(hardware),
        "mapping_source": mapping_source,
    }
    if aliases:
        result["aliases"] = sorted(set(aliases))
    if note:
        result["note"] = note
    return result


def ir_node(
    *,
    id: str,
    op: str,
    operands: Sequence[Any] | None = None,
    width: int | None = None,
    signed: bool | None = None,
    address_space: str | None = None,
    provenance: Sequence[int | str] | None = None,
    opaque: bool = False,
    unresolved: bool = False,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if width is not None and width not in (1, 8, 16, 24, 32, 64):
        raise ContractError("unsupported operand width")
    result: dict[str, Any] = {
        "schema": "IRNode",
        "schema_version": SCHEMA_VERSION,
        "id": id,
        "op": op,
        "operands": list(operands or []),
        "provenance": [str(item) for item in (provenance or [])],
        "opaque": bool(opaque),
        "unresolved": bool(unresolved),
        "metadata": dict(metadata or {}),
    }
    optional = {"width": width, "signed": signed, "address_space": address_space}
    result.update({key: value for key, value in optional.items() if value is not None})
    return result


def ir_function(
    *,
    function_id: str,
    cpu: str,
    nodes: Sequence[Mapping[str, Any]],
    entry: int | str,
    cfg: Mapping[str, Any] | None = None,
    unresolved: Sequence[str] | None = None,
) -> dict[str, Any]:
    return {
        "schema": "IntermediateRepresentation",
        "schema_version": SCHEMA_VERSION,
        "function_id": function_id,
        "cpu": cpu,
        "entry": hex_addr(parse_address(entry)),
        "nodes": [dict(node) for node in nodes],
        "cfg": dict(cfg or {}),
        "unresolved": sorted(set(unresolved or [])),
    }


def snapshot(
    *,
    id: str,
    project_id: str,
    inputs: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]] | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": "AnalysisSnapshot",
        "schema_version": SCHEMA_VERSION,
        "id": id,
        "project_id": project_id,
        "inputs": dict(inputs),
        "input_hash": hash_canonical(inputs),
        "evidence": [dict(item) for item in (evidence or [])],
    }
    if note is not None:
        result["note"] = note
    return result


def artifact_ref(
    *,
    artifact_id: str,
    kind: str,
    media_type: str,
    relative_path: str,
    sha256: str,
    size: int,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if relative_path.startswith("/") or ".." in relative_path.split("/"):
        raise ContractError("artifact path must be managed and relative")
    return {
        "schema": "ArtifactReference",
        "schema_version": SCHEMA_VERSION,
        "artifact_id": artifact_id,
        "kind": kind,
        "mediaType": media_type,
        "relative_path": relative_path,
        "sha256": sha256,
        "size": size,
        "metadata": dict(metadata or {}),
    }


def structured_error(
    code: str,
    message: str,
    *,
    details: Mapping[str, Any] | None = None,
    recoverable: bool = False,
) -> dict[str, Any]:
    if code not in ERROR_CODES:
        raise ContractError(f"unknown error code: {code}")
    result: dict[str, Any] = {
        "schema": "StructuredError",
        "schema_version": SCHEMA_VERSION,
        "code": code,
        "message": message,
        "recoverable": bool(recoverable),
    }
    if details:
        result["details"] = dict(details)
    return result


def hash_canonical(value: Any) -> str:
    """Stable SHA-256 over JSON with sorted keys and deterministic separators."""
    return hash_bytes(
        json_dumps(value).encode("utf-8")
    )


def json_dumps(value: Any) -> str:
    import json

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def paginate(items: Sequence[Any], offset: int = 0, limit: int = 100, *, max_limit: int = 1000) -> dict[str, Any]:
    if offset < 0 or limit < 1 or limit > max_limit:
        raise ContractError(f"offset must be >= 0 and limit must be 1..{max_limit}")
    total = len(items)
    page = list(items[offset:offset + limit])
    next_offset = offset + len(page)
    result: dict[str, Any] = {
        "schema": "Page",
        "schema_version": SCHEMA_VERSION,
        "items": page,
        "offset": offset,
        "limit": limit,
        "total": total,
    }
    if next_offset < total:
        result["next_offset"] = next_offset
    return result


def tool_result(
    data: Any,
    *,
    provenance: Sequence[Mapping[str, Any]] | None = None,
    partial: bool = False,
    limitations: Sequence[str] | None = None,
    warnings: Sequence[str] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": "ToolResult",
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "status": "partial" if partial else "ok",
        "data": data,
        "provenance": [dict(item) for item in (provenance or [])],
    }
    if limitations:
        result["limitations"] = sorted(set(limitations))
    if warnings:
        result["warnings"] = sorted(set(warnings))
    return result


def iter_hex_addresses(values: Iterable[int]) -> list[str]:
    return [hex_addr(value) for value in values]
