"""Stable semantic effects for decoded SPC700 instructions.

`semantic_effects` turns a decoded `Instruction` contract into an explicit,
machine-readable effect record.  It is deliberately conservative: effects that
depend on unavailable runtime state (for example a conditional branch flag or a
pointer value) stay unresolved rather than being guessed.  Hardware register
accesses are reported as opaque effects because their consequences depend on
DSP/timer/control state outside the instruction stream.
"""

from __future__ import annotations

from typing import Any, Mapping

from ...contracts import SCHEMA_VERSION
from .opcodes import OPCODES

_SCHEMA = "SpcSemanticEffects"
_HARDWARE_KINDS = {"hardware", "dsp", "port", "timer"}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _memory_effects(
    instruction: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (reads, writes, opaque hardware effects) for memory accesses."""
    reads: list[dict[str, Any]] = []
    writes: list[dict[str, Any]] = []
    hardware: list[dict[str, Any]] = []
    for item in instruction.get("memory_access", []):
        if not isinstance(item, Mapping):
            continue
        access = str(item.get("access", "read"))
        target: dict[str, Any] = {
            "kind": "memory",
            "role": item.get("role", "operand"),
            "space": item.get("space", "aram"),
            "access": access,
            "width": item.get("width", 1),
        }
        if "logical" in item:
            target["address"] = item["logical"]
        if "value" in item:
            target["value"] = item["value"]
        if "note" in item:
            target["note"] = item["note"]
        if access in ("read", "read_write"):
            reads.append(dict(target))
        if access in ("write", "read_write"):
            writes.append(dict(target))
        hint = item.get("memory_hint")
        if isinstance(hint, Mapping) and hint.get("kind") in _HARDWARE_KINDS:
            hardware.append(
                {
                    "kind": "hardware_register",
                    "name": hint.get("name", "unknown"),
                    "register_kind": hint.get("kind"),
                    "address": item.get("logical"),
                    "direction": access,
                    "detail": hint.get("detail", ""),
                    "opaque": True,
                }
            )
    return reads, writes, hardware


def semantic_effects(instruction: Mapping[str, Any]) -> dict[str, Any]:
    """Describe reads, writes, flags, stack, control and opaque hardware effects."""
    if "opcode" not in instruction:
        raise ValueError("instruction must be a decoded Instruction contract")
    opcode = int(instruction["opcode"])
    if opcode not in OPCODES:
        raise ValueError(f"unknown SPC700 opcode: {opcode}")
    info = OPCODES[opcode]
    state_context = instruction.get("state_context") or {}
    if not isinstance(state_context, Mapping):
        state_context = {}

    memory_reads, memory_writes, hardware = _memory_effects(instruction)

    flags_read = [{"kind": "flag", "name": name} for name in info.flags_read]
    flags_written = [{"kind": "flag", "name": name} for name in info.flags_written]
    register_reads = [
        {"kind": "register", "name": name} for name in info.registers_read
    ]
    register_writes = [
        {"kind": "register", "name": name} for name in info.registers_written
    ]
    reads = register_reads + flags_read + memory_reads
    writes = register_writes + flags_written + memory_writes

    stack_push: list[dict[str, Any]] = [
        {"kind": "stack", "name": name, "direction": "write"}
        for name in info.stack_push
    ]
    stack_pop: list[dict[str, Any]] = [
        {"kind": "stack", "name": name, "direction": "read"}
        for name in info.stack_pop
    ]
    stack = {
        "push": stack_push,
        "pop": stack_pop,
        "depth_delta": len(info.stack_pop) - len(info.stack_push),
    }
    for item in instruction.get("memory_access", []):
        if isinstance(item, Mapping) and item.get("space") == "stack":
            record = {
                "kind": "stack",
                "name": item.get("value"),
                "slot": item.get("slot"),
                "direction": item.get("access"),
                "width": item.get("width", 1),
            }
            if "logical" in item:
                record["address"] = item["logical"]
            if item.get("access") == "write":
                stack_push.append(record)
            elif item.get("access") == "read":
                stack_pop.append(record)

    control = {
        "flow": info.control_flow,
        "condition": info.condition,
        "targets": dict(
            instruction.get("targets") or {"resolved": [], "unresolved": []}
        ),
        "fallthrough": (state_context.get("state_after") or {}).get("PC")
        if isinstance(state_context.get("state_after"), Mapping)
        else None,
    }

    if info.control_flow == "halt":
        hardware.append(
            {
                "kind": "clock_halt",
                "name": info.mnemonic.lower(),
                "detail": "clocked SPC700 execution stops until reset; timers/DSP continue",
                "opaque": True,
            }
        )
    if info.mnemonic == "BRK":
        hardware.append(
            {
                "kind": "interrupt_vector",
                "name": "brk_vector",
                "address": "0xFFDE",
                "detail": "vector is supplied by ARAM; B=1 and I=0 after dispatch",
                "opaque": True,
            }
        )
    if any(item.get("name") in ("dsp_address", "dsp_data") for item in hardware):
        hardware.append(
            {
                "kind": "dsp_register_access",
                "name": "dsp_port_behaviour",
                "detail": "DSP read/write side effects and address auto-increment depend on DSP state",
                "opaque": True,
            }
        )

    opaque = list(hardware)
    if info.mnemonic in ("MUL", "DIV", "DAA", "DAS", "XCN"):
        opaque.append(
            {
                "kind": "arithmetic_helper",
                "name": info.mnemonic.lower(),
                "detail": info.operation,
                "opaque": False,
            }
        )

    return {
        "schema": _SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "opcode": opcode,
        "mnemonic": info.mnemonic,
        "semantic_id": info.semantic_id,
        "operation": info.operation,
        "condition": info.condition,
        "category": info.category,
        "reads": reads,
        "writes": writes,
        "flags_read": [name for name in info.flags_read],
        "flags_written": [name for name in info.flags_written],
        "registers_read": [name for name in info.registers_read],
        "registers_written": [name for name in info.registers_written],
        "stack": stack,
        "control": control,
        "hardware": hardware,
        "opaque": opaque,
        "memory_reads": memory_reads,
        "memory_writes": memory_writes,
        "ambiguous": bool(state_context.get("ambiguous_state", [])),
    }


__all__ = ["semantic_effects"]
