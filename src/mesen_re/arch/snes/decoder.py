"""Deterministic one-instruction and bounded-sweep 65C816 decoder.

The decoder never reads memory other than ``context.data``: indirect pointers,
interrupt handler addresses and return addresses are therefore reported as
unresolved rather than guessed.  Variable-length immediates require explicit
``e`` and ``m``/``x`` (or ``p``) state; missing or inconsistent state raises
:class:`~mesen_re.arch.base.DecodeFailure`.

Addressing formulas follow Bruce Clark, "65C816 Opcodes":
http://www.6502.org/tutorials/65c816opcodes.html (fetched 2026-11-28).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import Any

from ... import contracts
from ..base import CpuDecoder, DecodeContext, DecodeFailure
from .disassembly import format_instruction
from .opcodes import OPCODES
from .vectors import NATIVE_VECTORS, EMULATION_VECTORS

_ADDR_MAX = 0xFFFFFF
_FLAG_BITS = {"n": 0x80, "v": 0x40, "m": 0x20, "x": 0x10, "d": 0x08, "i": 0x04, "z": 0x02, "c": 0x01}
_PC_WRAP = 0xFFFF
_NO_OPERAND = {"implied", "accumulator"}
_STORE_MNEMONICS = {"STA", "STX", "STY", "STZ"}
_LOAD_MNEMONICS = {"LDA", "LDX", "LDY"}
_RMW_MNEMONICS = {"ASL", "LSR", "ROL", "ROR", "INC", "DEC"}
_NEW_INSTRUCTIONS = {"PEI", "PER", "JSL", "MVN", "MVP"}  # not 65C02 "old" instructions
_BRANCH_CONDITIONS = {
    "BPL": ("n", 0), "BMI": ("n", 1),
    "BVC": ("v", 0), "BVS": ("v", 1),
    "BCC": ("c", 0), "BCS": ("c", 1),
    "BNE": ("z", 0), "BEQ": ("z", 1),
}


def _addr(value: int) -> str:
    """Canonical 24-bit SNES address string used in decoder-produced fields."""
    return contracts.hex_addr(value, width=6)


def _int_state(value: Any, name: str, maximum: int) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise DecodeFailure(f"{name} must be an integer, not bool")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        try:
            number = int(value.strip(), 0)
        except ValueError as exc:
            raise DecodeFailure(f"invalid {name}: {value!r}") from exc
    else:
        raise DecodeFailure(f"invalid {name} type: {type(value).__name__}")
    if number < 0 or number > maximum:
        raise DecodeFailure(f"{name} outside 0..{maximum}")
    return number


def normalise_state(state: Mapping[str, Any] | None) -> dict[str, Any]:
    """Resolve m/x/e deterministically from explicit state or the P byte."""
    if state is None:
        state = {}
    if not isinstance(state, Mapping):
        raise DecodeFailure("state must be a mapping")

    e_value = state.get("e")
    if e_value is None and "mode" in state:
        mode = str(state["mode"]).lower()
        if mode in ("emulation", "native"):
            e_value = 1 if mode == "emulation" else 0
    e = _int_state(e_value, "e", 1)
    if e is None:
        raise DecodeFailure(
            "emulation flag e is required to resolve 65C816 instruction width"
        )

    p = _int_state(state.get("p"), "p", 0xFF)
    m_value = state.get("m")
    x_value = state.get("x")
    m: int | None
    x: int | None
    if e == 1:
        m, x = 1, 1
        if m_value is not None and _int_state(m_value, "m", 1) != 1:
            raise DecodeFailure("m=0 is impossible in emulation mode")
        if x_value is not None and _int_state(x_value, "x", 1) != 1:
            raise DecodeFailure("x=0 is impossible in emulation mode")
    else:
        if m_value is not None:
            m = _int_state(m_value, "m", 1)
            if p is not None and m != ((p >> 5) & 1):
                raise DecodeFailure("state m disagrees with P bit 5")
        elif p is not None:
            m = (p >> 5) & 1
        else:
            raise DecodeFailure("m flag or P byte is required in native mode")
        if x_value is not None:
            x = _int_state(x_value, "x", 1)
            if p is not None and x != ((p >> 4) & 1):
                raise DecodeFailure("state x disagrees with P bit 4")
        elif p is not None:
            x = (p >> 4) & 1
        else:
            raise DecodeFailure("x flag or P byte is required in native mode")

    result: dict[str, Any] = {"e": e, "m": m, "x": x, "p": p}
    for name in ("c", "d", "n", "v", "z", "i"):
        if name in state and state[name] is not None:
            result[name] = _int_state(state[name], name, 1)
        elif p is not None:
            result[name] = (p >> _FLAG_BITS[name]) & 1
        else:
            result[name] = None
    for name, maximum in (
        ("pb", 0xFF), ("db", 0xFF), ("sp", 0xFFFF),
        ("index_x", 0xFFFF), ("index_y", 0xFFFF),
    ):
        result[name] = _int_state(state.get(name), name, maximum)
    direct = state.get("direct", state.get("dp"))
    result["direct"] = _int_state(direct, "direct", 0xFFFF)
    return result


def _length(entry: Mapping[str, Any], state: Mapping[str, Any]) -> int:
    lengths = entry["length"]
    if entry["width_dependency"] == "m":
        return lengths["native_wide"] if state["m"] == 0 else lengths["native_narrow"]
    if entry["width_dependency"] == "x":
        return lengths["native_wide"] if state["x"] == 0 else lengths["native_narrow"]
    return int(lengths["native_narrow"])


def _signed8(value: int) -> int:
    return value - 0x100 if value & 0x80 else value


def _parse_operand(
    entry: Mapping[str, Any],
    raw: bytes,
    state: Mapping[str, Any],
    address: int,
) -> dict[str, Any]:
    mode = str(entry["address_mode"])
    operand: dict[str, Any] = {"kind": mode, "raw_hex": raw.hex(), "width_bits": 8}
    if mode in _NO_OPERAND:
        return operand
    low = raw[1]
    operand["low"] = low
    value16 = low | (raw[2] << 8) if len(raw) >= 3 else None
    value24 = low | (raw[2] << 8) | (raw[3] << 16) if len(raw) >= 4 else None

    if mode == "immediate":
        dependency = entry["width_dependency"]
        mnemonic = entry["mnemonic"]
        if dependency == "m":
            bits = 16 if state["m"] == 0 else 8
        elif dependency == "x":
            bits = 16 if state["x"] == 0 else 8
        elif mnemonic in {"PEA", "PER"}:
            bits = 16
        else:
            bits = 8
        operand["width_bits"] = bits
        operand["value"] = value16 if bits == 16 else low
        return operand
    if mode == "relative8":
        offset = _signed8(low)
        operand.update(signed_offset=offset, width_bits=8)
        # PC wraps at the program-bank boundary before the displacement is applied.
        operand["target"] = (((address + 2) & _PC_WRAP) + offset) & _PC_WRAP
        return operand
    if mode == "relative16":
        assert value16 is not None
        operand.update(value=value16, width_bits=16)
        operand["target"] = (((address + 3) & _PC_WRAP) + value16) & _PC_WRAP
        return operand
    if mode == "source_destination":
        operand.update(dest_bank=low, source_bank=raw[2], width_bits=8)
        return operand
    if mode.startswith("long"):
        operand.update(value=value24, width_bits=24)
        return operand
    if mode.startswith("absolute"):
        operand.update(value=value16, width_bits=16)
        return operand
    # Direct and stack-relative families use the low operand byte only.
    return operand


def _direct_base(
    state: Mapping[str, Any],
    low: int,
    index: int = 0,
    *,
    new_instruction: bool,
) -> tuple[int | None, list[str]]:
    d = state["direct"]
    if d is None:
        return None, ["D register not supplied; direct-page address unresolved"]
    if state["e"] == 1 and (d & 0xFF) == 0 and not new_instruction:
        return (d & 0xFF00) | ((low + index) & 0xFF), [
            "emulation page-wrap direct address (DL=00, 65C02-era instruction)"
        ]
    return (d + low + index) & 0xFFFF, []


def _banked(bank: int | None, offset: int | None) -> int | None:
    if bank is None or offset is None:
        return None
    return (bank << 16) | offset


def _effective_address(
    entry: Mapping[str, Any],
    operand: Mapping[str, Any],
    state: Mapping[str, Any],
) -> dict[str, Any]:
    """Resolve addresses that need no external memory, and list pointer reads."""
    mode = str(entry["address_mode"])
    mnemonic = str(entry["mnemonic"])
    notes: list[str] = []
    address: int | None = None
    pointers: list[int | None] = []
    control = mnemonic in {"JMP", "JSR", "JSL"}
    new = mnemonic in _NEW_INSTRUCTIONS
    index_x, index_y = state["index_x"], state["index_y"]

    if mode in _NO_OPERAND or mode in {"immediate", "relative8", "relative16", "source_destination"}:
        return {"address": None, "pointers": [], "notes": notes}

    if mode in {"direct", "direct_indexed_x", "direct_indexed_y"}:
        index = None
        if mode == "direct_indexed_x":
            index = index_x
        elif mode == "direct_indexed_y":
            index = index_y
        if index is None and mode != "direct":
            notes.append("index register not supplied; effective address unresolved")
        address, extra = _direct_base(
            state, int(operand["low"]), index or 0, new_instruction=new
        )
        notes.extend(extra)
    elif mode in {"direct_indirect", "direct_indexed_x_indirect", "direct_indirect_indexed_y"}:
        index = index_x if mode == "direct_indexed_x_indirect" else 0
        pointer, extra = _direct_base(
            state, int(operand["low"]), index or 0, new_instruction=new
        )
        notes.extend(extra)
        if pointer is None:
            notes.append("index/D state missing; pointer address unresolved")
        else:
            pointers = [pointer, (pointer + 1) & 0xFFFF]
    elif mode in {"direct_indirect_long", "direct_indirect_long_indexed_y"}:
        pointer, extra = _direct_base(state, int(operand["low"]), 0, new_instruction=new)
        notes.extend(extra)
        if pointer is not None:
            pointers = [pointer, (pointer + 1) & 0xFFFF, (pointer + 2) & 0xFFFF]
    elif mode in {"absolute", "absolute_indexed_x", "absolute_indexed_y"}:
        bank = state["pb"] if control else state["db"]
        offset = int(operand["value"])
        if mode == "absolute_indexed_x":
            if index_x is None:
                notes.append("X register not supplied; effective address unresolved")
            else:
                offset += index_x
        elif mode == "absolute_indexed_y":
            if index_y is None:
                notes.append("Y register not supplied; effective address unresolved")
            else:
                offset += index_y
        if bank is None:
            notes.append("PB not supplied" if control else "DB not supplied")
        address = _banked(bank, offset & _ADDR_MAX) if offset is not None else None
    elif mode in {"absolute_indirect", "absolute_indirect_long", "absolute_indexed_x_indirect"}:
        offset = int(operand["value"])
        if mode == "absolute_indexed_x_indirect":
            if index_x is None:
                notes.append("X register not supplied; pointer address unresolved")
            else:
                offset = (offset + index_x) & 0xFFFF
            bank = state["pb"]
            if bank is None:
                notes.append("PB not supplied; pointer bank unresolved")
            if bank is not None:
                pointers = [
                    _banked(bank, offset),
                    _banked(bank, (offset + 1) & 0xFFFF),
                ]
        else:
            count = 3 if mode == "absolute_indirect_long" else 2
            pointers = [(offset + step) & 0xFFFF for step in range(count)]
            notes.append("pointer is confined to bank 0")
    elif mode in {"long", "long_indexed_x"}:
        address = int(operand["value"])
        if mode == "long_indexed_x":
            if index_x is None:
                address = None
                notes.append("X register not supplied; effective address unresolved")
            else:
                address = (address + index_x) & _ADDR_MAX
    elif mode == "stack_relative":
        if state["sp"] is None:
            notes.append("S register not supplied; stack-relative address unresolved")
        else:
            address = (state["sp"] + int(operand["low"])) & 0xFFFF
    elif mode == "stack_relative_indirect_indexed_y":
        if state["sp"] is None:
            notes.append("S register not supplied; pointer address unresolved")
        else:
            pointer = (state["sp"] + int(operand["low"])) & 0xFFFF
            pointers = [pointer, (pointer + 1) & 0xFFFF]
    else:  # pragma: no cover - every documented mode is handled above
        notes.append(f"unhandled addressing mode: {mode}")

    return {"address": address, "pointers": [p for p in pointers if p is not None], "notes": notes}


def _access_kind(mnemonic: str) -> str:
    if mnemonic in _STORE_MNEMONICS:
        return "write"
    if mnemonic in _LOAD_MNEMONICS:
        return "read"
    if mnemonic in _RMW_MNEMONICS:
        return "read_write"
    return "read"


def _memory_access(
    entry: Mapping[str, Any],
    resolved: Mapping[str, Any],
    state: Mapping[str, Any],
) -> list[dict[str, Any]]:
    mnemonic = str(entry["mnemonic"])
    mode = str(entry["address_mode"])
    if mode in _NO_OPERAND or mode in {"immediate", "relative8", "relative16", "source_destination"}:
        return []
    kind = _access_kind(mnemonic)
    width = 2 if (state["m"] == 0 and mnemonic not in {"LDX", "LDY", "STX", "STY"}) or (
        state["x"] == 0 and mnemonic in {"LDX", "LDY", "STX", "STY"}
    ) else 1
    accesses: list[dict[str, Any]] = []
    if resolved["address"] is not None:
        accesses.append({
            "schema": "MemoryAccess",
            "role": "data",
            "access": kind,
            "space": "bank0" if mode.startswith(("direct", "stack")) else "banked",
            "address": _addr(int(resolved["address"])),
            "width_bytes": width,
        })
    for pointer in resolved["pointers"]:
        accesses.append({
            "schema": "MemoryAccess",
            "role": "pointer",
            "access": "read",
            "space": "bank0_or_program_bank",
            "address": _addr(int(pointer)),
            "width_bytes": 1,
        })
    if not accesses:
        accesses.append({
            "schema": "MemoryAccess",
            "role": "data",
            "access": kind,
            "space": "unknown",
            "address": None,
            "unresolved_reason": "; ".join(resolved["notes"]) or "address not supplied",
        })
    return accesses


def _targets(
    entry: Mapping[str, Any],
    operand: Mapping[str, Any],
    resolved: Mapping[str, Any],
    state: Mapping[str, Any],
    fallthrough: int,
    length: int,
) -> dict[str, Any]:
    resolved_targets: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    mnemonic = str(entry["mnemonic"])
    mode = str(entry["address_mode"])
    address = int(operand.get("target", 0))
    if mode in {"relative8", "relative16"}:
        # Branches wrap within the 16-bit program-bank offset before PB is applied.
        target = _banked(state["pb"], address & 0xFFFF)
        if target is None:
            unresolved.append({
                "kind": "branch",
                "offset16": address,
                "reason": "PB not supplied",
            })
        else:
            resolved_targets.append({
                "kind": "branch",
                "address": _addr(target),
                "offset16": address,
                "signed_offset": operand.get("signed_offset"),
                "bank": state["pb"],
            })
    elif mnemonic in {"JMP", "JSR", "JSL"}:
        if mode == "long":
            resolved_targets.append({
                "kind": "jump_long" if mnemonic == "JMP" else "call_long",
                "address": _addr(int(operand["value"])),
            })
        elif mode in {"absolute", "absolute_indexed_x"}:
            bank = state["pb"]
            offset: int | None = int(operand["value"])
            if mode == "absolute_indexed_x":
                if state["index_x"] is None:
                    unresolved.append({"kind": "call_indirect", "reason": "X not supplied"})
                    offset = None
                else:
                    offset = (offset + state["index_x"]) & 0xFFFF
            target = _banked(bank, offset) if offset is not None else None
            if target is None:
                unresolved.append({"kind": "jump", "reason": "PB or X not supplied"})
            else:
                resolved_targets.append({
                    "kind": "call" if mnemonic == "JSR" else "jump",
                    "address": _addr(target),
                    "bank": bank,
                })
        else:
            for pointer in resolved["pointers"]:
                unresolved.append({
                    "kind": "indirect_jump",
                    "pointer_address": _addr(int(pointer)),
                    "reason": "indirect pointer bytes are not in the instruction",
                })
    elif entry["control_flow"] == "interrupt":
        vector_name = "COP" if mnemonic == "COP" else "BRK"
        table = EMULATION_VECTORS if state["e"] else NATIVE_VECTORS
        vector_address = table[vector_name]
        resolved_targets.append({
            "kind": "interrupt_vector",
            "address": _addr(vector_address),
            "name": vector_name,
        })
        unresolved.append({
            "kind": "interrupt_handler",
            "reason": "handler address requires vector-table memory",
        })
    elif entry["control_flow"] == "return":
        unresolved.append({
            "kind": "return",
            "reason": "return address is pulled from stack",
        })
    return {
        "resolved": resolved_targets,
        "unresolved": unresolved,
        "fallthrough": _addr(fallthrough),
        "fallthrough_length": length,
    }


def _operand_strings(entry: Mapping[str, Any], operand: Mapping[str, Any]) -> list[str]:
    mode = str(entry["address_mode"])
    if mode in _NO_OPERAND:
        return []
    low = int(operand.get("low", 0))
    value = int(operand.get("value", 0)) if operand.get("value") is not None else 0
    if mode == "immediate":
        digits = 4 if operand["width_bits"] == 16 else 6 if operand["width_bits"] == 24 else 2
        return [f"#${value:0{digits}X}"]
    if mode in {"relative8", "relative16"}:
        return [f"${int(operand['target']):04X}"]
    if mode == "source_destination":
        return [f"#${int(operand['dest_bank']):02X},#${int(operand['source_bank']):02X}"]
    if mode in {"direct", "direct_indexed_x", "direct_indexed_y"}:
        suffix = ",X" if mode.endswith("_x") else ",Y" if mode.endswith("_y") else ""
        return [f"${low:02X}{suffix}"]
    if mode == "direct_indirect":
        return [f"(${low:02X})"]
    if mode == "direct_indexed_x_indirect":
        return [f"(${low:02X},X)"]
    if mode == "direct_indirect_indexed_y":
        return [f"(${low:02X}),Y"]
    if mode == "direct_indirect_long":
        return [f"[${low:02X}]"]
    if mode == "direct_indirect_long_indexed_y":
        return [f"[${low:02X}],Y"]
    if mode == "stack_relative":
        return [f"${low:02X},S"]
    if mode == "stack_relative_indirect_indexed_y":
        return [f"(${low:02X},S),Y"]
    if mode in {"absolute", "absolute_indexed_x", "absolute_indexed_y"}:
        suffix = ",X" if mode.endswith("_x") else ",Y" if mode.endswith("_y") else ""
        return [f"${value:04X}{suffix}"]
    if mode == "absolute_indirect":
        return [f"(${value:04X})"]
    if mode == "absolute_indexed_x_indirect":
        return [f"(${value:04X},X)"]
    if mode == "absolute_indirect_long":
        return [f"[${value:04X}]"]
    if mode in {"long", "long_indexed_x"}:
        return [f"${value:06X}{',X' if mode.endswith('_x') else ''}"]
    return [f"${low:02X}"]


def _state_after(
    entry: Mapping[str, Any], operand: Mapping[str, Any], state: Mapping[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    after = dict(state)
    notes: list[str] = []
    mnemonic = str(entry["mnemonic"])
    if mnemonic in {"REP", "SEP"}:
        mask = int(operand.get("value", 0))
        if state["e"] == 0:
            m_mask, x_mask = mask & 0x20, mask & 0x10
            if mnemonic == "REP":
                after["m"] = state["m"] & (1 if not m_mask else 0)
                after["x"] = state["x"] & (1 if not x_mask else 0)
                new_p = state["p"] & ~m_mask & ~x_mask if state["p"] is not None else None
            else:
                after["m"] = state["m"] | (1 if m_mask else 0)
                after["x"] = state["x"] | (1 if x_mask else 0)
                new_p = state["p"] | m_mask | x_mask if state["p"] is not None else None
            after["p"] = new_p
            if after["x"] == 1:
                notes.append("XH/YH forced to 00 while x=1")
        else:
            after["m"], after["x"] = 1, 1
            notes.append("m/x bits cannot change in emulation mode")
        notes.append("state_after reflects architectural P bits; flags not observable from bytes")
    elif mnemonic == "XCE":
        carry = state["c"]
        if carry is None:
            after["e"] = None
            notes.append("XCE carry unknown; E after instruction is ambiguous")
            if state["e"] == 0:
                after["m"] = None
                after["x"] = None
                after["p"] = None
        else:
            after["e"] = carry
            if carry == 1:
                # Entering emulation forces the effective m/x flags to 1.
                after["m"] = 1
                after["x"] = 1
        after["c"] = state["e"]
        if state["p"] is not None and after["p"] is not None:
            new_p = (state["p"] & ~0x01) | state["e"]
            if carry == 1:
                new_p |= 0x30
            after["p"] = new_p
        notes.append("XCE exchanges C with E")
    elif mnemonic in {"PLP", "RTI"}:
        for key in ("e", "m", "x", "p", "c", "d", "n", "v", "z", "i"):
            after[key] = None
        notes.append("processor status is pulled from stack; value not supplied")
    return after, notes


class SnesDecoder(CpuDecoder):
    """Stateless deterministic decoder for the WDC 65C816."""

    cpu = "snes"

    def __init__(self) -> None:
        self._opcodes = OPCODES

    def opcode_table(self) -> dict[int, dict[str, Any]]:
        return deepcopy(OPCODES)

    def decode(self, context: DecodeContext) -> dict[str, Any]:
        """Decode exactly one instruction from supplied bytes and state."""
        address = context.address
        if isinstance(address, bool) or not isinstance(address, int):
            raise DecodeFailure("address must be an integer", code="invalid_arguments")
        if not 0 <= address <= _ADDR_MAX:
            raise DecodeFailure("address outside 24-bit space", code="invalid_arguments")
        data = bytes(context.data)
        if not data:
            raise DecodeFailure(
                f"no bytes supplied at {_addr(address)}",
                code="invalid_instruction_boundary",
            )
        opcode = data[0]
        entry = self._opcodes[opcode]
        state = normalise_state(context.state)
        length = _length(entry, state)
        if len(data) < length:
            raise DecodeFailure(
                f"opcode ${opcode:02X} needs {length} bytes, got {len(data)}",
                code="invalid_instruction_boundary",
            )
        raw = data[:length]
        operand = _parse_operand(entry, raw, state, address)
        fallthrough = (address + length) & _ADDR_MAX
        resolved = _effective_address(entry, operand, state)
        after, after_notes = _state_after(entry, operand, state)
        targets = _targets(entry, operand, resolved, state, fallthrough, length)

        annotations = list(resolved["notes"]) + list(after_notes)
        if context.physical_offset is not None:
            annotations.append(f"physical offset {_addr(context.physical_offset)}")
        if targets["unresolved"]:
            annotations.append("unresolved operands are not guessed")
        mode = str(entry["address_mode"])
        width_bits = (
            16 if entry["width_dependency"] == "m" and state["m"] == 0
            else 16 if entry["width_dependency"] == "x" and state["x"] == 0
            else 16 if entry["mnemonic"] in {"PEA", "PER"} and mode == "immediate"
            else 8
        )
        state_context: dict[str, Any] = {
            "state_before": {
                key: state[key]
                for key in ("e", "m", "x", "p", "pb", "db", "direct", "sp", "index_x", "index_y", "c", "d")
            },
            "state_after": after,
            "operand": operand,
            "effective_address": (
                _addr(resolved["address"]) if resolved["address"] is not None else None
            ),
            "pointer_addresses": [_addr(item) for item in resolved["pointers"]],
            "width_bits": width_bits,
            "region": context.region,
            "source": context.source,
            "annotations": annotations,
        }
        effects: dict[str, Any] = {
            "semantic_id": entry["semantic_id"],
            "register_effects": deepcopy(entry["register_effects"]),
            "flag_effects": deepcopy(entry["flags"]),
            "width_bits": width_bits,
            "control_flow": entry["control_flow"],
        }
        if entry["mnemonic"] in _BRANCH_CONDITIONS:
            flag, expected = _BRANCH_CONDITIONS[entry["mnemonic"]]
            effects["condition"] = {"flag": flag, "equals": expected}
        if entry["control_flow"] == "interrupt":
            effects["vector"] = next(
                (item for item in targets["resolved"] if item["kind"] == "interrupt_vector"), None
            )
        record = contracts.instruction(
            cpu="snes",
            address_value=address,
            raw=raw,
            opcode=opcode,
            mnemonic=str(entry["mnemonic"]),
            operands=_operand_strings(entry, operand),
            address_mode=mode,
            length=length,
            state_context=state_context,
            effects=effects,
            control_flow=str(entry["control_flow"]),
            targets=targets,
            memory_access=_memory_access(entry, resolved, state),
            evidence_records=[
                contracts.evidence(
                    "static_deduction",
                    "mesen_re.arch.snes.decoder",
                    detail=(
                        f"opcode ${opcode:02X}; bytes supplied by caller "
                        f"(source={context.source}); no emulator state read"
                    ),
                )
            ],
        )
        record["disassembly"] = format_instruction(record)
        return record

    def decode_stream(
        self,
        data: bytes | bytearray | Sequence[int],
        address: int,
        state: Mapping[str, Any],
        count: int,
    ) -> dict[str, Any]:
        """Decode up to ``count`` contiguous instructions with one evolving state."""
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 65536:
            raise DecodeFailure("count must be an integer in 1..65536", code="invalid_arguments")
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= _ADDR_MAX:
            raise DecodeFailure("address must be a 24-bit integer", code="invalid_arguments")
        payload = bytes(data)
        records: list[dict[str, Any]] = []
        cursor = 0
        current_state: dict[str, Any] = dict(state)
        stop_reason = "count_reached"
        stop_detail: dict[str, Any] = {"requested": count}
        for index in range(count):
            instruction_address = address + cursor
            if instruction_address > _ADDR_MAX:
                stop_reason = "address_space_end"
                stop_detail = {
                    "index": index,
                    "address": _addr(min(instruction_address, _ADDR_MAX)),
                    "reason": "linear sweep reached the end of the 24-bit address space",
                }
                break
            context = DecodeContext(
                address=instruction_address,
                data=payload[cursor:],
                state=current_state,
                source="decode_stream",
            )
            try:
                record = self.decode(context)
            except DecodeFailure as exc:
                stop_reason = (
                    "truncated_operand" if exc.code == "invalid_instruction_boundary" else "ambiguous_state"
                )
                stop_detail = {
                    "index": index,
                    "address": _addr(instruction_address),
                    "code": exc.code,
                    "message": exc.message,
                }
                break
            records.append(record)
            cursor += record["length"]
            after = record["state_context"]["state_after"]
            current_state = {key: value for key, value in after.items() if value is not None}
            if any(after.get(key) is None for key in ("e", "m", "x")):
                stop_reason = "ambiguous_state_after"
                stop_detail = {
                    "index": index,
                    "address": record["address"],
                    "reason": "next instruction width depends on unknown m/x/e",
                }
                break
        return {
            "schema": "SnesDecodeStream",
            "schema_version": contracts.SCHEMA_VERSION,
            "cpu": "snes",
            "start_address": _addr(address),
            "requested": count,
            "decoded": len(records),
            "bytes_consumed": cursor,
            "next_address": _addr((address + cursor) & _ADDR_MAX),
            "records": records,
            "stop_reason": stop_reason,
            "stop_detail": stop_detail,
            "complete": stop_reason == "count_reached" and len(records) == count,
            "state_out": current_state,
        }


def decode_stream(
    data: bytes | bytearray | Sequence[int],
    address: int,
    state: Mapping[str, Any],
    count: int,
) -> dict[str, Any]:
    """Module-level convenience wrapper around :meth:`SnesDecoder.decode_stream`."""
    return SnesDecoder().decode_stream(data, address, state, count)
