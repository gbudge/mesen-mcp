"""Deterministic 65C816 semantic effects for A8's IR translation.

``semantic_effects`` describes reads, writes, flag/register effects, stack
traffic, control flow, arithmetic mode and explicit opaque hardware effects for
every opcode.  Values that require memory not present in the instruction are
never invented: they are listed in ``opaque`` and/or the instruction's
``unresolved`` target list.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ...errors import AnalysisError
from .opcodes import OPCODES

_INDEX_MNEMONICS = {"LDX", "LDY", "STX", "STY", "CPX", "CPY", "INX", "INY", "DEX", "DEY"}
_ACC_MNEMONICS = {
    "ADC", "SBC", "AND", "ORA", "EOR", "CMP", "BIT", "TRB", "TSB",
    "ASL", "LSR", "ROL", "ROR", "INC", "DEC",
}
_LOGIC = {"AND", "ORA", "EOR"}
_COMPARE = {"CMP", "CPX", "CPY"}
_SHIFT = {"ASL", "LSR", "ROL", "ROR"}
_INCDEC = {"INC", "DEC", "INX", "INY", "DEX", "DEY"}
_BRANCH_FLAGS = {
    "BPL": ("n", 0), "BMI": ("n", 1),
    "BVC": ("v", 0), "BVS": ("v", 1),
    "BCC": ("c", 0), "BCS": ("c", 1),
    "BNE": ("z", 0), "BEQ": ("z", 1),
}
_PUSH_SPECS: dict[str, tuple[str, int | str]] = {
    "PHA": ("A", "accumulator"), "PHX": ("X", "index"), "PHY": ("Y", "index"),
    "PHP": ("P", 8), "PHB": ("DB", 8), "PHK": ("PB", 8), "PHD": ("D", 16),
    "PEA": ("immediate", 16), "PER": ("displacement", 16), "PEI": ("pointer", 16),
}
_PULL_SPECS: dict[str, tuple[str, int | str]] = {
    "PLA": ("A", "accumulator"), "PLX": ("X", "index"), "PLY": ("Y", "index"),
    "PLP": ("P", 8), "PLB": ("DB", 8), "PLD": ("D", 16),
}


def _bits(record: Mapping[str, Any], entry: Mapping[str, Any]) -> int:
    dependency = entry["width_dependency"]
    if dependency == "m":
        return 16 if int(record["state_context"]["state_before"].get("m", 1)) == 0 else 8
    if dependency == "x":
        return 16 if int(record["state_context"]["state_before"].get("x", 1)) == 0 else 8
    value = record.get("state_context", {}).get("width_bits")
    return int(value) if value in (8, 16) else 8


def _reg(name: str, width: int, *, value: Any = None) -> dict[str, Any]:
    item: dict[str, Any] = {"kind": "register", "name": name, "width": width}
    if value is not None:
        item["value"] = value
    return item


def _stack_bytes(specs: list[tuple[str, Any]]) -> int:
    """Sum resolved stack item widths; specs are bit widths or byte counts."""
    return sum(int(spec) // 8 for _, spec in specs if isinstance(spec, int))


def _stack_effect(
    e: int,
    pushes: list[tuple[str, Any]],
    pulls: list[tuple[str, Any]],
    *,
    order: str | None = None,
    total_bytes: int | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    count = total_bytes if total_bytes is not None else _stack_bytes(pushes) + _stack_bytes(pulls)
    result: dict[str, Any] = {
        "pushes": [{"name": name, "width_bytes": (spec if isinstance(spec, int) else 8) // 8}
                   for name, spec in pushes],
        "pulls": [{"name": name, "width_bytes": (spec if isinstance(spec, int) else 8) // 8}
                  for name, spec in pulls],
        "bytes": count,
        "wrap": "emulation_page1" if e else "native_16bit",
        "notes": list(notes or []),
    }
    if order:
        result["order"] = order
    return result


def semantic_effects(instruction: dict[str, Any]) -> dict[str, Any]:
    """Return deterministic effects for a decoded instruction record."""
    if not isinstance(instruction, Mapping) or "opcode" not in instruction:
        raise AnalysisError("invalid_arguments", "semantic_effects expects an instruction record")
    opcode = int(instruction["opcode"])
    if opcode not in OPCODES:
        raise AnalysisError("invalid_arguments", f"unknown opcode {opcode}")
    entry = OPCODES[opcode]
    mnemonic = str(entry["mnemonic"])
    mode = str(entry["address_mode"])
    width = _bits(instruction, entry)
    state_before = instruction.get("state_context", {}).get("state_before", {})
    e_value, m_value, x_value = (state_before.get(key) for key in ("e", "m", "x"))
    e = 0 if e_value is None else int(e_value)
    m = 1 if m_value is None else int(m_value)
    x = 1 if x_value is None else int(x_value)
    d_flag = state_before.get("d")

    flag_tokens = dict(entry["flags"])
    result: dict[str, Any] = {
        "schema": "SnesSemanticEffects",
        "schema_version": 1,
        "cpu": "snes",
        "opcode": opcode,
        "semantic_id": entry["semantic_id"],
        "mnemonic": mnemonic,
        "address_mode": mode,
        "width": width,
        "reads": [],
        "writes": [],
        "flags": {
            "modified": [bit for bit, token in flag_tokens.items() if token != "unchanged"],
            "set": [bit for bit, token in flag_tokens.items() if token == "1"],
            "clear": [bit for bit, token in flag_tokens.items() if token == "0"],
            "from_result": [
                bit for bit, token in flag_tokens.items()
                if token in {"m", "x", "*", "affected"}
            ],
            "from_operand": (
                ["n", "v", "m", "x", "d", "i", "z", "c"]
                if mnemonic in {"REP", "SEP"} else []
            ),
            "from_stack": (
                ["n", "v", "m", "x", "d", "i", "z", "c"]
                if mnemonic in {"PLP", "RTI"} else []
            ),
            "detail": flag_tokens,
        },
        "stack": {"pushes": [], "pulls": [], "bytes": 0, "wrap": "emulation_page1" if e else "native_16bit"},
        "control": {
            "kind": entry["control_flow"],
            "targets": instruction.get("targets", {}),
            "fallthrough": instruction.get("targets", {}).get("fallthrough"),
        },
        "arithmetic": {},
        "opaque": [],
        "memory_access": [dict(item) for item in instruction.get("memory_access", [])],
        "state_after": dict(
            instruction.get("state_context", {}).get("state_after", {})
        ),
    }
    reads: list[dict[str, Any]] = result["reads"]
    writes: list[dict[str, Any]] = result["writes"]
    opaque: list[str] = result["opaque"]

    for access in instruction.get("memory_access", []):
        item = dict(access)
        if item.get("role") == "pointer":
            reads.append({"kind": "memory_pointer", "address": item.get("address"),
                          "width": item.get("width_bytes", 1)})
            opaque.append("indirect_pointer_value_not_supplied")
        elif item.get("role") == "data":
            kind = item.get("access", "read")
            if kind in {"read", "read_write"}:
                reads.append({"kind": "memory", "address": item.get("address"),
                              "width": item.get("width_bytes", 1), "space": item.get("space")})
            if kind in {"write", "read_write"}:
                writes.append({"kind": "memory", "address": item.get("address"),
                               "width": item.get("width_bytes", 1), "space": item.get("space")})

    operand = instruction.get("state_context", {}).get("operand", {})
    if operand.get("kind") == "immediate":
        reads.append({
            "kind": "immediate",
            "value": operand.get("value"),
            "width": operand.get("width_bits", 8),
        })

    # Register widths come from m/x state, not from the instruction's operand
    # width; PHA/PLA and other register-only opcodes have no width-bearing operand.
    acc_width = 16 if m == 0 else 8
    index_width = 16 if x == 0 else 8
    reg_width = index_width if mnemonic in _INDEX_MNEMONICS else acc_width

    _ALU = _LOGIC | {"ADC", "SBC", "CMP", "CPX", "CPY", "BIT", "TRB", "TSB",
                    "ASL", "LSR", "ROL", "ROR", "INC", "DEC"}
    if mnemonic in _ALU:
        reg_name = "X" if mnemonic == "CPX" else "Y" if mnemonic == "CPY" else "A"
        reg_w = acc_width if reg_name == "A" else reg_width
        if mode == "accumulator":
            # Memory-form RMW operands are described by memory_access, not A.
            reads.append(_reg("A", reg_w))
            writes.append(_reg("A", reg_w))
        elif mnemonic in _COMPARE or mnemonic == "BIT":
            reads.append(_reg(reg_name, reg_w))
        elif mnemonic in {"TRB", "TSB"}:
            # A is a mask; the memory operand is read/written, A itself is not.
            reads.append(_reg("A", reg_w))
        elif mnemonic in _LOGIC | {"ADC", "SBC"}:
            reads.append(_reg("A", reg_w))
            writes.append(_reg("A", reg_w))
        _add_arithmetic(result, mnemonic, width, d_flag, opaque)

    if mnemonic in {"LDA", "LDX", "LDY"}:
        name = mnemonic[2]
        writes.append(_reg(name, reg_width))
        result["arithmetic"] = {"operation": "load", "width": reg_width, "signed": False}
    elif mnemonic in {"STA", "STX", "STY"}:
        name = mnemonic[2]
        reads.append(_reg(name, reg_width))
        result["arithmetic"] = {"operation": "store", "width": reg_width, "signed": False}
    elif mnemonic == "STZ":
        result["arithmetic"] = {"operation": "store_zero", "width": width, "signed": False}
    elif mnemonic in {"INX", "INY", "DEX", "DEY"}:
        name = mnemonic[1]
        reads.append(_reg(name, reg_width))
        writes.append(_reg(name, reg_width))
        result["arithmetic"] = {
            "operation": "increment" if mnemonic.startswith("I") else "decrement",
            "width": reg_width, "signed": False, "carry_used": False,
            "bcd": {"enabled": False, "note": "increments/decrements are binary"},
        }

    if mnemonic in _PUSH_SPECS:
        name, spec = _PUSH_SPECS[mnemonic]
        resolved_spec = spec
        if spec == "accumulator":
            resolved_spec = acc_width
        elif spec == "index":
            resolved_spec = index_width
        push_width = int(resolved_spec) // 8
        if name in {"A", "X", "Y", "P", "DB", "PB", "D"}:
            reads.append(_reg(name, push_width * 8))
        elif name == "immediate":
            reads.append({"kind": "immediate", "value": operand.get("value"), "width": push_width * 8})
        elif name == "displacement":
            reads.append({"kind": "relative_displacement", "width": push_width * 8})
            opaque.append("per_relative_result_requires_pc")
        elif name == "pointer":
            reads.append({"kind": "memory_pointer", "address": None, "width": 16})
            opaque.append("indirect_pointer_value_not_supplied")
        result["stack"] = _stack_effect(e, [(name, int(resolved_spec))], [], total_bytes=push_width)
        result["arithmetic"] = {"operation": "push", "width": push_width * 8, "signed": False}

    if mnemonic in _PULL_SPECS:
        name, spec = _PULL_SPECS[mnemonic]
        resolved_spec = acc_width if spec == "accumulator" else index_width if spec == "index" else int(spec)
        pull_width = resolved_spec // 8
        if name in {"A", "X", "Y", "P", "DB", "D"}:
            writes.append(_reg(name, resolved_spec))
        result["stack"] = _stack_effect(e, [], [(name, resolved_spec)], total_bytes=pull_width)
        if name == "P":
            opaque.append("processor_status_from_stack")
        result["arithmetic"] = {"operation": "pull", "width": resolved_spec, "signed": False}

    if mnemonic in {"JSR", "JSL", "RTS", "RTL", "BRK", "COP", "RTI"}:
        _add_call_interrupt_stack(result, mnemonic, e, width, opaque)

    if mnemonic in {
        "TAX", "TAY", "TXA", "TYA", "TSX", "TXS", "TXY", "TYX",
        "TCD", "TDC", "TCS", "TSC", "XBA", "XCE",
    }:
        _add_transfer(result, mnemonic, acc_width, index_width, x, e, state_before.get("c"), opaque)

    if mnemonic in {"CLC", "CLD", "CLI", "CLV", "SEC", "SED", "SEI", "REP", "SEP"}:
        if mnemonic in {"REP", "SEP"}:
            result["arithmetic"] = {
                "operation": "clear_bits" if mnemonic == "REP" else "set_bits",
                "width": 8, "signed": False, "mask_source": "immediate",
            }
        else:
            result["arithmetic"] = {
                "operation": "flag_set_clear", "width": 1, "signed": False,
            }

    if mnemonic in _BRANCH_FLAGS or mnemonic in {"BRA", "BRL"}:
        flag, expected = _BRANCH_FLAGS.get(mnemonic, (None, None))
        result["control"].update({
            "condition": {"flag": flag, "equals": expected} if flag else None,
            "branch_wrap": "program_bank_16bit",
        })
        if instruction.get("targets", {}).get("unresolved"):
            opaque.append("branch_target_bank_unresolved")
    elif mnemonic in {"JMP", "JSR", "JSL"}:
        result["control"]["indirect"] = mode.startswith(("absolute_indirect", "absolute_indexed_x_indirect"))
        if instruction.get("targets", {}).get("unresolved"):
            opaque.append("indirect_pointer_value_not_supplied")
    elif mnemonic == "BRK" or mnemonic == "COP":
        opaque.append("interrupt_handler_address_from_vector_table")
    elif mnemonic in {"RTI", "RTS", "RTL"}:
        opaque.append("return_address_from_stack")
    elif mnemonic in {"WAI", "STP"}:
        result["control"]["halt"] = True
        opaque.append("hardware_wait_or_stop_state")

    if mnemonic in {"MVN", "MVP"}:
        reads.extend([_reg("A", 16), _reg("X", reg_width), _reg("Y", reg_width)])
        writes.extend([_reg("A", 16), _reg("X", reg_width), _reg("Y", reg_width)])
        result["arithmetic"] = {
            "operation": "block_transfer",
            "width": 8,
            "signed": False,
            "direction": "up" if mnemonic == "MVN" else "down",
            "length_source": "A",
            "bank_wrap": "source_and_destination_bank_local",
        }
        opaque.append("block_transfer_length_and_data_from_registers")
    elif mnemonic == "WDM":
        opaque.append("reserved_opcode_signature_byte_ignored")
    elif mnemonic == "XBA" and d_flag is None:
        opaque.append("flags_from_swap_require_result_width")

    result["opaque"] = list(dict.fromkeys(opaque))
    return result


def _RMW_MNEMONICS_SET() -> set[str]:
    return {"ASL", "LSR", "ROL", "ROR", "INC", "DEC"}


def _add_arithmetic(
    result: dict[str, Any], mnemonic: str, width: int, d_flag: Any, opaque: list[str]
) -> None:
    if mnemonic in {"ADC", "SBC"}:
        if d_flag is None:
            bcd_enabled: bool | None = None
            opaque.append("decimal_mode_flag_unknown")
        else:
            bcd_enabled = bool(d_flag)
        result["arithmetic"] = {
            "operation": "add_with_carry" if mnemonic == "ADC" else "subtract_with_carry",
            "width": width,
            "carry_in": True,
            "signed": {
                "interpretation": "two_complement",
                "overflow_flag": "v",
                "note": "V is set for signed overflow of the width-bit result",
            },
            "unsigned": {
                "interpretation": "binary_magnitude",
                "carry_flag": "c",
                "carry_threshold": 1 << width,
            },
            "bcd": {
                "enabled": bcd_enabled,
                "mode": "packed_bcd_digit_pairs",
                "note": "65C816 sets N/Z/C from the BCD result; V is not meaningful in decimal mode",
            },
        }
    elif mnemonic in _COMPARE:
        result["arithmetic"] = {
            "operation": "compare_binary",
            "width": width,
            "signed": False,
            "carry_means": "register >= operand",
            "bcd": {"enabled": False, "note": "comparisons are always binary"},
        }
    elif mnemonic in {"AND", "ORA", "EOR"}:
        result["arithmetic"] = {
            "operation": {"AND": "bitwise_and", "ORA": "bitwise_or", "EOR": "bitwise_xor"}[mnemonic],
            "width": width, "signed": False,
        }
    elif mnemonic == "BIT":
        immediate = result["address_mode"] == "immediate"
        result["arithmetic"] = {
            "operation": "bitwise_test", "width": width, "signed": False,
            "immediate": immediate,
            "note": "immediate BIT updates Z only; other modes also update N and V",
        }
    elif mnemonic in {"TRB", "TSB"}:
        result["arithmetic"] = {
            "operation": "test_and_reset_bits" if mnemonic == "TRB" else "test_and_set_bits",
            "width": width, "signed": False,
        }
    elif mnemonic in _SHIFT:
        result["arithmetic"] = {
            "operation": "shift" if mnemonic in {"ASL", "LSR"} else "rotate",
            "direction": "left" if mnemonic in {"ASL", "ROL"} else "right",
            "width": width, "signed": False,
            "carry_role": "shifted_in_from_carry" if mnemonic in {"ROL", "ROR"} else "shifted_out_to_carry",
        }
    elif mnemonic in _INCDEC:
        result["arithmetic"] = {
            "operation": "increment" if mnemonic in {"INC", "INX", "INY"} else "decrement",
            "width": width, "signed": False, "carry_used": False,
            "bcd": {"enabled": False, "note": "increments/decrements are binary"},
        }


def _add_call_interrupt_stack(
    result: dict[str, Any], mnemonic: str, e: int, width: int, opaque: list[str]
) -> None:
    if mnemonic == "JSR":
        result["stack"] = _stack_effect(e, [("PCH", 8), ("PCL", 8)], [], order="PCH,PCL")
        result["arithmetic"] = {"operation": "call", "width": 16, "signed": False}
    elif mnemonic == "JSL":
        result["stack"] = _stack_effect(e, [("PB", 8), ("PCH", 8), ("PCL", 8)], [], order="PB,PCH,PCL")
        result["arithmetic"] = {"operation": "long_call", "width": 24, "signed": False}
    elif mnemonic == "RTS":
        result["stack"] = _stack_effect(e, [], [("PCL", 8), ("PCH", 8)], order="PCL,PCH")
        result["arithmetic"] = {"operation": "return", "width": 16, "signed": False}
    elif mnemonic == "RTL":
        result["stack"] = _stack_effect(e, [], [("PCL", 8), ("PCH", 8), ("PB", 8)], order="PCL,PCH,PB")
        result["arithmetic"] = {"operation": "long_return", "width": 24, "signed": False}
    elif mnemonic in {"BRK", "COP"}:
        pushes = [("PCH", 8), ("PCL", 8), ("P", 8)]
        total = 3
        order = "PCH,PCL,P"
        if e == 0:
            pushes.insert(0, ("PB", 8))
            total = 4
            order = "PB,PCH,PCL,P"
        result["stack"] = _stack_effect(e, pushes, [], order=order, total_bytes=total)
        result["arithmetic"] = {
            "operation": "software_interrupt", "width": 16, "signed": False,
            "signature_byte_skipped": True,
        }
    elif mnemonic == "RTI":
        pulls = [("P", 8), ("PCH", 8), ("PCL", 8)]
        total = 3
        order = "P,PCH,PCL"
        if e == 0:
            pulls.append(("PB", 8))
            total = 4
            order = "P,PCH,PCL,PB"
        result["stack"] = _stack_effect(e, [], pulls, order=order, total_bytes=total)
        result["arithmetic"] = {"operation": "interrupt_return", "width": 16, "signed": False}


def _add_transfer(
    result: dict[str, Any],
    mnemonic: str,
    width: int,
    reg_width: int,
    x: int,
    e: int,
    carry: Any,
    opaque: list[str],
) -> None:
    table = {
        "TAX": (("A", width), ("X", 16 if x == 0 else 8)),
        "TAY": (("A", width), ("Y", 16 if x == 0 else 8)),
        "TXA": (("X", 16 if x == 0 else 8), ("A", width)),
        "TYA": (("Y", 16 if x == 0 else 8), ("A", width)),
        "TSX": (("S", 16), ("X", 16 if x == 0 else 8)),
        "TXS": (("X", 16 if x == 0 else 8), ("S", 16)),
        "TXY": (("X", 16 if x == 0 else 8), ("Y", 16 if x == 0 else 8)),
        "TYX": (("Y", 16 if x == 0 else 8), ("X", 16 if x == 0 else 8)),
        "TCD": (("A", 16), ("D", 16)),
        "TDC": (("D", 16), ("A", 16)),
        "TCS": (("A", 16), ("S", 16)),
        "TSC": (("S", 16), ("A", 16)),
        "XBA": (("A", 16), ("A", 16)),
        "XCE": (("C", 1), ("E", 1)),
    }
    source, target = table[mnemonic]
    result["reads"].append(_reg(source[0], source[1]))
    result["writes"].append(_reg(target[0], target[1]))
    result["arithmetic"] = {
        "operation": "register_transfer", "width": source[1], "signed": False,
        "truncation": "source_value_truncated_to_target_width" if source[1] > target[1] else None,
    }
    if mnemonic == "TXS":
        result["arithmetic"]["emulation_s_high"] = 0x01 if e else None
    if mnemonic == "XCE":
        result["arithmetic"]["operation"] = "exchange_carry_and_emulation"
        if carry is None:
            opaque.append("carry_for_e_exchange_unknown")
    if mnemonic == "XBA":
        result["arithmetic"]["note"] = "swaps accumulator B and A bytes"


__all__ = ["semantic_effects"]
