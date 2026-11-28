"""Architecture-neutral IR operands and node vocabulary.

The IR is a deliberately small, SSA-like instruction list.  Every node is a
``contracts.ir_node`` record, so all nodes carry a schema, explicit operand
width/signedness where applicable, an address space where applicable, and
provenance back to decoded instruction addresses/sequences.

Operand forms are normalized dictionaries:

* ``{"kind": "ref", "id": "n0004"}`` -- value produced by another IR node.
* ``{"kind": "const", "value": 5, "width": 8, "signed": false}`` -- literal.
* ``{"kind": "reg", "name": "A", "width": 8}`` -- architectural register read.
* ``{"kind": "flag", "name": "C"}`` -- architectural flag read.
* ``{"kind": "addr", "value": "0x008000", "space": "data", "mode": "abs"}``.
* ``{"kind": "cond", "op": "eq", "left": ..., "right": ...}``.
* ``{"kind": "expr", "text": "(d,x)"}`` -- unresolved expression, never guessed.

Names such as ``A``, ``X`` and ``C`` come from the decoded instruction or the
CPU contract; the IR does not invent higher-level variable names.
"""

from __future__ import annotations

from typing import Any, Mapping

from .. import contracts

# Pure value-producing operations.
VALUE_OPS = frozenset({
    "const", "reg_read", "flag_read", "mem_read", "add", "sub", "and", "or",
    "xor", "not", "shl", "shr", "rol", "ror", "cmp", "bcd_adjust",
    "sign_extend", "zero_extend", "truncate", "call_result",
})
# Operations that change observable machine state.
EFFECT_OPS = frozenset({
    "reg_write", "flag_write", "mem_write", "stack_push", "stack_pop",
    "side_effect", "nop",
})
CONTROL_OPS = frozenset({
    "label", "branch_cond", "jump", "call", "return", "interrupt", "halt",
})
OPAQUE_OPS = frozenset({"opaque", "unresolved"})
ALL_OPS = frozenset().union(VALUE_OPS, EFFECT_OPS, CONTROL_OPS, OPAQUE_OPS)

HARDWARE_SPACES = frozenset({
    "hardware", "hw", "io", "mmio", "snesio", "spcio", "spcdsp", "ppu",
    "apu", "dsp", "registers",
})

FLAG_NAMES = frozenset({"N", "V", "P", "B", "D", "I", "Z", "C", "E"})


def node_id(index: int) -> str:
    """Stable node identifier derived from generation order."""
    return f"n{index:04d}"


def mask_for(width: int | None) -> int | None:
    if width is None:
        return None
    return (1 << width) - 1


def parse_number(value: Any) -> int | None:
    """Parse a numeric token without coercing booleans or guessing expressions."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    negative = text.startswith("-")
    if text[:1] in ("+", "-"):
        text = text[1:]
    text = text.lstrip("#")
    try:
        if text.startswith("$"):
            number = int(text[1:], 16)
        elif text.startswith("%"):
            number = int(text[1:], 2)
        elif text.lower().startswith("0x"):
            number = int(text[2:], 16)
        else:
            number = int(text, 10)
    except ValueError:
        return None
    return -number if negative else number


def canonical_address(value: Any) -> str | None:
    """Return a canonical contract address for a numeric token, if possible."""
    number = parse_number(value)
    if number is None or number < 0:
        return None
    try:
        return contracts.hex_addr(number)
    except contracts.ContractError:
        return None


def ref(target: str) -> dict[str, Any]:
    return {"kind": "ref", "id": target}


def const(value: int, width: int | None = None, signed: bool = False) -> dict[str, Any]:
    mask = mask_for(width)
    stored = value & mask if mask is not None else value
    result: dict[str, Any] = {"kind": "const", "value": stored, "signed": bool(signed)}
    if width is not None:
        result["width"] = width
    return result


def reg(name: str, width: int | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"kind": "reg", "name": name}
    if width is not None:
        result["width"] = width
    return result


def flag(name: str) -> dict[str, Any]:
    return {"kind": "flag", "name": name}


def addr(value: Any, space: str | None = None, mode: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"kind": "addr", "value": canonical_address(value) or str(value)}
    if space is not None:
        result["space"] = space
    if mode is not None:
        result["mode"] = mode
    return result


def condition(op: str, left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "cond", "op": op, "left": left, "right": right}


def expression(text: str) -> dict[str, Any]:
    return {"kind": "expr", "text": text}


def is_hardware_space(space: Any) -> bool:
    if not isinstance(space, str):
        return False
    return space.strip().lower() in HARDWARE_SPACES


def provenance_for(instruction: Mapping[str, Any], index: int) -> list[str]:
    """Collect all available provenance tokens for one decoded instruction."""
    tokens: list[str] = []
    address = instruction.get("address")
    if isinstance(address, str) and address:
        tokens.append(address)
    sequence = instruction.get("sequence")
    if isinstance(sequence, int) and not isinstance(sequence, bool):
        tokens.append(f"seq:{sequence}")
    tokens.append(f"index:{index}")
    return list(dict.fromkeys(tokens))


def is_pure_op(op: str) -> bool:
    """True for nodes whose removal cannot change observable state."""
    return op in {
        "const", "reg_read", "flag_read", "mem_read", "add", "sub", "and",
        "or", "xor", "not", "shl", "shr", "rol", "ror", "sign_extend",
        "zero_extend", "truncate", "call_result", "nop",
    }


def requires_environment(op: str) -> bool:
    """True for nodes whose execution cannot be folded away locally."""
    return op in {
        "cmp", "bcd_adjust", "reg_write", "flag_write", "mem_write",
        "stack_push", "stack_pop", "side_effect", "label", "branch_cond",
        "jump", "call", "return", "interrupt", "halt", "opaque", "unresolved",
    }
