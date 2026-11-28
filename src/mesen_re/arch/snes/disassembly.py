"""Canonical human-readable 65C816 disassembly from instruction records.

All operands use ``$`` prefixed hex.  Missing or unresolved fields are rendered
as explicit ``; ...`` annotations rather than silently defaulted.
"""

from __future__ import annotations

from typing import Any, Mapping


def _hex(value: Any, digits: int) -> str:
    if isinstance(value, bool) or not isinstance(value, int):
        return "?"
    return f"${value:0{digits}X}"


def format_instruction(record: Mapping[str, Any]) -> str:
    """Return one canonical assembly line for a contracts.Instruction record."""
    mnemonic = str(record.get("mnemonic", "???"))
    operands = record.get("operands", [])
    if isinstance(operands, str):
        operands = [operands]
    operand_text = ", ".join(str(item) for item in operands)
    text = f"{mnemonic} {operand_text}".rstrip()

    annotations: list[str] = []
    context = record.get("state_context", {})
    if isinstance(context, Mapping):
        annotations.extend(str(item) for item in context.get("annotations", []))
        operand = context.get("operand", {})
        if isinstance(operand, Mapping):
            mode = str(operand.get("kind", ""))
            if mode in {"absolute_indirect", "absolute_indirect_long", "absolute_indexed_x_indirect",
                        "direct_indirect", "direct_indirect_long", "direct_indirect_indexed_y",
                        "direct_indirect_long_indexed_y", "stack_relative_indirect_indexed_y"}:
                annotations.append("pointer value not supplied")
    targets = record.get("targets", {})
    if isinstance(targets, Mapping) and targets.get("unresolved"):
        annotations.append("target unresolved")
    if record.get("ambiguous"):
        annotations.append("ambiguous")

    # Remove duplicate annotations while preserving the deterministic order.
    seen: set[str] = set()
    unique: list[str] = []
    for item in annotations:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    if unique:
        text += " ; " + "; ".join(unique)
    return text


def format_operand(operand: Mapping[str, Any]) -> str:
    """Format a decoder operand descriptor as a canonical operand string.

    Kept public for callers that need to re-render operands without carrying a
    full instruction record.
    """
    kind = str(operand.get("kind", "unknown"))
    low = operand.get("low")
    value = operand.get("value")
    width = int(operand.get("width_bits") or 8)
    digits = 4 if width == 16 else 6 if width == 24 else 2
    if kind == "immediate":
        return "#" + _hex(value, digits)
    if kind == "relative8" or kind == "relative16":
        target = operand.get("target")
        return _hex(target if target is not None else low, 4 if kind == "relative8" else 4)
    if kind == "source_destination":
        return f"#{_hex(operand.get('dest_bank'), 2)},#{_hex(operand.get('source_bank'), 2)}"
    indexers = {
        "direct_indexed_x": ",X",
        "direct_indexed_y": ",Y",
        "absolute_indexed_x": ",X",
        "absolute_indexed_y": ",Y",
        "long_indexed_x": ",X",
        "stack_relative": ",S",
    }
    suffix = indexers.get(kind, "")
    if kind in {"direct", "direct_indexed_x", "direct_indexed_y", "stack_relative"}:
        base = _hex(low, 2)
    elif kind in {"long", "long_indexed_x"}:
        base = _hex(value, 6)
    elif kind in {"absolute", "absolute_indexed_x", "absolute_indexed_y",
                  "absolute_indirect", "absolute_indirect_long", "absolute_indexed_x_indirect"}:
        base = _hex(value, 4)
    else:
        base = _hex(low, 2)
    if kind == "absolute_indexed_x_indirect":
        return f"({base},X)"
    if kind == "stack_relative_indirect_indexed_y":
        return f"({base},S),Y"
    if kind in {"direct_indirect", "direct_indexed_x_indirect", "absolute_indirect"}:
        base = f"({base})"
    elif kind in {"direct_indirect_long", "absolute_indirect_long"}:
        base = f"[{base}]"
    if kind == "direct_indirect_indexed_y":
        return f"({base}),Y"
    if kind == "direct_indirect_long_indexed_y":
        return f"[{base}],Y"
    return base + suffix
