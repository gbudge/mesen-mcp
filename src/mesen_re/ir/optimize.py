"""Conservative IR optimizer: constant folding and dead-operation elimination.

Safety rules:

* Only pure operations with explicit widths are folded.  Operations that read
  flags/carry, memory-mapped hardware, or unknown state are never folded.
* Hardware reads/writes, opaque and unresolved nodes, calls, branches, stack
  operations and all state writes are never deleted.
* Every transformation is recorded with the provenance of its source node.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Mapping

from .. import contracts
from ..errors import AnalysisError
from . import model

FOLDABLE = frozenset({
    "add", "sub", "and", "or", "xor", "not", "shl", "shr", "rol", "ror",
    "truncate", "sign_extend", "zero_extend",
})
NEVER_DELETE = frozenset({
    "cmp", "bcd_adjust", "reg_write", "flag_write", "mem_write", "stack_push",
    "stack_pop", "side_effect", "label", "branch_cond", "jump", "call",
    "return", "interrupt", "halt", "opaque", "unresolved",
})


def _validate_ir(ir: Any) -> dict:
    if not isinstance(ir, Mapping) or ir.get("schema") != "IntermediateRepresentation":
        raise AnalysisError("invalid_arguments", "ir must be an IntermediateRepresentation contract record")
    nodes = ir.get("nodes")
    if not isinstance(nodes, list) or not all(isinstance(node, Mapping) for node in nodes):
        raise AnalysisError("invalid_arguments", "ir.nodes must be a list of IRNode records")
    ids = [str(node.get("id")) for node in nodes]
    if len(ids) != len(set(ids)):
        raise AnalysisError("invalid_arguments", "ir node ids must be unique")
    return {
        "schema": "IntermediateRepresentation",
        "schema_version": ir.get("schema_version", 1),
        "function_id": ir.get("function_id"),
        "cpu": ir.get("cpu"),
        "entry": ir.get("entry"),
        "nodes": [dict(node) for node in nodes],
        "cfg": dict(ir.get("cfg") or {}),
        "unresolved": list(ir.get("unresolved") or []),
        "metadata": dict(ir.get("metadata") or {}),
    }


def _walk_refs(value: Any):
    if isinstance(value, Mapping):
        if value.get("kind") == "ref" and isinstance(value.get("id"), str):
            yield value["id"]
        for item in value.values():
            yield from _walk_refs(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_refs(item)


def _rewrite_refs(value: Any, old: str, new: str) -> Any:
    if isinstance(value, Mapping):
        if value.get("kind") == "ref" and value.get("id") == old:
            result = dict(value)
            result["id"] = new
            return result
        return {key: _rewrite_refs(item, old, new) for key, item in value.items()}
    if isinstance(value, list):
        return [_rewrite_refs(item, old, new) for item in value]
    if isinstance(value, tuple):
        return tuple(_rewrite_refs(item, old, new) for item in value)
    return value


def _constant_of(operand: Any, by_id: Mapping[str, dict]) -> dict[str, Any] | None:
    if not isinstance(operand, Mapping):
        return None
    if operand.get("kind") == "const":
        return dict(operand) if isinstance(operand.get("value"), int) else None
    if operand.get("kind") != "ref":
        return None
    node = by_id.get(str(operand.get("id")))
    if node is None or node.get("op") != "const" or node.get("opaque") or node.get("unresolved"):
        return None
    if node.get("metadata", {}).get("hardware") or node.get("metadata", {}).get("side_effects"):
        return None
    first = (node.get("operands") or [None])[0]
    return _constant_of(first, by_id)


def _fold(node: Mapping[str, Any], by_id: Mapping[str, dict]) -> int | None:
    if node.get("opaque") or node.get("unresolved"):
        return None
    metadata = dict(node.get("metadata") or {})
    if metadata.get("hardware") or metadata.get("side_effects"):
        return None
    width = node.get("width")
    if not isinstance(width, int) or width not in (1, 8, 16, 24, 32, 64):
        return None
    literals: list[dict[str, Any]] = []
    for operand in (node.get("operands") or []):
        literal = _constant_of(operand, by_id)
        if literal is None:
            return None
        literals.append(literal)
    if not literals:
        return None
    values = [int(item["value"]) for item in literals]
    op = str(node.get("op"))
    if op in ("add", "sub") and (node.get("signed") or any(item.get("signed") for item in literals)):
        return None
    if op == "add" and len(values) == 2:
        return values[0] + values[1]
    if op == "sub" and len(values) == 2:
        return values[0] - values[1]
    if op == "and" and len(values) == 2:
        return values[0] & values[1]
    if op == "or" and len(values) == 2:
        return values[0] | values[1]
    if op == "xor" and len(values) == 2:
        return values[0] ^ values[1]
    if op == "not" and len(values) == 1:
        return ~values[0]
    if op in ("shl", "shr") and len(values) == 2:
        shift = values[1]
        if shift < 0 or shift > width:
            return None
        return values[0] << shift if op == "shl" else (values[0] & ((1 << width) - 1)) >> shift
    if op in ("rol", "ror") and len(values) == 2:
        rotate = values[1] % width
        if rotate == 0:
            return values[0]
        mask = (1 << width) - 1
        value = values[0] & mask
        if op == "rol":
            return ((value << rotate) | (value >> (width - rotate))) & mask
        return ((value >> rotate) | (value << (width - rotate))) & mask
    if op == "truncate" and len(values) == 1:
        return values[0]
    if op in ("sign_extend", "zero_extend") and len(values) == 1:
        source_width = metadata.get("from_width")
        if not isinstance(source_width, int) or source_width not in (1, 8, 16, 24, 32, 64) or source_width > width:
            return None
        value = values[0] & ((1 << source_width) - 1)
        if op == "zero_extend":
            return value
        sign_bit = 1 << (source_width - 1)
        return value - (1 << source_width) if value & sign_bit else value
    return None


def _generated_id(existing: set[str]) -> str:
    index = 0
    while True:
        candidate = f"c{index:04d}"
        if candidate not in existing:
            return candidate
        index += 1


def optimize_ir(ir: dict) -> dict:
    """Return a new IR with safe folding/DCE and a transformation log."""
    result = _validate_ir(ir)
    nodes: list[dict[str, Any]] = result["nodes"]
    transformations: list[dict[str, Any]] = list(ir.get("transformations") or []) if isinstance(ir, Mapping) else []
    changed = True

    while changed:
        changed = False
        by_id = {str(node["id"]): node for node in nodes}
        for node in list(nodes):
            op = str(node.get("op"))
            if op not in FOLDABLE:
                continue
            value = _fold(node, by_id)
            if value is None:
                continue
            width = int(node["width"])
            folded_value = value & ((1 << width) - 1)
            target_id = _generated_id(set(by_id) | set(n["id"] for n in nodes))
            provenance = list(dict.fromkeys(
                list(node.get("provenance") or [])
                + [str(item) for item in node.get("metadata", {}).get("folded_from_provenance") or []]
            ))
            replacement = contracts.ir_node(
                id=target_id,
                op="const",
                operands=[model.const(folded_value, width, bool(node.get("signed")))],
                width=width,
                signed=bool(node.get("signed")),
                provenance=provenance,
                metadata={
                    "folded_from": [str(node["id"])],
                    "folded_op": op,
                    "provenance": provenance,
                    "inferred": False,
                },
            )
            for other in nodes:
                other["operands"] = _rewrite_refs(other.get("operands") or [], str(node["id"]), target_id)
            nodes.remove(node)
            nodes.append(replacement)
            transformations.append({
                "kind": "const_fold",
                "op": op,
                "node": str(node["id"]),
                "replacement": target_id,
                "width": width,
                "provenance": provenance,
            })
            changed = True
            break

        if changed:
            continue
        by_id = {str(node["id"]): node for node in nodes}
        uses: Counter[str] = Counter()
        for node in nodes:
            for used in _walk_refs(node.get("operands") or []):
                uses[used] += 1
        for node in list(nodes):
            node_id = str(node["id"])
            op = str(node.get("op"))
            metadata = dict(node.get("metadata") or {})
            if uses[node_id]:
                continue
            if op in NEVER_DELETE or not model.is_pure_op(op):
                continue
            if node.get("opaque") or node.get("unresolved"):
                continue
            if metadata.get("hardware") or metadata.get("side_effects"):
                continue
            nodes.remove(node)
            transformations.append({
                "kind": "dead_operation_elimination",
                "op": op,
                "node": node_id,
                "provenance": list(node.get("provenance") or []),
            })
            changed = True
            break

    remaining_ids = {str(node["id"]) for node in nodes}
    result["unresolved"] = sorted(
        remaining_ids.intersection(str(item) for item in result["unresolved"])
        | {str(node["id"]) for node in nodes if node.get("unresolved")}
    )
    result["metadata"] = {
        **result["metadata"],
        "optimized": True,
        "optimizer": "constant_fold+dead_operation_elimination",
        "transformations": transformations,
    }
    result["transformations"] = transformations
    return result
