"""Deterministic control-flow graphs, call graphs, and graph exports.

All structures are built only from supplied instruction, function, and trace
records.  Indirect targets are kept as explicit ``unresolved_expression``
strings and synthetic nodes; no numeric target is guessed from an operand that
may be a pointer or computed value.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .. import contracts
from ..errors import AnalysisError

_BLOCK_ENDERS = frozenset(
    {
        "conditional_branch",
        "unconditional_branch",
        "return",
        "interrupt",
        "indirect_jump",
        "computed",
        "halt",
        "unknown",
    }
)
_MNEMONIC_CONTROL = {
    "jsr": "call",
    "jsl": "call",
    "call": "call",
    "rts": "return",
    "rtl": "return",
    "brk": "interrupt",
    "cop": "interrupt",
    "stp": "halt",
    "wai": "halt",
    "jmp": "unconditional_branch",
    "bra": "unconditional_branch",
    "brl": "unconditional_branch",
}
_KIND_RANK = {"unresolved": 0, "heuristic": 1, "static": 2, "dynamic": 3}
_INTERRUPT_FLAGS = frozenset({"interrupt", "irq", "nmi", "vector", "reset"})


def _as_mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _as_list(value: Any, name: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise AnalysisError("invalid_arguments", f"{name} must be a list")
    return list(value)


def _parse(value: Any, name: str) -> int:
    try:
        return contracts.parse_address(value)
    except (contracts.ContractError, TypeError, ValueError) as exc:
        raise AnalysisError("invalid_arguments", f"invalid {name}: {value!r}") from exc


def _hex(value: int) -> str:
    return contracts.hex_addr(value)


def _sanitize(value: Any) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", str(value))


def _dedupe_evidence(records: Sequence[Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in records:
        if not isinstance(item, Mapping):
            continue
        record = dict(item)
        key = contracts.json_dumps(record)
        if key not in seen:
            seen.add(key)
            result.append(record)
    return result


def _evidence_kinds(records: Sequence[Mapping[str, Any]]) -> set[str]:
    return {str(record.get("kind")) for record in records if record.get("kind") is not None}


def _classify(records: Sequence[Mapping[str, Any]]) -> str:
    """Map evidence to the four required edge kinds, strongest evidence wins."""
    kinds = _evidence_kinds(records)
    if "observed_runtime" in kinds:
        return "dynamic"
    if kinds & {"heuristic", "cdl_metadata"}:
        return "heuristic"
    if kinds & {"unknown"} and not kinds & {
        "static_deduction",
        "emulator_metadata",
        "user_supplied",
    }:
        return "unresolved"
    return "static"


def _control_kind(record: Mapping[str, Any]) -> str:
    declared = str(record.get("control_flow") or "").strip().lower()
    if declared in contracts.CONTROL_FLOW_KINDS:
        return declared
    mnemonic = str(record.get("mnemonic") or "").strip().lower()
    if mnemonic in _MNEMONIC_CONTROL:
        return _MNEMONIC_CONTROL[mnemonic]
    if mnemonic.startswith("b") and mnemonic not in {"bra", "brl", "brk"}:
        return "conditional_branch"
    return "sequential" if mnemonic else "unknown"


def _stringify_operand(value: Any) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, int):
        return _hex(value)
    return str(value)


@dataclass(frozen=True)
class _InstructionInfo:
    position: int
    address: int
    cpu: str
    mnemonic: str
    control_flow: str
    operands: tuple[str, ...]
    evidence: tuple[dict[str, Any], ...]
    targets: tuple[tuple[int, str | None, tuple[dict[str, Any], ...]], ...]
    expressions: tuple[str, ...]
    cpu_state_in: dict[str, Any]
    jump_table: dict[str, Any] | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class _FunctionInfo:
    id: str
    entry: int
    cpu: str
    ranges: tuple[tuple[int, int], ...]
    flags: tuple[str, ...]
    evidence: tuple[dict[str, Any], ...]
    raw: dict[str, Any]


def _normalize_functions(functions: Any) -> list[_FunctionInfo]:
    result: list[_FunctionInfo] = []
    seen: set[str] = set()
    for raw_item in _as_list(functions, "functions"):
        raw = _as_mapping(raw_item)
        entry = _parse(raw.get("entry"), "function entry")
        identifier = str(raw.get("id") or f"fn_{entry:X}")
        if identifier in seen:
            continue
        seen.add(identifier)
        ranges: list[tuple[int, int]] = []
        for range_item in _as_list(raw.get("ranges"), "function ranges"):
            entry_range = _as_mapping(range_item)
            start = _parse(
                entry_range.get("start", entry_range.get("begin")), "range start"
            )
            end = _parse(entry_range.get("end", entry_range.get("finish")), "range end")
            if end < start:
                raise AnalysisError("invalid_arguments", "range end precedes start")
            ranges.append((start, end))
        result.append(
            _FunctionInfo(
                id=identifier,
                entry=entry,
                cpu=str(raw.get("cpu") or "snes").strip().lower(),
                ranges=tuple(ranges),
                flags=tuple(sorted(str(flag).lower() for flag in raw.get("flags") or [])),
                evidence=tuple(_dedupe_evidence(raw.get("evidence") or [])),
                raw=raw,
            )
        )
    return sorted(result, key=lambda item: (item.entry, item.id))


def _expression_text(container: Any) -> str | None:
    if not isinstance(container, Mapping):
        return None
    for key in ("unresolved_expression", "target_expression", "expression"):
        value = container.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, int) and not isinstance(value, bool):
            return _hex(value)
    return None


def _normalize_instructions(instructions: Any, default_cpu: str) -> list[_InstructionInfo]:
    result: list[_InstructionInfo] = []
    seen: set[int] = set()
    for position, raw_item in enumerate(_as_list(instructions, "instructions")):
        raw = _as_mapping(raw_item)
        address = _parse(raw.get("address"), "instruction address")
        if address in seen:
            continue
        seen.add(address)
        evidence = tuple(_dedupe_evidence(raw.get("evidence") or []))
        targets_raw = raw.get("targets")
        targets_raw = targets_raw if isinstance(targets_raw, Mapping) else {}

        targets: list[tuple[int, str | None, tuple[dict[str, Any], ...]]] = []
        for item in _as_list(targets_raw.get("resolved"), "resolved targets"):
            record = _as_mapping(item)
            if record:
                target_value = record.get("address", record.get("target", record.get("value")))
                label = record.get("label", record.get("kind"))
                target_evidence = _dedupe_evidence(record.get("evidence") or [])
            else:
                target_value, label, target_evidence = item, None, []
            if target_value is None:
                continue
            targets.append(
                (
                    _parse(target_value, "resolved target"),
                    None if label is None else str(label),
                    tuple(target_evidence or evidence),
                )
            )

        expressions: list[str] = []
        for item in _as_list(targets_raw.get("unresolved"), "unresolved targets"):
            record = _as_mapping(item)
            text = _expression_text(record)
            if text is None:
                text = _stringify_operand(item if not record else record.get("value"))
            if text and text not in expressions:
                expressions.append(text)

        for container_name in ("state_context", "effects"):
            container = raw.get(container_name)
            text = _expression_text(container)
            if text and text not in expressions:
                expressions.append(text)

        control = _control_kind(raw)
        if control in {"indirect_jump", "computed", "unknown"} and not targets and not expressions:
            mnemonic = str(raw.get("mnemonic") or "").strip().lower()
            operands = tuple(
                _stringify_operand(item) for item in _as_list(raw.get("operands"), "operands")
            )
            expression = " ".join(part for part in (mnemonic, *operands) if part)
            if expression:
                expressions.append(expression)

        jump_table = None
        for container_name in ("effects", "state_context"):
            container = raw.get(container_name)
            candidate = _as_mapping(container).get("jump_table")
            if isinstance(candidate, Mapping):
                jump_table = dict(candidate)
        if isinstance(raw.get("jump_table"), Mapping):
            jump_table = dict(raw["jump_table"])

        result.append(
            _InstructionInfo(
                position=position,
                address=address,
                cpu=str(raw.get("cpu") or default_cpu).strip().lower(),
                mnemonic=str(raw.get("mnemonic") or "").strip().lower(),
                control_flow=control,
                operands=tuple(
                    _stringify_operand(item)
                    for item in _as_list(raw.get("operands"), "operands")
                ),
                evidence=evidence,
                targets=tuple(targets),
                expressions=tuple(expressions),
                cpu_state_in=dict(_as_mapping(raw.get("state_context"))),
                jump_table=jump_table,
                raw=raw,
            )
        )
    return sorted(result, key=lambda item: (item.address, item.position))


def _function_for_address(
    address: int, cpu: str, functions: Sequence[_FunctionInfo]
) -> str | None:
    candidates: list[tuple[int, str, int]] = []
    entries = sorted({function.entry for function in functions if function.cpu == cpu})
    for function in functions:
        if function.cpu != cpu:
            continue
        if function.entry == address:
            return function.id
        ranges = function.ranges
        if not ranges:
            # Functions without explicit ranges extend to the next function entry.
            next_entry = next((entry for entry in entries if entry > function.entry), None)
            end = next_entry - 1 if next_entry is not None else 0xFFFFFFFFFFFFFFFF
            ranges = ((function.entry, end),)
        for start, end in ranges:
            if start <= address <= end:
                candidates.append((end - start, function.id, start))
    return min(candidates)[1] if candidates else None


def _functions_overlapping(
    start: int, end: int, functions: Sequence[_FunctionInfo]
) -> list[str]:
    identifiers = [
        function.id
        for function in functions
        if function.entry in range(start, end + 1)
        or any(rng_start <= end and start <= rng_end for rng_start, rng_end in function.ranges)
    ]
    return sorted(set(identifiers))


def build_cfg(
    instructions: list[dict],
    *,
    functions: list[dict] | None = None,
    cpu: str = "snes",
) -> dict[str, Any]:
    """Build a deterministic CFG using contract BasicBlock and GraphEdge records."""
    cpu_name = str(cpu or "snes").strip().lower()
    insts = _normalize_instructions(instructions, cpu_name)
    funcs = _normalize_functions(functions or [])
    warnings: list[str] = []
    supplied_addresses: list[int] = []
    for raw_item in _as_list(instructions, "instructions"):
        record = _as_mapping(raw_item)
        if "address" in record:
            supplied_addresses.append(_parse(record["address"], "instruction address"))
    if len(supplied_addresses) != len(set(supplied_addresses)):
        warnings.append("duplicate instruction addresses were ignored")

    leaders: set[int] = {insts[0].address} if insts else set()
    leaders.update(function.entry for function in funcs)
    positions = {inst.address: pos for pos, inst in enumerate(insts)}
    for inst in insts:
        for target, _label, _evidence in inst.targets:
            leaders.add(target)
        if inst.control_flow in _BLOCK_ENDERS or inst.control_flow == "call":
            index = positions[inst.address]
            if 0 <= index + 1 < len(insts):
                leaders.add(insts[index + 1].address)

    blocks: list[dict[str, Any]] = []
    current: list[_InstructionInfo] = []

    def flush() -> None:
        if not current:
            return
        start, end = current[0].address, current[-1].address
        owner = _function_for_address(start, current[0].cpu, funcs)
        blocks.append(
            contracts.basic_block(
                id=f"bb_{_sanitize(current[0].cpu)}_{start:X}",
                function_id=owner,
                start=start,
                end=end,
                instructions=[inst.address for inst in current],
                cpu_state_in=current[0].cpu_state_in,
            )
        )
        current.clear()

    for inst in insts:
        if not current or inst.address in leaders:
            flush()
            current.append(inst)
        else:
            current.append(inst)
        if inst.control_flow in _BLOCK_ENDERS:
            flush()
    flush()
    blocks.sort(key=lambda item: (contracts.parse_address(item["start"]), item["id"]))
    block_ids = {block["id"] for block in blocks}
    block_by_start = {contracts.parse_address(block["start"]): block for block in blocks}

    edges_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    external_targets: dict[str, dict[str, Any]] = {}
    unresolved_nodes: dict[str, dict[str, Any]] = {}

    def add_edge(
        source: str,
        target: str,
        kind: str,
        label: str,
        evidence_records: Sequence[Mapping[str, Any]],
        *,
        control_flow: str | None = None,
        address: int | None = None,
    ) -> None:
        key = (source, target, label)
        evidence = _dedupe_evidence(evidence_records)
        if not evidence:
            default_kind = {
                "static": "static_deduction",
                "dynamic": "observed_runtime",
                "heuristic": "heuristic",
                "unresolved": "unknown",
            }[kind]
            evidence = [
                contracts.evidence(
                    default_kind,
                    "instruction.control_flow",
                    detail=f"{label} edge {source} -> {target}",
                )
            ]
        existing = edges_by_key.get(key)
        if existing is None:
            edge = contracts.graph_edge(
                source=source,
                target=target,
                kind=kind,
                evidence_records=evidence,
                label=label,
                unresolved=(kind == "unresolved"),
            )
            edge["control_flow"] = control_flow or label
            if address is not None:
                edge["address"] = _hex(address)
            edges_by_key[key] = edge
            return
        existing["evidence"] = _dedupe_evidence([*existing["evidence"], *evidence])
        if _KIND_RANK[kind] > _KIND_RANK[existing["kind"]]:
            existing["kind"] = kind
            existing["unresolved"] = kind == "unresolved"

    def target_node(address: int, inst: _InstructionInfo, evidence: Sequence[Mapping[str, Any]]) -> str:
        block = block_by_start.get(address)
        if block is not None:
            return block["id"]
        node_id = f"external_{address:X}"
        external_targets.setdefault(
            node_id,
            {
                "id": node_id,
                "address": _hex(address),
                "evidence": _dedupe_evidence(evidence),
            },
        )
        return node_id

    def unresolved_node(inst: _InstructionInfo, expression: str) -> str:
        node_id = f"unresolved_{inst.address:X}_{len(unresolved_nodes)}"
        unresolved_nodes[node_id] = {
            "id": node_id,
            "address": _hex(inst.address),
            "expression": expression,
            "evidence": [
                contracts.evidence(
                    "unknown",
                    "cfg",
                    detail=f"unresolved control target at {_hex(inst.address)}: {expression}",
                )
            ],
        }
        return node_id

    for index, block in enumerate(blocks):
        instruction_addresses = [contracts.parse_address(item) for item in block["instructions"]]
        inst = next(inst for inst in insts if inst.address == instruction_addresses[-1])
        source = block["id"]
        next_block = blocks[index + 1] if index + 1 < len(blocks) else None
        control = inst.control_flow

        if control in {"sequential", "call", "conditional_branch"} and next_block:
            label = "return_site" if control == "call" else "fallthrough"
            add_edge(
                source,
                next_block["id"],
                "static",
                label,
                inst.evidence,
                control_flow=control,
                address=inst.address,
            )

        for target, target_label, target_evidence in inst.targets:
            edge_kind = _classify(target_evidence)
            add_edge(
                source,
                target_node(target, inst, target_evidence),
                edge_kind,
                target_label or control,
                [*inst.evidence, *target_evidence],
                control_flow=control,
                address=inst.address,
            )

        if control == "return" and not inst.targets:
            # A return destination is stack-derived; record it as a site, not a target.
            unresolved_nodes[f"return_{inst.address:X}"] = {
                "id": f"return_{inst.address:X}",
                "address": _hex(inst.address),
                "expression": "return address from stack",
                "evidence": [
                    contracts.evidence(
                        "unknown", "cfg", detail="return destination is not statically known"
                    )
                ],
            }
        if control in {
            "conditional_branch",
            "unconditional_branch",
            "indirect_jump",
            "computed",
            "interrupt",
            "unknown",
        }:
            expressions = inst.expressions
            if not inst.targets and not expressions:
                expressions = (f"{inst.mnemonic or control} target not resolved",)
            for expression in expressions:
                add_edge(
                    source,
                    unresolved_node(inst, expression),
                    "unresolved",
                    "indirect" if control in {"indirect_jump", "computed"} else control,
                    [
                        *inst.evidence,
                        contracts.evidence(
                            "unknown",
                            "cfg",
                            detail=f"no resolved target at {_hex(inst.address)}: {expression}",
                        ),
                    ],
                    control_flow=control,
                    address=inst.address,
                )

    edges = sorted(
        edges_by_key.values(),
        key=lambda edge: (
            edge["source"],
            edge["target"],
            str(edge.get("label", "")),
            edge["kind"],
        ),
    )
    predecessors: dict[str, set[str]] = defaultdict(set)
    successors: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        if edge["source"] in block_ids and edge["target"] in block_ids:
            successors[edge["source"]].add(edge["target"])
            predecessors[edge["target"]].add(edge["source"])
    for block in blocks:
        block["successors"] = sorted(successors[block["id"]])
        block["predecessors"] = sorted(predecessors[block["id"]])

    back_edges, loops = _detect_loops(blocks, edges, funcs)
    jump_table_candidates = _jump_table_candidates(insts, funcs)
    unresolved_edges = [edge for edge in edges if edge["unresolved"]]

    return {
        "schema": "ControlFlowGraph",
        "schema_version": contracts.SCHEMA_VERSION,
        "cpu": cpu_name,
        "basic_blocks": blocks,
        "edges": edges,
        "unresolved_edges": unresolved_edges,
        "unresolved_nodes": [unresolved_nodes[key] for key in sorted(unresolved_nodes)],
        "external_targets": [external_targets[key] for key in sorted(external_targets)],
        "back_edges": back_edges,
        "loops": loops,
        "jump_table_candidates": jump_table_candidates,
        "warnings": sorted(set(warnings)),
        "limitations": [
            "indirect and computed targets are never guessed from operands",
            "loops are natural loops derived from dominators of resolvable edges",
        ],
    }


def _detect_loops(
    blocks: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    functions: Sequence[_FunctionInfo],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    nodes = {block["id"] for block in blocks}
    if not nodes:
        return [], []
    block_starts = {contracts.parse_address(block["start"]): block["id"] for block in blocks}
    entries = {block_starts[function.entry] for function in functions if function.entry in block_starts}
    entries.add(blocks[0]["id"])
    predecessors: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        if edge["source"] in nodes and edge["target"] in nodes:
            predecessors[edge["target"]].add(edge["source"])

    root = "__entry__"
    universe = nodes | {root}
    dominators: dict[str, set[str]] = {node: set(universe) for node in nodes}
    dominators[root] = {root}
    for _ in range(len(nodes) + 2):
        changed = False
        for node in sorted(nodes):
            parents = set(predecessors[node])
            if node in entries:
                parents.add(root)
            if not parents:
                computed = {node}
            else:
                ordered = sorted(parents)
                common = set(dominators[ordered[0]])
                for parent in ordered[1:]:
                    common &= dominators[parent]
                computed = {node, *common}
            if computed != dominators[node]:
                dominators[node] = computed
                changed = True
        if not changed:
            break

    back_edges: list[dict[str, Any]] = []
    loop_bodies: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        source, target = edge["source"], edge["target"]
        if source not in nodes or target not in nodes or target not in dominators[source]:
            continue
        body = {source, target}
        stack = [source]
        while stack:
            current = stack.pop()
            if current == target:
                continue
            for parent in sorted(predecessors[current]):
                if parent not in body:
                    body.add(parent)
                    stack.append(parent)
        back_edges.append(
            {
                "source": source,
                "target": target,
                "header": target,
                "body": sorted(body),
                "edge": edge,
            }
        )
        loop_bodies[target].update(body)
    back_edges.sort(key=lambda item: (item["source"], item["target"]))
    loops = [
        {"header": header, "body": sorted(loop_bodies[header]), "blocks": sorted(loop_bodies[header])}
        for header in sorted(loop_bodies)
    ]
    return back_edges, loops


def _jump_table_candidates(
    insts: Sequence[_InstructionInfo], functions: Sequence[_FunctionInfo]
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for inst in insts:
        if inst.control_flow not in {"indirect_jump", "computed", "call"}:
            continue
        table = inst.jump_table or {}
        declared: list[Any] = []
        for item in _as_list(table.get("targets", table.get("entries")), "jump table entries"):
            entry = _as_mapping(item)
            declared.append(
                entry.get("address", entry.get("target", item if not entry else entry.get("value")))
            )
        targets = sorted(
            {
                _parse(item, "jump table target")
                for item in declared
                if item is not None
            }
        )
        evidence = list(inst.evidence)
        if table:
            evidence.append(
                contracts.evidence(
                    "emulator_metadata" if table.get("verified") else "heuristic",
                    "jump_table_metadata",
                    detail=f"jump table metadata at {_hex(inst.address)}",
                )
            )
        elif len(inst.targets) > 1:
            for _target, _label, target_evidence in inst.targets:
                evidence.extend(target_evidence)
            evidence.append(
                contracts.evidence(
                    "heuristic",
                    "multiple_observed_targets",
                    detail=f"multiple targets observed at {_hex(inst.address)}",
                )
            )
        else:
            evidence.append(
                contracts.evidence(
                    "heuristic",
                    "indirect_control",
                    detail=f"indirect control flow at {_hex(inst.address)}",
                )
            )
        expression = _expression_text(table) or (
            " ".join(inst.expressions) if inst.expressions else None
        )
        owner = _function_for_address(inst.address, inst.cpu, functions)
        candidates.append(
            {
                "address": _hex(inst.address),
                "function_id": owner,
                "targets": [_hex(target) for target in targets],
                "unresolved_expression": expression,
                "kind": "jump_table_candidate",
                "evidence": _dedupe_evidence(evidence),
            }
        )
    candidates.sort(key=lambda item: (item["address"], item["function_id"] or ""))
    return candidates


def _function_node(function: _FunctionInfo) -> dict[str, Any]:
    node = contracts.function(
        id=function.id,
        cpu=function.cpu,
        entry=function.entry,
        evidence_records=function.evidence,
        confidence=function.raw.get("confidence"),
        ranges=[
            {"start": _hex(start), "end": _hex(end)} for start, end in function.ranges
        ],
        callers=function.raw.get("callers"),
        callees=function.raw.get("callees"),
        flags=function.flags,
        registers=function.raw.get("registers"),
        stack_usage=function.raw.get("stack_usage"),
        memory_dependencies=function.raw.get("memory_dependencies"),
        hardware_interactions=function.raw.get("hardware_interactions"),
        execution_frequency=function.raw.get("execution_frequency"),
        coverage=function.raw.get("coverage"),
    )
    node["blocks"] = []
    return node


def _component_ids(
    nodes: Sequence[str], edges: Sequence[Mapping[str, Any]], labels: Sequence[str]
) -> list[list[str]]:
    adjacency: dict[str, set[str]] = {node: set() for node in nodes}
    reverse: dict[str, set[str]] = {node: set() for node in nodes}
    for edge in edges:
        if str(edge.get("label") or "") in labels:
            source, target = str(edge["source"]), str(edge["target"])
            if source in adjacency and target in adjacency:
                adjacency[source].add(target)
                reverse[target].add(source)

    visited: set[str] = set()
    order: list[str] = []
    for start in sorted(nodes):
        if start in visited:
            continue
        visited.add(start)
        stack: list[tuple[str, Any]] = [(start, iter(sorted(adjacency[start])))]
        while stack:
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                order.append(node)
                stack.pop()
            elif child not in visited:
                visited.add(child)
                stack.append((child, iter(sorted(adjacency[child]))))

    assigned: set[str] = set()
    components: list[list[str]] = []
    for start in reversed(order):
        if start in assigned:
            continue
        component: list[str] = []
        stack_nodes = [start]
        assigned.add(start)
        while stack_nodes:
            node = stack_nodes.pop()
            component.append(node)
            for child in sorted(reverse[node]):
                if child not in assigned:
                    assigned.add(child)
                    stack_nodes.append(child)
        components.append(sorted(component))
    return components


def build_call_graph(
    functions: list[dict],
    instructions: list[dict],
    *,
    trace: list[dict] | None = None,
) -> dict[str, Any]:
    """Build a deterministic call graph from functions, code, and optional trace."""
    funcs = _normalize_functions(functions)
    insts = _normalize_instructions(instructions, "snes")
    traces = _as_list(trace, "trace")
    nodes: dict[str, dict[str, Any]] = {function.id: _function_node(function) for function in funcs}
    entry_map: dict[int, str] = {}
    for function in funcs:
        entry_map.setdefault(function.entry, function.id)
    edges_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    warnings: list[str] = []

    def ensure_node(
        identifier: str,
        *,
        cpu: str,
        flags: Sequence[str] = (),
        evidence: Sequence[Mapping[str, Any]] = (),
    ) -> str:
        if identifier not in nodes:
            node = contracts.function(
                id=identifier,
                cpu=cpu,
                entry=0,
                evidence_records=_dedupe_evidence(evidence),
                confidence=0.0,
                flags=flags,
            )
            node["entry"] = None
            node["synthetic"] = True
            nodes[identifier] = node
        return identifier

    def ensure_address_node(
        address: int,
        *,
        cpu: str,
        prefix: str = "fn_unknown",
        flags: Sequence[str] = ("external",),
        evidence: Sequence[Mapping[str, Any]] = (),
    ) -> str:
        identifier = f"{prefix}_{address:X}"
        if identifier not in nodes:
            node = contracts.function(
                id=identifier,
                cpu=cpu,
                entry=address,
                evidence_records=_dedupe_evidence(evidence),
                confidence=0.0,
                flags=flags,
            )
            node["synthetic"] = True
            nodes[identifier] = node
        return identifier

    def node_for_address(
        address: int, cpu: str, evidence: Sequence[Mapping[str, Any]] = ()
    ) -> str:
        if address in entry_map:
            return entry_map[address]
        return ensure_address_node(address, cpu=cpu, evidence=evidence)

    def add_edge(
        source: str,
        target: str,
        kind: str,
        label: str,
        evidence_records: Sequence[Mapping[str, Any]],
        *,
        address: int | None = None,
        sequence: int | None = None,
    ) -> None:
        key = (source, target, label)
        evidence = _dedupe_evidence(evidence_records)
        existing = edges_by_key.get(key)
        if existing is None:
            edge = contracts.graph_edge(
                source=source,
                target=target,
                kind=kind,
                evidence_records=evidence,
                label=label,
                unresolved=(kind == "unresolved"),
            )
            edge["address"] = _hex(address) if address is not None else None
            edge["sequence"] = sequence
            edges_by_key[key] = edge
            return
        existing["evidence"] = _dedupe_evidence([*existing["evidence"], *evidence])
        if _KIND_RANK[kind] > _KIND_RANK[existing["kind"]]:
            existing["kind"] = kind
            existing["unresolved"] = kind == "unresolved"
        if sequence is not None and existing["sequence"] is None:
            existing["sequence"] = sequence

    def owner_of(inst: _InstructionInfo) -> str:
        owner = _function_for_address(inst.address, inst.cpu, funcs)
        if owner is not None:
            return owner
        evidence = [
            contracts.evidence(
                "unknown",
                "call_graph",
                detail=f"instruction {_hex(inst.address)} has no containing function",
            )
        ]
        return ensure_address_node(
            inst.address,
            cpu=inst.cpu,
            prefix="fn_unassigned",
            flags=("unassigned",),
            evidence=evidence,
        )

    for function in funcs:
        node = nodes[function.id]
        node["callers"] = sorted(set(node.get("callers") or []))
        node["callees"] = sorted(set(node.get("callees") or []))
        for callee in node["callees"]:
            if callee in nodes:
                target = callee
            else:
                parsed = _parse(callee, "callee id") if re.fullmatch(r"0x[0-9A-Fa-f]+", callee) else None
                target = (
                    node_for_address(parsed, function.cpu)
                    if parsed is not None
                    else ensure_node(callee, cpu=function.cpu, flags=("unresolved",))
                )
            add_edge(
                function.id,
                target,
                "static",
                "call",
                function.evidence
                or [contracts.evidence("user_supplied", "function.callees")],
            )

    for inst in insts:
        owner = owner_of(inst)
        if inst.control_flow == "call":
            for target, label, target_evidence in inst.targets:
                add_edge(
                    owner,
                    node_for_address(target, inst.cpu, target_evidence),
                    _classify(target_evidence),
                    label or "call",
                    [*inst.evidence, *target_evidence],
                    address=inst.address,
                )
            if not inst.targets:
                for expression in inst.expressions:
                    identifier = f"unresolved_call_{inst.address:X}_{_sanitize(expression)[:24]}"
                    evidence = [
                        *inst.evidence,
                        contracts.evidence(
                            "unknown",
                            "call_graph",
                            detail=f"unresolved call target at {_hex(inst.address)}: {expression}",
                        ),
                    ]
                    target = ensure_node(
                        identifier,
                        cpu=inst.cpu,
                        flags=("unresolved",),
                        evidence=evidence,
                    )
                    add_edge(
                        owner,
                        target,
                        "unresolved",
                        "call",
                        evidence,
                        address=inst.address,
                    )
        if inst.control_flow == "unconditional_branch":
            for target, _label, target_evidence in inst.targets:
                callee = entry_map.get(target)
                if callee is None or callee == owner:
                    continue
                add_edge(
                    owner,
                    callee,
                    _classify(target_evidence),
                    "tail_call",
                    [*inst.evidence, *target_evidence],
                    address=inst.address,
                )
        if inst.control_flow == "return":
            for target, label, target_evidence in inst.targets:
                add_edge(
                    owner,
                    node_for_address(target, inst.cpu, target_evidence),
                    _classify(target_evidence),
                    label or "return",
                    [*inst.evidence, *target_evidence],
                    address=inst.address,
                )
        if inst.control_flow == "interrupt":
            source = f"interrupt_{inst.address:X}"
            ensure_node(source, cpu=inst.cpu, flags=("interrupt",))
            for target, label, target_evidence in inst.targets:
                add_edge(
                    source,
                    node_for_address(target, inst.cpu, target_evidence),
                    _classify(target_evidence),
                    label or "interrupt",
                    [*inst.evidence, *target_evidence],
                    address=inst.address,
                )
            if not inst.targets:
                evidence = [
                    *inst.evidence,
                    contracts.evidence(
                        "unknown",
                        "call_graph",
                        detail=f"unresolved interrupt vector at {_hex(inst.address)}",
                    ),
                ]
                target = ensure_node(
                    f"unresolved_interrupt_{inst.address:X}",
                    cpu=inst.cpu,
                    flags=("unresolved",),
                    evidence=evidence,
                )
                add_edge(source, target, "unresolved", "interrupt", evidence, address=inst.address)

    for function in funcs:
        for flag in function.flags:
            if flag not in _INTERRUPT_FLAGS:
                continue
            source = f"interrupt_{flag}"
            ensure_node(
                source,
                cpu=function.cpu,
                flags=("interrupt",),
                evidence=function.evidence,
            )
            add_edge(
                source,
                function.id,
                "static",
                f"interrupt:{flag}",
                function.evidence
                or [contracts.evidence("static_deduction", "function.flags")],
            )

    for position, raw_item in enumerate(traces):
        event = _as_mapping(raw_item)
        address = _parse(event.get("address"), "trace address")
        cpu = str(event.get("cpu") or "snes").strip().lower()
        decoded = _as_mapping(event.get("decoded"))
        control_target = _as_mapping(event.get("control_target"))
        interrupt = _as_mapping(event.get("interrupt"))
        sequence = event.get("sequence", position)
        evidence = _dedupe_evidence(event.get("evidence") or []) or [
            contracts.evidence(
                "observed_runtime",
                "trace",
                frame=event.get("frame"),
                sequence=sequence if isinstance(sequence, int) else None,
            )
        ]
        owner = node_for_address(address, cpu, evidence)
        control = str(decoded.get("control_flow") or "").strip().lower()
        target_kind = str(control_target.get("kind") or "").strip().lower()
        target_value = control_target.get("address", control_target.get("target"))
        if (
            control == "call" or target_kind in {"call", "jsr", "jsl"}
        ) and target_value is not None:
            target = _parse(target_value, "trace call target")
            add_edge(
                owner,
                node_for_address(target, cpu, evidence),
                "dynamic",
                "call",
                [*evidence, *_dedupe_evidence(control_target.get("evidence") or [])],
                address=address,
                sequence=sequence if isinstance(sequence, int) else None,
            )
        if (
            control == "return" or target_kind == "return"
        ) and target_value is not None:
            target = _parse(target_value, "trace return target")
            add_edge(
                owner,
                node_for_address(target, cpu, evidence),
                "dynamic",
                "return",
                [*evidence, *_dedupe_evidence(control_target.get("evidence") or [])],
                address=address,
                sequence=sequence if isinstance(sequence, int) else None,
            )
        if interrupt or control == "interrupt":
            vector = interrupt.get("vector", interrupt.get("address", address))
            vector_value = _parse(vector, "interrupt vector")
            source = f"interrupt_{vector_value:X}"
            ensure_node(source, cpu=cpu, flags=("interrupt",))
            add_edge(
                source,
                owner,
                "dynamic" if interrupt else "heuristic",
                "interrupt",
                [*evidence, *_dedupe_evidence(interrupt.get("evidence") or [])],
                address=address,
                sequence=sequence if isinstance(sequence, int) else None,
            )

    edges = sorted(
        edges_by_key.values(),
        key=lambda edge: (
            edge["source"],
            edge["target"],
            str(edge.get("label") or ""),
            edge["kind"],
        ),
    )
    call_labels = {"call", "tail_call"}
    calls = [
        (edge["source"], edge["target"])
        for edge in edges
        if edge["label"] in call_labels
    ]
    return_pairs = {
        (edge["source"], edge["target"]) for edge in edges if edge["label"] == "return"
    }
    ordinary_calls = {
        (edge["source"], edge["target"]) for edge in edges if edge["label"] == "call"
    }
    for source, target in sorted(ordinary_calls):
        if source == target or (target, source) in return_pairs:
            continue
        evidence = [
            contracts.evidence(
                "heuristic",
                "call_graph",
                detail=f"return from {target} to {source} inferred from call edge",
            )
        ]
        add_edge(target, source, "heuristic", "return", evidence)

    edges = sorted(
        edges_by_key.values(),
        key=lambda edge: (
            edge["source"],
            edge["target"],
            str(edge.get("label") or ""),
            edge["kind"],
        ),
    )
    recursion: list[dict[str, Any]] = []
    for component in _component_ids(sorted(nodes), edges, ("call", "tail_call")):
        if len(component) == 1:
            identifier = component[0]
            if (identifier, identifier) in set(calls):
                recursion.append(
                    {
                        "kind": "direct",
                        "functions": component,
                        "evidence": [
                            contracts.evidence(
                                "static_deduction", "call_graph", detail="self-recursive call"
                            )
                        ],
                    }
                )
            continue
        recursion.append(
            {
                "kind": "mutual",
                "functions": component,
                "evidence": [
                    contracts.evidence(
                        "heuristic", "call_graph", detail="strongly connected call component"
                    )
                ],
            }
        )

    cfg = build_cfg(instructions, functions=functions, cpu="snes")
    shared_blocks: list[dict[str, Any]] = []
    for block in cfg["basic_blocks"]:
        start = contracts.parse_address(block["start"])
        end = contracts.parse_address(block["end"])
        owners = _functions_overlapping(start, end, funcs)
        if len(owners) > 1:
            shared_blocks.append(
                {
                    "block_id": block["id"],
                    "start": block["start"],
                    "end": block["end"],
                    "functions": owners,
                    "evidence": [
                        contracts.evidence(
                            "heuristic",
                            "function_ranges",
                            detail="overlapping function ranges share this block",
                        )
                    ],
                }
            )

    entries: dict[str, list[str]] = defaultdict(list)
    for function in funcs:
        entries[_hex(function.entry)].append(function.id)
    multiple_entries = [
        {
            "entry": entry,
            "functions": sorted(identifiers),
            "evidence": [
                contracts.evidence(
                    "user_supplied", "function.entry", detail="multiple functions share an entry"
                )
            ],
        }
        for entry, identifiers in sorted(entries.items())
        if len(identifiers) > 1
    ]

    return {
        "schema": "CallGraph",
        "schema_version": contracts.SCHEMA_VERSION,
        "cpu": "snes",
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": edges,
        "call_edges": [edge for edge in edges if edge["label"] in call_labels],
        "return_edges": [edge for edge in edges if edge["label"] == "return"],
        "interrupt_edges": [
            edge for edge in edges if str(edge.get("label") or "").startswith("interrupt")
        ],
        "unresolved_edges": [edge for edge in edges if edge["unresolved"]],
        "recursion": recursion,
        "shared_blocks": shared_blocks,
        "multiple_entries": multiple_entries,
        "warnings": sorted(set(warnings)),
        "limitations": [
            "return edges without observed trace targets are heuristic",
            "unresolved call targets are represented by synthetic nodes",
        ],
    }


def _node_records(graph: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw_nodes = graph.get("nodes")
    if raw_nodes is None:
        raw_nodes = graph.get("basic_blocks", [])
    nodes: list[dict[str, Any]] = []
    for raw in _as_list(raw_nodes, "graph nodes"):
        node = _as_mapping(raw)
        if not node:
            continue
        identifier = str(node.get("id", ""))
        if not identifier:
            continue
        nodes.append(node)
    return sorted(nodes, key=lambda node: str(node["id"]))


def _edge_records(graph: Mapping[str, Any]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    for raw in _as_list(graph.get("edges"), "graph edges"):
        edge = _as_mapping(raw)
        if edge.get("source") is None or edge.get("target") is None:
            continue
        edges.append(edge)
    return sorted(
        edges,
        key=lambda edge: (
            str(edge["source"]),
            str(edge["target"]),
            str(edge.get("label") or ""),
            str(edge.get("kind") or ""),
        ),
    )


def _node_label(node: Mapping[str, Any]) -> str:
    identifier = str(node.get("id", ""))
    details = [identifier]
    for key in ("entry", "start", "end", "function_id"):
        value = node.get(key)
        if value is not None and value != "":
            details.append(f"{key}={value}")
    return "\\n".join(str(item) for item in details)


def export_graph(graph: dict, fmt: str) -> str:
    """Serialize a CFG or call graph as deterministic JSON, DOT, or Mermaid."""
    if not isinstance(graph, Mapping):
        raise AnalysisError("invalid_arguments", "graph must be a mapping")
    format_name = str(fmt).strip().lower()
    if format_name == "json":
        return contracts.json_dumps(graph) + "\n"
    nodes, edges = _node_records(graph), _edge_records(graph)
    identifiers = {str(node["id"]) for node in nodes}
    for edge in edges:
        identifiers.add(str(edge["source"]))
        identifiers.add(str(edge["target"]))
    safe_ids: dict[str, str] = {}
    used: set[str] = set()
    for identifier in sorted(identifiers):
        candidate = _sanitize(identifier)
        while candidate in used:
            candidate = f"{candidate}_"
        used.add(candidate)
        safe_ids[identifier] = candidate

    styles = {
        "static": ("solid", "black"),
        "dynamic": ("solid", "blue"),
        "heuristic": ("dashed", "orange"),
        "unresolved": ("dotted", "red"),
    }
    if format_name == "dot":
        lines = ["digraph mesen_graph {", "  rankdir=TB;", '  node [shape=box];']
        for node in nodes:
            identifier = str(node["id"])
            label = _node_label(node).replace('"', '\\"')
            lines.append(f'  "{identifier}" [label="{label}"];')
        for edge in edges:
            source, target = str(edge["source"]), str(edge["target"])
            kind = str(edge.get("kind") or "unresolved")
            style, color = styles.get(kind, styles["unresolved"])
            label = str(edge.get("label") or kind).replace('"', '\\"')
            lines.append(
                f'  "{source}" -> "{target}" [label="{label}",style={style},color={color}];'
            )
        lines.append("}")
        return "\n".join(lines) + "\n"

    if format_name == "mermaid":
        lines = ["flowchart TD"]
        for node in nodes:
            identifier = str(node["id"])
            label = _node_label(node).replace("\\n", "<br/>").replace('"', "'")
            lines.append(f'  {safe_ids[identifier]}["{label}"]')
        for edge in edges:
            source, target = str(edge["source"]), str(edge["target"])
            source_id, target_id = safe_ids[source], safe_ids[target]
            label = str(edge.get("label") or edge.get("kind") or "").replace('"', "'")
            if (
                edge.get("unresolved")
                or edge.get("kind") in {"unresolved", "heuristic"}
            ):
                arrow = "-.->"
            else:
                arrow = "-->"
            lines.append(f"  {source_id} {arrow}|{label}| {target_id}")
        return "\n".join(lines) + "\n"

    raise AnalysisError(
        "invalid_arguments", f"unsupported graph export format: {fmt!r}"
    )


__all__ = ["build_call_graph", "build_cfg", "export_graph"]
