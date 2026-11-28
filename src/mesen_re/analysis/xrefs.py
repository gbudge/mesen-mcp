"""Deterministic cross-reference indexing and querying.

Cross-references are derived only from supplied instructions, pointer records,
memory-read observations, and cartridge metadata.  Computed addresses are kept
as ``unresolved_expression`` strings; numeric targets are never inferred from
an expression.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from .. import contracts
from ..errors import AnalysisError

_ACCESS_ALIASES = {
    "fetch": "exec",
    "execute": "exec",
    "execution": "exec",
    "r": "read",
    "w": "write",
    "rw": "read_write",
}
_INTERRUPT_NAMES = frozenset({"nmi", "irq", "reset", "abort", "brk", "cop"})
_APU_START, _APU_END = 0x2140, 0x217F
_DMA_START, _DMA_END = 0x4300, 0x437F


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


def _expression_text(record: Any) -> str | None:
    if not isinstance(record, Mapping):
        return None
    for key in ("unresolved_expression", "target_expression", "expression"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, int) and not isinstance(value, bool):
            return _hex(value)
    return None


def _control_kind(record: Mapping[str, Any]) -> str:
    declared = str(record.get("control_flow") or "").strip().lower()
    if declared in contracts.CONTROL_FLOW_KINDS:
        return declared
    mnemonic = str(record.get("mnemonic") or "").strip().lower()
    if mnemonic in {"jsr", "jsl", "call"}:
        return "call"
    if mnemonic in {"rts", "rtl"}:
        return "return"
    if mnemonic in {"brk", "cop"}:
        return "interrupt"
    if mnemonic in {"jmp", "bra", "brl"}:
        return "unconditional_branch"
    return "unknown"


def _access_kind(value: Any, warnings: list[str]) -> str:
    name = str(value or "read").strip().lower()
    name = _ACCESS_ALIASES.get(name, name)
    if name in contracts.ACCESS_KINDS:
        return name
    warnings.append(f"unknown access kind {value!r} treated as read")
    return "read"


def _function_owner(address: int, cpu: str, functions: Sequence[Mapping[str, Any]]) -> str | None:
    candidates: list[tuple[int, str, int]] = []
    normalized: list[tuple[str, int, list[tuple[int, int]]]] = []
    for raw in functions:
        function = _as_mapping(raw)
        function_cpu = str(function.get("cpu") or "snes").strip().lower()
        if function_cpu != cpu or function.get("entry") is None:
            continue
        entry = _parse(function["entry"], "function entry")
        ranges: list[tuple[int, int]] = []
        for item in _as_list(function.get("ranges"), "function ranges"):
            region = _as_mapping(item)
            start_value = region.get("start", region.get("begin"))
            end_value = region.get("end", region.get("finish"))
            if start_value is None or end_value is None:
                continue
            ranges.append(
                (_parse(start_value, "range start"), _parse(end_value, "range end"))
            )
        normalized.append((str(function.get("id")), entry, ranges))
    entries = sorted(entry for _identifier, entry, _ranges in normalized)
    for identifier, entry, ranges in normalized:
        if entry == address:
            return identifier
        if not ranges:
            next_entry = next((value for value in entries if value > entry), None)
            end = next_entry - 1 if next_entry is not None else 0xFFFFFFFFFFFFFFFF
            ranges = [(entry, end)]
        for start, end in ranges:
            if start <= address <= end:
                candidates.append((end - start, identifier, start))
    return min(candidates)[1] if candidates else None


def _normalize_regions(cart: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw_regions = cart.get("regions")
    if raw_regions is None:
        raw_regions = cart.get("memory_regions", [])
    regions: list[dict[str, Any]] = []
    for item in _as_list(raw_regions, "cart regions"):
        region = _as_mapping(item)
        if "start" not in region or "end" not in region:
            continue
        regions.append(
            {
                "name": str(region.get("name", "")),
                "cpu": str(region.get("cpu") or cart.get("cpu") or "snes").strip().lower(),
                "space": str(region.get("space") or ""),
                "hardware": bool(region.get("hardware")),
                "start": _parse(region["start"], "region start"),
                "end": _parse(region["end"], "region end"),
                "evidence": _dedupe_evidence(region.get("evidence") or []),
            }
        )
    return sorted(regions, key=lambda item: (item["start"], item["end"], item["name"]))


def _classify_space(
    address: int,
    cpu: str,
    space: str | None,
    regions: Sequence[Mapping[str, Any]],
) -> tuple[str | None, str | None, bool]:
    """Return (space, category, verified) for an address, without inventing data."""
    text = (space or "").strip().lower()
    if "apu" in text or "spc" in text:
        return "apu", "cpu_apu", True
    if "dma" in text:
        return "dma", "dma", True
    if any(token in text for token in ("hardware", "register", "io")):
        return "hardware", "hardware_register", True
    for token, token_category in (
        ("wram", "wram_variable"),
        ("sram", "sram_variable"),
        ("aram", "aram_variable"),
    ):
        if token in text:
            return token, token_category, True

    def region_category(region: Mapping[str, Any]) -> tuple[str, str] | None:
        region_text = f"{region['name']} {region['space']}".lower()
        if "apu" in region_text:
            return "apu", "cpu_apu"
        if "dma" in region_text:
            return "dma", "dma"
        if region["hardware"] or any(
            token in region_text for token in ("hardware", "register", "io")
        ):
            return "hardware", "hardware_register"
        for token, category in (
            ("wram", "wram_variable"),
            ("sram", "sram_variable"),
            ("aram", "aram_variable"),
        ):
            if token in region_text:
                return token, category
        return None

    def priority(region: Mapping[str, Any]) -> int:
        category = region_category(region)
        return {"apu": 0, "dma": 0, "hardware": 1}.get(
            category[0] if category else "", 2
        )

    ordered_regions = sorted(regions, key=priority)
    # Explicit APU/DMA regions win over broad hardware or RAM regions.
    for region in ordered_regions:
        category = region_category(region)
        if (
            region["cpu"] == cpu
            and category is not None
            and category[0] in {"apu", "dma"}
            and region["start"] <= address <= region["end"]
        ):
            return category[0], category[1], True

    if cpu == "snes":
        if _APU_START <= address <= _APU_END:
            return "apu", "cpu_apu", False
        if _DMA_START <= address <= _DMA_END:
            return "dma", "dma", False

    for region in ordered_regions:
        if (
            region["cpu"] == cpu
            and region["start"] <= address <= region["end"]
        ):
            category = region_category(region)
            if category is not None:
                return category[0], category[1], True

    if cpu == "snes":
        if 0x7E0000 <= address <= 0x7FFFFF or 0x000000 <= address <= 0x01FFFF:
            return "wram", "wram_variable", False
        if 0x600000 <= address <= 0x7DFFFF:
            return "sram", "sram_variable", False
    if cpu == "spc":
        if 0x00F0 <= address <= 0x00FF:
            return "hardware", "hardware_register", False
        if 0x0100 <= address <= 0x01FF:
            return "aram", "aram_variable", False
    return (space or None), None, False


def _snapshot_for(record: Mapping[str, Any], default: str | None) -> str | None:
    value = record.get("snapshot_id", default)
    return str(value) if value is not None else None


def build_cross_references(
    instructions: list[dict],
    *,
    functions: list[dict] | None = None,
    memory_reads: list[dict] | None = None,
    pointers: list[dict] | None = None,
    cart: dict | None = None,
) -> dict[str, Any]:
    """Index code/data, pointer, memory, variable, and hardware cross-references."""
    cart_record = _as_mapping(cart)
    cart_snapshot = cart_record.get("snapshot_id")
    snapshot_id = str(cart_snapshot) if cart_snapshot is not None else None
    functions_list = [item for item in _as_list(functions, "functions") if isinstance(item, Mapping)]
    for raw in functions_list:
        if raw.get("entry") is not None:
            _parse(raw["entry"], "function entry")
    regions = _normalize_regions(cart_record)
    warnings: list[str] = []
    references: list[dict[str, Any]] = []

    def add_reference(
        source: int,
        target: int | None,
        *,
        access: str,
        cpu: str,
        function_id: str | None,
        evidence: Sequence[Mapping[str, Any]],
        category: str,
        scope: str,
        expression: str | None = None,
        space: str | None = None,
        kind: str | None = None,
        local_snapshot: str | None = None,
    ) -> dict[str, Any]:
        record = contracts.cross_reference(
            source=source,
            target=target,
            access=access,
            cpu=cpu,
            function_id=function_id,
            evidence_records=_dedupe_evidence(evidence),
            unresolved_expression=expression,
            space=space,
        )
        record["category"] = category
        record["scope"] = scope
        if kind is not None:
            record["kind"] = kind
        record_snapshot = local_snapshot if local_snapshot is not None else snapshot_id
        if record_snapshot is not None:
            record["snapshot_id"] = record_snapshot
        references.append(record)
        return record

    code_addresses: set[int] = set()
    for raw_item in _as_list(instructions, "instructions"):
        instruction = _as_mapping(raw_item)
        if "address" not in instruction:
            continue
        code_addresses.add(_parse(instruction["address"], "instruction address"))

    for raw_item in _as_list(instructions, "instructions"):
        instruction = _as_mapping(raw_item)
        if "address" not in instruction:
            continue
        source = _parse(instruction["address"], "instruction address")
        cpu = str(instruction.get("cpu") or cart_record.get("cpu") or "snes").strip().lower()
        owner = _function_owner(source, cpu, functions_list)
        instruction_evidence = _dedupe_evidence(instruction.get("evidence") or [])
        control = _control_kind(instruction)
        targets = instruction.get("targets")
        targets = targets if isinstance(targets, Mapping) else {}
        for item in _as_list(targets.get("resolved"), "resolved targets"):
            entry = _as_mapping(item)
            target: int | None = _parse(
                entry.get("address", entry.get("target", entry.get("value", item))),
                "resolved target",
            )
            evidence = _dedupe_evidence(entry.get("evidence") or []) or instruction_evidence
            if control in {"call", "return", "interrupt"}:
                target_category = control
                kind = control
            elif control in {
                "conditional_branch",
                "unconditional_branch",
                "indirect_jump",
                "computed",
            }:
                target_category = "branch"
                kind = control
            else:
                target_category = "code_to_code"
                kind = control
            callee = _function_owner(target, cpu, functions_list) if target in code_addresses else None
            if control == "unconditional_branch" and callee and callee != owner:
                kind = "tail_call"
            scope = "code_to_code" if target in code_addresses else "unresolved"
            add_reference(
                source,
                target,
                access="exec",
                cpu=cpu,
                function_id=owner,
                evidence=evidence,
                category=target_category,
                scope=scope,
                kind=kind,
                space="code",
            )
        for item in _as_list(targets.get("unresolved"), "unresolved targets"):
            entry = _as_mapping(item)
            expression = _expression_text(entry)
            if expression is None:
                expression = str(entry.get("value", item)) if entry else str(item)
            evidence = _dedupe_evidence(entry.get("evidence") or []) or [
                contracts.evidence(
                    "unknown", "instruction.targets", detail=f"unresolved target at {_hex(source)}"
                )
            ]
            category = control if control in {"call", "return", "interrupt"} else "branch"
            add_reference(
                source,
                None,
                access="exec",
                cpu=cpu,
                function_id=owner,
                evidence=evidence,
                category=category,
                scope="unresolved",
                expression=expression,
                kind=control,
                space="code",
            )

        for item in _as_list(instruction.get("memory_access"), "memory_access"):
            access_item = _as_mapping(item)
            access = _access_kind(
                access_item.get("access", access_item.get("kind")), warnings
            )
            value = access_item.get("address", access_item.get("target", access_item.get("value")))
            expression = _expression_text(access_item)
            target = None if value is None else _parse(value, "memory access address")
            if target is None and expression is None:
                expression = f"memory operand at {_hex(source)}"
            inferred_space, classified_category, verified = (
                _classify_space(target, cpu, access_item.get("space"), regions)
                if target is not None
                else (None, None, False)
            )
            category = (
                classified_category
                if classified_category is not None
                else {
                    "read": "memory_read",
                    "write": "memory_write",
                    "read_write": "memory_read_write",
                    "exec": "code_to_code",
                }[access]
            )
            evidence = _dedupe_evidence(access_item.get("evidence") or []) or instruction_evidence
            if not verified and target is not None:
                evidence = [
                    *evidence,
                    contracts.evidence(
                        "heuristic" if category else "unknown",
                        "address_range",
                        detail=f"address range classification for {_hex(target)} is unverified",
                    ),
                ]
            add_reference(
                source,
                target,
                access=access,
                cpu=cpu,
                function_id=owner,
                evidence=evidence,
                category=category,
                scope="code_to_data" if access != "exec" else "code_to_code",
                expression=expression,
                space=inferred_space,
            )

    for raw_item in _as_list(memory_reads, "memory_reads"):
        observation = _as_mapping(raw_item)
        if "address" not in observation:
            warnings.append("memory read observation without address was ignored")
            continue
        address = _parse(observation["address"], "memory read address")
        cpu = str(observation.get("cpu") or cart_record.get("cpu") or "snes").strip().lower()
        source_value = observation.get(
            "source",
            observation.get(
                "origin", observation.get("pc", observation.get("instruction", address))
            ),
        )
        source = _parse(source_value, "memory read source")
        access = _access_kind(observation.get("access", "read"), warnings)
        evidence = [
            * _dedupe_evidence(observation.get("evidence") or []),
            contracts.evidence(
                "observed_runtime",
                "memory_reads",
                detail=(
                    f"observed memory access at {_hex(address)}"
                    if source != address
                    else f"observed memory access at {_hex(address)}; origin not supplied"
                ),
                snapshot_id=_snapshot_for(observation, snapshot_id),
                frame=observation.get("frame"),
                sequence=observation.get("sequence"),
            ),
        ]
        inferred_space, classified_category, verified = _classify_space(
            address, cpu, observation.get("space"), regions
        )
        explicit = observation.get("category")
        if isinstance(explicit, str) and explicit.strip():
            category = explicit.strip().lower()
        elif classified_category is not None:
            category = classified_category
        else:
            category = "memory_read" if access == "read" else "memory_read_write"
        if not verified and category in {"cpu_apu", "dma", "wram_variable", "sram_variable", "aram_variable"}:
            evidence.append(
                contracts.evidence(
                    "heuristic",
                    "address_range",
                    detail=f"address range classification for {_hex(address)} is unverified",
                )
            )
        add_reference(
            source,
            address,
            access=access,
            cpu=cpu,
            function_id=_function_owner(source, cpu, functions_list),
            evidence=evidence,
            category=category,
            scope="code_to_data",
            space=inferred_space,
            local_snapshot=_snapshot_for(observation, snapshot_id),
        )

    pointer_records: list[dict[str, Any]] = []
    for raw_item in _as_list(pointers, "pointers"):
        pointer = _as_mapping(raw_item)
        source_value = pointer.get("address", pointer.get("source"))
        if source_value is None:
            warnings.append("pointer without source address was ignored")
            continue
        source = _parse(source_value, "pointer source")
        cpu = str(pointer.get("cpu") or cart_record.get("cpu") or "snes").strip().lower()
        target_value = pointer.get("target", pointer.get("value", pointer.get("address_value")))
        expression = _expression_text(pointer)
        target = None if target_value is None else _parse(target_value, "pointer target")
        if target is None and expression is None:
            expression = f"pointer value at {_hex(source)} is not resolved"
        evidence = _dedupe_evidence(pointer.get("evidence") or []) or [
            contracts.evidence(
                "user_supplied" if pointer.get("table") else "heuristic",
                "pointers",
                detail=f"pointer entry at {_hex(source)}",
                snapshot_id=_snapshot_for(pointer, snapshot_id),
            )
        ]
        scope = "data_to_code" if target is not None and target in code_addresses else "data_to_data"
        category = "pointer_table" if pointer.get("table") else "pointer"
        add_reference(
            source,
            target,
            access="read",
            cpu=cpu,
            function_id=None,
            evidence=evidence,
            category=category,
            scope=scope,
            expression=expression,
            space=pointer.get("space"),
            local_snapshot=_snapshot_for(pointer, snapshot_id),
        )
        pointer_records.append(
            {
                "source": source,
                "target": target,
                "expression": expression,
                "table": str(pointer["table"]) if pointer.get("table") is not None else None,
                "cpu": cpu,
                "space": str(pointer.get("space") or ""),
            }
        )

    table_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for pointer in pointer_records:
        key = pointer["table"] or f"auto_{pointer['cpu']}_{pointer['space']}"
        table_groups[key].append(pointer)
    pointer_tables: list[dict[str, Any]] = []
    for name in sorted(table_groups):
        entries = sorted(table_groups[name], key=lambda item: (item["source"], item["cpu"]))
        if len(entries) < 2:
            continue
        strides = {
            entries[index + 1]["source"] - entries[index]["source"]
            for index in range(len(entries) - 1)
            if entries[index + 1]["source"] > entries[index]["source"]
        }
        if len(strides) != 1:
            continue
        stride = next(iter(strides))
        pointer_tables.append(
            {
                "table": name,
                "address": _hex(entries[0]["source"]),
                "stride": stride,
                "cpu": entries[0]["cpu"],
                "entries": [
                    {
                        "index": index,
                        "source": _hex(entry["source"]),
                        "target": _hex(entry["target"]) if entry["target"] is not None else None,
                        "unresolved_expression": entry["expression"],
                    }
                    for index, entry in enumerate(entries)
                ],
            }
        )

    vectors = cart_record.get("vectors")
    vector_items: list[dict[str, Any]] = []
    if isinstance(vectors, Mapping):
        for name, value in sorted(vectors.items()):
            entry = _as_mapping(value)
            vector_items.append(
                {"name": str(name), **entry} if entry else {"name": str(name), "value": value}
            )
    else:
        for item in _as_list(vectors, "cart vectors"):
            entry = _as_mapping(item)
            if entry:
                vector_items.append(entry)
    unresolved_inputs: list[dict[str, Any]] = []
    for vector in vector_items:
        name = str(vector.get("name", "vector"))
        source_value = vector.get("address", vector.get("source"))
        target_value = vector.get("target", vector.get("value"))
        expression = _expression_text(vector)
        target = None if target_value is None else _parse(target_value, "vector target")
        if target is None and expression is None:
            expression = f"vector {name} value is not resolved"
        if source_value is None:
            unresolved_inputs.append(
                {
                    "name": name,
                    "target": _hex(target) if target is not None else None,
                    "unresolved_expression": expression,
                }
            )
            continue
        source = _parse(source_value, "vector address")
        cpu = str(vector.get("cpu") or cart_record.get("cpu") or "snes").strip().lower()
        category = "interrupt" if name.lower() in _INTERRUPT_NAMES else "data_to_code"
        add_reference(
            source,
            target,
            access="exec",
            cpu=cpu,
            function_id=None,
            evidence=_dedupe_evidence(vector.get("evidence") or []) or [
                contracts.evidence(
                    "static_deduction", "cartridge.vectors", detail=f"vector {name}"
                )
            ],
            category=category,
            scope="data_to_code" if target is not None else "unresolved",
            expression=expression,
            kind=name,
            local_snapshot=_snapshot_for(vector, snapshot_id),
        )

    for raw_item in _as_list(cart_record.get("dma"), "cart dma"):
        dma = _as_mapping(raw_item)
        register_value = dma.get("register_address", dma.get("address"))
        if register_value is None:
            unresolved_inputs.append(
                {
                    "name": "dma",
                    "target": None,
                    "unresolved_expression": _expression_text(dma) or "DMA register not supplied",
                }
            )
            continue
        register = _parse(register_value, "DMA register address")
        target_value = dma.get("target", dma.get("source", dma.get("data_address")))
        expression = _expression_text(dma)
        target = None if target_value is None else _parse(target_value, "DMA target")
        if target is None and expression is None:
            expression = f"DMA transfer at {_hex(register)} is not resolved"
        cpu = str(dma.get("cpu") or cart_record.get("cpu") or "snes").strip().lower()
        add_reference(
            register,
            target,
            access=_access_kind(dma.get("access", "read_write"), warnings),
            cpu=cpu,
            function_id=None,
            evidence=_dedupe_evidence(dma.get("evidence") or []) or [
                contracts.evidence(
                    "user_supplied", "cartridge.dma", detail=f"DMA channel {dma.get('channel', '?')}"
                )
            ],
            category="dma",
            scope="code_to_data" if target is not None else "unresolved",
            expression=expression,
            space="dma",
            local_snapshot=_snapshot_for(dma, snapshot_id),
        )

    unique: dict[str, dict[str, Any]] = {}
    for reference in references:
        key = contracts.json_dumps(
            (
                reference["source"],
                reference["target"],
                reference["access"],
                reference["cpu"],
                reference.get("function_id"),
                reference["category"],
                reference.get("unresolved_expression"),
                reference.get("space"),
                reference["evidence"],
            )
        )
        unique.setdefault(key, reference)
    ordered = sorted(
        unique.values(),
        key=lambda item: (
            contracts.parse_address(item["source"]),
            contracts.parse_address(item["target"]) if item["target"] is not None else -1,
            item["access"],
            item["cpu"],
            item.get("function_id") or "",
            item["category"],
            item.get("unresolved_expression") or "",
            contracts.json_dumps(item["evidence"]),
        ),
    )
    counts: dict[str, int] = defaultdict(int)
    for reference in ordered:
        counts[reference["category"]] += 1
    return {
        "schema": "CrossReferenceIndex",
        "schema_version": contracts.SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "references": ordered,
        "unresolved_references": [
            item for item in ordered if item["target"] is None
        ],
        "unresolved_inputs": sorted(unresolved_inputs, key=lambda item: contracts.json_dumps(item)),
        "pointer_tables": pointer_tables,
        "regions": [
            {
                **{key: value for key, value in region.items() if key not in {"start", "end"}},
                "start": _hex(region["start"]),
                "end": _hex(region["end"]),
            }
            for region in regions
        ],
        "counts": dict(sorted(counts.items())),
        "warnings": sorted(set(warnings)),
        "limitations": [
            "computed targets are preserved as unresolved_expression strings",
            "memory observations without an origin use their own address as source",
        ],
    }


def _reference_sort_key(reference: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        contracts.parse_address(reference["source"]),
        contracts.parse_address(reference["target"]) if reference.get("target") is not None else -1,
        str(reference.get("access") or ""),
        str(reference.get("cpu") or ""),
        str(reference.get("function_id") or ""),
        str(reference.get("category") or ""),
        str(reference.get("unresolved_expression") or ""),
        contracts.json_dumps(reference.get("evidence") or []),
    )


def _snapshot_matches(reference: Mapping[str, Any], snapshot_id: str) -> bool:
    if str(reference.get("snapshot_id") or "") == snapshot_id:
        return True
    return any(
        str(evidence.get("snapshot_id") or "") == snapshot_id
        for evidence in reference.get("evidence") or []
        if isinstance(evidence, Mapping)
    )


def query_cross_references(
    index: dict,
    *,
    address: int | str | None = None,
    direction: str = "both",
    cpu: str | None = None,
    access: str | None = None,
    function_id: str | None = None,
    evidence_kind: str | None = None,
    snapshot_id: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    """Filter an index in forward/reverse direction and return a contract Page."""
    index_record = _as_mapping(index)
    references = [
        item for item in _as_list(index_record.get("references"), "references") if isinstance(item, Mapping)
    ]
    direction_name = str(direction).strip().lower()
    if direction_name not in {"forward", "reverse", "both"}:
        raise AnalysisError("invalid_arguments", f"invalid direction: {direction!r}")
    target_address = None if address is None else _parse(address, "query address")
    cpu_name = None if cpu is None else str(cpu).strip().lower()
    evidence_name = None if evidence_kind is None else str(evidence_kind).strip().lower()

    def matches(reference: Mapping[str, Any]) -> bool:
        source = contracts.parse_address(reference["source"])
        target = (
            contracts.parse_address(reference["target"])
            if reference.get("target") is not None
            else None
        )
        if target_address is not None:
            if direction_name == "forward" and source != target_address:
                return False
            if direction_name == "reverse" and target != target_address:
                return False
            if direction_name == "both" and target_address not in {source, target}:
                return False
        if cpu_name is not None and str(reference.get("cpu") or "").lower() != cpu_name:
            return False
        if access is not None and reference.get("access") != access:
            return False
        if function_id is not None and reference.get("function_id") != function_id:
            return False
        if evidence_name is not None and not any(
            str(evidence.get("kind") or "").lower() == evidence_name
            for evidence in reference.get("evidence") or []
            if isinstance(evidence, Mapping)
        ):
            return False
        return snapshot_id is None or _snapshot_matches(reference, snapshot_id)

    filtered = sorted((item for item in references if matches(item)), key=_reference_sort_key)
    try:
        page = contracts.paginate(filtered, offset, limit)
    except contracts.ContractError as exc:
        raise AnalysisError("invalid_arguments", str(exc)) from exc
    page["direction"] = direction_name
    page["filters"] = {
        "address": _hex(target_address) if target_address is not None else None,
        "cpu": cpu_name,
        "access": access,
        "function_id": function_id,
        "evidence_kind": evidence_name,
        "snapshot_id": snapshot_id,
    }
    return page


__all__ = ["build_cross_references", "query_cross_references"]
