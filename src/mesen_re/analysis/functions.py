"""Function discovery and per-function summaries from contract instructions.

Boundaries are candidates until runtime or caller evidence supports them.  The
discovery pass works from graph reachability rather than textual adjacency, so
tail calls, shared tails and non-contiguous functions can be represented.  It
never upgrades a heuristic edge to a confirmed function boundary.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .. import contracts
from ..errors import AnalysisError
from . import coverage as cov
from . import disassembly as dis

_ENTRY_FLAG_NAMES = frozenset(
    {"jumptarget", "jump_target", "subentrypoint", "sub_entry_point", "entry"}
)
_TERMINAL_FLOWS = frozenset({"return", "halt"})
_SEQUENTIAL_FLOWS = frozenset({"sequential", "conditional_branch", "call"})
_CALL_FLOWS = frozenset({"call", "interrupt"})

_MNEMONIC_REGISTERS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "LDA": ((), ("A",)),
    "LDX": ((), ("X",)),
    "LDY": ((), ("Y",)),
    "STA": (("A",), ()),
    "STX": (("X",), ()),
    "STY": (("Y",), ()),
    "TAX": (("A",), ("X",)),
    "TAY": (("A",), ("Y",)),
    "TXA": (("X",), ("A",)),
    "TYA": (("Y",), ("A",)),
    "TSX": (("S",), ("X",)),
    "TXS": (("X",), ("S",)),
    "PHA": (("A",), ()),
    "PHP": (("P",), ()),
    "PHX": (("X",), ()),
    "PHY": (("Y",), ()),
    "PLA": ((), ("A",)),
    "PLP": ((), ("P",)),
    "PLX": ((), ("X",)),
    "PLY": ((), ("Y",)),
    "INX": (("X",), ("X",)),
    "INY": (("Y",), ("Y",)),
    "DEX": (("X",), ("X",)),
    "DEY": (("Y",), ("Y",)),
    "INC": ((), ()),
    "DEC": ((), ()),
    "CMP": (("A",), ()),
    "CPX": (("X",), ()),
    "CPY": (("Y",), ()),
}

_STACK_EFFECTS: dict[str, int] = {
    "PHA": -1,
    "PHP": -1,
    "PHX": -1,
    "PHY": -1,
    "PHD": -2,
    "PHB": -1,
    "PHK": -1,
    "PEA": -2,
    "PEI": -2,
    "PER": -2,
    "JSR": -2,
    "JSL": -3,
    "PLA": 1,
    "PLP": 1,
    "PLX": 1,
    "PLY": 1,
    "PLD": 2,
    "PLB": 1,
    "RTS": 2,
    "RTL": 3,
    "RTI": 3,
}

_DEFAULT_HARDWARE_RANGES: dict[str, tuple[tuple[int, int, str], ...]] = {
    contracts.CPU_SNES: (
        (0x2100, 0x21FF, "PPU registers"),
        (0x4000, 0x41FF, "DSP/SPC registers"),
        (0x4200, 0x421F, "CPU registers"),
        (0x4300, 0x437F, "DMA registers"),
        (0x5000, 0x5FFF, "expansion registers"),
    ),
    contracts.CPU_SPC: ((0x00F0, 0x00FF, "SPC registers"),),
}


def _instructions_from(value: Any) -> list[dict[str, Any]]:
    payload = dis.unwrap_result(value)
    if isinstance(payload, Mapping):
        payload = payload.get("instructions", [])
    return [dict(item) for item in dis._as_sequence(payload) if isinstance(item, Mapping)]


def _resolved_targets(instruction: Mapping[str, Any]) -> list[int]:
    targets = instruction.get("targets")
    if not isinstance(targets, Mapping):
        return []
    out: set[int] = set()
    for value in dis._as_sequence(targets.get("resolved")):
        try:
            out.add(contracts.parse_address(value))
        except contracts.ContractError:
            continue
    return sorted(out)


def _unresolved_targets(instruction: Mapping[str, Any]) -> list[str]:
    targets = instruction.get("targets")
    if not isinstance(targets, Mapping):
        return []
    return [str(item) for item in dis._as_sequence(targets.get("unresolved"))]


def _evidence_kind(record: Any) -> str | None:
    if not isinstance(record, Mapping):
        return None
    kind = record.get("kind")
    return str(kind) if kind in contracts.EVIDENCE_KINDS else None


def _strongest_kind(kinds: Iterable[str]) -> str | None:
    values = list(kinds)
    if not values:
        return None
    return max(values, key=lambda value: dis.EVIDENCE_RANK.get(value, -1))


def _function_id(address: int, cpu: str, used: set[str]) -> str:
    base = "fn_" + contracts.hex_addr(address, dis._addr_width(cpu))[2:]
    candidate = base
    suffix = 2
    while candidate in used:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _range_records(intervals: Sequence[tuple[int, int]], cpu: str) -> list[dict[str, Any]]:
    return [
        {
            "start": contracts.hex_addr(lo, dis._addr_width(cpu)),
            "end": contracts.hex_addr(hi, dis._addr_width(cpu)),
            "kind": "code",
        }
        for lo, hi in dis.merge_intervals(intervals)
    ]


def _entry_map(
    *,
    instructions: Sequence[Mapping[str, Any]],
    cdl: Mapping[str, Any] | None,
    trace: Sequence[Mapping[str, Any]] | None,
    entry_points: Sequence[int | str] | None,
    symbols: Sequence[Mapping[str, Any]] | None,
    cpu: str,
    cart: Mapping[str, Any] | None = None,
) -> dict[int, dict[str, Any]]:
    entries: dict[int, dict[str, Any]] = {}
    mapper = dis.AddressMapper(dis.mapping_segments(cart)[0])

    def add(
        address: int,
        kind: str,
        source: str,
        reason: str,
        record: Mapping[str, Any] | None = None,
        flags: Iterable[str] = (),
    ) -> None:
        ev_record = dict(record) if record is not None else contracts.evidence(
            kind, source, detail=reason
        )
        current = entries.get(address)
        if current is None:
            entries[address] = {
                "address": address,
                "kind": kind,
                "source": source,
                "reason": reason,
                "evidence": ev_record,
                "flags": set(flags),
                "kinds": {kind},
                "sources": {source},
            }
            return
        current["kinds"].add(kind)
        current["sources"].add(source)
        current["flags"].update(flags)
        if dis.EVIDENCE_RANK.get(kind, -1) > dis.EVIDENCE_RANK.get(current["kind"], -1):
            current["kind"] = kind
            current["reason"] = reason
            current["evidence"] = ev_record
            current["source"] = source

    for index, value in enumerate(dis._as_sequence(entry_points)):
        address = contracts.parse_address(value)
        add(
            address,
            "user_supplied",
            "entry_points",
            f"caller entry point {index}",
            contracts.evidence("user_supplied", "entry_points", sequence=index),
        )

    for index, symbol in enumerate(dis._as_sequence(symbols)):
        if not isinstance(symbol, Mapping) or symbol.get("address") is None:
            continue
        if str(symbol.get("kind", "")).lower() not in ("function", "entry", "label", "code"):
            continue
        address = contracts.parse_address(symbol["address"])
        add(
            address,
            "user_supplied",
            "symbols",
            f"symbol {symbol.get('name', index)}",
            contracts.evidence(
                "user_supplied", "symbols", detail=str(symbol.get("name", index))
            ),
        )

    for event in dis._as_sequence(dis.unwrap_result(trace)):
        if not isinstance(event, Mapping) or str(event.get("cpu", cpu)) != cpu:
            continue
        event_address = dis._coerce_int(event.get("address", event.get("pc")))
        if event_address is None:
            before = event.get("before")
            if isinstance(before, Mapping):
                event_address = dis._coerce_int(before.get("pc"))
        if event_address is None:
            continue
        records = dis._as_sequence(event.get("evidence"))
        kind = _evidence_kind(records[0]) if records else "observed_runtime"
        sequence = dis._coerce_int(event.get("sequence"), default=0)
        add(
            event_address,
            kind or "observed_runtime",
            "trace",
            "instruction observed in trace",
            contracts.evidence(
                kind or "observed_runtime", "trace", sequence=sequence, frame=event.get("frame")
            ),
        )
        target = event.get("control_target")
        if isinstance(target, Mapping) and target.get("address") is not None and not target.get("unresolved"):
            add(
                contracts.parse_address(target["address"]),
                kind or "observed_runtime",
                "trace:control_target",
                "observed control-flow target",
            )
        if event.get("interrupt"):
            add(event_address, kind or "observed_runtime", "trace:interrupt", "observed interrupt entry",
                flags=("interrupt",))

    cdl_entries, _ = dis._cdl_entries(cdl)
    for entry in cdl_entries:
        if not (entry["flags"] & _ENTRY_FLAG_NAMES):
            continue
        if entry["space"] in ("logical", "cpu", "address", "spc", "aram"):
            address = entry["offset"]
        else:
            address = mapper.logical(entry["offset"])
        add(
            address,
            "cdl_metadata",
            f"cdl:{entry['memory_type']}",
            "CDL entry-point metadata",
            contracts.evidence("cdl_metadata", f"cdl:{entry['memory_type']}", detail="entry metadata"),
        )

    for instruction in instructions:
        address = contracts.parse_address(instruction["address"])
        flow = str(instruction.get("control_flow", "sequential"))
        for target in _resolved_targets(instruction):
            if flow in _CALL_FLOWS:
                add(
                    target,
                    "static_deduction",
                    "static:call",
                    f"{flow} target at {contracts.hex_addr(address)}",
                    flags=("interrupt",) if flow == "interrupt" else (),
                )
            else:
                add(
                    target,
                    "static_deduction",
                    "static:control_flow",
                    f"{flow} target at {contracts.hex_addr(address)}",
                )
    return dict(sorted(entries.items()))


def _intersect(
    left: Sequence[tuple[int, int]], right: Sequence[tuple[int, int]]
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for lo_a, hi_a in left:
        for lo_b, hi_b in right:
            lo, hi = max(lo_a, lo_b), min(hi_a, hi_b)
            if lo <= hi:
                out.append((lo, hi))
    return dis.merge_intervals(out)


def discover_functions(
    instructions: list[dict],
    *,
    cdl: Mapping[str, Any] | None = None,
    trace: Sequence[Mapping[str, Any]] | None = None,
    entry_points: Sequence[int | str] | None = None,
    cpu: str = contracts.CPU_SNES,
    symbols: Sequence[Mapping[str, Any]] | None = None,
    cart: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Discover function candidates with attributed evidence and confidence."""

    if cpu not in (contracts.CPU_SNES, contracts.CPU_SPC):
        raise AnalysisError("unsupported_cpu", f"unsupported CPU: {cpu}")
    instruction_list = _instructions_from(instructions)
    by_address: dict[int, dict[str, Any]] = {}
    for instruction in instruction_list:
        address = contracts.parse_address(instruction["address"])
        previous = by_address.get(address)
        if previous is None or contracts.hash_canonical(instruction) < contracts.hash_canonical(previous):
            by_address[address] = instruction

    entries = _entry_map(
        instructions=instruction_list,
        cdl=cdl,
        trace=trace,
        entry_points=entry_points,
        symbols=symbols,
        cpu=cpu,
        cart=cart,
    )
    limitations = [
        "Function boundaries are candidates; heuristic entries are not confirmed boundaries.",
        "Shared and nested entry points retain overlapping ranges instead of being silently merged.",
    ]
    strong_entries = {
        address for address, meta in entries.items()
        if dis.EVIDENCE_RANK.get(meta["kind"], -1) >= dis.EVIDENCE_RANK["cdl_metadata"]
    }

    reachable: dict[int, set[int]] = {}
    body_evidence: dict[int, list[str]] = defaultdict(list)
    callee_addresses: dict[int, set[int]] = defaultdict(set)
    tail_call_addresses: dict[int, set[int]] = defaultdict(set)
    shared_entries: dict[int, set[int]] = defaultdict(set)
    unresolved: list[dict[str, Any]] = []

    for entry_address, meta in entries.items():
        seen: set[int] = set()
        stack = [entry_address]
        while stack:
            address = stack.pop()
            if address in seen:
                continue
            seen.add(address)
            shared_entries[address].add(entry_address)
            instruction_record = by_address.get(address)
            if instruction_record is None:
                unresolved.append(
                    {
                        "address": contracts.hex_addr(address, dis._addr_width(cpu)),
                        "reason": "entry or target has no decoded instruction",
                        "evidence": meta["evidence"],
                    }
                )
                continue
            for record in dis._as_sequence(instruction_record.get("evidence")):
                kind = _evidence_kind(record)
                if kind:
                    body_evidence[entry_address].append(kind)
            length = dis._coerce_int(instruction_record.get("length"), default=1) or 1
            flow = str(instruction_record.get("control_flow", "sequential"))
            targets = _resolved_targets(instruction_record)
            for expression in _unresolved_targets(instruction_record):
                unresolved.append(
                    {
                        "address": contracts.hex_addr(address, dis._addr_width(cpu)),
                        "reason": f"unresolved target {expression}",
                        "evidence": None,
                    }
                )
            for target in targets:
                if flow in _CALL_FLOWS:
                    callee_addresses[entry_address].add(target)
                elif flow == "unconditional_branch" and target in strong_entries and target != entry_address:
                    callee_addresses[entry_address].add(target)
                    tail_call_addresses[entry_address].add(target)
                else:
                    stack.append(target)
                if flow == "unconditional_branch":
                    tail_call_addresses[entry_address].add(target)
            if flow in _SEQUENTIAL_FLOWS or (
                flow not in _TERMINAL_FLOWS
                and not targets
                and flow not in ("indirect_jump", "computed")
            ):
                stack.append(address + length)
        reachable[entry_address] = seen

    used_ids: set[str] = set()
    ids = {
        entry_address: _function_id(entry_address, cpu, used_ids)
        for entry_address in sorted(entries)
    }

    functions: dict[int, dict[str, Any]] = {}
    for entry_address in sorted(entries):
        meta = entries[entry_address]
        addresses = reachable.get(entry_address, set())
        spans = [
            (address, address + (dis._coerce_int(by_address[address].get("length"), default=1) or 1) - 1)
            for address in addresses
            if address in by_address
        ]
        kinds = set(meta["kinds"]) | set(body_evidence.get(entry_address, []))
        strongest = _strongest_kind(kinds)
        confidence = contracts.DEFAULT_CONFIDENCE.get(strongest or "heuristic", 0.4)
        flags: set[str] = set(meta["flags"])
        rank = dis.EVIDENCE_RANK.get(strongest or "heuristic", -1)
        if rank >= dis.EVIDENCE_RANK["observed_runtime"]:
            flags.add("observed_entry")
        elif rank >= dis.EVIDENCE_RANK["cdl_metadata"]:
            flags.add("metadata_entry")
        else:
            flags.add("heuristic_boundary")
        if any(len(shared_entries.get(address, ())) > 1 for address in addresses):
            flags.add("shared_block")
        if tail_call_addresses.get(entry_address):
            flags.add("tail_call_candidate")
        if any(address not in by_address for address in addresses):
            flags.add("incomplete")
        ranges = _range_records(spans, cpu)
        records = [
            meta["evidence"],
            contracts.evidence(
                "static_deduction" if confidence >= 0.8 else "heuristic",
                "discover_functions",
                detail=f"{len(addresses)} reachable instruction address(es)",
            ),
        ]
        coverage = cov.coverage_report(
            instructions=[by_address[address] for address in sorted(addresses) if address in by_address],
            regions=[{"start": contracts.hex_addr(lo, dis._addr_width(cpu)),
                      "end": contracts.hex_addr(hi, dis._addr_width(cpu)),
                      "classification": "inferred_code"}
                     for lo, hi in dis.merge_intervals(spans)],
            cpu=cpu,
        )
        functions[entry_address] = contracts.function(
            id=ids[entry_address],
            cpu=cpu,
            entry=entry_address,
            evidence_records=records,
            confidence=confidence,
            ranges=ranges,
            flags=sorted(flags),
            coverage={
                "instructions": coverage["counts"]["instructions"],
                "observed_instructions": coverage["counts"]["observed_instructions"],
                "inferred_instructions": coverage["counts"]["inferred_instructions"],
                "byte_count": dis.interval_total(dis.merge_intervals(spans)),
                "denominator": "reachable decoded instructions in this candidate",
            },
        )

    for entry_address, function in functions.items():
        callees = {
            ids[target]
            for target in callee_addresses.get(entry_address, set())
            if target in ids and ids[target] != function["id"]
        }
        function["callees"] = sorted(callees)
    for _entry_address, function in functions.items():
        callers = sorted(
            other["id"]
            for other in functions.values()
            if function["id"] in other["callees"]
        )
        function["callers"] = callers

    shared_blocks: list[dict[str, Any]] = []
    for address in sorted(shared_entries):
        owners = sorted(ids[item] for item in shared_entries[address] if item in ids)
        if len(owners) > 1:
            shared_blocks.append(
                {
                    "address": contracts.hex_addr(address, dis._addr_width(cpu)),
                    "function_ids": owners,
                    "entry_count": len(owners),
                }
            )

    entries_out = []
    for address, meta in entries.items():
        entries_out.append(
            {
                "address": contracts.hex_addr(address, dis._addr_width(cpu)),
                "function_id": ids[address],
                "kind": meta["kind"],
                "kinds": sorted(meta["kinds"]),
                "source": meta["source"],
                "sources": sorted(meta["sources"]),
                "reason": meta["reason"],
                "evidence": meta["evidence"],
                "flags": sorted(meta["flags"]),
            }
        )
    candidates = [functions[address] for address in sorted(functions)]
    return {
        "schema": "FunctionDiscovery",
        "schema_version": 1,
        "cpu": cpu,
        "functions": candidates,
        "candidates": candidates,
        "entries": entries_out,
        "unresolved_targets": unresolved,
        "shared_blocks": shared_blocks,
        "counts": {
            "functions": len(candidates),
            "shared_blocks": len(shared_blocks),
            "unresolved_targets": len(unresolved),
        },
        "limitations": limitations,
        "partial": True,
    }


def _effects_registers(effects: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    reads: set[str] = set()
    writes: set[str] = set()
    for key in ("registers_read", "read"):
        for value in dis._as_sequence(effects.get(key)):
            if isinstance(value, str):
                reads.add(value.strip().upper())
            elif isinstance(value, Mapping) and value.get("register"):
                reads.add(str(value["register"]).upper())
    for key in ("registers_written", "written", "writes"):
        for value in dis._as_sequence(effects.get(key)):
            if isinstance(value, str):
                writes.add(value.strip().upper())
            elif isinstance(value, Mapping) and value.get("register"):
                writes.add(str(value["register"]).upper())
    nested = effects.get("registers")
    if isinstance(nested, Mapping):
        for name, access in nested.items():
            label = str(name).upper()
            if str(access).lower() in ("read", "read_write"):
                reads.add(label)
            if str(access).lower() in ("write", "read_write"):
                writes.add(label)
    return reads, writes


def _function_intervals(function: Mapping[str, Any], instructions: Sequence[Mapping[str, Any]]) -> list[tuple[int, int]]:
    intervals: list[tuple[int, int]] = []
    for item in dis._as_sequence(function.get("ranges")):
        if isinstance(item, Mapping) and "start" in item and "end" in item:
            intervals.append(
                (
                    contracts.parse_address(item["start"]),
                    contracts.parse_address(item["end"]),
                )
            )
    if intervals:
        return dis.merge_intervals(intervals)
    entry = contracts.parse_address(function["entry"])
    cursor = entry
    last = entry
    ordered = sorted(
        (
            contracts.parse_address(item["address"]),
            dis._coerce_int(item.get("length"), default=1) or 1,
        )
        for item in instructions
        if "address" in item
    )
    for address, length in ordered:
        if address < cursor:
            continue
        if address <= last + 1:
            last = address + max(1, length) - 1
        else:
            break
    return [(cursor, last)]


def _in_range(address: int, intervals: Sequence[tuple[int, int]]) -> bool:
    return any(lo <= address <= hi for lo, hi in intervals)


def function_summary(
    function: dict,
    instructions: list[dict],
    xrefs: list[dict] | None = None,
    *,
    cart: Mapping[str, Any] | None = None,
    hardware_regions: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Summarise register, stack, memory, hardware and coverage facts."""

    if not isinstance(function, Mapping):
        raise AnalysisError("invalid_arguments", "function must be a contract Function record")
    cpu = str(function.get("cpu", contracts.CPU_SNES))
    instruction_list = _instructions_from(instructions)
    intervals = _function_intervals(function, instruction_list)
    selected = [
        instruction
        for instruction in instruction_list
        if _in_range(contracts.parse_address(instruction["address"]), intervals)
    ]
    xref_list = [item for item in dis._as_sequence(dis.unwrap_result(xrefs)) if isinstance(item, Mapping)]

    limitations: list[str] = []
    if not selected:
        limitations.append("No decoded instructions fall inside the function ranges; summary counts are zero.")

    reads: set[str] = set()
    writes: set[str] = set()
    effect_source = "none"
    for instruction in selected:
        effects = instruction.get("effects")
        if isinstance(effects, Mapping):
            effect_reads, effect_writes = _effects_registers(effects)
            if effect_reads or effect_writes:
                reads |= effect_reads
                writes |= effect_writes
                effect_source = "mixed" if effect_source in ("mnemonic_inference", "mixed") else "decoder_effects"
        mnemonic = str(instruction.get("mnemonic", "")).upper()
        derived = _MNEMONIC_REGISTERS.get(mnemonic)
        if derived:
            reads |= set(derived[0])
            writes |= set(derived[1])
            effect_source = "mixed" if effect_source in ("decoder_effects", "mixed") else "mnemonic_inference"

    stack_delta = 0
    stack_known = True
    stack_source = "none"
    pushes = 0
    pops = 0
    for instruction in selected:
        effects = instruction.get("effects")
        delta = dis._coerce_int(effects.get("stack_delta")) if isinstance(effects, Mapping) else None
        mnemonic = str(instruction.get("mnemonic", "")).upper()
        if delta is None:
            inferred = _STACK_EFFECTS.get(mnemonic)
            if inferred is None:
                if isinstance(effects, Mapping) and effects.get("stack_unknown"):
                    stack_known = False
                    stack_source = "mixed" if stack_source != "none" else "unknown"
                continue
            delta = inferred
            stack_source = "mixed" if stack_source == "decoder_effects" else "mnemonic_inference"
        elif stack_source in ("none", "mnemonic_inference"):
            stack_source = "mixed" if stack_source == "mnemonic_inference" else "decoder_effects"
        stack_delta += delta
        if delta < 0:
            pushes += -delta
        elif delta > 0:
            pops += delta
    if not selected:
        stack_source = "none"

    memory_groups: dict[tuple[Any, ...], dict[str, Any]] = {}

    def note_memory(
        address_value: Any,
        access: str,
        *,
        size: Any,
        space: Any,
        source: str,
        evidence: Sequence[Mapping[str, Any]],
        cpu_kind: str,
    ) -> None:
        try:
            address: int | None = contracts.parse_address(address_value)
        except (contracts.ContractError, TypeError, ValueError):
            address = None
        key = (address, access, str(space or ""))
        group = memory_groups.setdefault(
            key,
            {
                "address": contracts.hex_addr(address, dis._addr_width(cpu_kind))
                if address is not None
                else None,
                "access": access,
                "space": space,
                "bytes": set(),
                "count": 0,
                "sources": set(),
                "evidence": [],
            },
        )
        group["count"] += 1
        group["sources"].add(source)
        size_value = dis._coerce_int(size)
        if size_value and size_value > 0:
            group["bytes"].add(size_value)
        for record in evidence:
            if isinstance(record, Mapping):
                group["evidence"].append(dict(record))

    for instruction in selected:
        for access in dis._as_sequence(instruction.get("memory_access")):
            if not isinstance(access, Mapping):
                continue
            note_memory(
                access.get("address"),
                str(access.get("access", "read")),
                size=access.get("size"),
                space=access.get("space"),
                source="instruction",
                evidence=dis._as_sequence(instruction.get("evidence")),
                cpu_kind=cpu,
            )
    for xref in xref_list:
        note_memory(
            xref.get("target"),
            str(xref.get("access", "read")),
            size=xref.get("size"),
            space=xref.get("space"),
            source="xref",
            evidence=dis._as_sequence(xref.get("evidence")),
            cpu_kind=cpu,
        )

    memory_dependencies: list[dict[str, Any]] = []
    for group in sorted(
        memory_groups.values(),
        key=lambda item: (
            item["address"] is None,
            item["address"] or "",
            item["access"],
            str(item["space"] or ""),
        ),
    ):
        memory_dependencies.append(
            {
                "address": group["address"],
                "access": group["access"],
                "space": group["space"],
                "sizes": sorted(group["bytes"]),
                "reference_count": group["count"],
                "sources": sorted(group["sources"]),
                "evidence": dis._dedupe_records(group["evidence"]),
            }
        )

    if hardware_regions is not None:
        hardware_ranges: list[tuple[int, int, str]] = []
        for region in dis._as_sequence(dis.unwrap_result(hardware_regions)):
            if not isinstance(region, Mapping) or "start" not in region or "end" not in region:
                continue
            hardware_ranges.append(
                (
                    contracts.parse_address(region["start"]),
                    contracts.parse_address(region["end"]),
                    str(region.get("name", "supplied hardware region")),
                )
            )
        hardware_source = "user_supplied"
    else:
        hardware_ranges = list(_DEFAULT_HARDWARE_RANGES.get(cpu, ()))
        hardware_source = "heuristic"
        limitations.append("Hardware interactions use heuristic SNES/SPC register ranges.")

    hardware_interactions: list[dict[str, Any]] = []
    for group in memory_dependencies:
        if group["address"] is None:
            continue
        address = contracts.parse_address(group["address"])
        for lo, hi, name in hardware_ranges:
            if lo <= address <= hi:
                hardware_interactions.append(
                    {
                        "address": group["address"],
                        "region": name,
                        "access": group["access"],
                        "source": hardware_source,
                        "evidence": group["evidence"],
                    }
                )
                break

    frequency_value = function.get("execution_frequency")
    frequency_source = "function"
    if isinstance(frequency_value, bool) or not isinstance(frequency_value, int):
        observed_records: list[dict[str, Any]] = []
        for instruction in selected:
            if contracts.parse_address(instruction["address"]) != contracts.parse_address(function["entry"]):
                continue
            for record in dis._as_sequence(instruction.get("evidence")):
                if isinstance(record, Mapping) and record.get("kind") == "observed_runtime":
                    observed_records.append(dict(record))
        identities = {
            (
                record.get("source"),
                record.get("session"),
                record.get("frame"),
                record.get("sequence"),
                record.get("snapshot_id"),
            )
            for record in observed_records
        }
        dynamic_xrefs = sum(
            1 for xref in xref_list if str(xref.get("kind", "")).lower() == "dynamic"
        )
        if observed_records or dynamic_xrefs:
            frequency_value = max(1, len(identities)) + dynamic_xrefs
            frequency_source = "observed_evidence_and_dynamic_xrefs"
        else:
            frequency_value = None
            frequency_source = "none"

    instruction_count = len(selected)
    observed_count = sum(
        1 for item in selected if cov.instruction_evidence_kind(item) == "observed_runtime"
    )
    span_intervals = [
        (contracts.parse_address(item["address"]),
         contracts.parse_address(item["address"]) + (dis._coerce_int(item.get("length"), default=1) or 1) - 1)
        for item in selected
    ]
    covered = _intersect(span_intervals, intervals)
    byte_count = dis.interval_total(intervals)
    covered_bytes = dis.interval_total(covered)
    coverage = {
        "instruction_count": instruction_count,
        "observed_instructions": observed_count,
        "inferred_instructions": instruction_count - observed_count,
        "byte_count": byte_count,
        "covered_bytes": covered_bytes,
        "unresolved_bytes": byte_count - covered_bytes,
        "denominators": {
            "instructions": instruction_count,
            "bytes": byte_count,
            "note": "byte denominator is the inclusive union of this function's ranges",
        },
    }

    return {
        "schema": "FunctionSummary",
        "schema_version": 1,
        "function_id": function.get("id"),
        "cpu": cpu,
        "entry": contracts.hex_addr(function["entry"], dis._addr_width(cpu)),
        "registers": {
            "read": sorted(reads),
            "written": sorted(writes),
            "source": effect_source,
        },
        "stack_usage": {
            "static_delta": stack_delta if stack_known else None,
            "pushes": pushes,
            "pops": pops,
            "source": stack_source,
            "note": "static_delta assumes a balanced call context; conditional paths are not simulated.",
        },
        "memory_dependencies": memory_dependencies,
        "hardware_interactions": hardware_interactions,
        "execution_frequency": frequency_value,
        "execution_frequency_source": frequency_source,
        "coverage": coverage,
        "limitations": sorted(set(limitations)),
        "partial": bool(limitations),
    }
