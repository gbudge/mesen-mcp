"""Coverage accounting with explicit denominators and evidence separation.

Coverage here is a count of bytes or instructions for which evidence was
supplied.  It is never a percentage of an entire ROM, and CDL metadata is never
converted into an executed-instruction count.  Every ratio names its
denominator in ``denominators`` and is omitted when that denominator is
unknown.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .. import contracts
from . import disassembly as dis

_COUNTED_CLASSIFICATIONS = ("observed_code", "inferred_code", "observed_data", "inferred_data")


def _classification_record(value: Mapping[str, Any]) -> str:
    return str(value.get("classification", "unknown"))


def _range_of(value: Mapping[str, Any], *, cpu: str) -> tuple[int, int] | None:
    if "start" not in value or "end" not in value:
        return None
    return (
        contracts.parse_address(value["start"]),
        contracts.parse_address(value["end"]),
    )


def instruction_evidence_kind(instruction: Mapping[str, Any]) -> str | None:
    """Strongest attributed kind for one instruction, or ``None`` if absent."""

    kinds: list[str] = []
    for record in dis._as_sequence(instruction.get("evidence")):
        if isinstance(record, Mapping) and record.get("kind") in contracts.EVIDENCE_KINDS:
            kinds.append(str(record["kind"]))
    context = instruction.get("state_context")
    if isinstance(context, Mapping) and context.get("analysis_evidence_kind") in contracts.EVIDENCE_KINDS:
        kinds.append(str(context["analysis_evidence_kind"]))
    if not kinds:
        return None
    return max(kinds, key=lambda kind: dis.EVIDENCE_RANK.get(kind, -1))


def instruction_spans(instructions: Iterable[Mapping[str, Any]]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for instruction in instructions:
        address = contracts.parse_address(instruction["address"])
        length = dis._coerce_int(instruction.get("length"), default=1) or 1
        spans.append((address, address + max(1, length) - 1))
    return spans


def _ratio(numerator: int | None, denominator: int | None) -> float | None:
    if numerator is None or denominator is None or denominator <= 0:
        return None
    return round(100.0 * numerator / denominator, 2)


def coverage_report(
    *,
    disassembly: Mapping[str, Any] | None = None,
    instructions: Sequence[Mapping[str, Any]] | None = None,
    regions: Sequence[Mapping[str, Any]] | None = None,
    unresolved_ranges: Sequence[Mapping[str, Any]] | None = None,
    start: int | str | None = None,
    end: int | str | None = None,
    cart: Mapping[str, Any] | None = None,
    cdl: Mapping[str, Any] | None = None,
    trace: Sequence[Mapping[str, Any]] | None = None,
    cpu: str = contracts.CPU_SNES,
    input_hash: str | None = None,
) -> dict[str, Any]:
    """Summarise classified bytes, unresolved bytes and instruction evidence.

    ``end`` is inclusive, matching disassembly output.  Supplying a disassembly
    payload fills in missing instructions, regions, ranges and CPU; explicit
    arguments take precedence.
    """

    payload = dis.unwrap_result(disassembly) if disassembly is not None else {}
    if instructions is None:
        instructions = payload.get("instructions") if isinstance(payload, Mapping) else None
    if regions is None:
        regions = payload.get("regions") if isinstance(payload, Mapping) else None
    if unresolved_ranges is None:
        unresolved_ranges = payload.get("unresolved_ranges") if isinstance(payload, Mapping) else None
    if start is None and isinstance(payload, Mapping):
        start = payload.get("start")
    if end is None and isinstance(payload, Mapping):
        end = payload.get("end")
    if "cpu" in payload and isinstance(payload, Mapping):
        cpu = str(payload.get("cpu", cpu))

    instruction_list = [
        item for item in dis._as_sequence(instructions) if isinstance(item, Mapping)
    ]
    region_list = [item for item in dis._as_sequence(regions) if isinstance(item, Mapping)]
    gap_list = [
        item for item in dis._as_sequence(unresolved_ranges) if isinstance(item, Mapping)
    ]

    classified: dict[str, list[tuple[int, int]]] = {
        name: [] for name in dis.CLASSIFICATIONS
    }
    region_intervals: list[tuple[int, int]] = []
    for region in region_list:
        interval = _range_of(region, cpu=cpu)
        if interval is None:
            continue
        classification = _classification_record(region)
        classified.setdefault(classification, []).append(interval)
        if classification in _COUNTED_CLASSIFICATIONS:
            region_intervals.append(interval)

    gap_intervals: list[tuple[int, int]] = []
    for gap in gap_list:
        interval = _range_of(gap, cpu=cpu)
        if interval is not None:
            gap_intervals.append(interval)

    start_value = contracts.parse_address(start) if start is not None else None
    end_value = contracts.parse_address(end) if end is not None else None
    if start_value is not None and end_value is not None and end_value < start_value:
        raise ValueError("coverage end precedes start")

    limitations: list[str] = []
    if start_value is None or end_value is None:
        all_intervals = region_intervals + gap_intervals + instruction_spans(instruction_list)
        if all_intervals:
            start_value = min(item[0] for item in all_intervals)
            end_value = max(item[1] for item in all_intervals)
            limitations.append(
                "No explicit range was supplied; denominators use only intervals present in the evidence."
            )
        else:
            start_value = 0
            end_value = -1
            limitations.append("No bytes or instructions were supplied; all denominators are zero.")

    if start_value is None or end_value is None:
        raise ValueError("coverage range could not be determined")
    requested = end_value - start_value + 1 if end_value >= start_value else 0
    classified_intervals = dis.merge_intervals(region_intervals)
    classified_bytes = dis.interval_total(classified_intervals)
    computed_gaps = dis.complement_intervals(
        start=start_value, end=end_value, covered=classified_intervals
    )
    gap_intervals = dis.merge_intervals(gap_intervals + computed_gaps)
    unresolved_bytes = dis.interval_total(gap_intervals)

    classification_counts: dict[str, dict[str, Any]] = {}
    for name in dis.CLASSIFICATIONS:
        intervals = dis.merge_intervals(classified.get(name, []))
        classification_counts[name] = {
            "bytes": dis.interval_total(intervals),
            "regions": sum(
                1 for region in region_list if _classification_record(region) == name
            ),
            "ranges": [
                {"start": contracts.hex_addr(lo), "end": contracts.hex_addr(hi)}
                for lo, hi in intervals
            ],
        }

    observed_instructions = 0
    inferred_instructions = 0
    unknown_instructions = 0
    instruction_kind_counts: dict[str, int] = {}
    for instruction in instruction_list:
        kind = instruction_evidence_kind(instruction)
        if kind is not None:
            instruction_kind_counts[kind] = instruction_kind_counts.get(kind, 0) + 1
        if kind == "observed_runtime":
            observed_instructions += 1
        elif kind is None:
            unknown_instructions += 1
        else:
            inferred_instructions += 1

    evidence_kind_counts: dict[str, int] = {}
    for region in region_list:
        for record in dis._as_sequence(region.get("evidence")):
            if not isinstance(record, Mapping):
                continue
            kind = str(record.get("kind", "unknown"))
            evidence_kind_counts[kind] = evidence_kind_counts.get(kind, 0) + 1
    if cdl is not None:
        cdl_entries, _ = dis._cdl_entries(cdl)
        for entry in cdl_entries:
            for flag in entry["flags"]:
                label = f"cdl:{flag}"
                evidence_kind_counts[label] = evidence_kind_counts.get(label, 0) + 1
    if trace is not None:
        for event in dis._as_sequence(dis.unwrap_result(trace)):
            if not isinstance(event, Mapping):
                continue
            kind = "observed_runtime"
            records = dis._as_sequence(event.get("evidence"))
            if records and isinstance(records[0], Mapping):
                kind = str(records[0].get("kind", kind))
            evidence_kind_counts[kind] = evidence_kind_counts.get(kind, 0) + 1

    if cdl is not None:
        limitations.append("CDL flags are metadata and are not counted as observed instruction executions.")
    if unknown_instructions:
        limitations.append(
            f"{unknown_instructions} instruction(s) have no attributed evidence and are not counted as observed."
        )
    limitations.append("Percentages apply only to the explicit range/intervals reported here.")

    ratio_denominators = {
        "classified_byte_percent": requested,
        "unresolved_byte_percent": requested,
        "observed_instruction_percent": len(instruction_list) if instruction_list else None,
        "inferred_instruction_percent": len(instruction_list) if instruction_list else None,
    }
    return {
        "schema": "CoverageReport",
        "schema_version": 1,
        "cpu": cpu,
        "start": contracts.hex_addr(start_value) if end_value >= start_value else None,
        "end": contracts.hex_addr(end_value) if end_value >= start_value else None,
        "denominators": {
            "requested_bytes": requested,
            "classified_bytes": requested,
            "unresolved_bytes": requested,
            "instructions": len(instruction_list) if instruction_list else None,
            "observed_instructions": len(instruction_list) if instruction_list else None,
            "inferred_instructions": len(instruction_list) if instruction_list else None,
            "note": "requested_bytes is start..end inclusive; instruction denominators are counts of supplied instruction records.",
        },
        "counts": {
            "requested_bytes": requested,
            "classified_bytes": classified_bytes,
            "unresolved_bytes": unresolved_bytes,
            "instructions": len(instruction_list) if instruction_list else None,
            "observed_instructions": observed_instructions if instruction_list else None,
            "inferred_instructions": inferred_instructions if instruction_list else None,
            "instructions_without_evidence": unknown_instructions if instruction_list else None,
        },
        "classifications": classification_counts,
        "instruction_evidence_counts": instruction_kind_counts,
        "evidence_kind_counts": evidence_kind_counts,
        "ratios": {
            "classified_byte_percent": _ratio(classified_bytes, requested),
            "unresolved_byte_percent": _ratio(unresolved_bytes, requested),
            "observed_instruction_percent": _ratio(
                observed_instructions, len(instruction_list) if instruction_list else None
            ),
            "inferred_instruction_percent": _ratio(
                inferred_instructions, len(instruction_list) if instruction_list else None
            ),
        },
        "ratio_denominators": ratio_denominators,
        "input_hash": input_hash,
        "limitations": sorted(set(limitations)),
        "partial": bool(limitations),
    }
