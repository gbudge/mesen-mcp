"""Evidence-based classification of SPC700 audio memory.

Static bytes alone cannot prove what a region means.  Every result therefore
carries explicit evidence records and a confidence that is capped below 1.0
unless runtime, emulator, CDL or user-supplied evidence is present.  The
classifier reports alternatives instead of collapsing ambiguous regions into a
single certain answer.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from ...contracts import DEFAULT_CONFIDENCE, EVIDENCE_KINDS, evidence, hex_addr
from ..base import DecodeFailure
from .decoder import SpcDecoder, _hint
from .spc_file import SpcSnapshot, parse_spc_file

KINDS = (
    "executable_code",
    "sequence_data",
    "sample_directory",
    "brr_sample",
    "hardware_registers",
    "unknown",
)
_STATIC_KINDS = {"static_deduction", "heuristic", "unknown"}


def _valid_evidence(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, Mapping):
            continue
        kind = record.get("kind")
        if kind in EVIDENCE_KINDS and record.get("source"):
            item = dict(record)
            item["confidence"] = min(
                1.0,
                max(0.0, float(item.get("confidence", DEFAULT_CONFIDENCE[str(kind)]))),
            )
            result.append(item)
    return result


def _confidence(records: Sequence[Mapping[str, Any]]) -> float:
    if not records:
        return 0.0
    best = max(float(record.get("confidence", 0.0)) for record in records)
    if all(record.get("kind") in _STATIC_KINDS for record in records):
        return round(min(best, 0.8), 4)
    return round(best, 4)


def _brr_signals(data: bytes) -> dict[str, Any]:
    if len(data) < 16:
        return {"blocks": 0, "valid_headers": 0, "end_blocks": 0, "score": 0.0}
    blocks = len(data) // 16
    valid = 0
    end_blocks = 0
    for index in range(blocks):
        header = data[index * 16]
        filtered = header & 0x03
        shift = (header >> 4) & 0x0F
        if filtered <= 3 and shift <= 12:
            valid += 1
        if header & 0x08:
            end_blocks += 1
    return {
        "blocks": blocks,
        "valid_headers": valid,
        "end_blocks": end_blocks,
        "score": round(valid / blocks, 4),
    }


def _directory_signals(data: bytes) -> dict[str, Any]:
    if len(data) < 4:
        return {"entries": 0, "plausible": 0, "score": 0.0}
    entries = len(data) // 4
    plausible = 0
    for index in range(entries):
        start = data[index * 4] | (data[index * 4 + 1] << 8)
        end = data[index * 4 + 2] | (data[index * 4 + 3] << 8)
        if start <= 0x1FFF and end <= 0xFFFF and start <= end:
            plausible += 1
    return {
        "entries": entries,
        "plausible": plausible,
        "score": round(plausible / entries, 4),
    }


def _sequence_signals(data: bytes) -> dict[str, Any]:
    if not data:
        return {"score": 0.0, "zero_fraction": 0.0, "high_command_fraction": 0.0}
    zero_fraction = data.count(0) / len(data)
    high_command_fraction = sum(0xE0 <= byte <= 0xFF for byte in data) / len(data)
    small_values = sum(byte <= 0x7F for byte in data) / len(data)
    score = min(
        1.0,
        (small_values * 0.5) + (high_command_fraction * 0.5) + (zero_fraction * 0.25),
    )
    return {
        "score": round(score, 4),
        "zero_fraction": round(zero_fraction, 4),
        "high_command_fraction": round(high_command_fraction, 4),
    }


def classify_region(
    data: bytes,
    *,
    address: int = 0,
    evidence_records: Sequence[Mapping[str, Any]] = (),
    decoded_instructions: Sequence[Mapping[str, Any]] | None = None,
    declared_purpose: str | None = None,
) -> dict[str, Any]:
    """Classify one byte range with explicit evidence and bounded confidence."""
    if not 0 <= address <= 0xFFFF:
        raise ValueError("address must be a 16-bit ARAM address")
    if declared_purpose is not None and declared_purpose not in KINDS:
        raise ValueError(f"unknown declared purpose: {declared_purpose}")

    records = _valid_evidence(evidence_records)
    signals: dict[str, Any] = {
        "length": len(data),
        "address": hex_addr(address, 4),
    }

    if declared_purpose is not None and declared_purpose != "unknown":
        records.append(
            evidence(
                "user_supplied",
                "caller.declared_purpose",
                detail=f"caller declared {declared_purpose}",
            )
        )

    hardware_hit = any(
        _hint((address + offset) & 0xFFFF) is not None
        for offset in range(min(len(data), 0x100))
    )
    if hardware_hit:
        records.append(
            evidence(
                "static_deduction",
                "spc700:register_window",
                detail="range overlaps the SPC700 register/IPL window",
            )
        )

    decoded = [
        item for item in (decoded_instructions or []) if isinstance(item, Mapping)
    ]
    if decoded:
        records.append(
            evidence(
                "static_deduction",
                "spc700:decoder",
                detail=f"{len(decoded)} decodable instruction(s) at this range",
            )
        )

    brr = _brr_signals(data)
    directory = _directory_signals(data)
    sequence = _sequence_signals(data)
    signals["brr"] = brr
    signals["directory"] = directory
    signals["sequence"] = sequence

    if brr["score"] >= 0.75 and len(data) >= 16:
        records.append(
            evidence(
                "heuristic",
                "spc700:brr_block_header",
                detail=f"{brr['valid_headers']}/{brr['blocks']} BRR-like headers",
            )
        )
    if directory["score"] >= 0.75 and len(data) >= 4:
        records.append(
            evidence(
                "heuristic",
                "spc700:brr_directory_layout",
                detail=f"{directory['plausible']}/{directory['entries']} plausible entries",
            )
        )
    if sequence["score"] >= 0.6:
        records.append(
            evidence(
                "heuristic",
                "spc700:sequence_byte_pattern",
                detail="byte distribution resembles a music command stream",
            )
        )

    scores = {
        "hardware_registers": 0.8 if hardware_hit else 0.0,
        "executable_code": 0.8 if decoded else 0.2,
        "brr_sample": brr["score"] * 0.4,
        "sample_directory": directory["score"] * 0.4,
        "sequence_data": sequence["score"] * 0.4,
        "unknown": 0.2,
    }
    if declared_purpose is not None:
        scores[declared_purpose] = max(scores.get(declared_purpose, 0.0), 1.0)

    ranking = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    best_kind, best_score = ranking[0]
    confidence = _confidence(records)
    if not records:
        best_kind, confidence = "unknown", 0.0
    else:
        confidence = round(min(confidence, max(best_score, 0.2)), 4)

    alternatives = [
        {"classification": kind, "score": round(score, 4)}
        for kind, score in ranking[1:]
        if score > 0.0
    ]
    return {
        "schema": "SpcClassification",
        "classification": best_kind,
        "confidence": confidence,
        "certain": confidence >= 1.0,
        "address": hex_addr(address, 4),
        "length": len(data),
        "signals": signals,
        "alternatives": alternatives,
        "evidence": records,
        "limitation": "static bytes and decoder output are not proof of runtime role",
    }


def classify_spc(
    snapshot_or_bytes: SpcSnapshot
    | bytes
    | bytearray
    | memoryview
    | str
    | Mapping[str, Any],
    start: int,
    length: int,
    *,
    stride: int = 16,
    evidence_records: Sequence[Mapping[str, Any]] = (),
    state: Mapping[str, Any] | None = None,
    decode: bool = False,
) -> list[dict[str, Any]]:
    """Classify consecutive ARAM windows with wrapping at 0xFFFF."""
    if (
        isinstance(stride, bool)
        or not isinstance(stride, int)
        or not 1 <= stride <= 0x1000
    ):
        raise ValueError("stride must be between 1 and 4096")
    if not 0 <= length <= 0x10000:
        raise ValueError("length must be between 0 and 65536")

    snapshot = (
        snapshot_or_bytes
        if isinstance(snapshot_or_bytes, SpcSnapshot)
        else parse_spc_file(snapshot_or_bytes)
    )
    aram = snapshot.aram
    decoder = SpcDecoder() if decode else None
    decoder_state = dict(state or {})
    results: list[dict[str, Any]] = []
    for offset in range(0, length, stride):
        address = (start + offset) & 0xFFFF
        size = min(stride, length - offset)
        window = bytes(aram[(address + index) & 0xFFFF] for index in range(size))
        instructions: list[dict[str, Any]] = []
        if decoder is not None:
            cursor = address
            remaining = size
            while remaining > 0:
                try:
                    decoded = decoder.decode_bytes(
                        bytes(
                            aram[(cursor + index) & 0xFFFF]
                            for index in range(min(remaining, 8))
                        ),
                        cursor,
                        decoder_state,
                    )
                except DecodeFailure:
                    break
                instructions.append(decoded)
                step = int(decoded["length"])
                cursor = (cursor + step) & 0xFFFF
                remaining -= step
        results.append(
            classify_region(
                window,
                address=address,
                evidence_records=evidence_records,
                decoded_instructions=instructions,
            )
        )
    return results


__all__ = ["KINDS", "classify_region", "classify_spc"]
