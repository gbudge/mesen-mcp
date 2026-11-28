"""Evidence-aware hybrid disassembly of SNES and SPC700 code.

This module deliberately separates *observations* from *deductions*.  A decoder
produces instruction candidates; evidence from a trace, CDL metadata, symbols or
caller-supplied entry points decides which bytes may be treated as code.  CDL
flags remain metadata: they can support an inference but can never be reported
as an executed-instruction observation.

Instruction decoding is delegated to the CPU specialist modules under
``mesen_re.arch``.  They are imported lazily so offline analysis can be
constructed, and evidence classified, before a particular decoder is available.
No fallback opcode table is used: an undecoded byte is reported as unresolved
rather than guessed.
"""

from __future__ import annotations

import heapq
import importlib
import itertools
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .. import contracts
from ..arch.base import DecodeContext, DecodeFailure
from ..errors import AnalysisError

CPU_SNES = contracts.CPU_SNES
CPU_SPC = contracts.CPU_SPC
SUPPORTED_CPUS = (CPU_SNES, CPU_SPC)

CLASSIFICATIONS = (
    "observed_code",
    "inferred_code",
    "observed_data",
    "inferred_data",
    "mixed",
    "conflicting",
    "unknown",
)

# Runtime observation outranks all metadata; user annotations are stronger than
# static deduction but weaker than an actual observation.  Emulator and CDL
# metadata share a tier, but CDL is never turned into runtime evidence.
EVIDENCE_RANK: dict[str, int] = {
    "observed_runtime": 4,
    "user_supplied": 3,
    "emulator_metadata": 2,
    "cdl_metadata": 2,
    "static_deduction": 1,
    "heuristic": 0,
    "unknown": -1,
}

_DECODER_CANDIDATES: dict[str, tuple[tuple[str, str], ...]] = {
    CPU_SNES: (
        ("..arch.snes", "SnesDecoder"),
        ("..arch.snes.decoder", "SnesDecoder"),
        ("..arch.snes", "SNESDecoder"),
        ("..arch.snes", "Decoder"),
        ("..arch.snes_decoder", "SnesDecoder"),
    ),
    CPU_SPC: (
        ("..arch.spc", "SpcDecoder"),
        ("..arch.spc.decoder", "SpcDecoder"),
        ("..arch.spc", "SPCDecoder"),
        ("..arch.spc", "Decoder"),
        ("..arch.spc_decoder", "SpcDecoder"),
    ),
}

_TERMINAL_FLOWS = frozenset({"return", "halt", "unknown"})
_SEQUENTIAL_FLOWS = frozenset({"sequential", "conditional_branch", "call"})


def _addr_width(cpu: str) -> int:
    return 6 if cpu == CPU_SNES else 4


def _hex(value: int | str, cpu: str = CPU_SNES) -> str:
    return contracts.hex_addr(contracts.parse_address(value), _addr_width(cpu))


def unwrap_result(value: Any) -> Any:
    """Accept either a tool result wrapper or its ``data`` payload."""

    if isinstance(value, Mapping) and value.get("schema") == "ToolResult":
        return value.get("data", {})
    return value


def _as_sequence(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _canonical(value: Any) -> Any:
    """Return a JSON-serialisable, key-sorted copy with no object identity."""

    return json.loads(contracts.json_dumps(value))


def _coerce_int(value: Any, *, default: int | None = None) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError:
            return default
    return default


def _flag_value(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off"):
            return False
    return None


def _width_value(value: Any) -> int | None:
    """Normalise an M/X flag: 1 means 8-bit, 0 means 16-bit."""

    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return 1 if value != 0 else 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "8", "8bit", "8-bit"):
            return 1
        if text in ("0", "false", "16", "16bit", "16-bit"):
            return 0
    return None


def _state_lookup(state: Mapping[str, Any], name: str) -> Any:
    if name in state:
        return state[name]
    for container in ("registers", "flags"):
        nested = state.get(container)
        if isinstance(nested, Mapping) and name in nested:
            return nested[name]
    upper = name.upper()
    if upper in state:
        return state[upper]
    for container in ("registers", "flags"):
        nested = state.get(container)
        if isinstance(nested, Mapping) and upper in nested:
            return nested[upper]
    return None


def parse_state_flags(state: Mapping[str, Any] | None) -> dict[str, Any]:
    """Extract the width-relevant processor flags without filling in guesses."""

    source: dict[str, Any] = dict(state or {})
    e_value = _flag_value(_state_lookup(source, "e"))
    return {
        "m": _width_value(_state_lookup(source, "m")),
        "x": _width_value(_state_lookup(source, "x")),
        "e": e_value,
        "db": _coerce_int(_state_lookup(source, "db")),
        "pb": _coerce_int(_state_lookup(source, "pb")),
        "dp": _coerce_int(_state_lookup(source, "dp")),
        "p": _coerce_int(_state_lookup(source, "p")),
        "raw": _canonical(source),
    }


@dataclass(frozen=True)
class AddressEvidence:
    """One attributed statement about a byte in the requested range."""

    kind: str
    category: str  # code | data
    source: str
    offset: int
    address: int
    length: int = 1
    detail: str = ""
    record: dict[str, Any] = field(default_factory=dict)

    @property
    def strength(self) -> int:
        return EVIDENCE_RANK.get(self.kind, -1)

    def key(self) -> tuple[Any, ...]:
        return (
            self.offset,
            self.kind,
            self.category,
            self.source,
            self.detail,
            self.length,
            contracts.hash_canonical(self.record),
        )


@dataclass(frozen=True)
class MappingSegment:
    file_start: int
    file_end: int
    logical_start: int
    source: str

    @property
    def size(self) -> int:
        return self.file_end - self.file_start + 1


class AddressMapper:
    """Best-effort translation between ROM offsets and logical CPU addresses."""

    def __init__(self, segments: Sequence[MappingSegment]) -> None:
        self.segments = sorted(segments, key=lambda item: item.file_start)
        self.ambiguous = self._has_overlaps()

    def _has_overlaps(self) -> bool:
        for left, right in zip(self.segments, self.segments[1:], strict=False):
            if right.file_start <= left.file_end:
                return True
        return False

    def logical(self, file_offset: int) -> int:
        for segment in self.segments:
            if segment.file_start <= file_offset <= segment.file_end:
                return segment.logical_start + (file_offset - segment.file_start)
        return file_offset

    def file(self, logical_address: int) -> int:
        for segment in self.segments:
            if segment.logical_start <= logical_address < segment.logical_start + segment.size:
                return segment.file_start + (logical_address - segment.logical_start)
        return logical_address

    def describe(self, cpu: str) -> dict[str, Any]:
        return {
            "method": "explicit_or_layout" if self.segments else "identity",
            "ambiguous": self.ambiguous,
            "segments": [
                {
                    "file_start": _hex(item.file_start, cpu),
                    "file_end": _hex(item.file_end, cpu),
                    "logical_start": _hex(item.logical_start, cpu),
                    "source": item.source,
                }
                for item in self.segments
            ],
        }


def _add_segment(
    segments: list[MappingSegment], file_start: int, logical_start: int, size: int, source: str
) -> None:
    if size > 0:
        segments.append(MappingSegment(file_start, file_start + size - 1, logical_start, source))


def mapping_segments(cart: Mapping[str, Any] | None) -> tuple[list[MappingSegment], list[str]]:
    """Derive PRG-ROM mapping segments from explicit ranges or a simple layout.

    Explicit ``regions``/``mappings`` or ``prg_rom`` take precedence.  Only
    LoROM and HiROM layouts are derived; other layouts remain identity-mapped
    with an explicit limitation instead of an invented translation.
    """

    if not cart:
        return [], ["No cartridge mapping supplied; addresses are ROM file offsets."]

    segments: list[MappingSegment] = []
    notes: list[str] = []
    for key in ("regions", "mappings"):
        for entry in _as_sequence(cart.get(key)):
            if not isinstance(entry, Mapping):
                continue
            file_start = _coerce_int(
                entry.get("file_offset", entry.get("offset", entry.get("rom_offset")))
            )
            logical_start = _coerce_int(
                entry.get("logical_address", entry.get("address", entry.get("start")))
            )
            size = _coerce_int(entry.get("size", entry.get("length")))
            if file_start is None or logical_start is None:
                continue
            if size is None:
                end = _coerce_int(entry.get("end"))
                size = None if end is None else end - file_start + 1
            if size is None:
                continue
            _add_segment(segments, file_start, logical_start, size, f"cart:{key}")

    prg = cart.get("prg_rom", cart.get("prg"))
    if isinstance(prg, Mapping):
        file_start = _coerce_int(prg.get("file_offset", prg.get("offset")))
        logical_start = _coerce_int(prg.get("logical_address", prg.get("address")))
        size = _coerce_int(prg.get("size", prg.get("length")))
        if file_start is not None and logical_start is not None and size is not None:
            _add_segment(segments, file_start, logical_start, size, "cart:prg_rom")
    else:
        cart_file_start = _coerce_int(cart.get("file_offset", cart.get("rom_offset")))
        cart_logical_start = _coerce_int(cart.get("logical_address", cart.get("address")))
        cart_size = _coerce_int(cart.get("size", cart.get("length")))
        if cart_file_start is not None and cart_logical_start is not None and cart_size is not None:
            _add_segment(segments, cart_file_start, cart_logical_start, cart_size, "cart")

    layout_value = cart.get("layout", cart.get("mapping", cart.get("mapper")))
    layout = layout_value.get("name", "") if isinstance(layout_value, Mapping) else str(layout_value or "")
    layout = layout.strip().lower()
    if not segments:
        if layout in ("lorom", "lo-rom"):
            for bank in range(0x80):
                _add_segment(segments, bank * 0x8000, (bank * 0x10000) + 0x8000, 0x8000, "cart:lorom")
                _add_segment(
                    segments,
                    bank * 0x8000,
                    0x800000 + (bank * 0x10000) + 0x8000,
                    0x8000,
                    "cart:lorom:mirror",
                )
        elif layout in ("hirom", "hi-rom"):
            for bank in range(0x40):
                _add_segment(segments, bank * 0x10000, 0x400000 + (bank * 0x10000), 0x10000, "cart:hirom")
                _add_segment(
                    segments,
                    bank * 0x10000,
                    0xC00000 + (bank * 0x10000),
                    0x10000,
                    "cart:hirom:mirror",
                )
        elif layout:
            notes.append(f"Cartridge layout {layout!r} is not mapped by this analyser; using identity offsets.")
    else:
        notes.append("Explicit cartridge segments used; layout derivation was not applied.")

    mapper = AddressMapper(segments)
    if mapper.ambiguous:
        notes.append("Cartridge mapping segments overlap; address aliasing is reported, not resolved.")
    return segments, notes


def _evidence_record(item: Mapping[str, Any], *, default_source: str) -> dict[str, Any]:
    kind = str(item.get("kind", "observed_runtime"))
    if kind not in contracts.EVIDENCE_KINDS:
        kind = "unknown"
    source = str(item.get("source") or default_source)
    record = dict(item)
    if record.get("schema") == "Evidence":
        return contracts.evidence(
            kind,
            source,
            confidence=record.get("confidence"),
            detail=record.get("detail"),
            session=record.get("session"),
            snapshot_id=record.get("snapshot_id"),
            frame=record.get("frame"),
            sequence=record.get("sequence"),
            backend_version=record.get("backend_version"),
        )
    detail = record.get("detail") or record.get("note")
    return contracts.evidence(
        kind,
        source,
        confidence=record.get("confidence"),
        detail=str(detail) if detail is not None else None,
        session=record.get("session"),
        snapshot_id=record.get("snapshot_id"),
        frame=record.get("frame"),
        sequence=record.get("sequence"),
        backend_version=record.get("backend_version"),
    )


def _flag_names(value: Any) -> set[str]:
    if isinstance(value, Mapping):
        return {
            str(name).strip().lower()
            for name, enabled in value.items()
            if _flag_value(enabled) is not False
        }
    if isinstance(value, str):
        return {part.strip().lower() for part in value.replace(",", " ").split() if part.strip()}
    return {str(part).strip().lower() for part in _as_sequence(value) if str(part).strip()}


def _cdl_entries(cdl: Mapping[str, Any] | None) -> tuple[list[dict[str, Any]], list[str]]:
    """Flatten common CDL shapes into address/offset entries."""

    source = unwrap_result(cdl)
    if not isinstance(source, Mapping):
        return [], []
    notes: list[str] = []
    out: list[dict[str, Any]] = []

    def add(entry: Any, *, hint: str = "") -> None:
        if not isinstance(entry, Mapping):
            return
        flags = _flag_names(entry.get("flags", entry.get("flag", [])))
        offset = _coerce_int(entry.get("offset", entry.get("address", entry.get("start"))))
        if offset is None:
            return
        space = str(entry.get("space", hint)).lower()
        out.append(
            {
                "offset": offset,
                "end": _coerce_int(entry.get("end")),
                "flags": flags,
                "space": space,
                "record": entry,
                "memory_type": str(entry.get("memory_type", hint)),
            }
        )

    nested = source.get("entries")
    if nested is not None:
        for entry in _as_sequence(nested):
            add(entry, hint=str(source.get("memory_type", "cdl")))
    for key, value in source.items():
        if key in ("entries", "counts", "schema", "schema_version", "summary", "limitations"):
            continue
        if isinstance(value, Mapping) and "entries" in value:
            for entry in _as_sequence(value["entries"]):
                add(entry, hint=str(key))
        elif isinstance(value, (list, tuple)):
            for entry in value:
                add(entry, hint=str(key))
    if not out and isinstance(source.get("regions"), (list, tuple)):
        for entry in source["regions"]:
            add(entry, hint="cdl:regions")
    if not out:
        notes.append("CDL input contained no recognised entries; no CDL inference was made.")
    return out, notes


def collect_evidence(
    *,
    trace: Sequence[Mapping[str, Any]] | None = None,
    cdl: Mapping[str, Any] | None = None,
    symbols: Sequence[Mapping[str, Any]] | None = None,
    entry_points: Sequence[int | str] | None = None,
    cart: Mapping[str, Any] | None = None,
    mapper: AddressMapper | None = None,
    cpu: str = CPU_SNES,
) -> tuple[list[AddressEvidence], list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Normalise all external evidence into byte attributions and entry seeds.

    Returns ``(evidence, records, notes, entry_seeds)``.  ``entry_seeds`` are
    dictionaries with ``offset``, ``address``, ``kind`` and ``evidence`` keys.
    """

    mapper = mapper or AddressMapper(mapping_segments(cart)[0])
    evidence: list[AddressEvidence] = []
    records: list[dict[str, Any]] = []
    notes: list[str] = []
    entries: list[dict[str, Any]] = []

    def add(
        *,
        kind: str,
        category: str,
        address: int,
        source: str,
        detail: str = "",
        record: dict[str, Any] | None = None,
        length: int = 1,
        seed: bool = False,
    ) -> None:
        if kind not in EVIDENCE_RANK:
            kind = "unknown"
        ev_record = record or contracts.evidence(kind, source, detail=detail or None)
        base_offset = mapper.file(address)
        for index in range(max(1, length)):
            evidence.append(
                AddressEvidence(
                    kind=kind,
                    category=category,
                    source=source,
                    offset=base_offset + index,
                    address=address + index,
                    length=1,
                    detail=detail,
                    record=ev_record,
                )
            )
        records.append(ev_record)
        if seed:
            entries.append(
                {
                    "offset": base_offset,
                    "address": address,
                    "kind": kind,
                    "evidence": ev_record,
                    "detail": detail,
                }
            )

    for index, event in enumerate(_as_sequence(unwrap_result(trace))):
        if not isinstance(event, Mapping):
            continue
        event_cpu = str(event.get("cpu", cpu))
        if event_cpu != cpu:
            continue
        records_for_event = _as_sequence(event.get("evidence"))
        kind = "observed_runtime"
        if records_for_event and isinstance(records_for_event[0], Mapping):
            kind = str(records_for_event[0].get("kind", kind))
        address = _coerce_int(event.get("address", event.get("pc")))
        if address is None:
            before = event.get("before")
            if isinstance(before, Mapping):
                address = _coerce_int(before.get("pc"))
        if address is None:
            continue
        sequence = _coerce_int(event.get("sequence"), default=index)
        record = _evidence_record(
            {"kind": kind, "source": "trace", "detail": f"sequence={sequence}", "sequence": sequence,
             "frame": event.get("frame"), "session": event.get("session"),
             **(records_for_event[0] if records_for_event and isinstance(records_for_event[0], Mapping) else {})},
            default_source="trace",
        )
        raw_hex = str(event.get("bytes_hex", ""))
        length = max(1, len(raw_hex) // 2)
        add(
            kind=kind,
            category="code",
            address=address,
            source=f"trace:sequence={sequence}",
            detail="instruction observed in trace",
            record=record,
            length=length,
            seed=EVIDENCE_RANK.get(kind, -1) >= EVIDENCE_RANK["cdl_metadata"],
        )
        for access_name in ("reads", "writes"):
            for access in _as_sequence(event.get(access_name)):
                if not isinstance(access, Mapping):
                    continue
                data_address = _coerce_int(access.get("address"))
                if data_address is None:
                    continue
                add(
                    kind=kind,
                    category="data",
                    address=data_address,
                    source=f"trace:sequence={sequence}:{access_name}",
                    detail=f"memory {access_name[:-1]} observed in trace",
                )
        target = event.get("control_target")
        if isinstance(target, Mapping):
            target_address = _coerce_int(target.get("address", target.get("target")))
            if target_address is not None and not target.get("unresolved"):
                add(
                    kind=kind,
                    category="code",
                    address=target_address,
                    source=f"trace:sequence={sequence}:control_target",
                    detail="observed control-flow target",
                    record=record,
                    seed=True,
                )
        if event.get("interrupt"):
            add(
                kind=kind,
                category="code",
                address=address,
                source=f"trace:sequence={sequence}:interrupt",
                detail="observed interrupt entry",
                record=record,
                seed=True,
            )

    cdl_entries, cdl_notes = _cdl_entries(cdl)
    notes.extend(cdl_notes)
    for entry in cdl_entries:
        flags = entry["flags"]
        offset = entry["offset"]
        space = entry["space"]
        is_logical = space in ("logical", "cpu", "address", "spc", "aram")
        address = offset if is_logical else mapper.logical(offset)
        source = f"cdl:{entry['memory_type']}"
        raw_record = entry["record"]
        evidence_records = _as_sequence(raw_record.get("evidence"))
        base = evidence_records[0] if evidence_records and isinstance(evidence_records[0], Mapping) else {}
        record = _evidence_record(
            {**base, "kind": "cdl_metadata", "source": source,
             "detail": "flags=" + ",".join(sorted(flags))},
            default_source=source,
        )
        for flag in ("code", "data"):
            if flag not in flags:
                continue
            add(
                kind="cdl_metadata",
                category=flag,
                address=address,
                source=source,
                detail=f"CDL flag {flag} (metadata, not execution proof)",
                record=record,
                length=1 if entry["end"] is None else max(1, entry["end"] - offset + 1),
                seed=flag == "code",
            )
        if flags & {"jumptarget", "jump_target", "subentrypoint", "sub_entry_point", "entry"}:
            add(
                kind="cdl_metadata",
                category="code",
                address=address,
                source=source,
                detail="CDL entry-point metadata",
                record=record,
                seed=True,
            )

    for index, symbol in enumerate(_as_sequence(symbols)):
        if not isinstance(symbol, Mapping):
            continue
        address = _coerce_int(symbol.get("address", symbol.get("address_value")))
        if address is None:
            continue
        kind_value = str(symbol.get("kind", "")).lower()
        symbol_kind = "data" if kind_value in ("data", "variable", "table", "array") else "code"
        name = str(symbol.get("name", f"symbol_{index}"))
        record_source = str(symbol.get("source", "symbols"))
        symbol_evidence = symbol.get("evidence")
        if isinstance(symbol_evidence, Mapping):
            record = _evidence_record(
                {
                    **symbol_evidence,
                    "kind": "user_supplied",
                    "source": record_source,
                    "detail": f"symbol {name}",
                },
                default_source=record_source,
            )
        else:
            record = contracts.evidence("user_supplied", record_source, detail=f"symbol {name}")
        add(
            kind="user_supplied",
            category=symbol_kind,
            address=address,
            source=f"{record_source}:{name}",
            detail=f"symbol {name} ({kind_value or 'unspecified'})",
            record=record,
            seed=symbol_kind == "code" and kind_value in ("function", "entry", "label", "code"),
        )

    vectors = cart.get("vectors", cart.get("interrupt_vectors")) if cart else None
    if isinstance(vectors, Mapping):
        for name, value in sorted(vectors.items()):
            if isinstance(value, Mapping):
                address = _coerce_int(value.get("address", value.get("value")))
            else:
                address = _coerce_int(value)
            if address is None:
                continue
            add(
                kind="static_deduction",
                category="code",
                address=address,
                source=f"cart:vectors:{name}",
                detail=f"{name} vector",
                seed=True,
            )

    for index, value in enumerate(_as_sequence(entry_points)):
        address = contracts.parse_address(value)
        record = contracts.evidence(
            "user_supplied", "entry_points", detail=f"entry point {index}", sequence=index
        )
        add(
            kind="user_supplied",
            category="code",
            address=address,
            source="entry_points",
            detail=f"entry point {index}",
            record=record,
            seed=True,
        )

    deduped = _dedupe_evidence(evidence)
    return deduped, _dedupe_records(records), notes, entries


def _dedupe_evidence(items: Iterable[AddressEvidence]) -> list[AddressEvidence]:
    seen: set[tuple[Any, ...]] = set()
    out: list[AddressEvidence] = []
    for item in sorted(items, key=lambda value: (value.offset, value.kind, value.category, value.source)):
        key = item.key()
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _dedupe_records(items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = contracts.hash_canonical(item)
        if key in seen:
            continue
        seen.add(key)
        out.append(dict(item))
    return out


def classify_evidence(items: Sequence[AddressEvidence]) -> str:
    """Classify one byte from its attributed evidence, never from silence."""

    if not items:
        return "unknown"
    code = [item for item in items if item.category == "code"]
    data = [item for item in items if item.category == "data"]
    if not code and not data:
        return "unknown"
    if code and data:
        code_rank = max(item.strength for item in code)
        data_rank = max(item.strength for item in data)
        if code_rank > data_rank:
            return "observed_code" if code_rank == EVIDENCE_RANK["observed_runtime"] else "inferred_code"
        if data_rank > code_rank:
            return "observed_data" if data_rank == EVIDENCE_RANK["observed_runtime"] else "inferred_data"
        sources = {item.source for item in code + data}
        kinds = {item.kind for item in code + data}
        return "mixed" if len(sources) == 1 and len(kinds) == 1 else "conflicting"
    if code:
        rank = max(item.strength for item in code)
        return "observed_code" if rank == EVIDENCE_RANK["observed_runtime"] else "inferred_code"
    rank = max(item.strength for item in data)
    return "observed_data" if rank == EVIDENCE_RANK["observed_runtime"] else "inferred_data"


def _add_decoded_evidence(
    evidence: list[AddressEvidence],
    *,
    instruction: Mapping[str, Any],
    source_kind: str,
    source_label: str,
    mapper: AddressMapper,
    ambiguous: bool,
) -> dict[str, Any]:
    address = contracts.parse_address(instruction["address"])
    length = int(instruction["length"])
    detail = "decoded instruction"
    if ambiguous:
        detail += "; multiple width interpretations"
    record = contracts.evidence(
        source_kind,
        f"disassembly:{source_label}",
        detail=detail,
        frame=None,
    )
    for index in range(length):
        logical = address + index
        evidence.append(
            AddressEvidence(
                kind=source_kind,
                category="code",
                source=f"disassembly:{source_label}",
                offset=mapper.file(address) + index,
                address=logical,
                detail=detail,
                record=record,
            )
        )
    return record


def classify_regions(
    *, start: int, end: int, evidence: Sequence[AddressEvidence], cpu: str = CPU_SNES
) -> list[dict[str, Any]]:
    """Coalesce byte classifications into inclusive, evidence-attributed ranges."""

    by_offset: dict[int, list[AddressEvidence]] = {}
    for item in evidence:
        by_offset.setdefault(item.offset, []).append(item)
    classifications = [
        (offset, classify_evidence(by_offset.get(offset, []))) for offset in range(start, end + 1)
    ]
    regions: list[dict[str, Any]] = []
    group_start = start
    group_class = classifications[0][1] if classifications else "unknown"

    def emit(begin: int, finish: int, classification: str) -> None:
        group = [item for offset in range(begin, finish + 1) for item in by_offset.get(offset, [])]
        records = _dedupe_records(item.record for item in group)
        region: dict[str, Any] = {
            "schema": "ClassifiedRegion",
            "schema_version": 1,
            "start": _hex(begin, cpu),
            "end": _hex(finish, cpu),
            "classification": classification,
            "byte_count": finish - begin + 1,
            "evidence": records,
            "evidence_kinds": sorted({item.kind for item in group}),
            "sources": sorted({item.source for item in group}),
        }
        if classification in ("mixed", "conflicting"):
            region["needs_review"] = True
        regions.append(region)

    for offset, classification in classifications[1:]:
        if classification != group_class:
            emit(group_start, offset - 1, group_class)
            group_start = offset
            group_class = classification
    if classifications:
        emit(group_start, end, group_class)
    return regions


def merge_intervals(intervals: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    ordered = sorted((start, end) for start, end in intervals if start <= end)
    merged: list[list[int]] = []
    for start, end in ordered:
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def interval_total(intervals: Iterable[tuple[int, int]]) -> int:
    return sum(end - start + 1 for start, end in merge_intervals(intervals))


def complement_intervals(
    *, start: int, end: int, covered: Iterable[tuple[int, int]]
) -> list[tuple[int, int]]:
    gaps: list[tuple[int, int]] = []
    cursor = start
    for lo, hi in merge_intervals(covered):
        if hi < start or lo > end:
            continue
        lo = max(lo, start)
        hi = min(hi, end)
        if lo > cursor:
            gaps.append((cursor, lo - 1))
        cursor = max(cursor, hi + 1)
    if cursor <= end:
        gaps.append((cursor, end))
    return gaps


def unresolved_ranges(
    *, regions: Sequence[Mapping[str, Any]], start: int, end: int, cpu: str = CPU_SNES
) -> list[dict[str, Any]]:
    """Report bytes that are neither safely classified nor decoded as code."""

    resolved: list[tuple[int, int]] = []
    for region in regions:
        classification = str(region.get("classification", "unknown"))
        if classification in ("observed_code", "inferred_code", "observed_data", "inferred_data"):
            resolved.append(
                (contracts.parse_address(region["start"]), contracts.parse_address(region["end"]))
            )
    reasons: dict[tuple[int, int], list[str]] = {}
    for lo, hi in complement_intervals(start=start, end=end, covered=resolved):
        reasons[(lo, hi)] = ["no classified evidence"]
    for region in regions:
        classification = str(region.get("classification", "unknown"))
        if classification in ("mixed", "conflicting"):
            key = (contracts.parse_address(region["start"]), contracts.parse_address(region["end"]))
            reasons[key] = [f"classification={classification}"]
    out: list[dict[str, Any]] = []
    for (lo, hi), reason in sorted(reasons.items()):
        out.append(
            {
                "schema": "UnresolvedRange",
                "schema_version": 1,
                "start": _hex(lo, cpu),
                "end": _hex(hi, cpu),
                "byte_count": hi - lo + 1,
                "reason": reason[0],
                "needs_review": True,
            }
        )
    return out


def decoder_for(cpu: str) -> tuple[Any | None, str | None]:
    """Lazily import a CPU decoder; absence is reported, never backfilled."""

    if cpu not in SUPPORTED_CPUS:
        return None, None
    for module_name, attribute in _DECODER_CANDIDATES[cpu]:
        try:
            module = importlib.import_module(module_name, __package__)
        except ImportError:
            continue
        factory = getattr(module, attribute, None)
        if factory is None:
            continue
        try:
            return factory(), f"{module.__name__}.{attribute}"
        except TypeError:
            continue
    return None, None


def _call_decoder(decoder: Any, context: DecodeContext) -> Any:
    decode = getattr(decoder, "decode", None)
    if callable(decode):
        return decode(context)
    decode_bytes = getattr(decoder, "decode_bytes", None)
    if callable(decode_bytes):
        return decode_bytes(
            context.data,
            context.address,
            context.state,
            physical_offset=context.physical_offset,
            region=context.region,
            source=context.source,
        )
    raise DecodeFailure("decoder exposes no decode interface", code="unsupported_emulator_capability")


def _normalize_targets(targets: Any) -> dict[str, list[Any]]:
    source = targets if isinstance(targets, Mapping) else {}
    out: dict[str, list[Any]] = {"resolved": [], "unresolved": []}
    for key in ("resolved", "unresolved"):
        for value in _as_sequence(source.get(key)):
            if isinstance(value, Mapping):
                if "address" in value:
                    out[key].append(_hex(contracts.parse_address(value["address"])))
                else:
                    out[key].append(_canonical(value))
            elif isinstance(value, (int, str)):
                out[key].append(_hex(contracts.parse_address(value)))
            else:
                out[key].append(str(value))
        unique: dict[str, Any] = {
            contracts.json_dumps(value) if not isinstance(value, str) else value: value
            for value in out[key]
        }
        out[key] = [unique[name] for name in sorted(unique)]
    return out


def _normalize_instruction(
    *,
    result: Any,
    cpu: str,
    logical_address: int,
    chunk: bytes,
    state: Mapping[str, Any],
    evidence_records: Sequence[dict[str, Any]],
    ambiguous: bool,
    source_label: str,
    source_kind: str,
) -> dict[str, Any]:
    if not isinstance(result, Mapping):
        raise DecodeFailure("decoder returned no instruction record", code="backend_failure")
    opcode = _coerce_int(result.get("opcode"), default=chunk[0])
    if opcode is None or not 0 <= opcode <= 255:
        raise DecodeFailure("invalid opcode", code="invalid_instruction_boundary")
    raw_value = result.get("raw", result.get("bytes_hex"))
    declared_length = _coerce_int(result.get("length"))
    if raw_value is not None:
        try:
            declared_length = len(contracts.normalize_bytes(raw_value))
        except contracts.ContractError as exc:
            raise DecodeFailure(str(exc), code="invalid_instruction_boundary") from exc
    if declared_length is None:
        declared_length = 1
    if not 1 <= declared_length <= min(8, len(chunk)):
        raise DecodeFailure("invalid instruction length", code="invalid_instruction_boundary")
    raw = chunk[:declared_length]
    context = dict(result.get("state_context") or {})
    context["processor_state"] = _canonical(state)
    context["analysis_source"] = source_label
    context["analysis_evidence_kind"] = source_kind
    if ambiguous:
        context["ambiguous"] = True
    effects = _canonical(result.get("effects") or {})
    targets = _normalize_targets(result.get("targets"))
    memory_access = [_canonical(item) for item in _as_sequence(result.get("memory_access"))]
    try:
        instruction = contracts.instruction(
            cpu=cpu,
            address_value=result.get("address", logical_address),
            raw=raw,
            opcode=opcode,
            mnemonic=str(result.get("mnemonic", "???" )),
            operands=result.get("operands"),
            address_mode=result.get("address_mode"),
            length=declared_length,
            state_context=context,
            effects=effects,
            control_flow=str(result.get("control_flow", "sequential")),
            targets=targets,
            memory_access=memory_access,
            disassembly=result.get("disassembly"),
            evidence_records=evidence_records,
            ambiguous=ambiguous,
        )
    except contracts.ContractError as exc:
        raise DecodeFailure(str(exc), code="invalid_instruction_boundary") from exc
    instruction["address"] = _hex(contracts.parse_address(instruction["address"]), cpu)
    return instruction


def decode_variants(
    *,
    decoder: Any,
    decoder_label: str,
    cpu: str,
    logical_address: int,
    physical_offset: int,
    chunk: bytes,
    state: Mapping[str, Any] | None,
    flags: Mapping[str, Any],
    evidence_records: Sequence[dict[str, Any]],
    source_kind: str,
    source_label: str,
) -> tuple[list[dict[str, Any]], bool]:
    """Decode one location, retaining every valid M/X interpretation."""

    state = dict(state or {})
    # JSON callers naturally express processor flags as booleans; decoder
    # contexts require canonical integer flag values.
    for flag_name in ("e", "m", "x"):
        if isinstance(state.get(flag_name), bool):
            state[flag_name] = int(state[flag_name])
    if cpu == CPU_SNES:
        m_values: list[int | None] = [1, 0] if flags.get("m") is None else [int(flags["m"])]
        x_values: list[int | None] = [1, 0] if flags.get("x") is None else [int(flags["x"])]
        if flags.get("e") is True:
            m_values, x_values = [1], [1]
    else:
        m_values, x_values = [None], [None]

    variants: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for m_value, x_value in itertools.product(m_values, x_values):
        local_state = dict(state)
        if m_value is not None:
            local_state["m"] = m_value
        if x_value is not None:
            local_state["x"] = x_value
        context = DecodeContext(
            address=logical_address,
            data=chunk,
            state=local_state,
            physical_offset=physical_offset,
            source=source_label,
        )
        result = _call_decoder(decoder, context)
        if result is None:
            continue
        for single in _as_sequence(result):
            instruction = _normalize_instruction(
                result=single,
                cpu=cpu,
                logical_address=logical_address,
                chunk=chunk,
                state=local_state,
                evidence_records=evidence_records,
                ambiguous=False,
                source_label=decoder_label,
                source_kind=source_kind,
            )
            key = (
                instruction["bytes_hex"],
                instruction["mnemonic"],
                contracts.hash_canonical(instruction["operands"]),
                contracts.hash_canonical(instruction["targets"]),
            )
            if key in seen:
                continue
            seen.add(key)
            instruction["state_context"]["width_interpretation"] = {
                "m": m_value,
                "x": x_value,
            }
            variants.append(instruction)
    if not variants:
        raise DecodeFailure("no instruction interpretation available", code="invalid_instruction_boundary")
    ambiguous = len(variants) > 1
    if ambiguous:
        for instruction in variants:
            instruction["ambiguous"] = True
            instruction["state_context"]["ambiguous"] = True
    return variants, ambiguous


def _target_offsets(
    instruction: Mapping[str, Any], mapper: AddressMapper, start: int, end: int
) -> list[int]:
    offsets: set[int] = set()
    for value in instruction.get("targets", {}).get("resolved", []):
        try:
            address = contracts.parse_address(value)
        except contracts.ContractError:
            continue
        offset = mapper.file(address)
        if start <= offset <= end:
            offsets.add(offset)
    return sorted(offsets)


def _rank_at(evidence: Sequence[AddressEvidence], offset: int, category: str) -> int:
    values = [
        item.strength
        for item in evidence
        if item.offset == offset and item.category == category
    ]
    return max(values, default=-1)


def _decode_failure_record(*, offset: int, cpu: str, reason: str) -> dict[str, Any]:
    return {
        "schema": "DecodeFailure",
        "schema_version": 1,
        "start": _hex(offset, cpu),
        "end": _hex(offset, cpu),
        "reason": reason,
    }


def _assemble_result(
    *,
    start: int,
    end: int,
    cpu: str,
    evidence: Sequence[AddressEvidence],
    primary: Mapping[int, dict[str, Any]],
    interpretations: Sequence[Mapping[str, Any]],
    failures: Sequence[Mapping[str, Any]],
    limitations: Iterable[str],
    truncated: bool,
    mapper: AddressMapper,
    decoder_label: str | None,
    flags: Mapping[str, Any],
    options: Mapping[str, Any],
    evidence_records: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    regions = classify_regions(start=start, end=end, evidence=evidence, cpu=cpu)
    gaps = unresolved_ranges(regions=regions, start=start, end=end, cpu=cpu)
    all_limitations = sorted(set(limitations))
    decoded_intervals = []
    for offset, instruction in primary.items():
        decoded_intervals.append((offset, offset + int(instruction["length"]) - 1))
    counts = {
        "requested_bytes": end - start + 1,
        "decoded_bytes": interval_total(decoded_intervals),
        "instructions": len(primary),
        "ambiguous_instructions": sum(
            1 for item in primary.values() if bool(item.get("ambiguous"))
        ),
        "regions": len(regions),
        "unresolved_bytes": sum(int(item["byte_count"]) for item in gaps),
        "decode_failures": len(failures),
        "evidence_records": len(evidence_records),
    }
    return {
        "schema": "Disassembly",
        "schema_version": 1,
        "cpu": cpu,
        "start": _hex(start, cpu),
        "end": _hex(end, cpu),
        "range_byte_count": end - start + 1,
        "instructions": [primary[offset] for offset in sorted(primary)],
        "interpretations": sorted(interpretations, key=lambda item: item["address"]),
        "regions": regions,
        "unresolved_ranges": gaps,
        "decode_failures": [dict(item) for item in failures],
        "evidence": [dict(item) for item in evidence_records],
        "address_mapping": mapper.describe(cpu),
        "decoder": decoder_label,
        "processor_state": {
            "m": flags.get("m"),
            "x": flags.get("x"),
            "e": flags.get("e"),
            "db": flags.get("db"),
            "pb": flags.get("pb"),
            "dp": flags.get("dp"),
        },
        "options": _canonical(options),
        "counts": counts,
        "truncated": bool(truncated),
        "partial": bool(all_limitations or truncated or failures),
        "limitations": all_limitations,
    }


def disassemble(
    rom_bytes: bytes,
    *,
    cart: Mapping[str, Any] | None = None,
    start: int | str,
    end: int | str,
    cpu: str = CPU_SNES,
    state: Mapping[str, Any] | None = None,
    cdl: Mapping[str, Any] | None = None,
    trace: Sequence[Mapping[str, Any]] | None = None,
    entry_points: Sequence[int | str] | None = None,
    symbols: Sequence[Mapping[str, Any]] | None = None,
    bounded_linear_sweep: bool = False,
    max_instructions: int = 10000,
    end_exclusive: bool = False,
) -> dict[str, Any]:
    """Hybrid disassembly over an inclusive file-offset or ARAM range.

    ``start``/``end`` are inclusive by default; set ``end_exclusive`` when the
    caller supplies a Python-style half-open range.  With a cartridge mapping,
    the bytes are addressed by ROM file offset and reported with logical CPU
    addresses.  Without one, offsets are used verbatim and that limitation is
    disclosed.
    """

    if cpu not in SUPPORTED_CPUS:
        raise AnalysisError("unsupported_cpu", f"unsupported CPU: {cpu}")
    begin = contracts.parse_address(start)
    finish = contracts.parse_address(end)
    if end_exclusive:
        if finish <= begin:
            raise AnalysisError("invalid_arguments", "exclusive end must exceed start")
        finish -= 1
    if finish < begin:
        raise AnalysisError("invalid_arguments", "end precedes start")
    if not isinstance(max_instructions, int) or isinstance(max_instructions, bool) or max_instructions < 1:
        raise AnalysisError("invalid_arguments", "max_instructions must be a positive integer")
    data = contracts.normalize_bytes(rom_bytes)
    if finish >= len(data):
        raise AnalysisError("invalid_arguments", "requested range exceeds supplied bytes")

    segments, mapping_notes = mapping_segments(cart)
    mapper = AddressMapper(segments)
    flags = parse_state_flags(state)
    evidence, evidence_records, evidence_notes, entries = collect_evidence(
        trace=trace,
        cdl=cdl,
        symbols=symbols,
        entry_points=entry_points,
        cart=cart,
        mapper=mapper,
        cpu=cpu,
    )
    limitations = list(mapping_notes) + list(evidence_notes)
    if flags["m"] is None or flags["x"] is None:
        if cpu == CPU_SNES and flags["e"] is not True:
            limitations.append(
                "M/X width is not fully specified; all valid interpretations are retained."
            )
        elif cpu == CPU_SNES:
            limitations.append("Emulation mode forces 8-bit M/X; no width ambiguity was introduced.")
    if flags["db"] is None:
        limitations.append("Data bank register is unknown; absolute data addresses are not bank-resolved.")

    options = {
        "bounded_linear_sweep": bool(bounded_linear_sweep),
        "max_instructions": max_instructions,
        "end_exclusive": bool(end_exclusive),
    }
    primary: dict[int, dict[str, Any]] = {}
    interpretations: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    decoder, decoder_label = decoder_for(cpu)
    if decoder is None:
        limitations.append(
            f"No importable {cpu} decoder is available; evidence was classified but bytes were not decoded."
        )
        return _assemble_result(
            start=begin,
            end=finish,
            cpu=cpu,
            evidence=evidence,
            primary=primary,
            interpretations=interpretations,
            failures=failures,
            limitations=limitations,
            truncated=False,
            mapper=mapper,
            decoder_label=None,
            flags=flags,
            options=options,
            evidence_records=evidence_records,
        )

    work: list[tuple[int, int, int]] = []
    queued: set[int] = set()
    counter = itertools.count()

    def enqueue(offset: int, strength: int) -> None:
        if not begin <= offset <= finish or offset in queued:
            return
        queued.add(offset)
        heapq.heappush(work, (offset, -strength, next(counter)))

    for entry in sorted(entries, key=lambda item: (item["offset"], -EVIDENCE_RANK.get(item["kind"], -1))):
        enqueue(int(entry["offset"]), EVIDENCE_RANK.get(entry["kind"], -1))

    visited: set[int] = set()
    truncated = False

    def decode_at(offset: int, source_kind: str, source_label: str) -> tuple[dict[str, Any], bool, list[dict[str, Any]]]:
        logical = mapper.logical(offset)
        chunk = data[offset:min(len(data), offset + 16)]
        ev_records = [
            item.record
            for item in evidence
            if item.offset == offset and item.category == "code" and item.kind == source_kind
        ]
        if not ev_records:
            ev_records = [
                contracts.evidence(source_kind, f"disassembly:{source_label}", detail="decode seed")
            ]
        variants, ambiguous = decode_variants(
            decoder=decoder,
            decoder_label=decoder_label or "decoder",
            cpu=cpu,
            logical_address=logical,
            physical_offset=offset,
            chunk=chunk,
            state=state,
            flags=flags,
            evidence_records=ev_records,
            source_kind=source_kind,
            source_label=source_label,
        )
        chosen = variants[0]
        _add_decoded_evidence(
            evidence,
            instruction=chosen,
            source_kind=source_kind,
            source_label=source_label,
            mapper=mapper,
            ambiguous=ambiguous,
        )
        primary[offset] = chosen
        if ambiguous:
            interpretations.append(
                {
                    "schema": "InstructionInterpretation",
                    "schema_version": 1,
                    "address": _hex(logical, cpu),
                    "reason": "ambiguous M/X processor width" if cpu == CPU_SNES else "decoder reported multiple interpretations",
                    "variants": variants,
                }
            )
        return chosen, ambiguous, variants

    def follow(offset: int, instruction: Mapping[str, Any], variants: Sequence[Mapping[str, Any]], strength: int) -> None:
        length = int(instruction["length"])
        flow = str(instruction.get("control_flow", "sequential"))
        has_conditional = flow in ("conditional_branch", "call", "interrupt")
        if flow in _SEQUENTIAL_FLOWS:
            enqueue(offset + length, strength)
        for variant in variants:
            for target in _target_offsets(variant, mapper, begin, finish):
                enqueue(target, strength)
            if has_conditional:
                continue
            if flow in _TERMINAL_FLOWS:
                continue

    while work:
        offset, negative_strength, _ = heapq.heappop(work)
        if offset in visited:
            continue
        visited.add(offset)
        if len(primary) >= max_instructions:
            truncated = True
            limitations.append(f"Instruction budget of {max_instructions} reached; result is partial.")
            break
        data_rank = _rank_at(evidence, offset, "data")
        code_rank = _rank_at(evidence, offset, "code")
        if data_rank > code_rank:
            limitations.append(
                f"Skipped decode at {_hex(mapper.logical(offset), cpu)} because data evidence outranks code evidence."
            )
            continue
        strength = -negative_strength
        attributed = [
            item.kind for item in evidence
            if item.offset == offset and item.category == "code" and item.kind in EVIDENCE_RANK
        ]
        source_kind = (
            max(attributed, key=lambda kind: EVIDENCE_RANK[kind])
            if attributed
            else ("static_deduction" if strength > EVIDENCE_RANK["heuristic"] else "heuristic")
        )
        source_label = "seed" if source_kind != "heuristic" else "linear_sweep"
        try:
            chosen, _, variants = decode_at(offset, source_kind, source_label)
        except DecodeFailure as exc:
            failures.append(_decode_failure_record(offset=offset, cpu=cpu, reason=exc.message))
            continue
        follow(offset, chosen, variants, strength)

    if bounded_linear_sweep:
        offset = begin
        while offset <= finish:
            if offset in primary:
                offset += max(1, int(primary[offset]["length"]))
                continue
            if len(primary) >= max_instructions:
                truncated = True
                limitations.append(f"Instruction budget of {max_instructions} reached; result is partial.")
                break
            data_rank = _rank_at(evidence, offset, "data")
            if data_rank > EVIDENCE_RANK["heuristic"]:
                offset += 1
                continue
            try:
                chosen, _, variants = decode_at(offset, "heuristic", "linear_sweep")
            except DecodeFailure as exc:
                failures.append(_decode_failure_record(offset=offset, cpu=cpu, reason=exc.message))
                offset += 1
                continue
            follow(offset, chosen, variants, EVIDENCE_RANK["heuristic"])
            offset += max(1, int(chosen["length"]))

    if bounded_linear_sweep:
        limitations.append("Bounded linear sweep is heuristic; its instructions are not observations.")
    return _assemble_result(
        start=begin,
        end=finish,
        cpu=cpu,
        evidence=evidence,
        primary=primary,
        interpretations=interpretations,
        failures=failures,
        limitations=limitations,
        truncated=truncated,
        mapper=mapper,
        decoder_label=decoder_label,
        flags=flags,
        options=options,
        evidence_records=evidence_records,
    )


def disassemble_function(
    rom_bytes: bytes,
    *,
    entry: int | str | None = None,
    function: Mapping[str, Any] | None = None,
    end: int | str | None = None,
    cart: Mapping[str, Any] | None = None,
    cpu: str = CPU_SNES,
    state: Mapping[str, Any] | None = None,
    cdl: Mapping[str, Any] | None = None,
    trace: Sequence[Mapping[str, Any]] | None = None,
    symbols: Sequence[Mapping[str, Any]] | None = None,
    bounded_linear_sweep: bool = False,
    max_instructions: int = 10000,
    end_exclusive: bool = False,
) -> dict[str, Any]:
    """Disassemble one contract ``Function`` or a caller-supplied entry.

    A ``function`` supplies inclusive ``ranges``; otherwise ``entry`` and an
    explicit ``end`` are required.  The entry is always seeded so recursive
    descent starts from the real function boundary rather than from a sweep.
    """

    if function is not None:
        ranges = _as_sequence(function.get("ranges"))
        addresses = [
            contracts.parse_address(item["start"])
            for item in ranges
            if isinstance(item, Mapping) and "start" in item
        ]
        addresses += [
            contracts.parse_address(item["end"])
            for item in ranges
            if isinstance(item, Mapping) and "end" in item
        ]
        if not addresses:
            raise AnalysisError("invalid_arguments", "function has no usable ranges")
        start_value: int | str = min(addresses)
        end_value: int | str = max(addresses)
        if entry is None:
            entry = function.get("entry")
    elif entry is not None and end is not None:
        start_value = entry
        end_value = end
    else:
        raise AnalysisError("invalid_arguments", "supply function ranges or both entry and end")

    symbols = list(symbols or [])
    if entry is not None:
        symbols.append(
            contracts.symbol(
                id="disassemble_function.entry",
                kind="function",
                name="entry",
                cpu=cpu,
                address_value=entry,
                evidence_records=None,
            )
        )
    return disassemble(
        rom_bytes,
        cart=cart,
        start=start_value,
        end=end_value,
        cpu=cpu,
        state=state,
        cdl=cdl,
        trace=trace,
        entry_points=[start_value],
        symbols=symbols,
        bounded_linear_sweep=bounded_linear_sweep,
        max_instructions=max_instructions,
        end_exclusive=end_exclusive,
    )


def disassemble_aram(
    aram_bytes: bytes,
    *,
    start: int,
    end: int,
    state: Mapping[str, Any] | None = None,
    cdl: Mapping[str, Any] | None = None,
    trace: Sequence[Mapping[str, Any]] | None = None,
    entry_points: Sequence[int | str] | None = None,
    symbols: Sequence[Mapping[str, Any]] | None = None,
    bounded_linear_sweep: bool = False,
    max_instructions: int = 10000,
    end_exclusive: bool = False,
) -> dict[str, Any]:
    """Disassemble SPC700 code from an ARAM image with identity addressing."""

    result = disassemble(
        aram_bytes,
        cart=None,
        start=start,
        end=end,
        cpu=CPU_SPC,
        state=state,
        cdl=cdl,
        trace=trace,
        entry_points=entry_points,
        symbols=symbols,
        bounded_linear_sweep=bounded_linear_sweep,
        max_instructions=max_instructions,
        end_exclusive=end_exclusive,
    )
    result["address_space"] = "aram"
    result["limitations"] = sorted(
        set(result["limitations"]) | {"ARAM addressing is identity-mapped; no S-RAM banking was applied."}
    )
    result["partial"] = True
    return result


def analysis_snapshot_inputs(
    *,
    rom_bytes: bytes | None = None,
    rom_sha256: str | None = None,
    cpu: str = CPU_SNES,
    start: int,
    end: int,
    cart: Mapping[str, Any] | None = None,
    state: Mapping[str, Any] | None = None,
    cdl: Mapping[str, Any] | None = None,
    trace: Sequence[Mapping[str, Any]] | None = None,
    entry_points: Sequence[int | str] | None = None,
    symbols: Sequence[Mapping[str, Any]] | None = None,
    options: Mapping[str, Any] | None = None,
    end_exclusive: bool = False,
) -> dict[str, Any]:
    """Build a deterministic, hashable input payload for ``contracts.snapshot``.

    ROM contents are represented by hash and size, never embedded in the
    snapshot input.  Collections are normalised so key order and object
    identity cannot change ``input_hash``.
    """

    if cpu not in SUPPORTED_CPUS:
        raise AnalysisError("unsupported_cpu", f"unsupported CPU: {cpu}")
    if rom_bytes is not None:
        raw = contracts.normalize_bytes(rom_bytes)
        digest = contracts.hash_bytes(raw)
        size = len(raw)
    elif rom_sha256:
        digest = rom_sha256
        size = None
    else:
        raise AnalysisError("invalid_arguments", "supply rom_bytes or rom_sha256")
    start_value = contracts.parse_address(start)
    end_value = contracts.parse_address(end)
    normalized_trace: list[dict[str, Any]] = []
    for event in _as_sequence(unwrap_result(trace)):
        if not isinstance(event, Mapping):
            continue
        normalized_trace.append(
            _canonical(
                {
                    "sequence": event.get("sequence"),
                    "cpu": event.get("cpu"),
                    "address": _hex(contracts.parse_address(event["address"]), cpu)
                    if event.get("address") is not None
                    else None,
                    "bytes_hex": event.get("bytes_hex"),
                    "frame": event.get("frame"),
                    "evidence": _as_sequence(event.get("evidence")),
                    "reads": [
                        item.get("address") for item in _as_sequence(event.get("reads"))
                        if isinstance(item, Mapping)
                    ],
                    "writes": [
                        item.get("address") for item in _as_sequence(event.get("writes"))
                        if isinstance(item, Mapping)
                    ],
                }
            )
        )
    cdl_entries, _ = _cdl_entries(cdl)
    normalized_cdl = sorted(
        (
            _canonical(
                {
                    "offset": item["offset"],
                    "flags": sorted(item["flags"]),
                    "space": item["space"],
                    "memory_type": item["memory_type"],
                }
            )
            for item in cdl_entries
        ),
        key=lambda item: (item["offset"], item["memory_type"], item["flags"]),
    )
    inputs = {
        "schema": "AnalysisInputs",
        "schema_version": 1,
        "cpu": cpu,
        "start": _hex(start_value, cpu),
        "end": _hex(end_value, cpu),
        "end_exclusive": bool(end_exclusive),
        "rom": {"sha256": digest, "size": size},
        "cart": _canonical(cart or {}),
        "state": _canonical(parse_state_flags(state)),
        "cdl": normalized_cdl,
        "trace": normalized_trace,
        "entry_points": sorted(
            {_hex(contracts.parse_address(value), cpu) for value in _as_sequence(entry_points)}
        ),
        "symbols": sorted(
            (
                _canonical(
                    {
                        "address": _hex(contracts.parse_address(item["address"]), cpu),
                        "kind": item.get("kind"),
                        "name": item.get("name"),
                    }
                )
                for item in _as_sequence(symbols)
                if isinstance(item, Mapping) and item.get("address") is not None
            ),
            key=lambda item: (item["address"], item.get("name", "")),
        ),
        "options": _canonical(options or {}),
    }
    return _canonical(inputs)
