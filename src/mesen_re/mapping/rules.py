"""Contract-backed SNES logical/physical address translation.

The rules encode the address-pin wiring documented by the SNESdev Wiki
``Memory_map`` page and reproduced by the bsnes board definitions:

* LoROM removes A15, so banks ``00-7D/80-FF:8000-FFFF`` compress into 32 KiB
  pages and fast banks mirror through the declared ROM size.
* HiROM keeps all 24 bits, so ``00-3F/80-BF:8000-FFFF`` and the full banks
  ``40-7D/C0-FF`` mirror into the declared ROM size.
* ExLoROM removes A15 and A23, adding ``0x400000`` only to banks ``00-7D``.
* ExHiROM removes A22/A23 in banks ``80-FF`` and adds ``0x400000`` only to
  banks ``00-7D``.

The reduction and mirroring helpers in :mod:`mesen_re.mapping.model` match
bsnes ``Bus::reduce`` and ``Bus::mirror``.  Aliases are therefore derived from
the wiring and can be inverted without a hand-maintained lookup table.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from ..contracts import (
    CONTRACT_VERSION,
    SCHEMA_VERSION,
    address,
    hex_addr,
    memory_region,
    parse_address,
    structured_error,
)
from ..errors import AnalysisError
from .model import (
    BUS_MASK,
    DIRECTIONS,
    REGION_NAMES,
    Window,
    inverse_reduce,
    mirror_address,
    mirror_preimages,
    normalize_mapper,
    reduce_address,
)
from .verified import windows_from_verified

_PREFIX_REGIONS = {
    "prg_rom": "prg_rom",
    "rom": "prg_rom",
    "wram": "wram",
    "sram": "sram",
    "registers": "hardware_registers",
    "hardware_registers": "hardware_registers",
    "expansion": "expansion_bus",
    "aram": "aram",
    "spc": "aram",
}


def _is_power_of_two(value: int) -> bool:
    return value > 0 and value & (value - 1) == 0


def _mapping_source(cart: Mapping[str, Any]) -> str:
    source = cart.get("mapping_source", "unknown")
    return (
        source
        if source in ("verified_emulator", "header_inferred", "user_override")
        else "unknown"
    )


def _cart_error(cart: Mapping[str, Any]) -> dict[str, Any] | None:
    if not isinstance(cart, Mapping):
        raise AnalysisError("invalid_arguments", "cart must be a mapping")
    if not cart.get("supported", False):
        error = cart.get("error")
        if not isinstance(error, Mapping):
            error = structured_error(
                "unsupported_cartridge_mapping",
                str(cart.get("unsupported_reason", "cartridge mapping is unsupported")),
            )
        return dict(error)
    return None


def _split_prefix(value: int | str) -> tuple[int, str | None, str | None]:
    """Parse ``0x...``, ``region:0x...`` or ``spc:0x...`` address syntax."""
    region = None
    cpu = None
    if isinstance(value, str) and ":" in value:
        prefix, text = value.split(":", 1)
        key = prefix.strip().lower()
        if key in _PREFIX_REGIONS:
            region = _PREFIX_REGIONS[key]
            cpu = "spc" if region == "aram" else "snes"
        elif key in ("snes", "cpu"):
            cpu = "snes"
        else:
            raise AnalysisError(
                "invalid_arguments", f"unknown address region prefix: {prefix!r}"
            )
        value = text
    return parse_address(value), region, cpu


def _rom_windows(cart: Mapping[str, Any]) -> list[Window]:
    mapper = normalize_mapper(cart.get("mapper")) or "unknown"
    size = int(cart.get("rom_size", 0))
    note = f"{mapper} PRG ROM; physical = base + reduce(logical, mask), then mirror"

    if mapper == "LoROM":
        specs = [
            ("lorom_low_banks", 0x00, 0x3F, 0x8000, 0xFFFF, 0x8000, 0),
            ("lorom_mid_banks", 0x40, 0x7D, 0x8000, 0xFFFF, 0x8000, 0),
            ("lorom_fast_banks", 0x80, 0xBF, 0x8000, 0xFFFF, 0x8000, 0),
            ("lorom_high_banks", 0xC0, 0xFF, 0x8000, 0xFFFF, 0x8000, 0),
        ]
    elif mapper == "HiROM":
        specs = [
            ("hirom_low_banks", 0x00, 0x3F, 0x8000, 0xFFFF, 0, 0),
            ("hirom_full_banks", 0x40, 0x7D, 0x0000, 0xFFFF, 0, 0),
            ("hirom_fast_banks", 0x80, 0xBF, 0x8000, 0xFFFF, 0, 0),
            ("hirom_high_banks", 0xC0, 0xFF, 0x0000, 0xFFFF, 0, 0),
        ]
    elif mapper == "ExLoROM":
        specs = [
            ("exlorom_upper_banks", 0x00, 0x7D, 0x8000, 0xFFFF, 0x808000, 0x400000),
            ("exlorom_lower_banks", 0x80, 0xFF, 0x8000, 0xFFFF, 0x808000, 0),
        ]
    elif mapper == "ExHiROM":
        specs = [
            ("exhirom_system_banks", 0x00, 0x3F, 0x8000, 0xFFFF, 0, 0x400000),
            ("exhirom_upper_banks", 0x40, 0x7D, 0x0000, 0xFFFF, 0, 0x400000),
            ("exhirom_fast_banks", 0x80, 0xBF, 0x8000, 0xFFFF, 0xC00000, 0),
            ("exhirom_high_banks", 0xC0, 0xFF, 0x0000, 0xFFFF, 0xC00000, 0),
        ]
    else:
        return []
    return [
        Window(
            name=name,
            region="prg_rom",
            cpu="snes",
            space="logical",
            bank_lo=bank_lo,
            bank_hi=bank_hi,
            offset_lo=offset_lo,
            offset_hi=offset_hi,
            remove_mask=remove_mask,
            base=base,
            size=size,
            note=note,
        )
        for name, bank_lo, bank_hi, offset_lo, offset_hi, remove_mask, base in specs
    ]


def _sram_windows(cart: Mapping[str, Any]) -> list[Window]:
    size = int(cart.get("sram_size", 0))
    if size <= 0:
        return []
    mapper = normalize_mapper(cart.get("mapper")) or ""
    windows: list[Window] = []
    if mapper in ("LoROM", "ExLoROM"):
        windows.extend(
            [
                Window(
                    "sram_system_window",
                    "sram",
                    "snes",
                    "logical",
                    0x00,
                    0x3F,
                    0x6000,
                    0x7FFF,
                    remove_mask=0xE000,
                    size=size,
                    note="LoROM SRAM window; A13-A15 removed, size-mirrored",
                ),
                Window(
                    "sram_system_window_fast",
                    "sram",
                    "snes",
                    "logical",
                    0x80,
                    0xBF,
                    0x6000,
                    0x7FFF,
                    remove_mask=0xE000,
                    size=size,
                    note="fast mirror of the LoROM SRAM window",
                ),
                Window(
                    "sram_extended_window",
                    "sram",
                    "snes",
                    "logical",
                    0x70,
                    0x7D,
                    0x0000,
                    0x7FFF,
                    remove_mask=0x8000,
                    size=size,
                    note="larger LoROM SRAM banks; A15 removed",
                ),
                Window(
                    "sram_extended_window_fast",
                    "sram",
                    "snes",
                    "logical",
                    0xF0,
                    0xFF,
                    0x0000,
                    0x7FFF,
                    remove_mask=0x8000,
                    size=size,
                    note="fast mirror of the larger LoROM SRAM banks",
                ),
            ]
        )
    else:
        windows.extend(
            [
                Window(
                    "sram_hirom_window",
                    "sram",
                    "snes",
                    "logical",
                    0x20,
                    0x3F,
                    0x6000,
                    0x7FFF,
                    remove_mask=0xE000,
                    size=size,
                    note="HiROM SRAM window; A13-A15 removed",
                ),
                Window(
                    "sram_hirom_window_fast",
                    "sram",
                    "snes",
                    "logical",
                    0xA0,
                    0xBF,
                    0x6000,
                    0x7FFF,
                    remove_mask=0xE000,
                    size=size,
                    note="fast mirror of the HiROM SRAM window",
                ),
            ]
        )
    return windows


def _system_windows() -> list[Window]:
    windows = [
        Window(
            "wram_full_bank_7e",
            "wram",
            "snes",
            "logical",
            0x7E,
            0x7E,
            0x0000,
            0xFFFF,
            size=0x20000,
            note="first half of the 128 KiB work RAM",
        ),
        Window(
            "wram_full_bank_7f",
            "wram",
            "snes",
            "logical",
            0x7F,
            0x7F,
            0x0000,
            0xFFFF,
            size=0x20000,
            note="second half of the 128 KiB work RAM",
        ),
        Window(
            "wram_low_mirror",
            "wram",
            "snes",
            "logical",
            0x00,
            0x3F,
            0x0000,
            0x1FFF,
            size=0x2000,
            note="first 8 KiB of WRAM mirrored into system banks",
        ),
        Window(
            "wram_low_mirror_fast",
            "wram",
            "snes",
            "logical",
            0x80,
            0xBF,
            0x0000,
            0x1FFF,
            size=0x2000,
            note="fast mirror of the first 8 KiB of WRAM",
        ),
        Window(
            "ppu_apu_registers",
            "hardware_registers",
            "snes",
            "logical",
            0x00,
            0x3F,
            0x2000,
            0x21FF,
            keep_mask=0xFFFF,
            hardware=True,
            note="B-bus PPU/APU registers mirrored across system banks",
        ),
        Window(
            "cpu_dma_registers",
            "hardware_registers",
            "snes",
            "logical",
            0x00,
            0x3F,
            0x4000,
            0x43FF,
            keep_mask=0xFFFF,
            hardware=True,
            note="S-CPU and DMA registers mirrored across system banks",
        ),
        Window(
            "expansion_io",
            "expansion_bus",
            "snes",
            "logical",
            0x00,
            0x3F,
            0x4400,
            0x5FFF,
            keep_mask=0xFFFF,
            hardware=True,
            note="expansion port / open bus window",
        ),
        Window(
            "aram",
            "aram",
            "spc",
            "spc",
            0x00,
            0x00,
            0x0000,
            0xFFFF,
            keep_mask=0xFFFF,
            size=0x10000,
            note="SPC700 sound RAM is separate from the SNES CPU bus",
        ),
    ]
    for name, region, note in (
        (
            "ppu_apu_registers_fast",
            "hardware_registers",
            "fast-bank mirror of PPU/APU registers",
        ),
        (
            "cpu_dma_registers_fast",
            "hardware_registers",
            "fast-bank mirror of CPU/DMA registers",
        ),
        ("expansion_io_fast", "expansion_bus", "fast-bank mirror of expansion I/O"),
    ):
        source = next(
            window for window in windows if window.name == name.removesuffix("_fast")
        )
        windows.append(
            Window(
                name,
                region,
                "snes",
                "logical",
                0x80,
                0xBF,
                source.offset_lo,
                source.offset_hi,
                keep_mask=0xFFFF,
                hardware=True,
                note=note,
            )
        )
    return windows


def windows_for_cart(cart: Mapping[str, Any]) -> list[Window]:
    """Build the concrete address windows for a supported cartridge."""
    if _cart_error(cart) is not None:
        return []
    verified = windows_from_verified(cart)
    if verified:
        return verified
    return _rom_windows(cart) + _sram_windows(cart) + _system_windows()


def _logical_candidates(
    windows: Sequence[Window],
    physical: int,
    *,
    region: str | None = None,
    cpu: str | None = None,
) -> list[tuple[Window, int]]:
    """Enumerate logical addresses that reduce to one physical offset."""
    if region is not None and region not in REGION_NAMES:
        raise AnalysisError("invalid_arguments", f"unknown region: {region}")
    if not 0 <= physical <= BUS_MASK:
        return []
    found: set[tuple[Window, int]] = set()
    for window in windows:
        if region and window.region != region:
            continue
        if cpu and window.cpu != cpu:
            continue

        if window.size:
            base = mirror_address(window.base, window.size)
            remaining = window.size - base
            if remaining <= 0 or not base <= physical < base + remaining:
                continue
            value = physical - base
        else:
            value = physical - window.base
            if value < 0:
                continue

        low_mask = window.remove_mask & 0xFFFF
        offset_limit = 1 << (16 - low_mask.bit_count())
        modular = bool(window.size and _is_power_of_two(remaining))
        if modular:
            seeds: set[int] = {value % remaining}
        elif window.size:
            seeds = set(mirror_preimages(value, remaining))
        else:
            seeds = {value}

        for bank in range(window.bank_lo, window.bank_hi + 1):
            bank_reduced = reduce_address(
                (bank << 16) & window.keep_mask, window.remove_mask
            )
            offsets: set[int] = set()
            if modular:
                seed = next(iter(seeds))
                reduced_offset = (seed - bank_reduced) % remaining
                if reduced_offset < offset_limit:
                    offsets.update(inverse_reduce(reduced_offset, low_mask))
            else:
                for reduced in seeds:
                    reduced_offset = reduced - bank_reduced
                    if 0 <= reduced_offset < offset_limit:
                        offsets.update(inverse_reduce(reduced_offset, low_mask))
            for offset in offsets:
                if not window.offset_lo <= offset <= window.offset_hi:
                    continue
                logical = (bank << 16) | offset
                if window.physical(logical) == physical:
                    found.add((window, logical))
    return sorted(found, key=lambda item: (item[0].name, item[1]))


def _aliases(
    windows: Sequence[Window],
    physical: int,
    *,
    region: str | None = None,
    cpu: str | None = None,
) -> list[int]:
    return [
        logical
        for _, logical in _logical_candidates(
            windows, physical, region=region, cpu=cpu
        )
    ]


def _candidate_details(candidates: Sequence[tuple[Window, int]]) -> list[dict[str, str]]:
    return [
        {
            "logical": hex_addr(logical),
            "region": window.region,
            "window": window.name,
        }
        for window, logical in candidates
    ]


def _error_record(
    cart: Mapping[str, Any],
    error: Mapping[str, Any],
    *,
    logical: int | None = None,
    physical: int | None = None,
    cpu: str = "snes",
    region: str | None = None,
    candidates: Sequence[tuple[Window, int]] = (),
) -> dict[str, Any]:
    record = address(
        cpu=cpu,
        logical=logical,
        physical=physical,
        region=region or "unresolved",
        aliases=[],
        mapping_source=_mapping_source(cart),
        confidence=0.0,
        note=str(error.get("message", "address could not be resolved")),
        evidence_records=cart.get("evidence", []),
    )
    record["error"] = dict(error)
    if candidates:
        record["candidates"] = _candidate_details(candidates)
    return record


def build_memory_map(cart: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return contract ``MemoryRegion`` records for a supported cartridge."""
    if _cart_error(cart) is not None:
        return []
    windows = windows_for_cart(cart)
    source = _mapping_source(cart)
    result: list[dict[str, Any]] = []
    for window in windows:
        physical = window.physical(window.start)
        aliases = (
            [
                hex_addr(item)
                for item in _aliases(
                    windows, physical, region=window.region, cpu=window.cpu
                )
                if item != window.start
            ]
            if physical is not None
            else []
        )
        result.append(
            memory_region(
                name=window.name,
                cpu=window.cpu,
                start=window.start,
                end=window.end,
                space=window.space,
                aliases=aliases,
                hardware=window.hardware,
                mapping_source=source,
                note=window.note or None,
            )
        )

    physical_regions = [
        ("prg_rom", "snes", 0, int(cart.get("rom_size", 0)), "PRG ROM file offsets"),
        ("wram", "snes", 0, int(cart.get("wram_size", 0x20000)), "128 KiB work RAM"),
        ("sram", "snes", 0, int(cart.get("sram_size", 0)), "cartridge SRAM"),
        ("aram", "spc", 0, int(cart.get("aram_size", 0x10000)), "SPC700 sound RAM"),
        (
            "hardware_registers",
            "snes",
            0x2000,
            0x43FF,
            "S-CPU, PPU and APU register offsets",
        ),
    ]
    for region, cpu, start, size, note in physical_regions:
        if size <= 0:
            continue
        candidates = _logical_candidates(windows, start, region=region, cpu=cpu)
        aliases = [hex_addr(logical) for _, logical in candidates[:1]]
        result.append(
            memory_region(
                name=f"{region}_physical",
                cpu=cpu,
                start=start,
                end=start + size - 1,
                space=region,
                aliases=aliases,
                hardware=region == "hardware_registers",
                mapping_source=source,
                note=note,
            )
        )
    return result


def translate(
    cart: Mapping[str, Any],
    address_value: int | str,
    direction: str = "logical_to_physical",
    *,
    region: str | None = None,
    cpu: str | None = None,
) -> dict[str, Any]:
    """Translate an address in either direction using contract records.

    Physical offsets are not unique across regions, so an ambiguous
    ``physical_to_logical`` request returns a structured ``unresolved_target``
    error with all candidates instead of choosing one arbitrarily.  Supply
    ``region='prg_rom'`` (or a ``prg_rom:0x...`` address string) to disambiguate.
    """
    if direction not in DIRECTIONS:
        raise AnalysisError("invalid_arguments", f"unknown direction: {direction}")
    unsupported = _cart_error(cart)
    if unsupported is not None:
        return _error_record(cart, unsupported)
    value, prefix_region, prefix_cpu = _split_prefix(address_value)
    region = prefix_region or region
    cpu = prefix_cpu or cpu
    if cpu is None:
        cpu = "spc" if region == "aram" else "snes"
    if region is not None and region not in REGION_NAMES:
        raise AnalysisError("invalid_arguments", f"unknown region: {region}")
    if cpu not in ("snes", "spc"):
        raise AnalysisError("invalid_arguments", f"unknown CPU: {cpu}")

    windows = windows_for_cart(cart)
    source = _mapping_source(cart)
    evidence_records = cart.get("evidence", [])

    if direction == "logical_to_physical":
        matches: list[tuple[Window, int | None]] = [
            (window, window.physical(value))
            for window in windows
            if window.cpu == cpu
            and (region is None or window.region == region)
            and window.contains(value)
        ]
        resolved: list[tuple[Window, int]] = [
            (window, physical) for window, physical in matches if physical is not None
        ]
        if not resolved:
            return _error_record(
                cart,
                structured_error(
                    "unmapped_address",
                    f"logical address 0x{value:06X} is not mapped",
                    details={"address": hex_addr(value), "direction": direction},
                ),
                logical=value,
                cpu=cpu,
                region=region,
            )
        physical_values = {physical for _, physical in resolved}
        matched_regions = {window.region for window, _ in resolved}
        if len(physical_values) > 1 or len(matched_regions) > 1:
            return _error_record(
                cart,
                structured_error(
                    "unresolved_target",
                    "logical address matches multiple physical regions",
                    details={"address": hex_addr(value)},
                ),
                logical=value,
                cpu=cpu,
                candidates=resolved,
            )
        window, physical = resolved[0]
        aliases = [
            item
            for item in _aliases(windows, physical, region=window.region, cpu=cpu)
            if item != value
        ]
        return address(
            cpu=cpu,
            space=window.space,
            logical=value,
            physical=physical,
            region=window.region,
            aliases=[hex_addr(item) for item in aliases],
            mapping_source=source,
            note=window.name,
            evidence_records=evidence_records,
        )

    candidates = _logical_candidates(windows, value, region=region, cpu=cpu)
    if not candidates:
        return _error_record(
            cart,
            structured_error(
                "unmapped_address",
                f"physical offset 0x{value:06X} is not mapped",
                details={"address": hex_addr(value), "direction": direction},
            ),
            physical=value,
            cpu=cpu,
            region=region,
        )
    candidate_regions = {window.region for window, _ in candidates}
    if len(candidate_regions) > 1:
        return _error_record(
            cart,
            structured_error(
                "unresolved_target",
                "physical offset matches several regions; supply a region prefix",
                details={
                    "address": hex_addr(value),
                    "regions": sorted(candidate_regions),
                },
            ),
            physical=value,
            cpu=cpu,
            candidates=candidates,
        )
    logical = min(item for _, item in candidates)
    window = next(window for window, item in candidates if item == logical)
    aliases = [item for _, item in candidates if item != logical]
    return address(
        cpu=cpu,
        space=window.space,
        logical=logical,
        physical=value,
        region=window.region,
        aliases=[hex_addr(item) for item in aliases],
        mapping_source=source,
        note=window.name,
        evidence_records=evidence_records,
    )


def translate_range(
    cart: Mapping[str, Any],
    start: int | str,
    end: int | str,
    direction: str = "logical_to_physical",
    *,
    max_items: int = 256,
    region: str | None = None,
) -> dict[str, Any]:
    """Translate a bounded inclusive range; refuse oversized ranges.

    The result contains ``items`` for every translated address and a structured
    ``error`` when the range is too large or any address cannot be resolved.
    """
    if direction not in DIRECTIONS:
        raise AnalysisError("invalid_arguments", f"unknown direction: {direction}")
    if (
        isinstance(max_items, bool)
        or not isinstance(max_items, int)
        or not 1 <= max_items <= 4096
    ):
        raise AnalysisError("invalid_arguments", "max_items must be 1..4096")
    start_value = parse_address(start)
    end_value = parse_address(end)
    if end_value < start_value:
        raise AnalysisError("invalid_arguments", "range end precedes start")
    result: dict[str, Any] = {
        "schema": "AddressRange",
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "direction": direction,
        "start": hex_addr(start_value),
        "end": hex_addr(end_value),
        "items": [],
        "count": 0,
        "mapped": True,
    }
    span = end_value - start_value + 1
    if span > max_items:
        result["error"] = structured_error(
            "resource_limit_exceeded",
            f"range of {span} addresses exceeds max_items={max_items}",
            details={"span": span, "max_items": max_items},
        )
        result["mapped"] = False
        return result
    items = []
    first_error: dict[str, Any] | None = None
    for index, item in enumerate(range(start_value, end_value + 1)):
        record = translate(cart, item, direction, region=region)
        items.append(record)
        if "error" in record and first_error is None:
            first_error = structured_error(
                record["error"]["code"],
                record["error"]["message"],
                details={"index": index, "address": hex_addr(item)},
            )
    result["items"] = items
    result["count"] = len(items)
    if first_error is not None:
        result["error"] = first_error
        result["mapped"] = False
    return result


__all__ = [
    "build_memory_map",
    "translate",
    "translate_range",
    "windows_for_cart",
]
