"""Support for emulator-verified cartridge mapping metadata.

Mesen does not yet expose a dedicated mapping endpoint; this module accepts a
plain metadata dictionary from a caller (typically an emulator integration)
with the following optional keys::

    mapper, rom_size, sram_size, copier_header, header_offset, chip, speed,
    regions: [
      {name, region, cpu, start, end, physical_base, remove_mask, keep_mask,
       size, hardware, note}
    ]

``remove_mask`` uses bsnes bit-compression semantics (A15 for LoROM,
A22/A23 for ExHiROM).  ``keep_mask`` is an optional direct bit clear for simple
bus mirrors such as hardware registers.  When metadata is present it wins over
header inference and every emitted contract record uses
``mapping_source='verified_emulator'``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..contracts import ContractError, evidence, parse_address, structured_error
from ..errors import AnalysisError
from .model import (
    BUS_MASK,
    CHIP_LABELS,
    REGION_NAMES,
    Window,
    normalize_chip,
    normalize_mapper,
    parse_size,
)


def _mask(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        try:
            value = parse_address(value)
        except ContractError:
            return None
    if not isinstance(value, int) or not 0 <= value <= BUS_MASK:
        return None
    return value


def _region_window(item: Mapping[str, Any]) -> Window:
    try:
        start = parse_address(item["start"])
        end = parse_address(item["end"])
    except (KeyError, ContractError) as exc:
        raise AnalysisError(
            "invalid_arguments", f"verified region needs valid start/end: {exc}"
        ) from exc
    if end < start or end >= 0x1000000:
        raise AnalysisError(
            "invalid_arguments", "verified region must lie inside the 24-bit bus"
        )
    region = str(item.get("region", item.get("name", "prg_rom"))).lower()
    if region not in REGION_NAMES:
        raise AnalysisError(
            "invalid_arguments", f"unknown verified region: {region}"
        )
    remove_mask = _mask(
        item.get("remove_mask", item.get("mask", 0))
    )
    keep_mask = _mask(item.get("keep_mask", BUS_MASK))
    base = parse_size(item.get("physical_base", item.get("base", 0)))
    size = parse_size(item.get("size", 0))
    if remove_mask is None or keep_mask is None or base is None or size is None:
        raise AnalysisError(
            "invalid_arguments", "verified region has invalid mask/base/size"
        )
    return Window(
        name=str(item.get("name", region)),
        region=region,
        cpu=str(item.get("cpu", "snes")),
        space=str(item.get("space", "logical")),
        bank_lo=start >> 16,
        bank_hi=end >> 16,
        offset_lo=start & 0xFFFF,
        offset_hi=end & 0xFFFF,
        remove_mask=remove_mask,
        keep_mask=keep_mask,
        base=base,
        size=size,
        hardware=bool(item.get("hardware", False)),
        note=str(item.get("note", "verified emulator mapping")),
    )


def normalize_verified_mapping(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and canonicalize optional Mesen mapping metadata."""
    if not isinstance(metadata, Mapping):
        raise AnalysisError("invalid_arguments", "verified_mapping must be a mapping")
    result: dict[str, Any] = {"source": str(metadata.get("source", "mesen"))}

    mapper = normalize_mapper(metadata.get("mapper", metadata.get("map_mode")))
    if mapper:
        result["mapper"] = mapper
    chip = normalize_chip(metadata.get("chip", metadata.get("enhancement_chip")))
    if chip:
        result["chip"] = chip
    for key in ("rom_size", "sram_size", "header_offset"):
        if key in metadata:
            size = parse_size(metadata[key])
            if size is None:
                raise AnalysisError(
                    "invalid_arguments", f"verified {key} must be a byte count"
                )
            result[key] = size
    if "copier_header" in metadata:
        if not isinstance(metadata["copier_header"], bool):
            raise AnalysisError(
                "invalid_arguments", "verified copier_header must be a boolean"
            )
        result["copier_header"] = metadata["copier_header"]
    if metadata.get("speed") in ("slow", "fast"):
        result["speed"] = metadata["speed"]

    raw_regions = metadata.get("regions", metadata.get("windows", []))
    if not isinstance(raw_regions, (list, tuple)):
        raise AnalysisError("invalid_arguments", "verified regions must be a list")
    regions: list[dict[str, Any]] = []
    for item in raw_regions:
        if not isinstance(item, Mapping):
            raise AnalysisError(
                "invalid_arguments", "each verified region must be a mapping"
            )
        window = _region_window(item)
        regions.append(
            {
                "name": window.name,
                "region": window.region,
                "cpu": window.cpu,
                "space": window.space,
                "start": f"0x{window.start:06X}",
                "end": f"0x{window.end:06X}",
                "physical_base": window.base,
                "remove_mask": window.remove_mask,
                "keep_mask": window.keep_mask,
                "size": window.size,
                "hardware": window.hardware,
                "note": window.note,
            }
        )
    if regions:
        result["regions"] = regions
    return result


def windows_from_verified(cart: Mapping[str, Any]) -> list[Window]:
    """Return explicit emulator-provided windows, if any."""
    metadata = cart.get("verified_mapping")
    if not isinstance(metadata, Mapping):
        return []
    return [
        _region_window(item)
        for item in metadata.get("regions", [])
        if isinstance(item, Mapping)
    ]


def verified_mapping(
    cart: Mapping[str, Any], metadata: Mapping[str, Any]
) -> dict[str, Any]:
    """Return a copy of ``cart`` with emulator-verified metadata applied.

    The input cartridge is never mutated.  Explicit regions from ``metadata``
    are retained for :func:`mesen_re.mapping.build_memory_map` and
    :func:`mesen_re.mapping.translate`.
    """
    if not isinstance(cart, Mapping):
        raise AnalysisError("invalid_arguments", "cart must be a mapping")
    normalized = normalize_verified_mapping(metadata)
    result = dict(cart)
    for key in ("mapper", "copier_header", "rom_size", "sram_size", "chip", "speed"):
        if key in normalized:
            result[key] = normalized[key]
    result["verified_mapping"] = normalized
    result["mapping_source"] = "verified_emulator"
    result["evidence"] = list(cart.get("evidence", [])) + [
        evidence(
            "emulator_metadata",
            normalized["source"],
            detail="verified cartridge mapping metadata supplied by emulator",
        )
    ]
    chip = result.get("chip", "none")
    supported = chip == "none"
    result["supported"] = supported
    result["mapping_status"] = "supported" if supported else "unsupported"
    result["unsupported_reason"] = None if supported else CHIP_LABELS.get(chip, chip)
    result["error"] = (
        None
        if supported
        else structured_error(
            "unsupported_cartridge_mapping",
            f"{CHIP_LABELS.get(chip, chip)} mapping is not implemented",
            details={"chip": chip},
        )
    )
    return result


__all__ = ["normalize_verified_mapping", "verified_mapping", "windows_from_verified"]
