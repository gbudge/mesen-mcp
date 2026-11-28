"""SNES internal header detection and enhancement-chip identification.

Header layout follows the SNESdev Wiki ``ROM_header`` page (also documented in
no$sns ``fullsnes.htm``): the 32-byte header ends at ``$00FFDF`` and the
interrupt/reset vectors occupy ``$00FFE0-$00FFFF``.  In a ROM file the same
bytes appear at ``0x7FC0`` (LoROM), ``0xFFC0`` (HiROM), ``0x407FC0`` (ExLoROM)
or ``0x40FFC0`` (ExHiROM), plus an optional 512-byte copier prefix.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..contracts import evidence, structured_error
from ..errors import AnalysisError
from .model import (
    CHIP_LABELS,
    COPIER_HEADER_SIZE,
    FAST_BIT,
    HEADER_SITES,
    MODE_TO_MAPPER,
    normalize_chip,
    normalize_mapper,
    parse_size,
)
from .verified import normalize_verified_mapping

OVERRIDE_KEYS = frozenset(
    {
        "mapper",
        "map_mode",
        "mapping_mode",
        "copier_header",
        "header_offset",
        "rom_size",
        "sram_size",
        "chip",
        "enhancement_chip",
        "speed",
    }
)


def _header_at(data: bytes, offset: int) -> dict[str, Any] | None:
    """Parse a candidate 32-byte header + 32-byte vector table, or return None."""
    if offset < 0 or offset + 0x40 > len(data):
        return None
    raw = data[offset : offset + 0x20]
    mode = raw[0x15]
    chipset = raw[0x16]
    rom_code = raw[0x17]
    ram_code = raw[0x18]
    if mode & 0xC0 or not mode & 0x20:
        return None  # bit 5 is always set on real headers
    if mode not in MODE_TO_MAPPER:
        return None
    if not 3 <= rom_code <= 0x0E or ram_code > 0x0A:
        return None

    title = raw[:0x15]
    checksum_complement = int.from_bytes(raw[0x1C:0x1E], "little")
    checksum = int.from_bytes(raw[0x1E:0x20], "little")
    reset_vector = int.from_bytes(data[offset + 0x3E : offset + 0x40], "little")
    subtype = data[offset - 1] if offset else 0
    serial = data[max(0, offset - 0x0E) : max(0, offset - 0x0A)]

    mapper = MODE_TO_MAPPER[mode]
    expected_sites = (
        (HEADER_SITES["LoROM"], HEADER_SITES["ExLoROM"])
        if mapper == "LoROM"
        else (HEADER_SITES["HiROM"], HEADER_SITES["ExHiROM"], 0x407FC0)
        if mapper == "HiROM"
        else (HEADER_SITES["ExHiROM"], HEADER_SITES["HiROM"])
    )
    score = 1
    if checksum ^ 0xFFFF == checksum_complement:
        score += 3
    if all(0x20 <= char <= 0x7E for char in title):
        score += 1
    if reset_vector >= 0x8000:
        score += 1
    if offset in expected_sites:
        score += 2
    else:
        score -= 3
    declared_size = 1 << rom_code << 10
    if declared_size <= len(data):
        score += 1

    return {
        "offset": offset,
        "score": score,
        "title": title.decode("ascii", "replace").rstrip(),
        "map_mode_byte": mode,
        "map_mode": mode & 0x0F,
        "speed": "fast" if mode & FAST_BIT else "slow",
        "mapper": mapper,
        "chipset_byte": chipset,
        "subtype_byte": subtype,
        "serial": serial.decode("ascii", "replace"),
        "rom_size_code": rom_code,
        "sram_size_code": ram_code,
        "checksum": checksum,
        "checksum_complement": checksum_complement,
        "checksum_valid": checksum ^ 0xFFFF == checksum_complement,
        "reset_vector": reset_vector,
    }


def _best_header(data: bytes, prefix: int) -> dict[str, Any] | None:
    candidates = [
        _header_at(data, prefix + site)
        for site in HEADER_SITES.values()
    ]
    valid = [item for item in candidates if item is not None]
    if not valid:
        return None
    return max(valid, key=lambda item: (item["score"], -item["offset"]))


def _header_mapper(header: dict[str, Any]) -> str:
    """Combine makeup byte with the physical header location."""
    mapper = header["mapper"]
    offset = header["offset"]
    if header["map_mode"] == 0x05 or header["map_mode"] == 0x15:
        return "ExHiROM"
    # ``header['offset']`` is relative to PRG ROM; a copier prefix has already
    # been subtracted by the caller.
    if offset in (HEADER_SITES["ExLoROM"], HEADER_SITES["ExHiROM"]):
        if mapper == "LoROM":
            return "ExLoROM"
        if mapper == "HiROM":
            return "ExHiROM"
    return mapper


def _detect_chip(header: dict[str, Any], data: bytes, prefix: int) -> str:
    chipset = header["chipset_byte"]
    mode = header["map_mode"]
    high, low = chipset >> 4, chipset & 0x0F
    subtype = header["subtype_byte"]

    if data[prefix : prefix + 0x300].startswith(b"BANDAI SFC-ADX"):
        return "sufami_turbo"
    if header["serial"].startswith("ZBS") or chipset == 0xE5:
        return "bsx"

    if mode == 0x02:
        chip = "sdd1"
    elif mode == 0x03:
        chip = "sa1"
    elif mode == 0x0A:
        chip = "spc7110"
    elif chipset in (0x00, 0x01, 0x02):
        chip = "none"
    elif high == 0 and low >= 3:
        chip = "dsp"
    elif high == 1:
        chip = "gsu"
    elif high == 2:
        chip = "obc1"
    elif high == 3:
        chip = "sa1"
    elif high == 4:
        chip = "sdd1"
    elif high == 5:
        chip = "srtc"
    elif high == 0xE:
        chip = "sgb"
    elif high == 0xF:
        chip = {0x00: "spc7110", 0x01: "st010", 0x02: "st018", 0x10: "cx4"}.get(
            subtype, "unknown"
        )
    else:
        chip = "unknown"
    return chip


def _chip_info(chip: str) -> tuple[bool, dict[str, Any] | None]:
    if chip == "none":
        return True, None
    label = CHIP_LABELS.get(chip, chip)
    return False, structured_error(
        "unsupported_cartridge_mapping",
        f"{label} cartridge mapping is not implemented",
        details={"chip": chip, "supported_chips": sorted(CHIP_LABELS)},
        recoverable=False,
    )


def _size_code(code: int) -> int:
    return (1 << code) * 1024 if code else 0


def _apply_override(
    cart: dict[str, Any], override: Mapping[str, Any], prefix: int
) -> None:
    for key, value in override.items():
        if key in ("mapper", "map_mode", "mapping_mode"):
            mapper = normalize_mapper(value)
            if mapper is None:
                raise AnalysisError(
                    "invalid_arguments", f"unknown mapper override: {value!r}"
                )
            cart["mapper"] = mapper
        elif key in ("chip", "enhancement_chip"):
            chip = normalize_chip(value)
            if chip is None:
                raise AnalysisError(
                    "invalid_arguments", f"unknown chip override: {value!r}"
                )
            cart["chip"] = chip
        elif key == "copier_header":
            if not isinstance(value, bool):
                raise AnalysisError(
                    "invalid_arguments", "copier_header override must be a boolean"
                )
            cart["copier_header"] = value
        elif key == "header_offset":
            absolute = parse_size(value)
            rom = cart.get("_rom_bytes", b"")
            if absolute is None or absolute < prefix or absolute >= len(rom):
                raise AnalysisError(
                    "invalid_arguments", "header_offset must be within the ROM"
                )
            # Callers supply an absolute file offset; cart records the offset
            # relative to PRG ROM after any copier prefix.
            cart["header_offset"] = absolute - prefix
        elif key in ("rom_size", "sram_size"):
            size = parse_size(value)
            if size is None:
                raise AnalysisError(
                    "invalid_arguments", f"{key} override must be a byte count"
                )
            cart[key] = size
        elif key == "speed":
            if value not in ("slow", "fast"):
                raise AnalysisError(
                    "invalid_arguments", "speed override must be slow or fast"
                )
            cart["speed"] = value
    if any(key in override for key in OVERRIDE_KEYS):
        cart["mapping_source"] = "user_override"
        cart["evidence"].append(
            evidence(
                "user_supplied",
                "detect_cartridge.override",
                detail="explicit cartridge metadata supplied by caller",
            )
        )


def detect_cartridge(
    rom_bytes: bytes,
    override: Mapping[str, Any] | None = None,
    *,
    verified_mapping: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Detect SNES cartridge layout, sizes and enhancement chip from ROM bytes.

    ``override`` may contain ``mapper``, ``copier_header``, ``header_offset``,
    ``rom_size``, ``sram_size``, ``chip`` and/or ``speed``.  When
    ``verified_mapping`` (Mesen-provided metadata) is present it takes priority
    over both header inference and overrides and sets
    ``mapping_source='verified_emulator'``.
    """
    if not isinstance(rom_bytes, (bytes, bytearray, memoryview)):
        raise AnalysisError("invalid_arguments", "rom_bytes must be bytes-like")
    data = bytes(rom_bytes)
    if not data:
        raise AnalysisError("invalid_arguments", "rom_bytes is empty")
    if override is not None and not isinstance(override, Mapping):
        raise AnalysisError("invalid_arguments", "override must be a mapping")

    explicit: dict[str, Any] = dict(override or {})
    metadata = explicit.pop("verified_mapping", None)
    if metadata is None:
        metadata = verified_mapping

    header = None
    prefix = 0
    copier_header = False
    direct_offset: int | None = None
    if isinstance(explicit.get("copier_header"), bool):
        copier_header = explicit["copier_header"]
        prefix = COPIER_HEADER_SIZE if copier_header else 0
    elif explicit.get("header_offset") is not None:
        absolute = parse_size(explicit["header_offset"])
        if absolute is None or absolute >= len(data):
            raise AnalysisError(
                "invalid_arguments", "header_offset must be within the ROM"
            )
        shifts = [
            absolute - site
            for site in HEADER_SITES.values()
            if 0 <= absolute - site <= COPIER_HEADER_SIZE
        ]
        if shifts:
            prefix = min(shifts)
            copier_header = prefix != 0
        else:
            direct_offset = absolute
    else:
        unshifted = _best_header(data, 0)
        shifted = (
            _best_header(data, COPIER_HEADER_SIZE)
            if len(data) > COPIER_HEADER_SIZE
            else None
        )
        if len(data) % 0x400 == COPIER_HEADER_SIZE and shifted is not None:
            copier_header = unshifted is None or shifted["score"] > unshifted["score"]
        prefix = COPIER_HEADER_SIZE if copier_header else 0
        header = shifted if copier_header else unshifted

    if header is None:
        header = (
            _header_at(data, direct_offset)
            if direct_offset is not None
            else _best_header(data, prefix)
        )
    if header is not None:
        header["offset"] -= prefix

    cart: dict[str, Any] = {
        "schema": "Cartridge",
        "schema_version": 1,
        "mapper": _header_mapper(header) if header else "unknown",
        "map_mode": header["map_mode"] if header else None,
        "speed": header["speed"] if header else "slow",
        "copier_header": copier_header,
        "header_offset": header["offset"] if header else None,
        "header": header,
        "rom_size": _size_code(header["rom_size_code"]) if header else len(data) - prefix,
        "sram_size": _size_code(header["sram_size_code"]) if header else 0,
        "wram_size": 0x20000,
        "aram_size": 0x10000,
        "chip": _detect_chip(header, data, prefix) if header else "unknown",
        "mapping_source": "header_inferred",
        "supported": False,
        "mapping_status": "unresolved",
        "unsupported_reason": "no valid SNES internal header was found",
        "error": structured_error(
            "unresolved_target", "no valid SNES internal header was found"
        ),
        "limitations": [],
        "evidence": [],
        "verified_mapping": None,
        "_rom_bytes": data,
    }
    if header is not None:
        cart["evidence"].append(
            evidence(
                "static_deduction",
                "snes_internal_header",
                detail=(
                    f"header at 0x{header['offset']:06X}; "
                    f"makeup byte 0x{header['map_mode_byte']:02X}; "
                    f"chipset byte 0x{header['chipset_byte']:02X}"
                ),
            )
        )
    if copier_header:
        cart["evidence"].append(
            evidence(
                "heuristic",
                "copier_prefix",
                detail="512-byte copier prefix excluded from PRG ROM offsets",
            )
        )

    _apply_override(cart, explicit, prefix)

    supported, error = _chip_info(cart["chip"])
    cart["supported"] = supported
    cart["mapping_status"] = "supported" if supported else "unsupported"
    cart["unsupported_reason"] = None if supported else CHIP_LABELS.get(
        cart["chip"], cart["chip"]
    )
    cart["error"] = None if supported else error
    if cart["mapper"] == "unknown" and supported:
        cart["supported"] = False
        cart["mapping_status"] = "unresolved"

    if metadata is not None:
        if not isinstance(metadata, Mapping):
            raise AnalysisError(
                "invalid_arguments", "verified_mapping must be a mapping"
            )
        normalized = normalize_verified_mapping(metadata)
        for key in ("mapper", "copier_header", "rom_size", "sram_size", "chip", "speed"):
            if key in normalized:
                cart[key] = normalized[key]
        cart["verified_mapping"] = normalized
        cart["mapping_source"] = "verified_emulator"
        supported, error = _chip_info(cart["chip"])
        cart["supported"] = supported
        cart["mapping_status"] = "supported" if supported else "unsupported"
        cart["unsupported_reason"] = None if supported else CHIP_LABELS.get(
            cart["chip"], cart["chip"]
        )
        cart["error"] = None if supported else error
        cart["evidence"].append(
            evidence(
                "emulator_metadata",
                str(metadata.get("source", "mesen")),
                detail="verified cartridge mapping metadata supplied by emulator",
            )
        )

    if cart["copier_header"]:
        cart["limitations"].append(
            "512-byte copier prefix is excluded from PRG ROM physical offsets"
        )
    if cart["mapper"] == "LoROM" and cart["rom_size"] > 0x400000:
        cart["limitations"].append(
            "ROM exceed 4 MiB: BigLoROM/SpecialLoROM variants are not modelled; "
            "prefer verified emulator mapping metadata"
        )
    if cart["mapper"] == "ExLoROM":
        cart["limitations"].append(
            "ExLoROM is an unofficial map; board-specific mirroring may differ"
        )
    if cart["mapper"] == "unknown":
        cart["limitations"].append("mapper could not be determined from the ROM bytes")

    cart.pop("_rom_bytes", None)
    return cart


__all__ = ["detect_cartridge"]
