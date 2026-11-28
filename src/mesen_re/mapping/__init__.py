"""Reusable SNES cartridge and memory address translation.

The public API is deliberately small:

* :func:`detect_cartridge` reads synthetic or real ROM bytes and returns a
  contract-style cartridge description.
* :func:`build_memory_map` returns ``MemoryRegion`` records.
* :func:`translate` and :func:`translate_range` resolve addresses in either
  direction, with all aliases and structured errors for ambiguous cases.
* :func:`verified_mapping` applies emulator-provided metadata and promotes the
  mapping source to ``verified_emulator``.
"""

from __future__ import annotations

from .header import detect_cartridge
from .model import (
    BUS_LIMIT,
    BUS_MASK,
    CHIP_LABELS,
    HEADER_SITES,
    MAPPERS,
    REGION_NAMES,
    Window,
    inverse_reduce,
    mirror_address,
    mirror_preimages,
    normalize_chip,
    normalize_mapper,
    parse_size,
    reduce_address,
)
from .rules import build_memory_map, translate, translate_range, windows_for_cart
from .verified import (
    normalize_verified_mapping,
    verified_mapping,
    windows_from_verified,
)

__all__ = [
    "BUS_LIMIT",
    "BUS_MASK",
    "CHIP_LABELS",
    "HEADER_SITES",
    "MAPPERS",
    "REGION_NAMES",
    "Window",
    "build_memory_map",
    "detect_cartridge",
    "inverse_reduce",
    "mirror_address",
    "mirror_preimages",
    "normalize_chip",
    "normalize_mapper",
    "normalize_verified_mapping",
    "parse_size",
    "reduce_address",
    "translate",
    "translate_range",
    "verified_mapping",
    "windows_for_cart",
    "windows_from_verified",
]
