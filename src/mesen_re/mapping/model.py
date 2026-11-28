"""Shared constants and the SNES address-window model.

The window model mirrors the address descriptors used by emulator board files:
a logical 24-bit SNES address is reduced by removing wired-off address bits,
optionally offset and mirrored into a memory of a declared size.  This is the
same ``reduce``/``mirror`` model used by bsnes board maps, so aliases are
derived from the wiring rather than hand-listed.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..contracts import ContractError, parse_address

BANK_SIZE = 0x10000
PAGE_SIZE = 0x8000
BUS_LIMIT = 0x1000000
BUS_MASK = BUS_LIMIT - 1

MAPPERS = ("LoROM", "HiROM", "ExLoROM", "ExHiROM")

# ROM makeup byte ($FFD5): 001s mmmm, low nibble is the map mode.
MODE_LOROM = 0x20
MODE_SDD1 = 0x22
MODE_SA1 = 0x23
MODE_EXHIROM = 0x25
MODE_FAST_EXHIROM = 0x35
MODE_HIROM = 0x21
MODE_SPC7110 = 0x2A
FAST_BIT = 0x10

MODE_TO_MAPPER: dict[int, str] = {
    MODE_LOROM: "LoROM",
    MODE_SDD1: "LoROM",
    MODE_SA1: "LoROM",
    MODE_HIROM: "HiROM",
    MODE_SPC7110: "HiROM",
    MODE_EXHIROM: "ExHiROM",
    MODE_FAST_EXHIROM: "ExHiROM",
}

# In the ROM file the internal header sits at these offsets from the start of
# PRG ROM (before any optional 512-byte copier prefix).
HEADER_SITES: dict[str, int] = {
    "LoROM": 0x7FC0,
    "HiROM": 0xFFC0,
    "ExLoROM": 0x407FC0,
    "ExHiROM": 0x40FFC0,
}

COPIER_HEADER_SIZE = 0x200

# Families whose bus decoding is not implemented here; never translate these
# as if they were a plain LoROM/HiROM board.
SUPPORTED_CHIPS = frozenset({"none"})

CHIP_LABELS: dict[str, str] = {
    "none": "no enhancement chip",
    "dsp": "DSP-n (NEC uPD77C25)",
    "gsu": "Super FX / GSU",
    "obc1": "OBC1",
    "sa1": "SA-1",
    "sdd1": "S-DD1",
    "srtc": "S-RTC",
    "bsx": "BS-X / Satellaview",
    "sgb": "Super Game Boy",
    "sufami_turbo": "Sufami Turbo",
    "spc7110": "SPC7110",
    "st010": "ST010/ST011",
    "st018": "ST018",
    "cx4": "CX4",
    "unknown": "unidentified enhancement chip",
}

REGION_NAMES = frozenset(
    {"prg_rom", "wram", "sram", "hardware_registers", "expansion_bus", "aram"}
)

DIRECTIONS = ("logical_to_physical", "physical_to_logical")


def reduce_address(address: int, mask: int) -> int:
    """Remove the set bits of ``mask`` from ``address``, compressing upward bits.

    This is the bit reduction used by bsnes ``Bus::reduce``.  For example,
    ``reduce_address(0x408000, 0x8000) == 0x200000``: A15 is removed and A22
    moves down into its place.  A plain ``address & ~mask`` would be wrong.
    """
    address &= BUS_MASK
    mask &= BUS_MASK
    while mask:
        bits = (mask & -mask) - 1
        address = ((address >> 1) & ~bits) | (address & bits)
        mask = (mask & (mask - 1)) >> 1
    return address


def mirror_address(address: int, size: int) -> int:
    """Fold ``address`` into ``size`` using bsnes ``Bus::mirror`` semantics."""
    if size <= 0:
        return 0
    address = max(0, address)
    base = 0
    mask = 1 << 23
    while address >= size:
        while mask and not address & mask:
            mask >>= 1
        if not mask:
            return base
        address -= mask
        if size > mask:
            size -= mask
            base += mask
        mask >>= 1
    return base + address


def inverse_reduce(value: int, mask: int) -> list[int]:
    """Return every 16-bit value reduced to ``value`` by ``mask``."""
    results = [value & 0xFFFF]
    for bit in range(16):
        if not mask & (1 << bit):
            continue
        low_mask = (1 << bit) - 1
        expanded: list[int] = []
        for item in results:
            high = item & ~low_mask
            low = item & low_mask
            expanded.extend((high << 1) | low | (inserted << bit) for inserted in (0, 1))
        results = sorted(set(expanded))
    return [item for item in results if item <= 0xFFFF]


def mirror_preimages(value: int, size: int) -> list[int]:
    """Candidate 24-bit addresses that mirror to ``value`` in ``size``.

    Every candidate is verified with :func:`mirror_address`; non-power-of-two
    sizes are supported for small windows but are not guaranteed to enumerate
    every possible folded address.
    """
    if size <= 0:
        return [value]
    found: set[int] = set()
    segment = 0
    while segment * size <= BUS_MASK:
        candidates = (
            value + segment * size,
            (segment + 1) * size - 1 - value,
        )
        for candidate in candidates:
            if 0 <= candidate <= BUS_MASK and mirror_address(candidate, size) == value:
                found.add(candidate)
        segment += 1
    return sorted(found)


@dataclass(frozen=True)
class Window:
    """One contiguous logical window with an explicit physical reduction."""

    name: str
    region: str
    cpu: str
    space: str
    bank_lo: int
    bank_hi: int
    offset_lo: int
    offset_hi: int
    remove_mask: int = 0
    base: int = 0
    size: int = 0
    hardware: bool = False
    note: str = ""
    keep_mask: int = BUS_MASK

    @property
    def start(self) -> int:
        return (self.bank_lo << 16) | self.offset_lo

    @property
    def end(self) -> int:
        return (self.bank_hi << 16) | self.offset_hi

    def contains(self, logical: int) -> bool:
        if not 0 <= logical < BUS_LIMIT:
            return False
        bank, offset = logical >> 16, logical & 0xFFFF
        return (
            self.bank_lo <= bank <= self.bank_hi
            and self.offset_lo <= offset <= self.offset_hi
        )

    def physical(self, logical: int) -> int | None:
        """Reduce a logical address, or return None if outside this window."""
        if not self.contains(logical):
            return None
        address = logical & self.keep_mask
        address = reduce_address(address, self.remove_mask)
        if self.size:
            base = mirror_address(self.base, self.size)
            remaining = self.size - base
            if remaining <= 0:
                return None
            return base + mirror_address(address, remaining)
        return self.base + address


def normalize_mapper(value: object) -> str | None:
    """Accept canonical names, common spellings, or a numeric makeup byte."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return MODE_TO_MAPPER.get(value & 0x3F)
    if not isinstance(value, str):
        return None
    text = value.strip().lower().replace("-", "").replace("_", "")
    aliases = {
        "lorom": "LoROM",
        "mode20": "LoROM",
        "hirom": "HiROM",
        "mode21": "HiROM",
        "exlorom": "ExLoROM",
        "exhirom": "ExHiROM",
        "mode25": "ExHiROM",
        "mode35": "ExHiROM",
    }
    return aliases.get(text)


def normalize_chip(value: object) -> str | None:
    if isinstance(value, bool) or not isinstance(value, str):
        return None
    text = value.strip().lower().replace("-", "").replace("_", "")
    aliases = {
        "none": "none",
        "plain": "none",
        "rom": "none",
        "sa1": "sa1",
        "gsu": "gsu",
        "superfx": "gsu",
        "sdd1": "sdd1",
        "dsp": "dsp",
        "dspn": "dsp",
        "cx4": "cx4",
        "bsx": "bsx",
        "satellaview": "bsx",
        "sufami": "sufami_turbo",
        "sufamiturbo": "sufami_turbo",
        "spc7110": "spc7110",
        "obc1": "obc1",
        "srtc": "srtc",
        "sgb": "sgb",
        "st010": "st010",
        "st011": "st010",
        "st018": "st018",
        "unknown": "unknown",
    }
    return aliases.get(text)


def parse_size(value: object) -> int | None:
    """Sizes are byte counts; booleans and negatives are rejected."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        try:
            value = parse_address(value)
        except ContractError:
            return None
    if not isinstance(value, int) or value < 0:
        return None
    return value


__all__ = [
    "BUS_LIMIT",
    "BUS_MASK",
    "CHIP_LABELS",
    "COPIER_HEADER_SIZE",
    "DIRECTIONS",
    "FAST_BIT",
    "HEADER_SITES",
    "MAPPERS",
    "MODE_TO_MAPPER",
    "REGION_NAMES",
    "SUPPORTED_CHIPS",
    "Window",
    "inverse_reduce",
    "mirror_address",
    "mirror_preimages",
    "normalize_chip",
    "normalize_mapper",
    "parse_size",
    "reduce_address",
]
