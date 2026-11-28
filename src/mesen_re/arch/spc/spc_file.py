"""Strict SPC v0.30 file parsing and ARAM decoding helpers.

Layout (little-endian header values):

* ``0x000..0x07F`` 128-byte header (signature, version, registers);
* ``0x100..0x100FF`` 64 KiB ARAM image;
* ``0x10100..0x1017F`` 128 DSP registers;
* ``0x10180..0x101BF`` 64 unused bytes (may be absent in minimal files);
* ``0x101C0..0x101FF`` 64-byte IPL ROM image (may be absent).

The parser accepts minimal (``0x10180``), full (``0x10200``) and extended
files; bytes after ``0x10200`` are retained verbatim as extension data.  Bad
signatures, separators, tag flags, version bytes or short files are rejected.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping

from ...contracts import normalize_bytes
from ..base import DecodeFailure
from .decoder import SpcDecoder

SIGNATURE = b"SNES-SPC700 Sound File Data v0.30"
HEADER_SIZE = 0x80
ARAM_SIZE = 0x10000
DSP_SIZE = 0x80
IPL_SIZE = 0x40
MIN_FILE_SIZE = 0x10180
FULL_FILE_SIZE = 0x10200
ARAM_OFFSET = 0x00100
DSP_OFFSET = 0x10100
IPL_OFFSET = 0x101C0
_PORT_NAMES = ("cpu_port_0", "cpu_port_1", "cpu_port_2", "cpu_port_3")


class SpcParseError(ValueError):
    """Raised when input is not a strict SPC v0.30 file."""


@dataclass(frozen=True)
class SpcSnapshot:
    """Immutable, hash-identified SPC file contents."""

    sha256: str
    source_length: int
    has_id666: bool
    version_minor: int
    pc: int
    a: int
    x: int
    y: int
    psw: int
    sp: int
    aram: bytes
    dsp_registers: bytes
    ipl_rom: bytes | None
    extensions: bytes
    port_bytes: tuple[int, int, int, int]

    @property
    def snapshot_id(self) -> str:
        return self.sha256[:16]

    @property
    def direct_page(self) -> int:
        return 0x0100 if self.psw & 0x20 else 0x0000

    @property
    def flags(self) -> dict[str, bool]:
        names = ("N", "V", "P", "B", "H", "I", "Z", "C")
        return {name: bool(self.psw & (1 << index)) for index, name in enumerate(names)}

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe summary (large byte arrays stay hex encoded)."""
        return {
            "schema": "SpcSnapshot",
            "snapshot_id": self.snapshot_id,
            "sha256": self.sha256,
            "source_length": self.source_length,
            "has_id666": self.has_id666,
            "version_minor": self.version_minor,
            "pc": f"0x{self.pc:04X}",
            "registers": {
                "A": self.a,
                "X": self.x,
                "Y": self.y,
                "PSW": self.psw,
                "SP": self.sp,
            },
            "flags": dict(sorted(self.flags.items())),
            "direct_page": f"0x{self.direct_page:04X}",
            "aram_sha256": hashlib.sha256(self.aram).hexdigest(),
            "dsp_registers_sha256": hashlib.sha256(self.dsp_registers).hexdigest(),
            "ipl_rom_sha256": hashlib.sha256(self.ipl_rom).hexdigest()
            if self.ipl_rom
            else None,
            "port_bytes": dict(zip(_PORT_NAMES, self.port_bytes, strict=True)),
            "extension_length": len(self.extensions),
        }


def parse_spc_file(
    value: bytes | bytearray | memoryview | str | Mapping[str, Any],
) -> SpcSnapshot:
    """Parse and validate an SPC v0.30 file into an immutable snapshot."""
    data = normalize_bytes(value)
    if len(data) < MIN_FILE_SIZE:
        raise SpcParseError(f"SPC file is too short: {len(data)} bytes")
    if data[: len(SIGNATURE)] != SIGNATURE:
        raise SpcParseError("invalid SPC signature")
    if data[0x21] != 0x1A or data[0x22] != 0x1A:
        raise SpcParseError("invalid SPC header separators")
    tag = data[0x23]
    if tag not in (0x1A, 0x1B):
        raise SpcParseError(f"invalid SPC ID666 tag flag: 0x{tag:02X}")
    if data[0x24] != 0x1E:
        raise SpcParseError(f"unsupported SPC version minor: 0x{data[0x24]:02X}")

    aram = data[ARAM_OFFSET : ARAM_OFFSET + ARAM_SIZE]
    dsp = data[DSP_OFFSET : DSP_OFFSET + DSP_SIZE]
    ipl = (
        data[IPL_OFFSET : IPL_OFFSET + IPL_SIZE]
        if len(data) >= FULL_FILE_SIZE
        else None
    )
    extensions = data[FULL_FILE_SIZE:] if len(data) > FULL_FILE_SIZE else b""
    ports = tuple(aram[0xF4:0xF8])
    return SpcSnapshot(
        sha256=hashlib.sha256(data).hexdigest(),
        source_length=len(data),
        has_id666=tag == 0x1A,
        version_minor=data[0x24],
        pc=data[0x25] | (data[0x26] << 8),
        a=data[0x27],
        x=data[0x28],
        y=data[0x29],
        psw=data[0x2A],
        sp=data[0x2B],
        aram=aram,
        dsp_registers=dsp,
        ipl_rom=ipl,
        extensions=extensions,
        port_bytes=ports,  # type: ignore[arg-type]
    )


def snapshot_state(snapshot: SpcSnapshot) -> dict[str, Any]:
    """Convert snapshot registers into decoder state with explicit IPL data."""
    p = (snapshot.psw >> 5) & 1
    state: dict[str, Any] = {
        "pc": snapshot.pc,
        "A": snapshot.a,
        "X": snapshot.x,
        "Y": snapshot.y,
        "SP": snapshot.sp,
        "PSW": snapshot.psw,
        "P": p,
        "dp": 0x0100 if p else 0x0000,
        "flags": dict(snapshot.flags),
    }
    if snapshot.ipl_rom is not None:
        state["ipl_overlay"] = snapshot.ipl_rom
    return state


def _window(aram: bytes, address: int, length: int) -> bytes:
    return bytes(aram[(address + offset) & 0xFFFF] for offset in range(length))


def decode_aram(
    snapshot_or_bytes: SpcSnapshot
    | bytes
    | bytearray
    | memoryview
    | str
    | Mapping[str, Any],
    start: int,
    count: int,
    state: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Decode `count` instructions from ARAM, wrapping at 0xFFFF.

    Snapshot register state is used unless overridden by `state`.  If the
    snapshot contains an IPL image it is supplied as an explicit overlay; an
    overlay must still be supplied for files saved without the IPL region.
    """
    snapshot = (
        snapshot_or_bytes
        if isinstance(snapshot_or_bytes, SpcSnapshot)
        else parse_spc_file(snapshot_or_bytes)
    )
    if (
        isinstance(start, bool)
        or not isinstance(start, int)
        or not 0 <= start <= 0xFFFF
    ):
        raise DecodeFailure(
            "start must be a 16-bit ARAM address", details={"start": start}
        )
    if (
        isinstance(count, bool)
        or not isinstance(count, int)
        or not 0 <= count <= 0x10000
    ):
        raise DecodeFailure(
            "count must be between 0 and 65536", details={"count": count}
        )

    decoder_state = snapshot_state(snapshot)
    if state:
        decoder_state.update(dict(state))
    user_supplied_offset = "ipl_offset" in (state or {})

    decoder = SpcDecoder()
    address = start
    result: list[dict[str, Any]] = []
    for _ in range(count):
        if not user_supplied_offset:
            if 0xFFC0 <= address <= 0xFFFF:
                decoder_state["ipl_offset"] = (address - 0xFFC0) & 0x3F
            else:
                decoder_state.pop("ipl_offset", None)
        data = _window(snapshot.aram, address, 8)
        decoded = decoder.decode_bytes(data, address, decoder_state)
        result.append(decoded)
        address = (address + int(decoded["length"])) & 0xFFFF
        if "pc" in decoder_state:
            decoder_state["pc"] = address
    return result


__all__ = [
    "ARAM_OFFSET",
    "ARAM_SIZE",
    "DSP_OFFSET",
    "DSP_SIZE",
    "FULL_FILE_SIZE",
    "HEADER_SIZE",
    "IPL_OFFSET",
    "IPL_SIZE",
    "MIN_FILE_SIZE",
    "SIGNATURE",
    "SpcParseError",
    "SpcSnapshot",
    "decode_aram",
    "parse_spc_file",
    "snapshot_state",
]
