#!/usr/bin/env python3
"""Generate a tiny, original, legally distributable SNES LoROM test program.

The ROM is intentionally deterministic and contains no game content.  It exists
so real-emulator instruction tracing can be validated without distributing a
commercial ROM.  Output is written outside the repository by default.
"""

from __future__ import annotations

import argparse
import os
import struct
import tempfile
from pathlib import Path

ROM_SIZE = 0x8000
HEADER = 0x7FC0


def _checksum(rom: bytearray) -> tuple[int, int]:
    total = sum(rom)
    return (~total) & 0xFFFF, total & 0xFFFF


def build() -> bytes:
    rom = bytearray([0xFF]) * ROM_SIZE
    program = bytes([
        0xD8,             # CLD
        0xA9, 0x12,       # LDA #$12
        0x85, 0x00,       # STA $00
        0xA9, 0x34,       # LDA #$34
        0x18,             # CLC
        0x69, 0x01,       # ADC #$01
        0x85, 0x01,       # STA $01
        0xE6, 0x00,       # INC $00
        0xA9, 0x80,       # LDA #$80
        0x8D, 0x00, 0x42, # STA $4200 (enable NMI)
        0x5C, 0x18, 0x80, 0x00,  # JML $008018 (file offset 0x18)
        0xCB,             # WAI: idle until the once-per-frame NMI
        0x80, 0xFD,       # BRA $8018
        0x85, 0x00,       # NMI handler: STA $00 (watch target)
        0x40,             # RTI
    ])
    rom[0:len(program)] = program

    title = b"MCP-INSTR-TEST".ljust(21, b" ")
    rom[HEADER:HEADER + 21] = title
    rom[HEADER + 0x15] = 0x15  # LoROM, PRG ROM, no SRAM
    rom[HEADER + 0x16] = 0x00  # ROM type: program only
    rom[HEADER + 0x17] = 0x08  # 32 KiB
    rom[HEADER + 0x18] = 0x00  # no SRAM
    rom[HEADER + 0x19] = 0x00  # Japan / NTSC
    rom[HEADER + 0x1A] = 0x00  # developer id
    rom[HEADER + 0x1B] = 0x00  # version
    complement, checksum = _checksum(rom)
    struct.pack_into("<H", rom, HEADER + 0x1C, complement)
    struct.pack_into("<H", rom, HEADER + 1 + 0x1C, checksum)
    struct.pack_into("<H", rom, HEADER + 0x3C, 0x8000)  # IRQ/BRK at 0x7FFC
    struct.pack_into("<H", rom, HEADER + 0x3E, 0x8000)  # RESET at 0x7FFE
    struct.pack_into("<H", rom, HEADER + 0x3A, 0x801A)  # NMI at 0x7FFA (STA $00 opcode)
    return bytes(rom)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    temp_root = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
    parser.add_argument("output", nargs="?", default=str(temp_root / "opencode" / "mcp-instr-test.sfc"))
    args = parser.parse_args()
    path = Path(args.output).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build())
    print(path)


if __name__ == "__main__":
    main()
