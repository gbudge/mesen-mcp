#!/usr/bin/env python3
"""Create a deterministic 16 MiB LoROM fixture for CDL worst-path evidence."""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

SIZE = 16 * 1024 * 1024
HEADER = SIZE - 0x40


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "source",
        nargs="?",
        default="/tmp/opencode/mcp-instr-test.sfc",
        help="synthetic program ROM whose first 32 KiB is copied into the fixture",
    )
    parser.add_argument(
        "output",
        nargs="?",
        default="/tmp/opencode/mcp-cdl-16m.sfc",
        help="16 MiB fixture path, outside the repository",
    )
    args = parser.parse_args()
    source = Path(args.source).resolve()
    target = Path(args.output).resolve()
    program = source.read_bytes()[:0x8000]
    rom = bytearray(b"\xFF" * SIZE)
    rom[: len(program)] = program
    rom[HEADER : HEADER + 21] = b"MCP-CDL-16M".ljust(21, b" ")
    rom[HEADER + 0x15] = 0x15  # LoROM, PRG ROM, no SRAM
    rom[HEADER + 0x16] = 0x00
    rom[HEADER + 0x17] = 0x11  # 16 MiB / 128 Mbit
    rom[HEADER + 0x18] = 0x00
    rom[HEADER + 0x19] = 0x00
    rom[HEADER + 0x1A] = 0x00
    rom[HEADER + 0x1B] = 0x00
    complement = (~sum(rom)) & 0xFFFF
    checksum = sum(rom) & 0xFFFF
    struct.pack_into("<H", rom, HEADER + 0x1C, complement)
    struct.pack_into("<H", rom, HEADER + 0x1D, checksum)
    struct.pack_into("<H", rom, HEADER + 0x3A, 0x801A)
    struct.pack_into("<H", rom, HEADER + 0x3C, 0x8000)
    struct.pack_into("<H", rom, HEADER + 0x3E, 0x8000)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(rom)
    print(target)


if __name__ == "__main__":
    main()
