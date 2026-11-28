"""Deterministic checks for the synthetic SNES test ROM generator."""

import struct
import unittest

from scripts.make_test_rom import HEADER, build


class SyntheticRomTests(unittest.TestCase):
    def test_vectors_target_real_instruction_boundaries(self):
        rom = build()
        nmi, reset, irq = struct.unpack_from("<HHH", rom, HEADER + 0x3A)
        self.assertEqual((nmi, reset, irq), (0x801A, 0x8000, 0x8000))
        # LoROM banks $80-$FD map to alternating 32 KiB halves of the file.
        self.assertEqual(rom[nmi & 0x7FFF], 0x85)  # STA $00 opcode
        self.assertEqual(rom[(nmi & 0x7FFF) + 1], 0x00)
        self.assertEqual(rom[reset & 0x7FFF], 0xD8)  # CLD
        self.assertEqual(rom[irq & 0x7FFF], 0xD8)

    def test_nmi_enable_and_idle_loop_are_present(self):
        rom = build()
        self.assertEqual(bytes(rom[0x10:0x13]), b"\x8D\x00\x42")  # STA $4200
        self.assertEqual(rom[0x17], 0xCB)  # WAI
        self.assertEqual(bytes(rom[0x18:0x1A]), b"\x80\xFD")  # BRA back to WAI


if __name__ == "__main__":
    unittest.main()
