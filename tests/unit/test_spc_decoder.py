"""Unit tests for the SPC700 decoder, semantics, SPC files and classifier."""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import FrozenInstanceError

from mesen_re.arch.base import DecodeContext, DecodeFailure
from mesen_re.arch.spc import (
    OPCODES,
    SIGNATURE,
    SpcDecoder,
    SpcParseError,
    classify_region,
    decode_aram,
    parse_spc_file,
    semantic_effects,
)

FULL_STATE = {
    "p": 0,
    "a": 0x11,
    "x": 0x22,
    "y": 0x33,
    "sp": 0x44,
    "psw": 0x00,
    "dp": 0x0000,
}


def make_spc() -> bytes:
    data = bytearray(0x10200)
    data[0:33] = SIGNATURE
    data[0x21] = 0x1A
    data[0x22] = 0x1A
    data[0x23] = 0x1A
    data[0x24] = 0x1E
    data[0x25] = 0x00
    data[0x26] = 0x02
    data[0x27] = 0x11
    data[0x28] = 0x22
    data[0x29] = 0x33
    data[0x2A] = 0x00
    data[0x2B] = 0x44
    for index in range(0x10000):
        data[0x100 + index] = index & 0xFF
    for index in range(128):
        data[0x10100 + index] = index ^ 0x55
    data[0x101C0:0x10200] = bytes(range(0x40))
    return bytes(data)


class SpcOpcodeTableTests(unittest.TestCase):
    def test_all_256_opcodes_present_with_unique_stable_ids(self) -> None:
        self.assertEqual(len(OPCODES), 256)
        self.assertEqual(sorted(OPCODES), list(range(256)))
        ids = [info.semantic_id for info in OPCODES.values()]
        self.assertEqual(len(ids), len(set(ids)))
        for opcode, info in OPCODES.items():
            self.assertTrue(info.semantic_id.startswith("spc:"))
            self.assertEqual(info.opcode, opcode)
            self.assertIn(
                info.control_flow,
                (
                    "sequential",
                    "conditional_branch",
                    "unconditional_branch",
                    "call",
                    "return",
                    "interrupt",
                    "indirect_jump",
                    "computed",
                    "halt",
                    "unknown",
                ),
            )

    def test_documented_lengths_and_bit_encoding(self) -> None:
        self.assertEqual(OPCODES[0x03].length, 3)
        self.assertEqual(OPCODES[0x2E].length, 3)
        self.assertEqual(OPCODES[0x6E].length, 3)
        self.assertEqual(OPCODES[0xFE].length, 2)
        self.assertEqual(OPCODES[0x02].length, 2)
        self.assertEqual(OPCODES[0x0A].address_mode, "abs.bit")
        self.assertEqual(OPCODES[0x00].mnemonic, "NOP")


class SpcDecoderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.decoder = SpcDecoder()

    def test_every_opcode_decodes_and_matches_table(self) -> None:
        for opcode, info in OPCODES.items():
            data = bytes([opcode] + [0x34] * (info.length - 1))
            with self.subTest(opcode=f"0x{opcode:02X}"):
                decoded = self.decoder.decode_bytes(data, 0x0100, FULL_STATE)
                self.assertEqual(decoded["cpu"], "spc")
                self.assertEqual(decoded["opcode"], opcode)
                self.assertEqual(decoded["length"], info.length)
                self.assertEqual(decoded["mnemonic"], info.mnemonic)
                self.assertEqual(
                    decoded["state_context"]["semantic_id"], info.semantic_id
                )
                self.assertEqual(decoded["control_flow"], info.control_flow)
                self.assertLessEqual(len(decoded["memory_access"]), 8)

    def test_all_opcodes_have_uniform_semantic_effects(self) -> None:
        for opcode, info in OPCODES.items():
            data = bytes([opcode] + [0x34] * (info.length - 1))
            with self.subTest(opcode=f"0x{opcode:02X}"):
                decoded = self.decoder.decode_bytes(data, 0x0100, FULL_STATE)
                effects = semantic_effects(decoded)
                for key in (
                    "reads",
                    "writes",
                    "flags_read",
                    "flags_written",
                    "stack",
                    "control",
                    "hardware",
                    "opaque",
                ):
                    self.assertIn(key, effects)
                self.assertEqual(effects["semantic_id"], info.semantic_id)

    def test_direct_page_bit_semantics(self) -> None:
        # SET1 dp.bit: bit number is in the opcode, address depends on P.
        low = self.decoder.decode_bytes(
            bytes([0x02, 0xF0]), 0x0100, {**FULL_STATE, "p": 0, "dp": 0}
        )
        high = self.decoder.decode_bytes(
            bytes([0x02, 0xF0]), 0x0100, {**FULL_STATE, "p": 1, "dp": 0x0100}
        )
        low_access = [
            item for item in low["memory_access"] if item.get("role") == "operand_bit"
        ]
        high_access = [
            item for item in high["memory_access"] if item.get("role") == "operand_bit"
        ]
        self.assertEqual(low_access[0]["logical"], "0x00F0")
        self.assertEqual(high_access[0]["logical"], "0x01F0")
        self.assertIn("memory_hint", low_access[0])
        self.assertNotIn("memory_hint", high_access[0])
        self.assertEqual(low["state_context"]["operation"], "mem[operand].bit <- value")

        # BBS is three bytes; the branch target uses the third byte.
        bbs = self.decoder.decode_bytes(bytes([0x03, 0x10, 0x05]), 0x0100, FULL_STATE)
        self.assertEqual(bbs["length"], 3)
        self.assertEqual(bbs["operands"], ["$10", "0", "$0108"])
        self.assertEqual(bbs["targets"]["resolved"], ["0x0108"])

    def test_absolute_bit_uses_high_operand_bits(self) -> None:
        decoded = self.decoder.decode_bytes(
            bytes([0x0A, 0x34, 0xA2]), 0x0100, FULL_STATE
        )
        bit_access = [
            item
            for item in decoded["memory_access"]
            if item.get("role") == "operand_bit"
        ]
        self.assertEqual(bit_access[0]["logical"], "0x0234")
        self.assertEqual(decoded["operands"], ["$0234", "5"])

    def test_indexed_and_indirect_addressing_wraps_correctly(self) -> None:
        indexed = self.decoder.decode_bytes(
            bytes([0xF4, 0xFF]), 0x0100, {**FULL_STATE, "x": 0x02}
        )
        access = [
            item for item in indexed["memory_access"] if item.get("role") == "operand"
        ]
        self.assertEqual(access[0]["logical"], "0x0001")

        indirect = self.decoder.decode_bytes(
            bytes([0xE7, 0xFF]), 0x0100, {**FULL_STATE, "x": 0x01}
        )
        pointer = [
            item for item in indirect["memory_access"] if item.get("role") == "pointer"
        ]
        self.assertEqual([item["logical"] for item in pointer], ["0x0000", "0x0001"])

    def test_ipl_overlay_and_offset(self) -> None:
        overlay = bytes([0xEA] * 0x40)
        decoded = self.decoder.decode(
            DecodeContext(
                0xFFC0,
                bytes([0x00]),
                {"ipl_overlay": overlay, "ipl_offset": 0},
            )
        )
        self.assertEqual(decoded["mnemonic"], "NOT1")
        self.assertEqual(
            decoded["bytes_hex"], "eaeaea"
        )  # all bytes are fetched from the overlay
        self.assertTrue(
            any(item.get("kind") == "user_supplied" for item in decoded["evidence"])
        )

    def test_ipl_fetch_requires_overlay_and_matching_offset(self) -> None:
        with self.assertRaises(DecodeFailure):
            self.decoder.decode_bytes(bytes([0xEA]), 0xFFC0, {})
        with self.assertRaises(DecodeFailure):
            self.decoder.decode_bytes(
                bytes([0xEA, 0x00, 0x00]),
                0xFFC0,
                {"ipl_overlay": True, "ipl_offset": 1},
            )

    def test_ipl_wrap_to_aram_zero(self) -> None:
        overlay = bytearray(0x40)
        overlay[0x3F] = 0xE8  # MOV A,#imm8
        decoded = self.decoder.decode(
            DecodeContext(
                0xFFFF,
                bytes([0xE8, 0x42]),
                {"ipl_overlay": bytes(overlay), "ipl_offset": 0x3F},
            )
        )
        self.assertEqual(decoded["mnemonic"], "MOV")
        self.assertEqual(decoded["bytes_hex"], "e842")
        self.assertEqual(decoded["operands"], ["#$42"])

    def test_truncated_input_is_explicit_failure(self) -> None:
        with self.assertRaises(DecodeFailure) as caught:
            self.decoder.decode_bytes(bytes([0xE5]), 0x0100, FULL_STATE)
        self.assertEqual(caught.exception.code, "invalid_instruction_boundary")

    def test_missing_state_is_explicit_ambiguity(self) -> None:
        with self.assertRaises(DecodeFailure) as caught:
            self.decoder.decode_bytes(bytes([0xE4, 0x10]), 0x0100, {})
        self.assertEqual(caught.exception.code, "ambiguous_processor_state")

    def test_stack_and_branch_state_transitions(self) -> None:
        push = self.decoder.decode_bytes(bytes([0x2D]), 0x0100, FULL_STATE)
        self.assertEqual(push["state_context"]["state_after"]["SP"], 0x43)
        call = self.decoder.decode_bytes(bytes([0x3F, 0x00, 0x20]), 0x0100, FULL_STATE)
        self.assertEqual(call["state_context"]["state_after"]["SP"], 0x42)
        self.assertEqual(call["targets"]["resolved"], ["0x2000"])
        beq_taken = self.decoder.decode_bytes(
            bytes([0xF0, 0x10]), 0x0100, {**FULL_STATE, "flags": {"Z": True}}
        )
        self.assertEqual(beq_taken["state_context"]["state_after"]["PC"], "0x0112")


class SpcSemanticsTests(unittest.TestCase):
    def test_hardware_access_is_opaque(self) -> None:
        decoder = SpcDecoder()
        decoded = decoder.decode_bytes(bytes([0xE4, 0xF2]), 0x0100, FULL_STATE)
        effects = semantic_effects(decoded)
        names = [item["name"] for item in effects["hardware"]]
        self.assertIn("dsp_address", names)
        self.assertIn("dsp_port_behaviour", names)
        self.assertTrue(all(item["opaque"] for item in effects["hardware"]))

    def test_halt_and_memory_test_effects(self) -> None:
        decoder = SpcDecoder()
        effects = semantic_effects(
            decoder.decode_bytes(bytes([0xFF]), 0x0100, FULL_STATE)
        )
        self.assertIn("clock_halt", [item["kind"] for item in effects["hardware"]])
        effects = semantic_effects(
            decoder.decode_bytes(bytes([0x0E, 0x34, 0x12]), 0x0100, FULL_STATE)
        )
        self.assertEqual(effects["flags_written"], ["N", "Z"])
        self.assertEqual(len(effects["memory_writes"]), 1)


class SpcFileTests(unittest.TestCase):
    def test_strict_parser_and_immutable_snapshot(self) -> None:
        raw = make_spc()
        snapshot = parse_spc_file(raw)
        self.assertEqual(snapshot.sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(snapshot.snapshot_id, snapshot.sha256[:16])
        self.assertEqual(snapshot.pc, 0x0200)
        self.assertEqual(
            (snapshot.a, snapshot.x, snapshot.y, snapshot.psw, snapshot.sp),
            (0x11, 0x22, 0x33, 0x00, 0x44),
        )
        self.assertEqual(len(snapshot.aram), 0x10000)
        self.assertEqual(len(snapshot.dsp_registers), 128)
        self.assertEqual(snapshot.ipl_rom, bytes(range(0x40)))
        self.assertEqual(snapshot.port_bytes, (0xF4, 0xF5, 0xF6, 0xF7))
        self.assertTrue(snapshot.has_id666)
        with self.assertRaises(FrozenInstanceError):
            snapshot.a = 0x99  # type: ignore[misc]

    def test_minimal_file_without_ipl_is_accepted(self) -> None:
        snapshot = parse_spc_file(make_spc()[:0x10180])
        self.assertIsNone(snapshot.ipl_rom)
        self.assertEqual(snapshot.extensions, b"")

    def test_extended_file_retains_extension_bytes(self) -> None:
        raw = make_spc() + b"xid6"
        self.assertEqual(parse_spc_file(raw).extensions, b"xid6")

    def test_rejects_bad_files(self) -> None:
        cases = {
            "short": make_spc()[:0x1017F],
            "signature": b"X" + make_spc()[1:],
            "separator": make_spc()[:0x21] + b"\x00" + make_spc()[0x22:],
            "tag": make_spc()[:0x23] + b"\x00" + make_spc()[0x24:],
            "version": make_spc()[:0x24] + b"\x00" + make_spc()[0x25:],
        }
        for name, raw in cases.items():
            with self.subTest(case=name), self.assertRaises(SpcParseError):
                parse_spc_file(raw)

    def test_decode_aram_wraps_and_uses_snapshot_state(self) -> None:
        raw = bytearray(make_spc())
        raw[0x100 + 0x0000] = 0x5A
        raw[0x101C0 + 0x3F] = 0xE8  # IPL overlay opcode at 0xFFFF
        decoded = decode_aram(
            bytes(raw),
            0xFFFF,
            1,
            {
                "ipl_overlay": bytes(raw[0x101C0:0x10200]),
                "ipl_offset": 0x3F,
            },
        )
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0]["mnemonic"], "MOV")
        self.assertEqual(decoded[0]["operands"], ["#$5A"])


class ClassificationTests(unittest.TestCase):
    def test_static_classification_is_never_certain(self) -> None:
        decoded = SpcDecoder().decode_bytes(bytes([0xE8, 0x01]), 0x0200, FULL_STATE)
        result = classify_region(
            bytes([0xE8, 0x01]), address=0x0200, decoded_instructions=[decoded]
        )
        self.assertEqual(result["classification"], "executable_code")
        self.assertLessEqual(result["confidence"], 0.8)
        self.assertFalse(result["certain"])
        self.assertTrue(result["evidence"])

    def test_user_supplied_purpose_can_be_certain(self) -> None:
        result = classify_region(
            b"\x00\x01", address=0x0300, declared_purpose="sequence_data"
        )
        self.assertEqual(result["classification"], "sequence_data")
        self.assertTrue(result["certain"])
        self.assertEqual(result["evidence"][0]["kind"], "user_supplied")

    def test_hardware_register_evidence(self) -> None:
        result = classify_region(b"\x00\x01", address=0x00F2)
        self.assertEqual(result["classification"], "hardware_registers")
        self.assertFalse(result["certain"])

    def test_brr_heuristic_is_low_confidence(self) -> None:
        data = b"".join(bytes([0x38]) + bytes(15) for _ in range(8))
        result = classify_region(data, address=0x1000)
        self.assertIn(
            "brr_sample",
            [item["classification"] for item in result["alternatives"]]
            + [result["classification"]],
        )
        heuristic = [item for item in result["evidence"] if item["kind"] == "heuristic"]
        self.assertTrue(heuristic)
        self.assertLessEqual(max(item["confidence"] for item in heuristic), 0.4)


if __name__ == "__main__":
    unittest.main()
