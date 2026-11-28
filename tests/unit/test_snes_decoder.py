"""A2: deterministic 65C816 decoder, semantics, vectors and disassembly tests.

Expectations are derived from Bruce Clark's 65C816 opcode/mode/flag tables:
http://www.6502.org/tutorials/65c816opcodes.html (fetched 2026-11-28).
"""

from __future__ import annotations

import unittest

from mesen_re.arch.base import DecodeContext, DecodeFailure
from mesen_re.arch.snes import (
    OPCODES,
    SnesDecoder,
    decode_stream,
    format_instruction,
    interrupt_vector,
    semantic_effects,
    vector_table,
)
from mesen_re.contracts import CONTROL_FLOW_KINDS

NATIVE16 = {
    "e": 0, "m": 0, "x": 0, "p": 0x00, "pb": 0x00, "db": 0x00,
    "direct": 0x0000, "sp": 0x01FF, "index_x": 0x0000, "index_y": 0x0000,
    "c": 1, "d": 0,
}
NATIVE8 = {**NATIVE16, "m": 1, "x": 1, "p": 0x30}
EMULATION = {**NATIVE8, "e": 1}
PADDING = b"\x34\x12\x56\x78\x9A\xBC\xDE\xF0"


class SnesDecoderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.decoder = SnesDecoder()

    def decode_opcode(self, opcode: int, state: dict | None = None, data: bytes | None = None, **extra):
        payload = bytes([opcode]) + PADDING if data is None else data
        use_state = dict(NATIVE16 if state is None else state)
        use_state.update(extra)
        return self.decoder.decode_bytes(payload, 0x008000, use_state)

    # --- exhaustive table and length decoding ---------------------------------

    def test_opcode_table_is_exhaustive_and_contract_compatible(self) -> None:
        table = self.decoder.opcode_table()
        self.assertEqual(set(table), set(range(256)))
        self.assertEqual(table[0xA9]["mnemonic"], "LDA")
        self.assertEqual(table[0x22]["length_native"]["wide"], 4)
        self.assertEqual(table[0xA9]["length_emulation"], 2)
        self.assertEqual(table[0xA2]["width_dependency"], "x")
        self.assertEqual(len({item["semantic_id"] for item in table.values()}), 256)
        self.assertEqual(table[0xA9]["register_effects"], {"read": ["P"], "write": ["A", "P"]})
        self.assertEqual(table[0x1C]["register_effects"], {"read": ["A", "P"], "write": ["P"]})
        self.assertEqual(table[0x64]["register_effects"], {"read": [], "write": []})
        for entry in table.values():
            self.assertIn(entry["control_flow"], CONTROL_FLOW_KINDS)
            self.assertEqual(set(entry["flags"]), set("nvmxdizc"))
            self.assertGreater(entry["length_native"]["narrow"], 0)
            self.assertLessEqual(entry["length_native"]["wide"], 4)
            self.assertIsInstance(entry["register_effects"]["read"], list)
            self.assertIsInstance(entry["register_effects"]["write"], list)

    def test_all_256_opcodes_decode_in_three_width_configurations(self) -> None:
        for opcode in range(256):
            with self.subTest(opcode=f"{opcode:02X}"):
                entry = OPCODES[opcode]
                wide = self.decode_opcode(opcode, NATIVE16)
                narrow = self.decode_opcode(opcode, NATIVE8)
                emu = self.decode_opcode(opcode, EMULATION)
                self.assertEqual(wide["mnemonic"], entry["mnemonic"])
                self.assertEqual(wide["address_mode"], entry["address_mode"])
                self.assertEqual(wide["length"], entry["length_native"]["wide"])
                self.assertEqual(narrow["length"], entry["length_native"]["narrow"])
                self.assertEqual(emu["length"], entry["length_emulation"])
                self.assertEqual(wide["cpu"], "snes")
                self.assertEqual(len(wide["bytes_hex"]) // 2, wide["length"])

    def test_representative_immediate_lengths_from_reference(self) -> None:
        # 3-m / 3-x in the authoritative table: 3 bytes when flag=0, 2 when flag=1.
        cases = [
            (0xA9, "m"), (0x69, "m"), (0xC9, "m"), (0x89, "m"),
            (0xA2, "x"), (0xA0, "x"), (0xE0, "x"), (0xC0, "x"),
        ]
        for opcode, flag in cases:
            with self.subTest(opcode=f"{opcode:02X}"):
                wide = {0: 0, 1: 0x30 if flag == "m" else 0x30}
                self.assertEqual(self.decode_opcode(opcode, NATIVE16)["length"], 3)
                self.assertEqual(self.decode_opcode(opcode, NATIVE8)["length"], 2)
                # P-bit-only state produces the same widths.
                p_wide = {"e": 0, "p": (wide[0] & 0xCF)}
                self.assertEqual(self.decode_opcode(opcode, p_wide)["length"], 3)
                p_narrow = {"e": 0, "p": 0x30}
                self.assertEqual(self.decode_opcode(opcode, p_narrow)["length"], 2)

    def test_every_opcode_rejects_truncated_operand(self) -> None:
        for opcode in range(256):
            needed = self.decode_opcode(opcode)["length"]
            for size in range(1, needed):
                with self.subTest(opcode=f"{opcode:02X}", size=size):
                    with self.assertRaises(DecodeFailure) as caught:
                        self.decoder.decode_bytes(
                            bytes([opcode]) + PADDING[:size - 1], 0x008000, NATIVE16
                        )
                    self.assertEqual(caught.exception.code, "invalid_instruction_boundary")

    # --- width/state ambiguity -------------------------------------------------

    def test_missing_or_inconsistent_state_raises_decode_failure(self) -> None:
        cases = [
            ({}, b"\xA9\x01\x02"),
            ({"e": 0}, b"\xA9\x01\x02"),
            ({"e": 0, "m": 0, "p": 0x20}, b"\xA9\x01\x02"),
            ({"e": 0, "x": 0, "p": 0x10}, b"\xA2\x01\x02"),
            ({"e": 1, "m": 0}, b"\xA9\x01\x02"),
            ({"e": 1, "x": 0}, b"\xA2\x01\x02"),
        ]
        for state, data in cases:
            with self.subTest(state=state):
                with self.assertRaises(DecodeFailure) as caught:
                    self.decoder.decode_bytes(data, 0x008000, state)
                self.assertEqual(caught.exception.code, "ambiguous_processor_state")

    def test_widths_derive_from_p_bits_without_explicit_mx(self) -> None:
        self.assertEqual(self.decode_opcode(0xA9, {"e": 0, "p": 0x00})["length"], 3)
        self.assertEqual(self.decode_opcode(0xA9, {"e": 0, "p": 0x20})["length"], 2)
        self.assertEqual(self.decode_opcode(0xA2, {"e": 0, "p": 0x00})["length"], 3)
        self.assertEqual(self.decode_opcode(0xA2, {"e": 0, "p": 0x10})["length"], 2)

    def test_xce_transitions_and_unknown_carry(self) -> None:
        enter_emu = self.decode_opcode(0xFB, {**NATIVE16, "c": 1})
        enter_after = enter_emu["state_context"]["state_after"]
        self.assertEqual(enter_after["e"], 1)
        self.assertEqual(enter_after["c"], 0)
        self.assertEqual((enter_after["m"], enter_after["x"]), (1, 1))
        leave_emu = self.decode_opcode(0xFB, {**EMULATION, "c": 0})
        self.assertEqual(leave_emu["state_context"]["state_after"]["e"], 0)
        self.assertEqual(leave_emu["state_context"]["state_after"]["c"], 1)
        unknown = self.decode_opcode(0xFB, {"e": 0, "m": 1, "x": 1})
        self.assertIsNone(unknown["state_context"]["state_after"]["e"])
        self.assertTrue(any("XCE carry unknown" in note
                            for note in unknown["state_context"]["annotations"]))

    def test_rep_sep_and_plp_rti_state_transitions(self) -> None:
        rep = self.decode_opcode(0xC2, {**NATIVE8, "p": 0x30}, data=b"\xC2\x30")
        self.assertEqual(rep["state_context"]["state_after"]["m"], 0)
        self.assertEqual(rep["state_context"]["state_after"]["x"], 0)
        self.assertEqual(rep["state_context"]["state_after"]["p"], 0x00)
        sep = self.decode_opcode(0xE2, NATIVE16, data=b"\xE2\x30")
        self.assertEqual(sep["state_context"]["state_after"]["p"], 0x30)
        emu_rep = self.decode_opcode(0xC2, EMULATION, data=b"\xC2\x30")
        self.assertEqual(emu_rep["state_context"]["state_after"]["m"], 1)
        self.assertEqual(emu_rep["state_context"]["state_after"]["x"], 1)
        for opcode in (0x28, 0x40):
            record = self.decode_opcode(opcode)
            after = record["state_context"]["state_after"]
            self.assertIsNone(after["e"])
            self.assertIsNone(after["p"])

    # --- addressing modes, bank boundaries and wrap ---------------------------

    def test_relative_branches_wrap_inside_program_bank(self) -> None:
        state = {**NATIVE16, "pb": 0x13}
        bne = self.decoder.decode_bytes(b"\xD0\xFE", 0x13FFFF, state)
        self.assertEqual(bne["targets"]["resolved"][0]["address"], "0x13FFFF")
        brl = self.decoder.decode_bytes(b"\x82\x03\x00", 0x13FFFD, state)
        self.assertEqual(brl["targets"]["resolved"][0]["address"], "0x130003")

    def test_direct_page_wraps_in_bank_zero(self) -> None:
        state = {**NATIVE16, "direct": 0xFF00, "db": 0x12}
        lda = self.decode_opcode(0xA5, state, data=b"\xA5\xFF")
        self.assertEqual(lda["state_context"]["effective_address"], "0x00FFFF")
        self.assertEqual(lda["memory_access"][0]["width_bytes"], 2)
        indexed = self.decode_opcode(0xB5, {**state, "index_x": 0x000A}, data=b"\xB5\xFE")
        self.assertEqual(indexed["state_context"]["effective_address"], "0x000008")
        emu = self.decode_opcode(0xA5, {**EMULATION, "direct": 0xFF00}, data=b"\xA5\xFF")
        self.assertEqual(emu["state_context"]["effective_address"], "0x00FFFF")
        emu_wrap = self.decode_opcode(
            0xB5, {**EMULATION, "direct": 0x0000, "index_x": 0x0001}, data=b"\xB5\xFF"
        )
        self.assertEqual(emu_wrap["state_context"]["effective_address"], "0x000000")
        self.assertTrue(any("emulation page-wrap" in note
                            for note in emu_wrap["state_context"]["annotations"]))

    def test_absolute_long_and_indexed_bank_crossing(self) -> None:
        state = {**NATIVE16, "db": 0x12}
        lda = self.decode_opcode(0xAD, state, data=b"\xAD\xFF\xFF")
        self.assertEqual(lda["state_context"]["effective_address"], "0x12FFFF")
        self.assertEqual(lda["memory_access"][0]["width_bytes"], 2)
        indexed = self.decode_opcode(0xBD, {**state, "index_x": 0x000A}, data=b"\xBD\xFE\xFF")
        self.assertEqual(indexed["state_context"]["effective_address"], "0x130008")
        long_wrap = self.decode_opcode(
            0xBF, {**NATIVE16, "index_x": 0x0001}, data=b"\xBF\xFF\xFF\xFF"
        )
        self.assertEqual(long_wrap["state_context"]["effective_address"], "0x000000")

    def test_indirect_modes_report_pointer_addresses_not_values(self) -> None:
        state = {**NATIVE16, "pb": 0x12, "db": 0x12}
        jmp_indirect = self.decode_opcode(0x6C, state, data=b"\x6C\x34\x12")
        self.assertEqual(jmp_indirect["state_context"]["pointer_addresses"], ["0x001234", "0x001235"])
        self.assertEqual(jmp_indirect["control_flow"], "indirect_jump")
        self.assertTrue(jmp_indirect["targets"]["unresolved"])
        indexed = self.decode_opcode(
            0x7C, {**state, "index_x": 0x000A}, data=b"\x7C\x34\x12"
        )
        self.assertEqual(indexed["state_context"]["pointer_addresses"], ["0x12123E", "0x12123F"])
        long_pointer = self.decode_opcode(0xDC, state, data=b"\xDC\x34\x12")
        self.assertEqual(
            long_pointer["state_context"]["pointer_addresses"],
            ["0x001234", "0x001235", "0x001236"],
        )
        lda_indirect = self.decode_opcode(0xA7, state, data=b"\xA7\x12")
        self.assertEqual(
            lda_indirect["state_context"]["pointer_addresses"],
            ["0x000012", "0x000013", "0x000014"],
        )
        self.assertIsNone(lda_indirect["state_context"]["effective_address"])

    def test_stack_relative_modes_use_bank_zero(self) -> None:
        state = {**NATIVE16, "sp": 0xFF10}
        lda = self.decode_opcode(0xA3, state, data=b"\xA3\xFA")
        self.assertEqual(lda["state_context"]["effective_address"], "0x00000A")
        indirect = self.decode_opcode(
            0xB3, {**state, "index_y": 0x0050}, data=b"\xB3\xFA"
        )
        self.assertEqual(indirect["state_context"]["pointer_addresses"], ["0x00000A", "0x00000B"])

    def test_jump_call_and_block_move_operands(self) -> None:
        state = {**NATIVE16, "pb": 0x13}
        self.assertEqual(
            self.decode_opcode(0x4C, state, data=b"\x4C\x34\x12")["targets"]["resolved"][0]["address"],
            "0x131234",
        )
        self.assertEqual(
            self.decode_opcode(0x22, state, data=b"\x22\x56\x34\x12")["targets"]["resolved"][0]["address"],
            "0x123456",
        )
        jsr = self.decode_opcode(0x20, state, data=b"\x20\x34\x12")
        self.assertEqual(jsr["control_flow"], "call")
        self.assertEqual(jsr["targets"]["resolved"][0]["address"], "0x131234")
        jsr_indirect = self.decode_opcode(
            0xFC, {**state, "index_x": 0x000A}, data=b"\xFC\x34\x12"
        )
        self.assertEqual(jsr_indirect["control_flow"], "call")
        self.assertTrue(jsr_indirect["targets"]["unresolved"])
        mvp = self.decode_opcode(0x44, state, data=b"\x44\x12\x34")
        self.assertEqual(mvp["operands"], ["#$12,#$34"])

    def test_supplied_bytes_only_for_ram_execution(self) -> None:
        context = DecodeContext(
            address=0x7E0200,
            data=b"\xA9\x34\x12",
            state=NATIVE16,
            physical_offset=0x1234,
            region="wram",
            source="ram",
        )
        record = self.decoder.decode(context)
        self.assertEqual(record["bytes_hex"], "a93412")
        self.assertEqual(record["address"], "0x7E0200")
        self.assertIn("source=ram", record["evidence"][0]["detail"])
        self.assertTrue(any("physical offset" in note for note in record["state_context"]["annotations"]))

    # --- bounded stream --------------------------------------------------------

    def test_decode_stream_state_evolution_and_stop_metadata(self) -> None:
        stream = self.decoder.decode_stream(
            b"\xFB\xA9\x34", 0x008000, {"e": 0, "m": 1, "x": 1, "c": 1}, 2
        )
        self.assertEqual(stream["stop_reason"], "count_reached")
        self.assertTrue(stream["complete"])
        self.assertEqual([item["mnemonic"] for item in stream["records"]], ["XCE", "LDA"])
        self.assertEqual(stream["records"][1]["length"], 2)
        self.assertEqual(stream["bytes_consumed"], 3)
        self.assertEqual(stream["next_address"], "0x008003")

        rep_stream = decode_stream(
            b"\xC2\x30\xA9\x34\x12", 0x008000,
            {"e": 0, "m": 1, "x": 1, "p": 0x30}, 2,
        )
        self.assertEqual(rep_stream["decoded"], 2)
        self.assertEqual(rep_stream["records"][1]["length"], 3)

        ambiguous = self.decoder.decode_stream(
            b"\xFB\xA9\x34", 0x008000, {"e": 0, "m": 1, "x": 1}, 3
        )
        self.assertEqual(ambiguous["stop_reason"], "ambiguous_state_after")
        self.assertEqual(ambiguous["decoded"], 1)
        self.assertFalse(ambiguous["complete"])

        plp_stream = self.decoder.decode_stream(
            b"\x28\xA9\x34", 0x008000, {"e": 0, "p": 0x30}, 2
        )
        self.assertEqual(plp_stream["stop_reason"], "ambiguous_state_after")
        self.assertEqual(plp_stream["decoded"], 1)

        truncated = self.decoder.decode_stream(b"\xEA\xEA", 0x008000, NATIVE16, 5)
        self.assertEqual(truncated["stop_reason"], "truncated_operand")
        self.assertEqual(truncated["decoded"], 2)
        self.assertEqual(truncated["stop_detail"]["address"], "0x008002")
        with self.assertRaises(DecodeFailure):
            self.decoder.decode_stream(b"\xEA", 0x008000, NATIVE16, 0)

    # --- vector table ----------------------------------------------------------

    def test_interrupt_vector_tables(self) -> None:
        both = vector_table()
        native = both["tables"]["native"]
        emulation = both["tables"]["emulation"]
        self.assertEqual(native["COP"]["vector_address"], "0x00FFE4")
        self.assertEqual(native["BRK"]["vector_address"], "0x00FFE6")
        self.assertEqual(native["ABORT"]["vector_address"], "0x00FFE8")
        self.assertEqual(native["NMI"]["vector_address"], "0x00FFEA")
        self.assertEqual(native["IRQ"]["vector_address"], "0x00FFEE")
        self.assertNotIn("RESET", native)
        self.assertEqual(emulation["COP"]["vector_address"], "0x00FFF4")
        self.assertEqual(emulation["BRK"]["vector_address"], "0x00FFFE")
        self.assertEqual(emulation["IRQ"]["vector_address"], "0x00FFFE")
        self.assertEqual(emulation["NMI"]["vector_address"], "0x00FFFA")
        self.assertEqual(emulation["RESET"]["vector_address"], "0x00FFFC")
        self.assertTrue(all(item["handler_address"] is None for item in native.values()))
        self.assertEqual(interrupt_vector("BRK", 0)["vector_address"], "0x00FFE6")

        memory = bytearray(32)
        memory[0xFFE6 - 0xFFE0:0xFFE8 - 0xFFE0] = b"\x34\x12"
        resolved = vector_table(e=0, memory=bytes(memory))
        self.assertEqual(resolved["tables"]["native"]["BRK"]["handler_address"], "0x001234")
        evidence = resolved["tables"]["native"]["BRK"]["evidence"][0]
        self.assertEqual(evidence["kind"], "user_supplied")

    # --- semantics and disassembly --------------------------------------------

    def test_semantic_effects_exist_for_all_opcodes(self) -> None:
        for opcode in range(256):
            with self.subTest(opcode=f"{opcode:02X}"):
                record = self.decode_opcode(opcode, {**NATIVE16, "d": 0})
                effects = semantic_effects(record)
                self.assertEqual(effects["opcode"], opcode)
                self.assertEqual(effects["semantic_id"], OPCODES[opcode]["semantic_id"])
                for key in ("reads", "writes", "flags", "stack", "control", "arithmetic", "opaque"):
                    self.assertIn(key, effects)
                self.assertIsInstance(effects["opaque"], list)
                self.assertNotIn("unhandled_mnemonic", " ".join(effects["opaque"]))

    def test_arithmetic_signed_unsigned_bcd_metadata(self) -> None:
        adc_binary = semantic_effects(self.decode_opcode(0x69, {**NATIVE16, "d": 0}, data=b"\x69\x34\x12"))
        self.assertEqual(adc_binary["arithmetic"]["operation"], "add_with_carry")
        self.assertFalse(adc_binary["arithmetic"]["bcd"]["enabled"])
        self.assertEqual(adc_binary["arithmetic"]["signed"]["overflow_flag"], "v")
        self.assertEqual(adc_binary["arithmetic"]["unsigned"]["carry_flag"], "c")
        adc_decimal = semantic_effects(self.decode_opcode(0x69, {**NATIVE16, "d": 1}, data=b"\x69\x34\x12"))
        self.assertTrue(adc_decimal["arithmetic"]["bcd"]["enabled"])
        adc_unknown = semantic_effects(
            self.decoder.decode_bytes(b"\x69\x34\x12", 0x008000, {"e": 0, "m": 0, "x": 0})
        )
        self.assertIsNone(adc_unknown["arithmetic"]["bcd"]["enabled"])
        self.assertIn("decimal_mode_flag_unknown", adc_unknown["opaque"])
        cmp_effect = semantic_effects(self.decode_opcode(0xC9, NATIVE16, data=b"\xC9\x34\x12"))
        self.assertFalse(cmp_effect["arithmetic"]["bcd"]["enabled"])
        self.assertEqual(cmp_effect["arithmetic"]["operation"], "compare_binary")

    def test_semantic_stack_effects(self) -> None:
        cases = [
            (0x20, b"\x20\x34\x12", NATIVE16, 2),
            (0x22, b"\x22\x56\x34\x12", NATIVE16, 3),
            (0x00, b"\x00", NATIVE16, 4),
            (0x00, b"\x00", EMULATION, 3),
            (0x48, b"\x48", NATIVE16, 2),
            (0x48, b"\x48", NATIVE8, 1),
            (0x40, b"\x40", NATIVE16, 4),
        ]
        for opcode, data, state, expected_bytes in cases:
            with self.subTest(opcode=f"{opcode:02X}", mode=state["e"]):
                effects = semantic_effects(self.decode_opcode(opcode, state, data=data))
                self.assertEqual(effects["stack"]["bytes"], expected_bytes)
        self.assertEqual(semantic_effects(self.decode_opcode(0x20, NATIVE16, data=b"\x20\x34\x12"))["stack"]["order"], "PCH,PCL")

    def test_conditional_branch_and_halt_semantics(self) -> None:
        bne = semantic_effects(self.decode_opcode(0xD0, NATIVE16, data=b"\xD0\x02"))
        self.assertEqual(bne["control"]["condition"], {"flag": "z", "equals": 0})
        wai = semantic_effects(self.decode_opcode(0xCB))
        self.assertTrue(wai["control"]["halt"])
        self.assertIn("hardware_wait_or_stop_state", wai["opaque"])

    def test_canonical_disassembly_and_annotations(self) -> None:
        self.assertEqual(format_instruction(self.decode_opcode(0xA9, NATIVE16, data=b"\xA9\x34\x12")), "LDA #$1234")
        self.assertEqual(format_instruction(self.decode_opcode(0x4A, NATIVE8)), "LSR A".replace(" A", ""))
        self.assertEqual(format_instruction(self.decode_opcode(0xBF, NATIVE16, data=b"\xBF\x56\x34\x12")), "LDA $123456,X")
        indirect = format_instruction(self.decode_opcode(0x6C, NATIVE16, data=b"\x6C\x34\x12"))
        self.assertIn("JMP ($1234)", indirect)
        self.assertIn("pointer value not supplied", indirect)
        record = self.decode_opcode(0xEA)
        record["ambiguous"] = True
        self.assertTrue(format_instruction(record).endswith("; ambiguous"))


if __name__ == "__main__":
    unittest.main()
