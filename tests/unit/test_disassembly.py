"""Unit tests for A6 disassembly, function discovery and coverage logic.

All instruction bytes and evidence records are synthetic.  No ROM, emulator or
network resource is used.  A deterministic fake decoder stands in for the CPU
specialists, which are owned by another agent and imported lazily by the code
under test.
"""

from __future__ import annotations

import unittest
from typing import Any
from unittest import mock

from mesen_re import contracts
from mesen_re.analysis import coverage, disassembly, functions
from mesen_re.arch.base import DecodeFailure
from mesen_re.errors import AnalysisError


class FakeSnesDecoder:
    """Small deterministic 65C816 subset for hand-built byte fixtures."""

    cpu = "snes"

    def decode(self, context: Any) -> dict[str, Any]:
        data = context.data
        opcode = data[0]
        state = context.state
        if opcode == 0xA9:
            length = 3 if state.get("m") == 0 else 2
            value = int.from_bytes(data[1:length], "little")
            return contracts.instruction(
                cpu="snes", address_value=context.address, raw=data[:length], opcode=opcode,
                mnemonic="LDA", operands=[f"#${value:02X}"], address_mode="immediate",
                length=length, effects={"registers_written": ["A"]},
            )
        if opcode == 0xA2:
            length = 3 if state.get("x") == 0 else 2
            value = int.from_bytes(data[1:length], "little")
            return contracts.instruction(
                cpu="snes", address_value=context.address, raw=data[:length], opcode=opcode,
                mnemonic="LDX", operands=[f"#${value:02X}"], address_mode="immediate",
                length=length, effects={"registers_written": ["X"]},
            )
        if opcode in (0x20, 0x4C):
            target = int.from_bytes(data[1:3], "little")
            return contracts.instruction(
                cpu="snes", address_value=context.address, raw=data[:3], opcode=opcode,
                mnemonic="JSR" if opcode == 0x20 else "JMP", operands=[f"${target:04X}"],
                address_mode="absolute", length=3,
                control_flow="call" if opcode == 0x20 else "unconditional_branch",
                targets={"resolved": [contracts.hex_addr(target)], "unresolved": []},
                effects={"stack_delta": -2} if opcode == 0x20 else {},
            )
        if opcode == 0x80:
            offset = data[1] - 256 if data[1] > 127 else data[1]
            target = context.address + 2 + offset
            return contracts.instruction(
                cpu="snes", address_value=context.address, raw=data[:2], opcode=opcode,
                mnemonic="BRA", operands=[f"${target:04X}"], address_mode="relative", length=2,
                control_flow="unconditional_branch",
                targets={"resolved": [contracts.hex_addr(target)], "unresolved": []},
            )
        if opcode == 0x8D:
            target = int.from_bytes(data[1:3], "little")
            return contracts.instruction(
                cpu="snes", address_value=context.address, raw=data[:3], opcode=opcode,
                mnemonic="STA", operands=[f"${target:04X}"], address_mode="absolute", length=3,
                effects={"registers_read": ["A"]},
                memory_access=[
                    {"address": contracts.hex_addr(target), "access": "write", "size": 2, "space": "bus"}
                ],
            )
        if opcode == 0x60:
            return contracts.instruction(
                cpu="snes", address_value=context.address, raw=data[:1], opcode=opcode,
                mnemonic="RTS", length=1, control_flow="return", effects={"stack_delta": 2},
            )
        if opcode == 0xEA:
            return contracts.instruction(
                cpu="snes", address_value=context.address, raw=data[:1], opcode=opcode,
                mnemonic="NOP", length=1,
            )
        raise DecodeFailure(f"unsupported opcode {opcode:02X}", code="invalid_instruction_boundary")

    def opcode_table(self) -> dict[int, dict[str, Any]]:
        return {}


def _rom() -> bytes:
    data = bytearray(0x100)
    data[0x00:0x02] = b"\xa9\x12"          # LDA #$12
    data[0x02:0x04] = b"\xa2\x34"          # LDX #$34
    data[0x04:0x07] = b"\x20\x10\x00"      # JSR $0010
    data[0x07] = 0x60                       # RTS
    data[0x10:0x12] = b"\xa9\x56"          # LDA #$56
    data[0x12] = 0x60                       # RTS
    data[0x20:0x23] = b"\x8d\x10\x02"      # STA $0210
    data[0x23] = 0x60                       # RTS
    return bytes(data)


def _instruction(
    address: int,
    mnemonic: str,
    *,
    length: int,
    opcode: int = 0xEA,
    flow: str = "sequential",
    targets: dict[str, Any] | None = None,
    effects: dict[str, Any] | None = None,
    memory_access: list[dict[str, Any]] | None = None,
    evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return contracts.instruction(
        cpu="snes",
        address_value=address,
        raw=b"\xea" * length,
        opcode=opcode,
        mnemonic=mnemonic,
        length=length,
        control_flow=flow,
        targets=targets or {"resolved": [], "unresolved": []},
        effects=effects,
        memory_access=memory_access,
        evidence_records=evidence,
    )


class DisassemblyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.patcher = mock.patch.object(disassembly, "decoder_for", return_value=(FakeSnesDecoder(), "test"))
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def test_recursive_descent_keeps_observed_and_metadata_separate(self) -> None:
        rom = _rom()
        observed = contracts.evidence("observed_runtime", "trace", sequence=1, frame=7)
        trace = [
            contracts.trace_event(
                sequence=1, cpu="snes", address_value=0, raw=b"\xa9\x12",
                evidence_records=[observed],
            ),
            contracts.trace_event(
                sequence=2, cpu="snes", address_value=2, raw=b"\xa2\x34",
                evidence_records=[contracts.evidence("observed_runtime", "trace", sequence=2, frame=7)],
            ),
        ]
        result = disassembly.disassemble(
            rom, start=0, end=0x12, state={"m": 1, "x": 1}, trace=trace,
            cdl={"entries": [{"offset": 0x10, "flags": {"code": True}}]},
            entry_points=[0],
        )
        self.assertEqual(
            [contracts.parse_address(item["address"]) for item in result["instructions"]],
            [0x00, 0x02, 0x04, 0x07, 0x10, 0x12],
        )
        byte_classes = {
            address: region["classification"]
            for region in result["regions"]
            for address in range(
                contracts.parse_address(region["start"]),
                contracts.parse_address(region["end"]) + 1,
            )
        }
        self.assertEqual(byte_classes[0x00], "observed_code")
        self.assertEqual(byte_classes[0x02], "observed_code")
        self.assertEqual(byte_classes[0x10], "inferred_code")
        self.assertNotIn("observed_code", [item["classification"] for item in result["regions"]
                                           if int(item["start"], 16) == 0x10])
        report = coverage.coverage_report(disassembly=result)
        self.assertEqual(report["counts"]["observed_instructions"], 2)
        self.assertEqual(report["counts"]["inferred_instructions"], 4)
        self.assertEqual(report["counts"]["classified_bytes"], 11)
        self.assertEqual(report["counts"]["unresolved_bytes"], 8)
        self.assertEqual(report["denominators"]["requested_bytes"], 19)
        self.assertEqual(
            report["ratios"]["classified_byte_percent"], round(100 * 11 / 19, 2)
        )

    def test_m_x_ambiguity_preserves_all_valid_interpretations(self) -> None:
        result = disassembly.disassemble(
            _rom(), start=0, end=1, state={"e": 0}, entry_points=[0]
        )
        self.assertTrue(result["instructions"][0]["ambiguous"])
        self.assertEqual(len(result["interpretations"]), 1)
        lengths = {
            item["length"] for item in result["interpretations"][0]["variants"]
        }
        self.assertEqual(lengths, {2, 3})
        kinds = {
            record["kind"]
            for variant in result["interpretations"][0]["variants"]
            for record in variant["evidence"]
        }
        self.assertNotIn("observed_runtime", kinds)
        self.assertTrue(any("M/X" in line for line in result["limitations"]))

    def test_equal_rank_code_and_data_evidence_is_conflicting_or_mixed(self) -> None:
        cdl = {
            "entries": [
                {"offset": 0, "memory_type": "snesPrgRom", "flags": {"code": True}},
                {"offset": 0, "memory_type": "snesPrgRomMirror", "flags": {"data": True}},
            ]
        }
        result = disassembly.disassemble(
            _rom(), start=0, end=0, state={"m": 1, "x": 1}, cdl=cdl,
            bounded_linear_sweep=False,
        )
        self.assertEqual(result["regions"][0]["classification"], "conflicting")
        self.assertTrue(result["regions"][0]["needs_review"])
        self.assertTrue(result["unresolved_ranges"])

        same_source = {
            "entries": [
                {"offset": 0, "memory_type": "snesPrgRom", "flags": {"code": True, "data": True}}
            ]
        }
        with mock.patch.object(disassembly, "decoder_for", return_value=(None, None)):
            mixed = disassembly.disassemble(
                _rom(), start=0, end=0, state={"m": 1, "x": 1}, cdl=same_source
            )
        self.assertEqual(mixed["regions"][0]["classification"], "mixed")

    def test_cdl_code_flag_seeds_decode_but_is_not_observed(self) -> None:
        result = disassembly.disassemble(
            _rom(), start=0x10, end=0x12, state={"m": 1, "x": 1},
            cdl={"entries": [{"offset": 0x10, "flags": {"code": True}}]},
        )
        self.assertEqual(len(result["instructions"]), 2)
        for instruction in result["instructions"]:
            self.assertNotIn(
                "observed_runtime", {record["kind"] for record in instruction["evidence"]}
            )
        self.assertEqual(result["regions"][0]["classification"], "inferred_code")

    def test_linear_sweep_is_heuristic_and_bounded(self) -> None:
        result = disassembly.disassemble(
            _rom(), start=0, end=0x07, state={"m": 1, "x": 1},
            bounded_linear_sweep=True, max_instructions=2,
        )
        self.assertEqual(len(result["instructions"]), 2)
        self.assertTrue(result["truncated"])
        self.assertTrue(any("budget" in item for item in result["limitations"]))
        self.assertTrue(any("heuristic" in item for item in result["limitations"]))

    def test_missing_decoder_reports_evidence_without_inventing_instructions(self) -> None:
        with mock.patch.object(disassembly, "decoder_for", return_value=(None, None)):
            result = disassembly.disassemble(
                _rom(), start=0, end=1, entry_points=[0],
                cdl={"entries": [{"offset": 1, "flags": {"code": True}}]},
            )
        self.assertEqual(result["instructions"], [])
        self.assertEqual(result["regions"][0]["classification"], "inferred_code")
        self.assertTrue(result["partial"])
        self.assertTrue(any("decoder" in item for item in result["limitations"]))

    def test_unsupported_cpu_and_bad_range_fail_closed(self) -> None:
        with self.assertRaises(AnalysisError) as ctx:
            disassembly.disassemble(_rom(), start=0, end=1, cpu="gb")
        self.assertEqual(ctx.exception.code, "unsupported_cpu")
        with self.assertRaises(AnalysisError) as ctx:
            disassembly.disassemble(_rom(), start=0, end=0x100)
        self.assertEqual(ctx.exception.code, "invalid_arguments")

    def test_snapshot_inputs_are_deterministic(self) -> None:
        rom = _rom()
        trace = [
            contracts.trace_event(
                sequence=1, cpu="snes", address_value=0, raw=b"\xa9\x12",
                reads=[{"address": 0x0210}], writes=[{"address": 0x0211}],
            )
        ]
        first = disassembly.analysis_snapshot_inputs(
            rom_bytes=rom, start=0, end=0x12, trace=trace, entry_points=[0],
            cart={"prg_rom": {"offset": 0, "address": 0x8000, "size": 0x100}},
        )
        second = disassembly.analysis_snapshot_inputs(
            rom_bytes=rom, start=0, end=0x12, entry_points=["0x0"], trace=list(trace),
            cart={"prg_rom": {"size": 0x100, "address": 0x8000, "offset": 0}},
        )
        self.assertEqual(first, second)
        self.assertEqual(
            contracts.hash_canonical(first), contracts.hash_canonical(second)
        )
        snapshot = contracts.snapshot(id="snap", project_id="p", inputs=first)
        self.assertEqual(snapshot["input_hash"], contracts.hash_canonical(first))
        self.assertNotIn(rom.hex(), contracts.json_dumps(first))

    def test_cart_mapping_reports_logical_addresses(self) -> None:
        result = disassembly.disassemble(
            _rom(), start=0, end=1, cpu="snes", state={"m": 1, "x": 1},
            cart={"prg_rom": {"file_offset": 0, "logical_address": 0x8000, "size": 0x100}},
            entry_points=[0],
        )
        self.assertEqual(result["instructions"][0]["address"], "0x008000")
        self.assertEqual(result["address_mapping"]["method"], "explicit_or_layout")

    def test_cart_vectors_seed_static_deduction(self) -> None:
        result = disassembly.disassemble(
            _rom(), start=0, end=3, cpu="snes", state={"m": 1, "x": 1},
            cart={
                "prg_rom": {"file_offset": 0, "logical_address": 0x8000, "size": 0x100},
                "vectors": {"reset": 0x8002},
            },
        )
        self.assertEqual(result["instructions"][0]["address"], "0x008002")
        self.assertNotIn(
            "observed_runtime",
            {record["kind"] for record in result["instructions"][0]["evidence"]},
        )


class FunctionTests(unittest.TestCase):
    def test_calls_branches_tail_calls_and_noncontiguous_ranges(self) -> None:
        instructions = [
            _instruction(0x8000, "JSR", length=3, opcode=0x20, flow="call",
                         targets={"resolved": ["0x008010"], "unresolved": []}),
            _instruction(0x8003, "RTS", length=1, opcode=0x60, flow="return"),
            _instruction(0x8010, "LDA", length=2, opcode=0xA9),
            _instruction(0x8012, "RTS", length=1, opcode=0x60, flow="return"),
            _instruction(0x8020, "BRA", length=2, opcode=0x80, flow="unconditional_branch",
                         targets={"resolved": ["0x008030"], "unresolved": []}),
            _instruction(0x8022, "NOP", length=1),
            _instruction(0x8030, "LDA", length=2, opcode=0xA9),
            _instruction(0x8032, "RTS", length=1, opcode=0x60, flow="return"),
            _instruction(0x8040, "JMP", length=3, opcode=0x4C, flow="unconditional_branch",
                         targets={"resolved": ["0x008050"], "unresolved": []}),
            _instruction(0x8050, "NOP", length=1),
        ]
        discovered = functions.discover_functions(
            instructions,
            entry_points=[0x8000, 0x8020, 0x8030, 0x8040],
        )
        by_entry = {
            contracts.parse_address(item["entry"]): item for item in discovered["functions"]
        }
        self.assertEqual(
            by_entry[0x8000]["callees"], [by_entry[0x8010]["id"]]
        )
        self.assertIn("tail_call_candidate", by_entry[0x8020]["flags"])
        self.assertEqual(by_entry[0x8020]["callees"], [by_entry[0x8030]["id"]])
        self.assertEqual(len(by_entry[0x8040]["ranges"]), 2)
        self.assertIn("heuristic_boundary", by_entry[0x8050]["flags"])

    def test_trace_and_interrupt_entries_are_attributed(self) -> None:
        instructions = [
            _instruction(0x9000, "NOP", length=1,
                         evidence=[contracts.evidence("observed_runtime", "trace", sequence=4)]),
            _instruction(0x9001, "RTS", length=1, opcode=0x60, flow="return"),
            _instruction(0x9010, "JMP", length=3, opcode=0x4C, flow="interrupt",
                         targets={"resolved": ["0x009020"], "unresolved": []}),
            _instruction(0x9020, "RTI", length=1, flow="interrupt"),
        ]
        discovered = functions.discover_functions(
            instructions,
            trace=[
                contracts.trace_event(
                    sequence=4, cpu="snes", address_value=0x9000, raw=b"\xea",
                    evidence_records=[contracts.evidence("observed_runtime", "trace", sequence=4)],
                )
            ],
            cdl={"entries": [{"offset": 0x9010, "flags": {"subEntryPoint": True}}]},
        )
        by_entry = {
            contracts.parse_address(item["entry"]): item for item in discovered["functions"]
        }
        self.assertIn("observed_entry", by_entry[0x9000]["flags"])
        self.assertIn("metadata_entry", by_entry[0x9010]["flags"])
        self.assertIn("interrupt", by_entry[0x9020]["flags"])

    def test_shared_blocks_are_reported_not_merged(self) -> None:
        instructions = [
            _instruction(0xA000, "BRA", length=2, opcode=0x80, flow="unconditional_branch",
                         targets={"resolved": ["0x00A020"], "unresolved": []}),
            _instruction(0xA010, "BRA", length=2, opcode=0x80, flow="unconditional_branch",
                         targets={"resolved": ["0x00A020"], "unresolved": []}),
            _instruction(0xA020, "LDA", length=2, opcode=0xA9),
            _instruction(0xA022, "RTS", length=1, opcode=0x60, flow="return"),
        ]
        discovered = functions.discover_functions(
            instructions, entry_points=[0xA000, 0xA010]
        )
        self.assertTrue(discovered["shared_blocks"])
        self.assertEqual(discovered["shared_blocks"][0]["address"], "0x00A020")
        for function in discovered["functions"]:
            self.assertIn("shared_block", function["flags"])

    def test_function_summary_reports_registers_stack_memory_and_coverage(self) -> None:
        observed = contracts.evidence("observed_runtime", "trace", sequence=9)
        instructions = [
            _instruction(0xB000, "LDA", length=3, opcode=0xAD,
                         effects={"registers_written": ["A"]},
                         memory_access=[{"address": "0x002100", "access": "read", "size": 2}],
                         evidence=[observed]),
            _instruction(0xB003, "STA", length=3, opcode=0x8D,
                         effects={"registers_read": ["A"]},
                         memory_access=[{"address": "0x002101", "access": "write", "size": 2}]),
            _instruction(0xB006, "PHA", length=1, opcode=0x48, effects={"stack_delta": -1}),
            _instruction(0xB007, "PLA", length=1, opcode=0x68, effects={"stack_delta": 1}),
            _instruction(0xB008, "RTS", length=1, opcode=0x60, flow="return",
                         effects={"stack_delta": 2}),
        ]
        function = contracts.function(
            id="fn_B000", cpu="snes", entry=0xB000,
            ranges=[{"start": "0x00B000", "end": "0x00B008"}],
        )
        summary = functions.function_summary(function, instructions)
        self.assertIn("A", summary["registers"]["written"])
        self.assertEqual(summary["stack_usage"]["static_delta"], 2)
        self.assertEqual(summary["stack_usage"]["pushes"], 1)
        self.assertEqual(summary["stack_usage"]["pops"], 3)
        addresses = {item["address"] for item in summary["memory_dependencies"]}
        self.assertEqual(addresses, {"0x002100", "0x002101"})
        hardware = {item["address"] for item in summary["hardware_interactions"]}
        self.assertEqual(hardware, {"0x002100", "0x002101"})
        self.assertEqual(summary["execution_frequency"], 1)
        self.assertEqual(summary["coverage"]["observed_instructions"], 1)
        self.assertEqual(summary["coverage"]["inferred_instructions"], 4)
        self.assertEqual(summary["coverage"]["byte_count"], 9)

    def test_function_summary_accepts_contract_xrefs(self) -> None:
        xrefs = [
            contracts.cross_reference(
                source=0xB000, target=0x0210, access="read_write", cpu="snes",
                evidence_records=[contracts.evidence("user_supplied", "symbols")],
            )
        ]
        function = contracts.function(id="fn_B000", cpu="snes", entry=0xB000)
        summary = functions.function_summary(function, [], xrefs)
        self.assertEqual(summary["memory_dependencies"][0]["access"], "read_write")
        self.assertEqual(summary["execution_frequency"], None)


class CoverageTests(unittest.TestCase):
    def test_denominators_do_not_invent_coverage(self) -> None:
        report = coverage.coverage_report(
            instructions=[], regions=[], start=0, end=0xFF, cpu="snes"
        )
        self.assertEqual(report["counts"]["requested_bytes"], 256)
        self.assertEqual(report["counts"]["classified_bytes"], 0)
        self.assertEqual(report["counts"]["unresolved_bytes"], 256)
        self.assertIsNone(report["counts"]["observed_instructions"])
        self.assertIsNone(report["ratios"]["observed_instruction_percent"])
        self.assertEqual(report["ratios"]["classified_byte_percent"], 0.0)

    def test_observed_runtime_is_not_inferred_from_heuristics(self) -> None:
        observed = contracts.instruction(
            cpu="snes", address_value=0, raw=b"\xea", opcode=0xEA, mnemonic="NOP",
            evidence_records=[contracts.evidence("observed_runtime", "trace")],
        )
        cdl_instruction = contracts.instruction(
            cpu="snes", address_value=1, raw=b"\xea", opcode=0xEA, mnemonic="NOP",
            state_context={"analysis_evidence_kind": "cdl_metadata"},
        )
        no_evidence = contracts.instruction(
            cpu="snes", address_value=2, raw=b"\xea", opcode=0xEA, mnemonic="NOP",
        )
        report = coverage.coverage_report(
            instructions=[observed, cdl_instruction, no_evidence], start=0, end=2,
            cdl={"entries": [{"offset": 1, "flags": {"code": True}}]},
        )
        self.assertEqual(report["counts"]["observed_instructions"], 1)
        self.assertEqual(report["counts"]["inferred_instructions"], 1)
        self.assertEqual(report["counts"]["instructions_without_evidence"], 1)
        self.assertEqual(report["instruction_evidence_counts"]["cdl_metadata"], 1)
        self.assertIn(
            "CDL flags are metadata", " ".join(report["limitations"])
        )


if __name__ == "__main__":
    unittest.main()
