"""A8: deterministic neutral IR, optimizer and function decompilation tests.

All decoded instruction records are hand-built and synthetic.  CPU-specific
semantic providers are either forced absent or replaced with deterministic
fakes, so these tests do not depend on ROMs, emulator sessions, or other
agents' in-progress architecture modules.
"""

from __future__ import annotations

import sys
import types
import unittest
from typing import Any
from unittest import mock

from mesen_re import contracts
from mesen_re.errors import AnalysisError
from mesen_re.ir import (
    SemanticEffectsUnavailable,
    decompile_function,
    export_decompilation,
    generate_ir,
    load_semantic_effects,
    optimize_ir,
    translate_semantic_effects,
)

_MISSING_PROVIDERS = {
    "mesen_re.arch.snes.semantics": None,
    "mesen_re.arch.spc.semantics": None,
}

STATE8 = {"e": 0, "m": 1, "x": 1, "d": 0, "c": 1, "p": 0x30}
STATE16 = {"e": 0, "m": 0, "x": 0, "d": 0, "c": 1, "p": 0x00}


def _ins(
    address: int,
    mnemonic: str,
    *,
    opcode: int = 0xEA,
    length: int = 1,
    operands: list[str] | None = None,
    state: dict[str, Any] | None = None,
    cpu: str = "snes",
    effects: dict[str, Any] | None = None,
    flow: str = "sequential",
    targets: dict[str, Any] | None = None,
    memory_access: list[dict[str, Any]] | None = None,
    evidence_records: list[dict[str, Any]] | None = None,
    ambiguous: bool = False,
) -> dict[str, Any]:
    return contracts.instruction(
        cpu=cpu,
        address_value=address,
        raw=b"\xea" * length,
        opcode=opcode,
        mnemonic=mnemonic,
        operands=operands or [],
        length=length,
        state_context=dict(STATE8 if state is None else state),
        effects=effects or {},
        control_flow=flow,
        targets=targets or {"resolved": [], "unresolved": []},
        memory_access=memory_access or [],
        evidence_records=evidence_records or [],
        ambiguous=ambiguous,
    )


def _nodes(ir: dict[str, Any], op: str) -> list[dict[str, Any]]:
    return [node for node in ir["nodes"] if node["op"] == op]


def _at(ir: dict[str, Any], address: int, op: str) -> list[dict[str, Any]]:
    canonical = contracts.hex_addr(address)
    return [
        node for node in _nodes(ir, op)
        if node["metadata"].get("source_address") == canonical
    ]


def _ir_node(
    index: int,
    op: str,
    operands: list[Any],
    *,
    width: int | None = None,
    signed: bool | None = None,
    address_space: str | None = None,
    metadata: dict[str, Any] | None = None,
    opaque: bool = False,
    unresolved: bool = False,
    provenance: list[str] | None = None,
) -> dict[str, Any]:
    return contracts.ir_node(
        id=f"n{index:04d}",
        op=op,
        operands=operands,
        width=width,
        signed=signed,
        address_space=address_space,
        metadata=metadata or {},
        opaque=opaque,
        unresolved=unresolved,
        provenance=provenance or [f"0x{0x8000 + index:04X}"],
    )


class _NoProviderTestCase(unittest.TestCase):
    def setUp(self) -> None:
        patcher = mock.patch.dict(sys.modules, _MISSING_PROVIDERS)
        patcher.start()
        self.addCleanup(patcher.stop)


class IRGenerationTests(_NoProviderTestCase):
    def test_8bit_arithmetic_flags_and_provenance(self) -> None:
        instructions = [
            _ins(
                0x8000, "LDA", opcode=0xA9, length=2, operands=["#$05"],
                evidence_records=[contracts.evidence("emulator_metadata", "fixture", sequence=7)],
            ),
            _ins(
                0x8002, "ADC", opcode=0x69, length=2, operands=["#$03"],
                evidence_records=[contracts.evidence("emulator_metadata", "fixture", sequence=8)],
            ),
        ]
        ir = generate_ir(instructions, cpu="snes", function_id="fn_arith", entry=0x8000)

        self.assertEqual(ir["schema"], "IntermediateRepresentation")
        self.assertEqual(ir["function_id"], "fn_arith")
        self.assertEqual(ir["entry"], "0x8000")
        self.assertEqual(ir["metadata"]["instruction_count"], 2)
        self.assertEqual(ir["metadata"]["semantic_sources"], ["mnemonic_defaults"])
        self.assertEqual([node["id"] for node in ir["nodes"][:4]],
                         ["n0000", "n0001", "n0002", "n0003"])

        first_const = _at(ir, 0x8000, "const")[0]
        self.assertEqual(first_const["operands"][0]["value"], 5)
        self.assertEqual(first_const["width"], 8)
        self.assertEqual(first_const["provenance"], ["0x8000", "seq:7", "index:0"])

        add = _at(ir, 0x8002, "add")[0]
        self.assertEqual(add["width"], 8)
        self.assertFalse(add["signed"])
        self.assertEqual(len(add["operands"]), 3)
        carry_id = _at(ir, 0x8002, "flag_read")[0]["id"]
        self.assertEqual(add["operands"][2], {"kind": "ref", "id": carry_id})
        self.assertTrue(add["metadata"]["carry_input"])
        self.assertEqual(add["metadata"]["bcd_mode"], "binary")
        self.assertIn("seq:8", add["provenance"])
        self.assertIn("index:1", add["provenance"])

        writes = _at(ir, 0x8002, "flag_write")
        self.assertEqual({node["metadata"]["flag"] for node in writes}, {"N", "V", "Z", "C"})
        self.assertTrue(all(node["metadata"]["inferred"] for node in writes))
        self.assertEqual({node["metadata"]["rule"] for node in writes}, {"derived_from_result"})

        for node in ir["nodes"]:
            self.assertEqual(node["schema"], "IRNode")
            self.assertTrue(node["provenance"])
            self.assertIn(f"index:{node['metadata']['instruction_index']}", node["provenance"])

    def test_16bit_bcd_arithmetic_is_marked_opaque_not_expanded(self) -> None:
        state = {**STATE16, "d": 1}
        instructions = [
            _ins(0x9000, "LDA", opcode=0xA9, length=3, operands=["#$1234"], state=state),
            _ins(0x9003, "ADC", opcode=0x69, length=3, operands=["#$0001"], state=state),
        ]
        ir = generate_ir(instructions, cpu="snes")

        add = _at(ir, 0x9003, "add")[0]
        self.assertEqual(add["width"], 16)
        self.assertEqual(add["metadata"]["bcd_mode"], "decimal")

        correction = _at(ir, 0x9003, "bcd_adjust")
        self.assertEqual(len(correction), 1)
        self.assertEqual(correction[0]["width"], 16)
        self.assertTrue(correction[0]["opaque"])
        self.assertTrue(correction[0]["metadata"]["bcd"])

        writes = _at(ir, 0x9003, "flag_write")
        self.assertEqual(len(writes), 4)
        self.assertTrue(all(node["unresolved"] for node in writes))
        self.assertTrue(all(node["metadata"]["bcd"] for node in writes))

    def test_branches_calls_stack_and_returns(self) -> None:
        instructions = [
            _ins(0x8000, "BNE", opcode=0xD0, length=2, operands=["$800A"],
                 flow="conditional_branch",
                 targets={"resolved": ["0x800A"], "fallthrough": "0x8002"}),
            _ins(0x8002, "PHA", opcode=0x48, length=1),
            _ins(0x8003, "PLA", opcode=0x68, length=1),
            _ins(0x8004, "JSR", opcode=0x20, length=3, operands=["$8100"],
                 flow="call", targets={"resolved": ["0x8100"]}),
            _ins(0x8007, "RTS", opcode=0x60, length=1, flow="return"),
            _ins(0x800A, "NOP", opcode=0xEA, length=1),
        ]
        ir = generate_ir(instructions, cpu="snes")

        branch = _at(ir, 0x8000, "branch_cond")[0]
        condition = branch["operands"][0]
        self.assertEqual(condition["kind"], "cond")
        self.assertEqual(condition["left"], {"kind": "flag", "name": "Z"})
        expected = condition["right"]
        self.assertEqual(expected["kind"], "ref")
        expected_node = next(node for node in ir["nodes"] if node["id"] == expected["id"])
        self.assertEqual(expected_node["operands"][0]["value"], 0)
        self.assertEqual(branch["operands"][1]["value"], "0x800A")
        self.assertEqual(branch["operands"][2]["value"], "0x8002")

        push = _at(ir, 0x8002, "stack_push")[0]
        self.assertEqual(push["metadata"]["source_register"], "A")
        self.assertEqual(_at(ir, 0x8003, "stack_pop")[0]["metadata"]["destination_register"], "A")
        self.assertTrue(_at(ir, 0x8003, "reg_write"))

        link = _at(ir, 0x8004, "stack_push")[0]
        self.assertTrue(link["metadata"]["return_address"])
        self.assertEqual(link["operands"][0]["value"], 0x8007)
        call = _at(ir, 0x8004, "call")[0]
        self.assertEqual(call["operands"][0]["value"], "0x8100")
        self.assertTrue(call["metadata"]["push_return"])
        self.assertEqual(_at(ir, 0x8007, "return")[0]["metadata"]["kind"], "rts")

    def test_hardware_access_and_unresolved_effects_are_explicit(self) -> None:
        access = {
            "space": "io", "hardware": True, "access": "read",
            "address": "0x002000", "width_bytes": 1, "role": "data",
        }
        write_access = {**access, "access": "write"}
        instructions = [
            _ins(0x8200, "LDA", opcode=0xAD, length=3, operands=["$2000"],
                 memory_access=[access]),
            _ins(0x8203, "STA", opcode=0x8D, length=3, operands=["$2000"],
                 memory_access=[write_access]),
            _ins(0x8206, "XYZ", opcode=0xFF, length=1),
            _ins(0x8207, "NOP", opcode=0xEA, length=1, effects={"future_field": 7}),
        ]
        ir = generate_ir(instructions, cpu="snes")

        read = _at(ir, 0x8200, "mem_read")[0]
        self.assertTrue(read["opaque"])
        self.assertTrue(read["metadata"]["hardware"])
        self.assertFalse(read["metadata"]["hardware_inferred"])
        write = _at(ir, 0x8203, "mem_write")[0]
        self.assertTrue(write["opaque"])
        self.assertTrue(write["metadata"]["hardware"])
        descriptions = {node["metadata"]["description"] for node in _nodes(ir, "side_effect")}
        self.assertEqual(descriptions, {"memory-mapped read", "memory-mapped write"})

        unresolved = _at(ir, 0x8206, "unresolved")[0]
        self.assertIn("no deterministic semantic mapping", unresolved["metadata"]["reason"])
        self.assertIn(unresolved["id"], ir["unresolved"])
        opaque = _at(ir, 0x8207, "opaque")[0]
        self.assertEqual(opaque["metadata"]["unknown_effect_keys"], ["future_field"])

    def test_ambiguous_instruction_is_recorded_as_unresolved(self) -> None:
        ir = generate_ir(
            [_ins(0x8300, "NOP", opcode=0xEA, length=1, ambiguous=True)], cpu="snes"
        )
        self.assertTrue(ir["nodes"])
        self.assertTrue(all(node["unresolved"] for node in ir["nodes"]))
        self.assertEqual(ir["unresolved"], [node["id"] for node in ir["nodes"]])


class SemanticAdapterTests(_NoProviderTestCase):
    def test_missing_strict_provider_is_an_explicit_capability_error(self) -> None:
        with self.assertRaises(AnalysisError) as caught:
            translate_semantic_effects("snes", {}, strict=True)
        self.assertEqual(caught.exception.code, "unsupported_emulator_capability")
        self.assertIsInstance(caught.exception, SemanticEffectsUnavailable)
        self.assertEqual(caught.exception.details["module"],
                         "mesen_re.arch.snes.semantics")

        with self.assertRaises(AnalysisError) as caught:
            load_semantic_effects("spc")
        self.assertEqual(caught.exception.code, "unsupported_emulator_capability")

        with self.assertRaises(AnalysisError) as caught:
            load_semantic_effects("unsupported-cpu")
        self.assertEqual(caught.exception.code, "unsupported_cpu")

        self.assertIsNone(translate_semantic_effects("snes", {}, strict=False))

    def test_provider_effects_are_normalized_and_layered(self) -> None:
        def semantic_effects(instruction: dict[str, Any]) -> dict[str, Any]:
            mnemonic = str(instruction.get("mnemonic", "")).lower()
            if mnemonic == "adc":
                return {
                    "schema": "SemanticEffects",
                    "arithmetic": {
                        "operation": "add_with_carry", "width": 16,
                        "signed": False, "bcd": {"enabled": True},
                    },
                    "flags": {"modified": ["N", "V", "Z", "C"]},
                    "future_effect": "retained",
                }
            if mnemonic == "bne":
                return {
                    "schema": "SemanticEffects",
                    "control": {
                        "kind": "conditional_branch",
                        "condition": {"flag": "Z", "equals": 1},
                        "targets": {"resolved": ["0x8010"]},
                    },
                }
            if mnemonic == "sta":
                return {
                    "schema": "SemanticEffects",
                    "memory_access": [{"space": "io", "hardware": True, "access": "write"}],
                }
            return {}

        module = types.ModuleType("fake_snes_semantics")
        module.semantic_effects = semantic_effects  # type: ignore[attr-defined]
        instructions = [
            _ins(0x8000, "ADC", opcode=0x69, length=3, operands=["#$0001"]),
            _ins(0x8003, "BNE", opcode=0xD0, length=2, operands=["(d,x)"],
                 flow="conditional_branch", state={**STATE16, "d": 1}),
            _ins(0x8005, "STA", opcode=0x8D, length=3, operands=["$2100"]),
        ]
        with mock.patch.dict(sys.modules, {"mesen_re.arch.snes.semantics": module}):
            ir = generate_ir(instructions, cpu="snes")

        self.assertTrue(all(
            node["metadata"]["semantic_source"] == "decoded.effects+semantic_effects"
            for node in ir["nodes"]
        ))
        add = _at(ir, 0x8000, "add")[0]
        self.assertEqual(add["width"], 16)
        self.assertEqual(add["metadata"]["bcd_mode"], "decimal")
        self.assertTrue(_at(ir, 0x8000, "bcd_adjust"))
        self.assertEqual(
            {node["metadata"]["flag"] for node in _at(ir, 0x8000, "flag_write")},
            {"N", "V", "Z", "C"},
        )
        self.assertIn("future_effect",
                      _at(ir, 0x8000, "opaque")[0]["metadata"]["unknown_effect_keys"])

        branch = _at(ir, 0x8003, "branch_cond")[0]
        self.assertEqual(branch["operands"][1]["value"], "0x8010")
        condition = branch["operands"][0]
        self.assertEqual(condition["left"], {"kind": "flag", "name": "Z"})
        self.assertEqual(condition["right"]["value"], 1)
        self.assertFalse(branch["unresolved"])

        write = _at(ir, 0x8005, "mem_write")[0]
        self.assertTrue(write["opaque"])
        self.assertTrue(write["metadata"]["hardware"])


class OptimizerTests(unittest.TestCase):
    def _base_ir(self) -> tuple[dict[str, Any], dict[str, Any]]:
        nodes = [
            _ir_node(0, "const", [{"kind": "const", "value": 2, "width": 8}], width=8),
            _ir_node(1, "const", [{"kind": "const", "value": 3, "width": 8}], width=8),
            _ir_node(2, "add", [{"kind": "ref", "id": "n0000"},
                                {"kind": "ref", "id": "n0001"}], width=8),
            _ir_node(3, "reg_write", [{"kind": "reg", "name": "A", "width": 8},
                                      {"kind": "ref", "id": "n0002"}], width=8),
            _ir_node(4, "const", [{"kind": "const", "value": 9, "width": 8}], width=8,
                     provenance=["0x8001"]),
            _ir_node(5, "mem_write", [{"kind": "addr", "value": "0x2000", "space": "io"},
                                      {"kind": "const", "value": 1, "width": 8}],
                     width=8, address_space="io", opaque=True,
                     metadata={"hardware": True, "space": "io"},
                     provenance=["0x8002"]),
            _ir_node(6, "side_effect", [{"kind": "expr", "text": "io-write"}], opaque=True,
                     metadata={"hardware": True}, provenance=["0x8002"]),
            _ir_node(7, "opaque", [{"kind": "expr", "text": "unknown"}], opaque=True,
                     unresolved=True, provenance=["0x8003"]),
            _ir_node(8, "const", [{"kind": "const", "value": 4, "width": 16}], width=16,
                     provenance=["0x8004"]),
            _ir_node(9, "cmp", [{"kind": "const", "value": 1, "width": 8},
                                {"kind": "const", "value": 2, "width": 8}], width=8,
                     provenance=["0x8005"]),
        ]
        ir = contracts.ir_function(
            function_id="fn_opt", cpu="snes", nodes=nodes, entry=0x8000,
            unresolved=["n0007"],
        )
        return ir, {node["id"]: node for node in nodes}

    def test_safe_folding_dce_and_transformation_provenance(self) -> None:
        ir, original = self._base_ir()
        optimized = optimize_ir(ir)

        self.assertIsNot(optimized, ir)
        self.assertEqual({node["id"] for node in optimized["nodes"]},
                         {"n0003", "n0005", "n0006", "n0007", "n0009", "c0000"})
        folded = next(node for node in optimized["nodes"] if node["id"] == "c0000")
        self.assertEqual(folded["op"], "const")
        self.assertEqual(folded["operands"][0]["value"], 5)
        self.assertEqual(folded["provenance"], ["0x8002"])
        reg_write = next(node for node in optimized["nodes"] if node["id"] == "n0003")
        self.assertEqual(reg_write["operands"][1], {"kind": "ref", "id": "c0000"})

        kinds = [item["kind"] for item in optimized["transformations"]]
        self.assertIn("const_fold", kinds)
        self.assertIn("dead_operation_elimination", kinds)
        fold = next(item for item in optimized["transformations"] if item["kind"] == "const_fold")
        self.assertEqual(fold["node"], "n0002")
        self.assertEqual(fold["provenance"], ["0x8002"])
        for removed in ("n0004", "n0008"):
            record = next(item for item in optimized["transformations"] if item["node"] == removed)
            self.assertEqual(record["kind"], "dead_operation_elimination")
            self.assertEqual(record["provenance"], original[removed]["provenance"])

        preserved = {item.get("node") for item in optimized["transformations"]}
        self.assertFalse(preserved.intersection({"n0005", "n0006", "n0007", "n0009"}))
        self.assertEqual(optimized["unresolved"], ["n0007"])
        self.assertEqual(contracts.json_dumps(optimized),
                         contracts.json_dumps(optimize_ir(ir)))
        self.assertEqual({node["id"] for node in ir["nodes"]}, set(original))

    def test_signed_hardware_and_flag_inputs_are_never_folded(self) -> None:
        nodes = [
            _ir_node(0, "const", [{"kind": "const", "value": -1, "width": 8, "signed": True}],
                     width=8, signed=True),
            _ir_node(1, "const", [{"kind": "const", "value": 2, "width": 8}], width=8),
            _ir_node(2, "add", [{"kind": "ref", "id": "n0000"},
                                {"kind": "ref", "id": "n0001"}], width=8, signed=True),
            _ir_node(3, "reg_write", [{"kind": "reg", "name": "A"},
                                      {"kind": "ref", "id": "n0002"}], width=8),
            _ir_node(4, "const", [{"kind": "const", "value": 5, "width": 8}], width=8),
            _ir_node(5, "mem_read", [{"kind": "addr", "value": "0x2000", "space": "io"}],
                     width=8, address_space="io", opaque=True,
                     metadata={"hardware": True}),
            _ir_node(6, "add", [{"kind": "ref", "id": "n0004"},
                                {"kind": "ref", "id": "n0005"}], width=8),
            _ir_node(7, "reg_write", [{"kind": "reg", "name": "X"},
                                      {"kind": "ref", "id": "n0006"}], width=8),
            _ir_node(8, "flag_read", [{"kind": "flag", "name": "C"}], width=1),
            _ir_node(9, "add", [{"kind": "ref", "id": "n0004"},
                                {"kind": "ref", "id": "n0008"}], width=8),
            _ir_node(10, "reg_write", [{"kind": "reg", "name": "Y"},
                                       {"kind": "ref", "id": "n0009"}], width=8),
        ]
        ir = contracts.ir_function(
            function_id="fn_unsafe", cpu="snes", nodes=nodes, entry=0x8000
        )
        optimized = optimize_ir(ir)
        self.assertEqual(
            {node["id"] for node in optimized["nodes"] if node["op"] == "add"},
            {"n0002", "n0006", "n0009"},
        )
        self.assertTrue(any(node["id"] == "n0005" for node in optimized["nodes"]))
        self.assertFalse(any(item["kind"] == "const_fold" for item in optimized["transformations"]))


class DecompilerTests(_NoProviderTestCase):
    def test_symbols_exports_and_limitations(self) -> None:
        hardware = {
            "space": "io", "hardware": True, "access": "write",
            "address": "0x002000", "width_bytes": 1,
        }
        instructions = [
            _ins(0x8000, "LDA", opcode=0xA9, length=2, operands=["#$05"]),
            _ins(0x8002, "STA", opcode=0x8D, length=3, operands=["$2000"],
                 memory_access=[hardware]),
            _ins(0x8005, "JSR", opcode=0x20, length=3, operands=["$8100"],
                 flow="call", targets={"resolved": ["0x8100"]}),
            _ins(0x8008, "XYZ", opcode=0xFF, length=1),
            _ins(0x8009, "NOP", opcode=0xEA, length=1, effects={"future_field": 1}),
            _ins(0x800A, "RTS", opcode=0x60, length=1, flow="return"),
        ]
        ir = generate_ir(instructions, cpu="snes", function_id="fn_main")
        symbol = contracts.symbol(id="s1", kind="function", name="Init", address_value=0x8100)
        result = decompile_function(ir, language="c", symbols=[symbol])

        self.assertEqual(result["schema"], "Decompilation")
        self.assertEqual(result["function_id"], "fn_main")
        self.assertIn("fn_main()", result["code"])
        self.assertIn("write8(io, 0x2000, A); /* hardware-mapped write */", result["code"])
        self.assertIn("call Init; /* user_supplied symbol */", result["code"])
        self.assertIn("UNRESOLVED(\"XYZ\")", result["code"])
        self.assertIn("OPAQUE(\"NOP\")", result["code"])
        self.assertEqual([item["name"] for item in result["symbols_applied"]], ["Init"])
        self.assertEqual(result["symbols_applied"][0]["kind"], "user_supplied")
        self.assertTrue(any(item["name"] == "fn_main" for item in result["inferred_names"]))
        self.assertTrue(result["unresolved"])
        self.assertTrue(result["opaque"])
        self.assertIn("semantic equivalence to source is not claimed",
                      " ".join(result["limitations"]))

        self.assertEqual(export_decompilation(result, "json"), contracts.json_dumps(result))
        self.assertEqual(export_decompilation(result, "c"), result["code"])
        typescript = export_decompilation(result, "typescript")
        self.assertIn("function fn_main", typescript)
        self.assertIn("const n0000 =", typescript)
        self.assertIn("// inferred:", typescript)
        self.assertEqual(export_decompilation(result, "ir"), contracts.json_dumps(ir))

        with self.assertRaises(AnalysisError) as caught:
            export_decompilation(result, "python")
        self.assertEqual(caught.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError):
            decompile_function(ir, language="rust")

    def test_unstructured_forward_edges_keep_labels_and_goto(self) -> None:
        instructions = [
            _ins(0x8000, "BNE", opcode=0xD0, length=2, operands=["$800A"],
                 flow="conditional_branch",
                 targets={"resolved": ["0x800A"], "fallthrough": "0x8002"}),
            _ins(0x8002, "STA", opcode=0x8D, length=3, operands=["$2000"]),
            _ins(0x8005, "JSR", opcode=0x20, length=3, operands=["$8100"],
                 flow="call", targets={"resolved": ["0x8100"]}),
            _ins(0x8008, "RTS", opcode=0x60, length=1, flow="return"),
            _ins(0x800A, "RTS", opcode=0x60, length=1, flow="return"),
        ]
        result = decompile_function(generate_ir(instructions, cpu="snes"))

        self.assertTrue(result["structured"]["unstructured_edges"])
        self.assertIn("goto L_800A;", result["code"])
        self.assertIn("L_800A:", result["code"])
        self.assertTrue(any("labels and goto" in item for item in result["limitations"]))

    def test_backward_branch_is_structured_as_a_loop(self) -> None:
        instructions = [
            _ins(0x8000, "LDA", opcode=0xA9, length=2, operands=["#$00"]),
            _ins(0x8002, "INC", opcode=0xEE, length=1, operands=["A"]),
            _ins(0x8003, "BNE", opcode=0xD0, length=2, operands=["$8000"],
                 flow="conditional_branch",
                 targets={"resolved": ["0x8000"], "fallthrough": "0x8005"}),
            _ins(0x8005, "RTS", opcode=0x60, length=1, flow="return"),
        ]
        result = decompile_function(generate_ir(instructions, cpu="snes"))

        self.assertEqual(len(result["structured"]["loops"]), 1)
        self.assertEqual(result["structured"]["loops"][0]["kind"], "do_while")
        self.assertIn("L_8000:", result["code"])
        self.assertIn("do {", result["code"])
        self.assertIn("} while", result["code"])

    def test_forward_branch_is_structured_as_if_else(self) -> None:
        def node(index: int, op: str, operands: list[Any],
                 source: str | None = None) -> dict[str, Any]:
            return contracts.ir_node(
                id=f"n{index:04d}", op=op, operands=operands,
                provenance=[f"n{index}"],
                metadata={"source_address": source} if source else {},
            )

        nodes = [
            node(0, "branch_cond", [
                {"kind": "cond", "op": "eq",
                 "left": {"kind": "flag", "name": "Z"},
                 "right": {"kind": "const", "value": 1, "width": 1}},
                {"kind": "addr", "value": "0x8020"},
                {"kind": "addr", "value": "0x8010"},
            ]),
            node(1, "reg_read", [{"kind": "reg", "name": "A"}], "0x8000"),
            node(2, "reg_write", [{"kind": "reg", "name": "X"},
                                  {"kind": "ref", "id": "n0001"}], "0x8002"),
            node(3, "reg_read", [{"kind": "reg", "name": "X"}], "0x8020"),
            node(4, "reg_write", [{"kind": "reg", "name": "Y"},
                                  {"kind": "ref", "id": "n0003"}], "0x8022"),
            node(5, "jump", [{"kind": "addr", "value": "0x8010"}], "0x8024"),
            node(6, "reg_write", [{"kind": "reg", "name": "A"},
                                  {"kind": "const", "value": 1, "width": 8}], "0x8010"),
            node(7, "return", [], "0x8012"),
        ]
        ir = contracts.ir_function(
            function_id="ifelse", cpu="snes", nodes=nodes, entry=0x8000
        )
        result = decompile_function(ir)

        self.assertEqual(len(result["structured"]["conditionals"]), 1)
        self.assertEqual(result["structured"]["unstructured_edges"], [])
        self.assertIn("if ((Z == 0x1)) {", result["code"])
        self.assertIn("} else {", result["code"])

    def test_ir_language_is_canonical_json(self) -> None:
        ir = generate_ir([_ins(0x8000, "NOP", opcode=0xEA, length=1)], cpu="snes")
        result = decompile_function(ir, language="ir")
        self.assertEqual(result["code"], contracts.json_dumps(ir) + "\n")
        self.assertEqual(export_decompilation(result, "ir"), contracts.json_dumps(ir))
        self.assertEqual(export_decompilation(result, "json"), contracts.json_dumps(result))


class ValidationTests(unittest.TestCase):
    def test_invalid_arguments_raise_structured_errors(self) -> None:
        cases = [
            (lambda: generate_ir("not-a-list", cpu="snes"), "invalid_arguments"),
            (lambda: generate_ir([], cpu=""), "invalid_arguments"),
            (lambda: generate_ir([], cpu="snes", cfg=[]), "invalid_arguments"),
            (lambda: optimize_ir({"schema": "IntermediateRepresentation", "nodes": {}}),
             "invalid_arguments"),
            (lambda: decompile_function({}, language="c"), "invalid_arguments"),
            (lambda: decompile_function(
                contracts.ir_function(function_id="f", cpu="snes", nodes=[], entry=0),
                symbols={},
            ), "invalid_arguments"),
        ]
        for call, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(AnalysisError) as caught:
                    call()
                self.assertEqual(caught.exception.code, expected_code)


if __name__ == "__main__":
    unittest.main()
