"""Synthetic-fixture tests for A7 graph and cross-reference analysis."""

from __future__ import annotations

import json
import unittest

from mesen_re import contracts
from mesen_re.analysis.graphs import build_call_graph, build_cfg, export_graph
from mesen_re.analysis.xrefs import build_cross_references, query_cross_references
from mesen_re.errors import AnalysisError


def _ev(kind: str, source: str, **kwargs: object) -> dict:
    return contracts.evidence(kind, source, **kwargs)


def _ins(
    address: int,
    mnemonic: str = "nop",
    *,
    length: int = 1,
    control: str = "sequential",
    targets: dict | None = None,
    evidence: list[dict] | None = None,
    memory_access: list[dict] | None = None,
    effects: dict | None = None,
    state: dict | None = None,
    cpu: str = "snes",
) -> dict:
    return contracts.instruction(
        cpu=cpu,
        address_value=address,
        raw=bytes([0xEA]) * length,
        opcode=0xEA,
        mnemonic=mnemonic,
        length=length,
        control_flow=control,
        targets=targets,
        memory_access=memory_access,
        evidence_records=evidence or [],
        effects=effects,
        state_context=state,
    )


def _fn(
    identifier: str,
    entry: int,
    *,
    ranges: list[dict] | None = None,
    flags: list[str] | None = None,
    callees: list[str] | None = None,
) -> dict:
    return contracts.function(
        id=identifier,
        cpu="snes",
        entry=entry,
        ranges=ranges,
        flags=flags,
        callers=None,
        callees=callees,
    )


def _resolved(*addresses: int) -> dict:
    return {"resolved": list(addresses), "unresolved": []}


def _cfg_fixture() -> list[dict]:
    return [
        _ins(0x8000),
        _ins(
            0x8001,
            "bne",
            length=2,
            control="conditional_branch",
            targets=_resolved(0x8010),
        ),
        _ins(0x8003, "jsl", length=3, control="call", targets=_resolved(0x9000)),
        _ins(
            0x8006,
            "jmp",
            length=3,
            control="unconditional_branch",
            targets=_resolved(0x8010),
        ),
        _ins(0x8009),
        _ins(0x800A, "rts", control="return"),
        _ins(0x8010),
        _ins(
            0x8011,
            "jmp",
            length=3,
            control="unconditional_branch",
            targets=_resolved(0x8010),
        ),
    ]


class GraphTests(unittest.TestCase):
    def test_build_cfg_blocks_edges_and_natural_loop(self) -> None:
        instructions = _cfg_fixture()
        cfg = build_cfg(instructions, functions=[_fn("main", 0x8000)])
        self.assertEqual(cfg["schema"], "ControlFlowGraph")
        self.assertEqual(cfg["basic_blocks"][0]["schema"], "BasicBlock")
        self.assertTrue(all(edge["schema"] == "GraphEdge" for edge in cfg["edges"]))
        self.assertTrue(
            all(edge["kind"] in contracts.EDGE_KINDS for edge in cfg["edges"])
        )
        starts = [block["start"] for block in cfg["basic_blocks"]]
        self.assertEqual(
            starts, ["0x8000", "0x8003", "0x8006", "0x8009", "0x8010"]
        )
        self.assertEqual(cfg["basic_blocks"][0]["end"], "0x8001")

        branches = [
            edge
            for edge in cfg["edges"]
            if edge["source"] == "bb_snes_8000" and edge["target"] == "bb_snes_8010"
        ]
        self.assertEqual(len(branches), 1)
        self.assertEqual(branches[0]["kind"], "static")
        self.assertEqual(branches[0]["label"], "conditional_branch")
        self.assertEqual(branches[0]["control_flow"], "conditional_branch")
        self.assertTrue(branches[0]["evidence"])

        fallthrough = [
            edge
            for edge in cfg["edges"]
            if edge["source"] == "bb_snes_8000" and edge["target"] == "bb_snes_8003"
        ]
        self.assertEqual(fallthrough[0]["label"], "fallthrough")

        self.assertTrue(
            any(edge["target"] == "external_9000" for edge in cfg["edges"])
        )
        self.assertEqual(len(cfg["back_edges"]), 1)
        self.assertEqual(cfg["back_edges"][0]["header"], "bb_snes_8010")
        self.assertEqual(cfg["loops"][0]["header"], "bb_snes_8010")
        self.assertEqual(cfg["loops"][0]["body"], ["bb_snes_8010"])
        self.assertEqual(cfg["basic_blocks"][-1]["end"], "0x8011")
        self.assertEqual(build_cfg(instructions, functions=[_fn("main", 0x8000)]), cfg)

    def test_cfg_indirect_dynamic_heuristic_and_unresolved_edges(self) -> None:
        instructions = [
            _ins(
                0x8200,
                "jmp",
                length=2,
                control="indirect_jump",
                state={"target_expression": "[$1234]"},
                evidence=[_ev("heuristic", "decoder")],
            ),
            _ins(
                0x8300,
                "jmp",
                length=2,
                control="indirect_jump",
                targets={
                    "resolved": [
                        {"address": 0x8400, "evidence": [_ev("observed_runtime", "trace")]}
                    ],
                    "unresolved": ["($5678)"],
                },
            ),
            _ins(
                0x8500,
                "jmp",
                length=2,
                control="unconditional_branch",
                targets={
                    "resolved": [
                        {"address": 0x8600, "evidence": [_ev("cdl_metadata", "cdl")]}
                    ],
                    "unresolved": [],
                },
            ),
        ]
        cfg = build_cfg(instructions)
        dynamic = [
            edge for edge in cfg["edges"] if edge["target"] == "external_8400"
        ]
        self.assertEqual(len(dynamic), 1)
        self.assertEqual(dynamic[0]["kind"], "dynamic")
        heuristic = [
            edge for edge in cfg["edges"] if edge["target"] == "external_8600"
        ]
        self.assertEqual(heuristic[0]["kind"], "heuristic")
        unresolved = [
            edge
            for edge in cfg["unresolved_edges"]
            if edge["source"] == "bb_snes_8200"
        ]
        self.assertEqual(len(unresolved), 1)
        self.assertEqual(unresolved[0]["kind"], "unresolved")
        self.assertTrue(unresolved[0]["unresolved"])
        self.assertEqual(
            {node["expression"] for node in cfg["unresolved_nodes"]},
            {"[$1234]", "($5678)"},
        )

    def test_cfg_jump_table_candidates(self) -> None:
        instructions = [
            _ins(
                0x8700,
                "jmp",
                length=2,
                control="computed",
                effects={
                    "jump_table": {
                        "targets": [0x8800, 0x8802],
                        "verified": True,
                    }
                },
                state={"target_expression": "table[$X]"},
            ),
            _ins(
                0x8900,
                "jmp",
                length=2,
                control="indirect_jump",
                targets=_resolved(0x8A00, 0x8A02),
            ),
        ]
        candidates = build_cfg(instructions)["jump_table_candidates"]
        self.assertEqual(len(candidates), 2)
        self.assertEqual(candidates[0]["targets"], ["0x8800", "0x8802"])
        self.assertEqual(candidates[0]["unresolved_expression"], "table[$X]")
        self.assertEqual(candidates[0]["evidence"][-1]["kind"], "emulator_metadata")
        self.assertEqual(candidates[1]["evidence"][-1]["kind"], "heuristic")

    def test_call_graph_tail_call_recursion_and_trace(self) -> None:
        functions = [_fn("main", 0x8000), _fn("util", 0x9000), _fn("rec", 0xA000)]
        instructions = [
            _ins(0x8000, "jsl", length=3, control="call", targets=_resolved(0x9000)),
            _ins(
                0x8003,
                "jmp",
                length=3,
                control="unconditional_branch",
                targets=_resolved(0xA000),
            ),
            _ins(0x9000, "jsl", length=3, control="call", targets=_resolved(0xA000)),
            _ins(0xA000, "jsl", length=3, control="call", targets=_resolved(0xA000)),
        ]
        trace = [
            contracts.trace_event(
                sequence=1,
                cpu="snes",
                address_value=0x9000,
                raw="22",
                decoded={"control_flow": "call"},
                control_target={"kind": "call", "address": 0xA000},
                evidence_records=[_ev("observed_runtime", "trace", sequence=1)],
            )
        ]
        graph = build_call_graph(functions, instructions, trace=trace)
        self.assertEqual(graph["schema"], "CallGraph")
        labels = {(edge["source"], edge["target"]): edge["label"] for edge in graph["edges"]}
        self.assertEqual(labels[("main", "util")], "call")
        self.assertEqual(labels[("main", "rec")], "tail_call")
        self.assertEqual(labels[("util", "rec")], "call")
        self.assertEqual(labels[("rec", "rec")], "call")
        util_rec = [
            edge
            for edge in graph["edges"]
            if edge["source"] == "util" and edge["target"] == "rec"
        ]
        self.assertEqual(util_rec[0]["kind"], "dynamic")
        self.assertEqual(
            graph["recursion"],
            [
                entry
                for entry in graph["recursion"]
                if entry["kind"] == "direct" and entry["functions"] == ["rec"]
            ],
        )
        self.assertTrue(
            any(edge["label"] == "return" for edge in graph["return_edges"])
        )
        self.assertEqual(build_call_graph(functions, instructions, trace=trace), graph)

    def test_call_graph_shared_blocks_multiple_entries_and_interrupts(self) -> None:
        functions = [
            _fn(
                "a",
                0x8000,
                ranges=[{"start": 0x8000, "end": 0x8010}],
                flags=["nmi"],
            ),
            _fn("b", 0x8000, ranges=[{"start": 0x8000, "end": 0x8010}]),
        ]
        graph = build_call_graph(functions, [_ins(0x8000), _ins(0x8001)])
        self.assertEqual(graph["multiple_entries"][0]["functions"], ["a", "b"])
        self.assertEqual(graph["multiple_entries"][0]["entry"], "0x8000")
        self.assertTrue(graph["shared_blocks"])
        self.assertEqual(graph["shared_blocks"][0]["functions"], ["a", "b"])
        self.assertTrue(
            any(
                edge["source"] == "interrupt_nmi" and edge["target"] == "a"
                for edge in graph["interrupt_edges"]
            )
        )

    def test_call_graph_unresolved_call_target(self) -> None:
        instructions = [
            _ins(
                0x8100,
                "jmp",
                length=2,
                control="call",
                state={"target_expression": "[$0042]"},
            )
        ]
        graph = build_call_graph([], instructions)
        self.assertEqual(len(graph["unresolved_edges"]), 1)
        unresolved = graph["unresolved_edges"][0]
        self.assertEqual(unresolved["kind"], "unresolved")
        self.assertTrue(unresolved["unresolved"])
        target_node = next(
            node for node in graph["nodes"] if node["id"] == unresolved["target"]
        )
        self.assertTrue(target_node["synthetic"])

    def test_export_graph_formats_are_deterministic(self) -> None:
        cfg = build_cfg(_cfg_fixture())
        json_text = export_graph(cfg, "json")
        self.assertEqual(json.loads(json_text), cfg)
        self.assertEqual(json_text, export_graph(cfg, "json"))
        dot_text = export_graph(cfg, "DOT")
        self.assertTrue(dot_text.startswith("digraph mesen_graph {"))
        self.assertIn('"bb_snes_8000" -> "bb_snes_8003"', dot_text)
        self.assertEqual(dot_text, export_graph(cfg, "dot"))
        mermaid_text = export_graph(cfg, "mermaid")
        self.assertTrue(mermaid_text.startswith("flowchart TD"))
        self.assertIn("-->|fallthrough|", mermaid_text)
        self.assertEqual(mermaid_text, export_graph(cfg, "mermaid"))
        with self.assertRaises(AnalysisError):
            export_graph(cfg, "svg")


class CrossReferenceTests(unittest.TestCase):
    def _index(self) -> dict:
        instructions = [
            _ins(
                0x8000,
                "lda",
                memory_access=[{"address": 0x0010, "access": "read", "space": "wram"}],
            ),
            _ins(
                0x8002,
                "sta",
                length=2,
                memory_access=[{"address": 0x2100, "access": "write"}],
            ),
            _ins(
                0x8004,
                "lda",
                length=2,
                memory_access=[{"address": 0x2140, "access": "read"}],
            ),
            _ins(0x8006, "jsl", length=3, control="call", targets=_resolved(0x9000)),
            _ins(
                0x8009,
                "lda",
                length=2,
                memory_access=[
                    {"unresolved_expression": "dp:$12+X", "access": "read"}
                ],
            ),
            _ins(0x9000, "rts", control="return"),
        ]
        cart = {
            "snapshot_id": "snap1",
            "regions": [
                contracts.memory_region(
                    name="WRAM", cpu="snes", start=0, end=0x1FFFF, space="wram"
                ),
                contracts.memory_region(
                    name="PPU",
                    cpu="snes",
                    start=0x2100,
                    end=0x21FF,
                    space="hardware",
                    hardware=True,
                ),
            ],
            "vectors": {"reset": {"address": 0xFFFC, "value": 0x8000}},
            "dma": [{"register_address": 0x4300, "target": 0x7E2000, "channel": 0}],
        }
        pointers = [
            {"address": 0x7000, "target": 0x8000, "table": "vectors", "cpu": "snes"},
            {"address": 0x7002, "target": 0x9000, "table": "vectors", "cpu": "snes"},
            {
                "address": 0x7004,
                "unresolved_expression": "ptr+$X",
                "table": "vectors",
                "cpu": "snes",
            },
        ]
        memory_reads = [
            {
                "address": 0x7E0100,
                "source": 0x8000,
                "cpu": "snes",
                "frame": 7,
                "snapshot_id": "snap1",
            },
            {"address": 0x2140, "source": 0x8004, "cpu": "snes"},
        ]
        return build_cross_references(
            instructions,
            functions=[_fn("main", 0x8000), _fn("util", 0x9000)],
            memory_reads=memory_reads,
            pointers=pointers,
            cart=cart,
        )

    def _refs(
        self, index: dict, *, source: int | None = None, target: int | None = None
    ) -> list[dict]:
        return [
            ref
            for ref in index["references"]
            if (source is None or contracts.parse_address(ref["source"]) == source)
            and (target is None or ref["target"] == contracts.hex_addr(target))
        ]

    def test_categories_scopes_spaces_and_unresolved_expression(self) -> None:
        index = self._index()
        self.assertEqual(index["schema"], "CrossReferenceIndex")
        self.assertTrue(
            all(ref["schema"] == "CrossReference" for ref in index["references"])
        )

        wram = self._refs(index, source=0x8000, target=0x10)
        self.assertEqual(len(wram), 1)
        self.assertEqual(wram[0]["category"], "wram_variable")
        self.assertEqual(wram[0]["scope"], "code_to_data")
        self.assertEqual(wram[0]["space"], "wram")
        self.assertEqual(wram[0]["function_id"], "main")
        self.assertEqual(wram[0]["access"], "read")

        hardware = self._refs(index, source=0x8002, target=0x2100)
        self.assertEqual(hardware[0]["category"], "hardware_register")
        self.assertEqual(hardware[0]["access"], "write")
        apu = self._refs(index, source=0x8004, target=0x2140)
        self.assertEqual(apu[0]["category"], "cpu_apu")
        self.assertEqual(apu[0]["space"], "apu")

        call = self._refs(index, source=0x8006, target=0x9000)
        self.assertEqual(call[0]["category"], "call")
        self.assertEqual(call[0]["scope"], "code_to_code")
        self.assertEqual(call[0]["access"], "exec")

        unresolved = self._refs(index, source=0x8009)
        self.assertEqual(len(unresolved), 1)
        self.assertIsNone(unresolved[0]["target"])
        self.assertEqual(unresolved[0]["unresolved_expression"], "dp:$12+X")
        self.assertIn(unresolved[0], index["unresolved_references"])

        read = self._refs(index, source=0x8000, target=0x7E0100)
        self.assertEqual(read[0]["category"], "wram_variable")
        self.assertEqual(read[0]["snapshot_id"], "snap1")
        self.assertTrue(
            any(
                evidence["kind"] == "observed_runtime" and evidence.get("frame") == 7
                for evidence in read[0]["evidence"]
            )
        )

        vector = self._refs(index, source=0xFFFC, target=0x8000)
        self.assertEqual(vector[0]["category"], "interrupt")
        self.assertEqual(vector[0]["scope"], "data_to_code")
        dma = self._refs(index, source=0x4300, target=0x7E2000)
        self.assertEqual(dma[0]["category"], "dma")
        self.assertEqual(dma[0]["access"], "read_write")
        self.assertEqual(build_cross_references([])["references"], [])
        self.assertEqual(self._index(), index)

    def test_pointer_tables_and_data_to_code(self) -> None:
        index = self._index()
        pointer = self._refs(index, source=0x7000, target=0x8000)
        self.assertEqual(pointer[0]["scope"], "data_to_code")
        self.assertEqual(pointer[0]["category"], "pointer_table")
        tables = [table for table in index["pointer_tables"] if table["table"] == "vectors"]
        self.assertEqual(len(tables), 1)
        self.assertEqual(tables[0]["stride"], 2)
        self.assertEqual(len(tables[0]["entries"]), 3)
        self.assertEqual(tables[0]["entries"][2]["target"], None)
        self.assertEqual(tables[0]["entries"][2]["unresolved_expression"], "ptr+$X")

    def test_query_filters_and_pagination(self) -> None:
        index = self._index()
        forward = query_cross_references(index, address="0x8000", direction="forward")
        self.assertTrue(
            all(contracts.parse_address(ref["source"]) == 0x8000 for ref in forward["items"])
        )
        reverse = query_cross_references(index, address=0x0010, direction="reverse")
        self.assertEqual(reverse["total"], 1)
        self.assertEqual(reverse["items"][0]["category"], "wram_variable")
        both = query_cross_references(index, address=0x8000)
        self.assertGreater(both["total"], forward["total"])
        self.assertEqual(
            both["items"],
            sorted(both["items"], key=lambda ref: contracts.parse_address(ref["source"])),
        )

        self.assertTrue(
            all(
                ref["access"] == "write"
                for ref in query_cross_references(index, access="write")["items"]
            )
        )
        self.assertTrue(
            all(
                ref["function_id"] == "main"
                for ref in query_cross_references(index, function_id="main")["items"]
            )
        )
        runtime = query_cross_references(index, evidence_kind="observed_runtime")
        self.assertEqual(runtime["total"], 2)
        self.assertTrue(
            all(
                ref["snapshot_id"] == "snap1"
                for ref in query_cross_references(index, snapshot_id="snap1")["items"]
            )
        )
        self.assertEqual(query_cross_references(index, cpu="spc")["total"], 0)
        self.assertEqual(query_cross_references(index, snapshot_id="other")["total"], 0)

        page = query_cross_references(index, offset=0, limit=1)
        self.assertEqual(len(page["items"]), 1)
        self.assertEqual(page["total"], len(index["references"]))
        self.assertEqual(page["next_offset"], 1)
        with self.assertRaises(AnalysisError):
            query_cross_references(index, direction="sideways")
        with self.assertRaises(AnalysisError):
            query_cross_references(index, limit=2000)

    def test_invalid_arguments_are_structured(self) -> None:
        with self.assertRaises(AnalysisError):
            build_cfg([{"address": True}])
        with self.assertRaises(AnalysisError):
            query_cross_references({}, address=object())
        with self.assertRaises(AnalysisError):
            build_cross_references([], functions=[{"entry": True}])

    def test_duplicate_addresses_and_unresolved_inputs(self) -> None:
        duplicate = [_ins(0x8200), _ins(0x8200)]
        cfg = build_cfg(duplicate)
        self.assertIn("duplicate instruction addresses were ignored", cfg["warnings"])
        self.assertEqual(len(cfg["basic_blocks"]), 1)
        index = build_cross_references(
            [],
            cart={
                "vectors": {"nmi": {"target": 0x8100}},
                "dma": [{"unresolved_expression": "dma[$X]"}],
            },
            pointers=[{"target": 0x8000}],
        )
        self.assertEqual(len(index["unresolved_inputs"]), 2)
        self.assertTrue(
            any(
                item["unresolved_expression"] == "dma[$X]"
                for item in index["unresolved_inputs"]
            )
        )


class GraphEdgeCaseTests(unittest.TestCase):
    def test_invalid_list_and_range_inputs(self) -> None:
        with self.assertRaises(AnalysisError):
            build_cfg("not a list")
        with self.assertRaises(AnalysisError):
            build_cfg([], functions="not a list")
        with self.assertRaises(AnalysisError):
            build_call_graph(
                [
                    {
                        "id": "bad",
                        "entry": 0x8000,
                        "ranges": [{"start": 0x9000, "end": 0x8000}],
                    }
                ],
                [],
            )

    def test_cfg_fallback_expressions_and_interrupt(self) -> None:
        raw = {
            "address": 0x8B00,
            "cpu": "snes",
            "mnemonic": "jmp",
            "control_flow": "indirect_jump",
            "operands": [0x1234],
            "length": 2,
        }
        cfg = build_cfg([raw, _ins(0x8C00, "brk", control="interrupt")])
        expressions = {node["expression"] for node in cfg["unresolved_nodes"]}
        self.assertIn("jmp 0x1234", expressions)
        self.assertIn("brk target not resolved", expressions)
        self.assertEqual(len(cfg["unresolved_edges"]), 2)

    def test_call_graph_callee_ids_trace_return_and_mutual_recursion(self) -> None:
        functions = [_fn("a", 0x9000, callees=["b", "0xA000"]), _fn("b", 0xA000)]
        instructions = [
            _ins(0x9000, "jsl", length=3, control="call", targets=_resolved(0xA000)),
            _ins(0xA000, "jsl", length=3, control="call", targets=_resolved(0x9000)),
            _ins(0x9100, "rts", control="return", targets=_resolved(0x9000)),
        ]
        trace = [
            contracts.trace_event(
                sequence=2,
                cpu="snes",
                address_value=0x9000,
                raw="60",
                decoded={"control_flow": "return"},
                control_target={"kind": "return", "address": 0xA000},
                evidence_records=[_ev("observed_runtime", "trace")],
            ),
            contracts.trace_event(
                sequence=3,
                cpu="snes",
                address_value=0xA000,
                raw="00",
                interrupt={"vector": 0xFFFE},
                evidence_records=[_ev("observed_runtime", "trace")],
            ),
        ]
        graph = build_call_graph(functions, instructions, trace=trace)
        self.assertTrue(
            any(entry["kind"] == "mutual" for entry in graph["recursion"])
        )
        self.assertTrue(
            any(
                edge["source"] == "a" and edge["target"] == "b"
                for edge in graph["call_edges"]
            )
        )
        self.assertTrue(
            any(
                edge["source"] == "a"
                and edge["target"] == "b"
                and edge["kind"] == "dynamic"
                for edge in graph["return_edges"]
            )
        )
        self.assertTrue(
            any(
                edge["source"] == "interrupt_FFFE" and edge["target"] == "b"
                for edge in graph["interrupt_edges"]
            )
        )

    def test_export_graph_synthetic_edges_and_invalid_graph(self) -> None:
        graph = {
            "edges": [
                {"source": "a-b", "target": "b", "kind": "static", "label": "x"},
                {
                    "source": "a-b",
                    "target": "b",
                    "kind": "unresolved",
                    "unresolved": True,
                    "label": "?",
                },
            ]
        }
        text = export_graph(graph, "mermaid")
        self.assertIn("a_b -->|x| b", text)
        self.assertIn("a_b -.->|?| b", text)
        with self.assertRaises(AnalysisError):
            export_graph([], "dot")


class CrossReferenceEdgeCaseTests(unittest.TestCase):
    def test_spc_regions_and_unknown_access_are_explicit(self) -> None:
        instructions = [
            _ins(
                0x0100,
                "lda",
                cpu="spc",
                memory_access=[{"address": 0x0200, "access": "read", "space": "aram"}],
            ),
            _ins(
                0x0101,
                "lda",
                cpu="spc",
                memory_access=[{"address": 0x00F2, "access": "read"}],
            ),
            _ins(
                0x0102,
                "sta",
                memory_access=[{"address": 0x600100, "access": "write"}],
            ),
            _ins(
                0x0104,
                "lda",
                memory_access=[{"address": 0x123400, "access": "weird"}],
            ),
        ]
        index = build_cross_references(instructions, cart={"cpu": "snes"})
        categories = [ref["category"] for ref in index["references"]]
        self.assertIn("aram_variable", categories)
        self.assertIn("hardware_register", categories)
        self.assertIn("sram_variable", categories)
        self.assertIn("memory_read", categories)
        self.assertTrue(any("unknown access kind" in item for item in index["warnings"]))

    def test_vector_list_auto_table_and_read_without_origin(self) -> None:
        index = build_cross_references(
            [],
            pointers=[
                {"address": 0x7100, "target": 0x8000},
                {"address": 0x7102, "target": 0x8100},
            ],
            memory_reads=[{"address": 0x1234, "space": "hardware"}],
            cart={"vectors": [{"name": "nmi", "address": 0xFFFA, "value": 0x8100}]},
        )
        auto_tables = [
            table
            for table in index["pointer_tables"]
            if table["table"].startswith("auto_")
        ]
        self.assertEqual(len(auto_tables), 1)
        self.assertEqual(auto_tables[0]["stride"], 2)
        vector = [
            ref for ref in index["references"] if ref["source"] == "0xFFFA"
        ]
        self.assertEqual(vector[0]["category"], "interrupt")
        read = [ref for ref in index["references"] if ref.get("space") == "hardware"]
        self.assertEqual(read[0]["source"], "0x1234")

    def test_dma_and_vector_expressions_without_targets(self) -> None:
        index = build_cross_references(
            [],
            cart={
                "dma": [
                    {
                        "register_address": 0x4302,
                        "unresolved_expression": "dma[$X]",
                    }
                ],
                "vectors": {
                    "irq": {
                        "address": 0xFFFE,
                        "unresolved_expression": "irq_vector+$X",
                    }
                },
            },
        )
        expressions = {
            ref.get("unresolved_expression") for ref in index["references"]
        }
        self.assertIn("dma[$X]", expressions)
        self.assertIn("irq_vector+$X", expressions)

    def test_unresolved_branch_interrupt_and_return_categories(self) -> None:
        instructions = [
            _ins(
                0x8000,
                "jmp",
                length=3,
                control="unconditional_branch",
                targets=_resolved(0x9000),
            ),
            _ins(
                0x8003,
                "bne",
                length=2,
                control="conditional_branch",
                targets={"resolved": [], "unresolved": ["rel+X"]},
            ),
            _ins(0x8005, "brk", control="interrupt", targets=_resolved(0x8200)),
            _ins(0x8200, "rts", control="return", targets=_resolved(0x8003)),
            _ins(0x9000, "rts", control="return"),
        ]
        index = build_cross_references(
            instructions, functions=[_fn("main", 0x8000), _fn("util", 0x9000)]
        )
        by_source = {
            ref["source"]: ref for ref in index["references"]
        }
        self.assertEqual(by_source["0x8000"]["kind"], "tail_call")
        self.assertEqual(
            by_source["0x8003"]["unresolved_expression"], "rel+X"
        )
        self.assertEqual(by_source["0x8005"]["category"], "interrupt")
        self.assertEqual(by_source["0x8200"]["category"], "return")


if __name__ == "__main__":
    unittest.main()
