"""End-to-end facade tests: one bound service surface, deterministic evidence, jobs.

The fake plugin supplies only the transport facts the facade is allowed to use.
No emulator process, ROM asset, or network access is involved.
"""

from __future__ import annotations

import base64
import contextlib
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

from mesen_re.errors import AnalysisError
from mesen_re.mcp import get_tool_names
from mesen_re.services import ServiceFacade

from .test_mapping import make_rom


class FakeSession:
    def __init__(self, rom: Path) -> None:
        self.id = "default"
        self.console = "Snes"
        self.rom = str(rom)
        self.lock = threading.RLock()
        self.frame_break_waiting = False


class FakePlugin:
    """Minimal stdio-plugin surface needed by the analysis facade."""

    def __init__(self, state_dir: Path, rom: Path) -> None:
        self.state_dir = str(state_dir)
        self.lock = threading.Lock()
        self.session = FakeSession(rom)
        self.rom = rom
        self.trace_sequence = 0

    def _session_for(self, args: dict[str, Any]) -> FakeSession:
        if args.get("session") not in (None, "default", "*"):
            raise KeyError("unknown session")
        return self.session

    @contextlib.contextmanager
    def _locked_session(self, args: dict[str, Any] | None = None):
        session = self._session_for(args or {})
        with session.lock:
            yield session

    def _validate_rom(self, path: str) -> tuple[Path, str]:
        resolved = Path(path).resolve()
        if resolved != self.rom.resolve():
            raise ValueError("ROM is not allowlisted")
        return resolved, "Snes"

    def runtime_info(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"runtime": {"console": "Snes", "mapping": "lorom"}}

    def rom_info(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"rom_info": {"mapping": "lorom"}, "configured_rom_path": str(self.rom)}

    def cpu_state(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"state": {"e": 1, "p": 0x30, "pb": 0x00, "db": 0x00, "d": 0x0000}}

    def memory_dump(self, args: dict[str, Any]) -> dict[str, Any]:
        length = int(args["length"])
        return {"data_base64": base64.b64encode(bytes(length)).decode("ascii")}

    def cdl_get(self, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema": "CodeDataLogger", "schema_version": 1,
            "entries": [{"offset": 0x8000, "space": "logical", "flags": ["code"]}],
        }

    def _resume_and_call(self, session: FakeSession, name: str, payload: str) -> dict[str, Any]:
        del session
        if name == "INSTR_TRACE_START":
            return {"schema": "InstrTraceStart", "backend": "fake", "limitations": []}
        if name == "INSTR_TRACE_STEP":
            self.trace_sequence += 1
            sequence = self.trace_sequence
            return {
                "schema": "InstrTraceStep", "dropped_events": 0, "truncated": False,
                "event": {
                    "sequence": sequence, "cpu": "snes", "address": 0x8000 + sequence,
                    "bytes": [0xEA], "frame": 1, "cycle_before": 10, "cycle_after": 12,
                    "master_clock": 100, "before_state": {"pc": 0x8000 + sequence},
                    "after_state": {"pc": 0x8001 + sequence},
                    "reads": [], "writes": [], "step_boundary": "step", "limitations": [],
                },
            }
        if name == "INSTR_TRACE_STOP":
            return {"schema": "InstrTraceStop", "backend": "fake"}
        if name == "INSTR_TRACE_STATUS":
            return {"schema": "InstrTraceStatus", "backend": "fake", "traces": []}
        if name == "INSTR_TRACE_READ":
            return {"schema": "InstrTraceRead", "items": []}
        raise KeyError(f"unexpected bridge command: {name}")


class ServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.rom = root / "test.sfc"
        self.rom.write_bytes(make_rom(size=0x8000))
        self.plugin = FakePlugin(root, self.rom)
        self.facade = ServiceFacade(self.plugin)
        self.services = self.facade.services()

    def _analysis_id(self) -> str:
        result = self.services["analysis_create"](name="demo", rom_path=str(self.rom))
        self.assertEqual(result["schema"], "ToolResult")
        return str(result["data"]["id"])

    def _disassemble(self, analysis_id: str) -> dict[str, Any]:
        return self.services["disassemble_rom"](
            analysis_id=analysis_id,
            offset=0,
            length=32,
            state={"e": True},
            entry_points=[0x8000],
            limit=32,
            page_offset=0,
        )

    def test_trace_commands_use_session_lock_without_holding_global_lock(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        original = self.plugin._resume_and_call

        def observe(session, name, payload):
            entered.set()
            release.wait(4.0)
            return original(session, name, payload)

        self.plugin._resume_and_call = observe
        command = self.facade._trace_command(self.plugin.session)
        done = threading.Event()

        def invoke():
            command("INSTR_TRACE_START", "")
            done.set()

        worker = threading.Thread(target=invoke, daemon=True)
        worker.start()
        self.assertTrue(entered.wait(4.0))
        with self.plugin.lock:
            self.assertTrue(done.wait(0.0) is False)
        release.set()
        self.assertTrue(done.wait(4.0), "trace command did not complete")
        worker.join(timeout=4.0)
        self.assertFalse(worker.is_alive())

    def test_all_declared_re_tools_are_bound(self) -> None:
        names = get_tool_names()
        self.assertEqual(len(names), 43)
        self.assertEqual(set(self.services), set(names))
        self.assertTrue(all(callable(method) for method in self.services.values()))

    def test_disassembly_from_analysis_is_deterministic_and_evidenced(self) -> None:
        analysis_id = self._analysis_id()
        first = self._disassemble(analysis_id)
        second = self._disassemble(analysis_id)
        self.assertEqual(first["status"], "partial")
        self.assertEqual(first, second)
        self.assertEqual(first["data"]["total"], 1)
        instruction = first["data"]["items"][0]
        self.assertEqual(instruction["mnemonic"], "BRK")
        self.assertEqual(instruction["address"], "0x008000")
        self.assertEqual(instruction["state_context"]["processor_state"]["e"], 1)
        provenance = [item["kind"] for item in first["provenance"]]
        self.assertIn("user_supplied", provenance)
        self.assertTrue(first["limitations"])

    def test_boolean_flags_are_normalised_for_the_decoder(self) -> None:
        analysis_id = self._analysis_id()
        result = self.services["disassemble"](
            analysis_id=analysis_id,
            session="default",
            address=0x8000,
            length=4,
            cpu="snes",
            state={"e": True},
            limit=4,
        )
        self.assertEqual(result["data"]["total"], 1)
        self.assertEqual(result["data"]["items"][0]["mnemonic"], "BRK")

    def test_function_graph_ir_and_decompile_chain(self) -> None:
        analysis_id = self._analysis_id()
        self._disassemble(analysis_id)
        functions = self.services["function_discover"](
            analysis_id=analysis_id, sources=["entry_points"], entry_points=[0x8000], limit=10
        )
        self.assertGreater(functions["data"]["total"], 0)
        function_id = functions["data"]["items"][0]["id"]
        get_result = self.services["function_get"](analysis_id=analysis_id, function_id=function_id)
        self.assertEqual(get_result["data"]["schema"], "Function")
        self.assertEqual(self.services["function_list"](analysis_id=analysis_id, limit=1),
                         self.services["function_list"](analysis_id=analysis_id, limit=1))
        for name in ("function_disassemble", "function_analyse", "control_flow_graph",
                     "call_graph", "cross_references", "ir_generate", "decompile_function"):
            result = self.services[name](analysis_id=analysis_id, function_id=function_id, limit=10)
            self.assertEqual(result["schema"], "ToolResult", name)
            self.assertIsInstance(result["data"], dict, name)
        ir = self.services["ir_generate"](analysis_id=analysis_id, function_id=function_id)
        self.assertIn("ir", ir["data"])
        decompiled = self.services["decompile_function"](analysis_id=analysis_id, function_id=function_id)
        self.assertIn("code", decompiled["data"])
        for name, default in (("ir_export", "ir"), ("decompile_export", "decompile")):
            export = self.services[name](analysis_id=analysis_id, function_id=function_id,
                                         output_name=default)
            self.assertTrue(export["data"]["relative_path"].startswith("exports/"))

    def test_symbol_revisions_and_export_path_safety(self) -> None:
        analysis_id = self._analysis_id()
        created = self.services["symbol_create"](
            analysis_id=analysis_id, kind="function", name="boot", address=0x8000
        )
        symbol_id = created["data"]["id"]
        revision = int(created["data"]["revision"])
        with self.assertRaises(AnalysisError) as conflict:
            self.services["symbol_update"](
                symbol_id=symbol_id, expected_revision=revision + 1, name="stale"
            )
        self.assertEqual(conflict.exception.code, "revision_conflict")
        updated = self.services["symbol_update"](
            symbol_id=symbol_id, expected_revision=revision, comment="entry point"
        )
        self.assertEqual(updated["data"]["changed_fields"], ["comment"])
        self.assertEqual(self.services["symbol_get"](symbol_id=symbol_id)["data"]["comment"],
                         "entry point")
        with self.assertRaises(AnalysisError) as unsafe:
            self.services["symbol_export"](analysis_id=analysis_id, output_name="../escape.json")
        self.assertEqual(unsafe.exception.code, "invalid_arguments")

    def test_coverage_never_claims_execution_from_absent_records(self) -> None:
        analysis_id = self._analysis_id()
        self._disassemble(analysis_id)
        result = self.services["coverage_get"](analysis_id=analysis_id, source="cdl")
        self.assertEqual(result["data"]["records"]["total"], 0)
        self.assertTrue(any("zero records is not zero execution" in text
                            for text in result["limitations"]))
        merge = self.services["coverage_merge"](analysis_id=analysis_id, sources=["cdl"])
        self.assertEqual(merge["data"]["merged_count"], 0)
        self.assertTrue(merge["data"]["artifact"]["relative_path"].startswith("coverage_merge/"))
        with self.assertRaises(AnalysisError) as weighted:
            self.services["coverage_merge"](analysis_id=analysis_id, mode="weighted")
        self.assertEqual(weighted.exception.code, "unsupported_emulator_capability")

    def test_full_tool_surface_returns_bounded_contract_records(self) -> None:
        analysis_id = self._analysis_id()
        self.assertEqual(self.services["capabilities_get"](refresh=True)["data"]["schema"],
                         "Capabilities")
        self.assertEqual(self.services["analysis_status"](analysis_id=analysis_id,
                                                          include_jobs=True)["data"]["id"],
                         analysis_id)
        self.assertGreater(self.services["analysis_list"](limit=5)["data"]["total"], 0)
        first_snapshot = self.services["analysis_snapshot"](
            analysis_id=analysis_id, label="baseline", inputs={"stage": "baseline"}
        )
        second_snapshot = self.services["analysis_snapshot"](
            analysis_id=analysis_id, label="current", inputs={"stage": "baseline"}
        )
        snapshot_ids = [first_snapshot["data"]["id"], second_snapshot["data"]["id"]]
        compared = self.services["analysis_compare"](
            left_id=snapshot_ids[0], right_id=snapshot_ids[1], kind="snapshots"
        )
        self.assertEqual(compared["data"]["total"], 1)
        for fmt in ("json", "jsonl"):
            export = self.services["analysis_export"](
                analysis_id=analysis_id, output_name=f"analysis-{fmt}", format=fmt
            )
            self.assertTrue(export["data"]["relative_path"].startswith("exports/"))

        translated = self.services["address_translate"](
            analysis_id=analysis_id, address=0x8000, direction="logical_to_physical"
        )
        self.assertEqual(translated["data"]["schema"], "Address")
        memory = self.services["memory_map"](analysis_id=analysis_id, limit=10)
        self.assertGreater(memory["data"]["total"], 0)

        self._disassemble(analysis_id)
        for fmt in ("json", "jsonl", "txt"):
            exported = self.services["disassembly_export"](
                analysis_id=analysis_id, output_name=f"disassembly-{fmt}", format=fmt,
                address=0x8000, length=32,
            )
            self.assertTrue(exported["data"]["relative_path"].startswith("exports/"))
        started = self.services["instruction_trace_start"](
            session="default", analysis_id=analysis_id, frames=2, include_memory_access=True
        )
        trace_id = started["data"]["trace_id"]
        listed = self.services["instruction_trace_list"](analysis_id=analysis_id)
        self.assertGreater(listed["data"]["total"], 0)
        self.services["instruction_trace_get"](trace_id=trace_id, offset=0, limit=10)
        self.services["instruction_trace_stop"](trace_id=trace_id, reason="done")
        trace_export = self.services["instruction_trace_export"](trace_id=trace_id,
                                                                 output_name="trace")
        self.assertIn("artifact", trace_export["data"])
        self.services["instruction_trace_delete"](trace_id=trace_id, confirm=True)

        functions = self.services["function_discover"](
            analysis_id=analysis_id, sources=["entry_points"], entry_points=[0x8000]
        )
        function_id = functions["data"]["items"][0]["id"]
        self.services["control_flow_graph"](function_id=function_id, format="json")
        self.services["call_graph"](analysis_id=analysis_id, root_function_id=function_id)
        self.services["cross_references"](analysis_id=analysis_id, target=0x8000)

        inline = self.services["symbol_import"](
            analysis_id=analysis_id,
            symbols=[{"kind": "label", "name": "reset", "address": "0x008000"}],
            dry_run=True,
        )
        self.assertTrue(inline["data"]["dry_run"])
        imported = self.services["symbol_import"](
            analysis_id=analysis_id,
            symbols=[{"kind": "label", "name": "boot", "address": "0x008000"}],
        )
        self.assertEqual(imported["data"]["imported"], 1)
        for fmt in ("json", "jsonl", "csv", "sym"):
            symbols_export = self.services["symbol_export"](
                analysis_id=analysis_id, output_name=f"symbols-{fmt}", format=fmt
            )
            self.assertTrue(symbols_export["data"]["relative_path"].startswith("exports/"))
        self.services["symbol_list"](analysis_id=analysis_id, kind="label", name_prefix="b")

        ir = self.services["ir_generate"](function_id=function_id, level="canonical")
        self.assertIn("ir", ir["data"])
        self.services["ir_export"](function_id=function_id, output_name="ir-json", format="json")
        self.services["decompile_function"](function_id=function_id, language="c_like")
        self.services["decompile_export"](function_id=function_id, output_name="decompile-export",
                                          include_ir=True)
        coverage = self.services["coverage_get"](analysis_id=analysis_id, source="merged")
        self.assertEqual(coverage["data"]["schema"], "CoverageResult")
        self.services["coverage_merge"](analysis_id=analysis_id,
                                        sources=["cdl", "trace", "user"], mode="union",
                                        snapshot_ids=snapshot_ids)
        snes_state = self.facade._require_state(analysis_id)
        snes_instructions_before = list(snes_state.instructions)
        self.assertTrue(snes_instructions_before)
        spc = self.services["disassemble_spc"](analysis_id=analysis_id, address=0, length=16, limit=16)
        self.assertEqual(spc["data"]["schema"], "DisassemblyPage")
        self.assertEqual(list(snes_state.instructions), snes_instructions_before)

        transient = self._analysis_id()
        deleted = self.services["analysis_delete"](analysis_id=transient, confirm=True)
        self.assertTrue(deleted["data"]["deleted"])

    def test_release_session_purges_trace_cache_after_id_reuse(self) -> None:
        first = self.services["instruction_trace_start"](session="default", frames=1)
        first_trace_id = first["data"]["trace_id"]
        old_manager = self.facade._trace_managers["default"]

        released = self.facade.release_session("default")
        self.assertTrue(released["released"])
        self.assertIn(first_trace_id, released["traces_deleted"])
        self.assertNotIn("default", self.facade._trace_managers)

        with self.assertRaises(AnalysisError):
            self.services["instruction_trace_stop"](trace_id=first_trace_id)

        second = self.services["instruction_trace_start"](session="default", frames=1)
        second_trace_id = second["data"]["trace_id"]
        self.assertNotEqual(second_trace_id, first_trace_id)
        self.assertIsNot(self.facade._trace_managers["default"], old_manager)
        self.services["instruction_trace_stop"](trace_id=second_trace_id)
        self.services["instruction_trace_delete"](trace_id=second_trace_id, confirm=True)

    def test_option_paths_and_structured_errors(self) -> None:
        analysis_id = self._analysis_id()
        other_id = self._analysis_id()
        self._disassemble(analysis_id)
        self._disassemble(other_id)
        functions = self.services["function_discover"](
            analysis_id=analysis_id, sources=["cdl", "entry_points", "vectors"],
            entry_points=[0x8000], confidence_min=0, limit=10
        )
        function_id = functions["data"]["items"][0]["id"]

        other_functions = self.services["function_discover"](
            analysis_id=other_id, sources=["entry_points"], entry_points=[0x8000]
        )
        for kind in ("analyses", "coverage", "functions"):
            if kind == "functions":
                left_id = function_id
                right_id = other_functions["data"]["items"][0]["id"]
            else:
                left_id = analysis_id
                right_id = other_id
            result = self.services["analysis_compare"](
                left_id=left_id, right_id=right_id, kind=kind
            )
            self.assertEqual(result["data"]["total"], 1)
        with self.assertRaises(AnalysisError):
            self.services["analysis_compare"](left_id=analysis_id, right_id=other_id,
                                              kind="unsupported")
        first = self.services["analysis_snapshot"](analysis_id=analysis_id, label="first",
                                                   inputs={"stage": "one"})
        with self.assertRaises(AnalysisError) as stale:
            self.services["analysis_snapshot"](analysis_id=analysis_id, label="stale",
                                               inputs={"stage": "two"})
        self.assertEqual(stale.exception.code, "stale_snapshot")
        forced = self.services["analysis_snapshot"](analysis_id=analysis_id, label="forced",
                                                    inputs={"stage": "two"}, force=True)
        self.assertTrue(forced["data"]["stale_inputs_overridden"])
        self.assertEqual(self.services["analysis_export"](
            analysis_id=analysis_id, output_name="analysis-no-evidence",
            format="json", include_evidence=False
        )["data"]["schema"], "ManagedExport")
        with self.assertRaises(AnalysisError):
            self.services["analysis_delete"](analysis_id=analysis_id)

        with self.assertRaises(AnalysisError):
            self.services["address_translate"](
                analysis_id=analysis_id, address="0x000000", space="physical",
                direction="physical_to_logical"
            )
        with self.assertRaises(AnalysisError):
            self.services["address_translate"](analysis_id=analysis_id, address=0,
                                               direction="file_to_logical")
        self.assertEqual(self.services["memory_map"](
            analysis_id=analysis_id, include_aliases=False, include_hardware=False
        )["data"]["schema"], "Page")

        self.assertEqual(self.services["disassemble"](
            session="default", address=0x8000, length=4, limit=4,
            resolve_targets=False, include_evidence=False
        )["data"]["total"], 1)
        self.assertEqual(self.services["disassemble_rom"](
            session="default", mapping="lorom", offset=0, length=16, limit=16
        )["data"]["schema"], "DisassemblyPage")
        with self.assertRaises(AnalysisError):
            self.services["disassemble_rom"](analysis_id=analysis_id, offset=len(
                self.rom.read_bytes()
            ))
        unsupported_id = self._analysis_id()
        with self.assertRaises(AnalysisError):
            self.services["disassembly_export"](analysis_id=unsupported_id)
        self.assertEqual(self.services["disassembly_export"](
            analysis_id=analysis_id, output_name="disassembly-no-evidence",
            include_evidence=False, session="default"
        )["data"]["schema"], "ManagedExport")
        self.assertEqual(self.services["disassemble_spc"](
            session="default", address=0, length=8, limit=8
        )["data"]["schema"], "DisassemblyPage")

        with self.assertRaises(AnalysisError):
            self.services["instruction_trace_start"](session="default", trigger="address")
        with self.assertRaises(AnalysisError):
            self.services["instruction_trace_start"](session="default", drop_policy="discard")
        trace = self.services["instruction_trace_start"](session="default", frames=1)
        trace_id = trace["data"]["trace_id"]
        self.services["instruction_trace_get"](
            trace_id=trace_id, cpu="snes", include_raw=False, include_evidence=False
        )
        self.services["instruction_trace_list"](state="recording")
        with self.assertRaises(AnalysisError):
            self.services["instruction_trace_delete"](trace_id=trace_id)
        self.services["instruction_trace_stop"](trace_id=trace_id)
        self.services["instruction_trace_delete"](trace_id=trace_id, confirm=True)

        bounded = self.services["instruction_trace_start"](
            session="default", frames=1, max_events=8
        )
        bounded_id = bounded["data"]["trace_id"]
        summaries = self.services["instruction_trace_list"]()["data"]["items"]
        bounded_summary = next(item for item in summaries if item["trace_id"] == bounded_id)
        self.assertEqual(bounded_summary["capacity"], 8)
        self.services["instruction_trace_stop"](trace_id=bounded_id)
        self.services["instruction_trace_delete"](trace_id=bounded_id, confirm=True)

        self.services["function_list"](analysis_id=analysis_id, cpu="snes", sort="confidence")
        self.services["function_get"](function_id=function_id, include_evidence=False)
        self.services["function_disassemble"](function_id=function_id,
                                              include_bytes=False, resolve_targets=False)
        self.services["function_analyse"](function_id=function_id,
                                          levels=["cfg", "stack", "registers", "memory", "hardware"])
        self.services["control_flow_graph"](function_id=function_id, format="dot",
                                            include_evidence=True)
        self.services["call_graph"](analysis_id=analysis_id, root_function_id=function_id,
                                    depth=1, direction="callers")
        self.services["cross_references"](analysis_id=analysis_id, target=0x8000,
                                          cpu="snes", access="read", include_unresolved=False)
        with self.assertRaises(AnalysisError):
            self.services["function_get"](function_id="fn_unknown")

        created = self.services["symbol_create"](
            analysis_id=analysis_id, kind="variable", name="counter", address=0x2100,
            cpu="snes", space="logical", value=7, comment="test",
            evidence=[{"kind": "user_supplied", "source": "test"}]
        )
        symbol_id = created["data"]["id"]
        self.services["symbol_update"](
            symbol_id=symbol_id, expected_revision=int(created["data"]["revision"]),
            kind="constant", value="0x07", evidence=[]
        )
        with self.assertRaises(AnalysisError):
            self.services["symbol_update"](symbol_id=symbol_id,
                                           expected_revision=int(created["data"]["revision"]))
        self.services["symbol_delete"](symbol_id=symbol_id,
                                       expected_revision=int(created["data"]["revision"]) + 1,
                                       confirm=True)
        for fmt, text in (
            ("json", '[{"kind":"label","name":"a","address":"0x008000"}]'),
            ("jsonl", '{"kind":"label","name":"b","address":"0x008001"}\n'),
            ("csv", "kind,name,address\nlabel,c,0x008002\n"),
            ("sym", "d = 0x008003\n"),
        ):
            payload = base64.b64encode(text.encode("utf-8")).decode("ascii")
            imported = self.services["symbol_import"](analysis_id=analysis_id,
                                                      content_b64=payload, format=fmt,
                                                      strict=False, dry_run=True)
            self.assertTrue(imported["data"]["dry_run"])
        with self.assertRaises(AnalysisError):
            self.services["symbol_import"](analysis_id=analysis_id, format="xml",
                                           content_b64=base64.b64encode(b"x").decode("ascii"))
        with self.assertRaises(AnalysisError):
            self.services["symbol_import"](analysis_id=analysis_id, symbols=[], content_b64="")

        self.services["ir_generate"](function_id=function_id, level="optimized",
                                     unresolved_policy="fail", max_nodes=100)
        for fmt in ("json", "jsonl", "graphviz"):
            self.services["ir_export"](function_id=function_id, output_name=f"ir-{fmt}",
                                       format=fmt, include_evidence=False)
        self.services["decompile_function"](function_id=function_id, language="typescript",
                                            unresolved_policy="annotate", max_lines=100)
        with self.assertRaises(AnalysisError):
            self.services["decompile_function"](function_id=function_id, language="typescript",
                                                 unresolved_policy="fail", max_lines=100)
        for fmt in ("md", "json"):
            self.services["decompile_export"](function_id=function_id,
                                              output_name=f"decompile-{fmt}", format=fmt)
        with self.assertRaises(AnalysisError):
            self.services["decompile_export"](function_id=function_id, format="html")

        for source in ("cdl", "trace", "user", "merged"):
            self.services["coverage_get"](analysis_id=analysis_id, source=source,
                                          kind="executed", include_regions=False)
        self.services["coverage_merge"](analysis_id=analysis_id, mode="intersection",
                                        sources=["cdl", "trace"], note="test")
        self.assertEqual(first["data"]["schema"], "AnalysisSnapshot")

    def test_job_status_and_cancel_observe_cooperative_cancellation(self) -> None:
        analysis_id = self._analysis_id()
        started = threading.Event()

        def work(check: Any) -> dict[str, Any]:
            started.set()
            while True:
                check()
                time.sleep(0.001)

        job = self.facade._submit_job(analysis_id, "cooperative_test", work)
        self.assertTrue(started.wait(2.0))
        status = self.services["analysis_job_status"](job_id=job["id"], analysis_id=analysis_id)
        self.assertEqual(status["data"]["status"], "running")
        cancelled = self.services["analysis_job_cancel"](job_id=job["id"], reason="test cancel")
        self.assertEqual(cancelled["data"]["cancel_requested"], True)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            final = self.services["analysis_job_status"](job_id=job["id"], analysis_id=analysis_id,
                                                        include_events=True)
            if final["data"]["status"] == "cancelled":
                break
            time.sleep(0.005)
        self.assertEqual(final["data"]["status"], "cancelled")
        self.assertEqual(final["data"]["error"]["code"], "cancellation")
        self.assertIn("cancelled", final["data"]["payload"]["events"])

    def test_cancel_request_is_isolated_to_one_concurrent_job(self) -> None:
        analysis_id = self._analysis_id()
        entered = [threading.Event(), threading.Event()]
        cancel_release = threading.Event()
        survivor_release = threading.Event()

        def cancel_work(check: Any) -> dict[str, Any]:
            entered[0].set()
            cancel_release.wait(3.0)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                check()
                time.sleep(0.001)
            return {"finished": "unexpected"}

        def survivor_work(check: Any) -> dict[str, Any]:
            entered[1].set()
            survivor_release.wait(3.0)
            check()
            return {"finished": "survivor"}

        cancelled_job = self.facade._submit_job(
            analysis_id, "cancel_isolation", cancel_work
        )
        survivor_job = self.facade._submit_job(
            analysis_id, "cancel_isolation", survivor_work
        )
        self.assertTrue(all(event.wait(2.0) for event in entered))
        cancellation = self.services["analysis_job_cancel"](
            job_id=cancelled_job["id"], reason="isolated cancellation"
        )
        self.assertEqual(cancellation["data"]["cancel_requested"], True)
        cancel_release.set()
        survivor_release.set()

        job_ids = [str(cancelled_job["id"]), str(survivor_job["id"])]
        self._wait_terminal(job_ids, analysis_id, timeout=8.0)
        final_cancelled = self.services["analysis_job_status"](
            job_id=cancelled_job["id"], analysis_id=analysis_id, include_events=True
        )
        final_survivor = self.services["analysis_job_status"](
            job_id=survivor_job["id"], analysis_id=analysis_id, include_events=True
        )
        self.assertEqual(final_cancelled["data"]["status"], "cancelled")
        self.assertEqual(final_survivor["data"]["status"], "succeeded")
        self.assertIn("cancelled", final_cancelled["data"]["events"])
        self.assertNotIn("cancelled", final_survivor["data"]["events"])
        self.assertEqual(final_survivor["data"]["result"], {"finished": "survivor"})

    def _wait_terminal(self, job_ids: list[str], analysis_id: str, timeout: float = 4.0) -> None:
        deadline = time.monotonic() + timeout
        pending = set(job_ids)
        while pending and time.monotonic() < deadline:
            for job_id in tuple(pending):
                status = self.services["analysis_job_status"](
                    job_id=job_id, analysis_id=analysis_id
                )
                if status["data"]["status"] in {"succeeded", "failed", "cancelled", "timeout"}:
                    pending.remove(job_id)
            if pending:
                time.sleep(0.005)
        self.assertFalse(pending, f"jobs did not reach a terminal state: {sorted(pending)}")

    def test_job_status_uses_direct_index_when_project_scan_is_unavailable(self) -> None:
        analysis_id = self._analysis_id()
        job = self.facade._submit_job(analysis_id, "indexed_test", lambda check: {"done": True})
        with unittest.mock.patch.object(self.facade.store, "list_projects", return_value={"items": []}):
            result = self.services["analysis_job_status"](job_id=job["id"])
        self.assertEqual(result["data"]["job_id"], job["id"])
        self.assertEqual(result["data"]["analysis_id"], analysis_id)
        self._wait_terminal([job["id"]], analysis_id)

    def test_job_executor_reports_deadline_exceeded(self) -> None:
        analysis_id = self._analysis_id()
        entered = threading.Event()

        def work(check: Any) -> dict[str, Any]:
            entered.set()
            while True:
                check()
                time.sleep(0.001)

        with unittest.mock.patch("mesen_re.services._JOB_DEADLINE_SECONDS", 0.06):
            job = self.facade._submit_job(analysis_id, "deadline_test", work)
            self.assertTrue(entered.wait(2.0))
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                final = self.services["analysis_job_status"](job_id=job["id"], analysis_id=analysis_id)
                if final["data"]["status"] == "timeout":
                    break
                time.sleep(0.005)
        self.assertEqual(final["data"]["status"], "timeout")
        self.assertEqual(final["data"]["error"]["code"], "timeout")
        self.assertIn("timed_out", final["data"]["payload"]["events"])
        self.assertIn("queue_wait_seconds", final["data"]["payload"])
        self._wait_terminal([job["id"]], analysis_id)

    def test_job_deadline_includes_queue_wait(self) -> None:
        import queue as queue_module

        from mesen_re import services as services_module

        analysis_id = self._analysis_id()
        started = threading.Event()
        release = threading.Event()
        self.facade._job_queue = queue_module.Queue(maxsize=services_module._MAX_QUEUED_JOBS)
        self.facade._job_workers_started = True

        def blocker(check: Any) -> dict[str, Any]:
            del check
            started.set()
            release.wait(2.0)
            return {"done": True}

        with unittest.mock.patch("mesen_re.services._JOB_DEADLINE_SECONDS", 0.05):
            worker = threading.Thread(target=self.facade._job_worker_loop, daemon=True)
            worker.start()
            first = self.facade._submit_job(analysis_id, "blocker", blocker)
            self.assertTrue(started.wait(2.0))
            queued = self.facade._submit_job(
                analysis_id, "queued_until_expired", lambda check: {"done": True}
            )
            # The worker is occupied; queue wait alone consumes the second job's
            # deadline.  The blocker deliberately does not call check() while
            # held so its own deadline is not evaluated until release.
            time.sleep(0.08)
            release.set()
            final = None
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                status = self.services["analysis_job_status"](
                    job_id=queued["id"], analysis_id=analysis_id
                )["data"]["status"]
                if status in {"succeeded", "timeout", "failed"}:
                    final = self.services["analysis_job_status"](
                        job_id=queued["id"], analysis_id=analysis_id
                    )["data"]
                    break
                time.sleep(0.005)
            self.assertIsNotNone(final)
            self.assertEqual(final["status"], "timeout")
            self.assertEqual(final["error"]["code"], "timeout")
            self.assertGreaterEqual(final["payload"]["queue_wait_seconds"], 0.05)
        self._wait_terminal([first["id"], queued["id"]], analysis_id)

    def test_job_queue_is_bounded_and_rejects_overflow(self) -> None:
        import queue as queue_module

        from mesen_re import services as services_module

        analysis_id = self._analysis_id()
        self.facade._job_queue = queue_module.Queue(maxsize=1)
        release = threading.Event()
        entered = [threading.Event() for _ in range(services_module._MAX_ACTIVE_JOBS)]

        def work(_check: Any, index: int) -> dict[str, Any]:
            entered[index].set()
            release.wait(2.0)
            return {"index": index}

        submitted = []
        for index in range(services_module._MAX_ACTIVE_JOBS):
            submitted.append(
                self.facade._submit_job(
                    analysis_id, "queue_test", lambda check, i=index: work(check, i)
                )
            )
        for event in entered:
            self.assertTrue(event.wait(2.0))
        submitted.append(
            self.facade._submit_job(analysis_id, "queue_test", lambda check: {"queued": True})
        )
        try:
            with self.assertRaises(AnalysisError) as context:
                self.facade._submit_job(analysis_id, "queue_test", lambda check: {"overflow": True})
            self.assertEqual(context.exception.code, "resource_limit_exceeded")
        finally:
            release.set()
        self._wait_terminal([str(job["id"]) for job in submitted], analysis_id)

    def test_job_index_retention_is_bounded(self) -> None:
        analysis_id = self._analysis_id()
        submitted: list[str] = []
        with unittest.mock.patch("mesen_re.services._MAX_RETAINED_JOB_INDEX", 2):
            for index in range(5):
                job = self.facade._submit_job(
                    analysis_id, "retain_test", lambda check, i=index: {"index": i}
                )
                submitted.append(str(job["id"]))
                self._wait_terminal([submitted[-1]], analysis_id)
                self.assertLessEqual(len(self.facade._jobs), 2)
        status = self.services["analysis_job_status"](
            job_id=submitted[0], analysis_id=analysis_id
        )
        self.assertEqual(status["data"]["status"], "succeeded")

    def test_queued_job_survives_retention_pressure(self) -> None:
        import queue as queue_module

        from mesen_re import services as services_module

        analysis_id = self._analysis_id()
        self.facade._job_queue = queue_module.Queue(maxsize=services_module._MAX_QUEUED_JOBS)
        release = threading.Event()
        entered = [threading.Event() for _ in range(services_module._MAX_ACTIVE_JOBS)]

        def blocking(_check: Any, index: int) -> dict[str, Any]:
            entered[index].set()
            release.wait(2.0)
            return {"index": index}

        submitted: list[str] = []
        with unittest.mock.patch("mesen_re.services._MAX_RETAINED_JOB_INDEX", 2):
            for index in range(services_module._MAX_ACTIVE_JOBS):
                job = self.facade._submit_job(
                    analysis_id, "blocking", lambda check, i=index: blocking(check, i)
                )
                submitted.append(str(job["id"]))
            for event in entered:
                self.assertTrue(event.wait(2.0))
            queued = self.facade._submit_job(
                analysis_id, "queued", lambda check: {"queued": True}
            )
            queued_id = str(queued["id"])
            submitted.append(queued_id)
            for index in range(6):
                job = self.facade._submit_job(
                    analysis_id, "later", lambda check, i=index: {"index": i}
                )
                submitted.append(str(job["id"]))
            with unittest.mock.patch.object(
                self.facade.store, "list_projects", return_value={"items": []}
            ):
                status = self.services["analysis_job_status"](job_id=queued_id)
            self.assertEqual(status["data"]["job_id"], queued_id)
        release.set()
        self._wait_terminal(submitted, analysis_id, timeout=8.0)


if __name__ == "__main__":
    unittest.main()
