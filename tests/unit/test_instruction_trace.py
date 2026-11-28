"""Mock-backed tests for genuine instruction tracing and bridge hardening."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from mesen_re import contracts
from mesen_re.errors import AnalysisError
from mesen_re.trace import LuaBridgeBackend, TraceManager

REPO = Path(__file__).resolve().parents[2]
BRIDGE = REPO / "src" / "bridge.lua"


def _event(
    sequence: int = 1,
    *,
    pc: int = 0x008000,
    cycles: int = 100,
    truncated: bool = False,
    dropped: int = 0,
) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "cpu": "snes",
        "address": pc,
        "bytes": [0xEA, 0xEA],
        "bytes_truncated": truncated,
        "before_state": {"pc": pc, "a": 1, "p": 0x20, "c": True},
        "before_cycles": cycles,
        "before_frame": 7,
        "before_master_clock": 1000,
        "after_state": {"pc": pc + 2, "a": 1, "p": 0x20, "c": True},
        "after_cycles": cycles + 6,
        "after_frame": 7,
        "after_master_clock": 1006,
        "frame": 7,
        "cycle_before": cycles,
        "cycle_after": cycles + 6,
        "master_clock": 1006,
        "reads": [{
            "address": pc, "value": 0xEA, "memory_type": "snesMemory",
            "attribution": "unattributed", "evidence_kind": "emulator_metadata",
            "window": "single_instruction_step",
        }],
        "writes": [],
        "dropped_accesses": dropped,
        "step_boundary": "return",
        "limitations": ["memory callback accesses are unattributed emulator metadata within one step window"],
    }


def _step_response(
    sequence: int = 1,
    *,
    truncated: bool = False,
    dropped_events: int = 0,
    dropped: int = 0,
) -> dict[str, Any]:
    return {
        "schema": "InstrTraceStep",
        "trace_id": "it1",
        "event": _event(sequence, truncated=truncated, dropped=dropped),
        "event_count": sequence,
        "dropped_events": dropped_events,
        "capacity": 16,
        "active": True,
        "truncated": truncated or dropped > 0,
    }


def _start_response() -> dict[str, Any]:
    return {
        "schema": "InstrTraceStart", "trace_id": "it1", "cpu": "snes",
        "memory_type": "snesDebug", "active": True, "capacity": 16,
        "limitations": ["bounded bridge ring"],
        "backend": {"instruction_step": True, "memory_callback": True},
    }


class _MockBridge:
    def __init__(self, *, failures: dict[str, str] | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.failures = failures or {}
        self.steps: list[dict[str, Any]] = [_step_response(1)]

    def __call__(self, name: str, payload: str) -> Any:
        self.calls.append((name, payload))
        key = name
        if key in self.failures:
            return self.failures[key]
        if name == "INSTR_TRACE_START":
            return _start_response()
        if name == "INSTR_TRACE_STEP":
            return self.steps.pop(0) if self.steps else _step_response(len(self.calls))
        if name in ("INSTR_TRACE_STOP", "INSTR_TRACE_CANCEL"):
            return {"schema": "InstrTraceStop", "trace_id": "it1", "stopped": True, "active": False}
        if name == "INSTR_TRACE_STATUS":
            return {"schema": "InstrTraceStatus", "traces": []}
        if name == "INSTR_TRACE_READ":
            return {"schema": "InstrTraceRead", "events": [], "total": 0}
        raise AssertionError(f"unexpected mock command: {name}")


class _Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="a4-trace-")
        self.addCleanup(self.temp.cleanup)
        self.bridge = _MockBridge()
        self.backend = LuaBridgeBackend(self.bridge)
        self.manager = TraceManager(self.backend, self.temp.name)
        self.addCleanup(self._cleanup_manager)

    def _cleanup_manager(self) -> None:
        for trace_id in list(self.manager._traces):
            try:
                self.manager.delete(trace_id)
            except Exception:
                pass


class TestCommandProtocol(_Fixture):
    def test_exact_command_sequence_and_tab_payloads(self) -> None:
        self.manager.start("it1", "snes", "snesDebug", 16, 16, 8)
        self.manager.step("it1", 1)
        self.manager.status("it1")
        self.manager.stop("it1")
        self.manager.export("it1")
        self.manager.delete("it1")
        self.assertEqual(self.bridge.calls, [
            ("INSTR_TRACE_START", "it1\tsnes\tsnesDebug\t16\t16\t8"),
            ("INSTR_TRACE_STEP", "it1"),
            ("INSTR_TRACE_STATUS", "it1"),
            ("INSTR_TRACE_STOP", "it1"),
        ])

    def test_backend_has_no_socket_dependency_and_maps_bridge_errors(self) -> None:
        bridge = _MockBridge(failures={
            "INSTR_TRACE_START": "ERR\tunsupported_emulator_capability: emu.step(stepType.step) is unavailable",
        })
        backend = LuaBridgeBackend(bridge)
        with self.assertRaises(AnalysisError) as caught:
            backend.start("it1", "snes", "", 16, 8, 8)
        self.assertEqual(caught.exception.code, "unsupported_emulator_capability")
        self.assertEqual(bridge.calls[-1],
                         ("INSTR_TRACE_START", "it1\tsnes\t\t16\t8\t8"))

    def test_invalid_fields_never_reach_the_bridge(self) -> None:
        with self.assertRaises(contracts.ContractError):
            self.backend.start("it1", "snes", "bad\tname", 16, 8, 8)
        self.assertEqual(self.bridge.calls, [])


class TestBoundaryAndContractRecords(_Fixture):
    def test_contract_trace_event_has_exact_pre_post_boundaries(self) -> None:
        self.manager.start("it1")
        result = self.manager.step("it1", 1)
        event = result["data"]["events"][0]
        self.assertEqual(event["schema"], "TraceEvent")
        self.assertEqual(event["schema_version"], contracts.SCHEMA_VERSION)
        self.assertEqual(event["address"], "0x8000")
        self.assertEqual(event["bytes_hex"], "eaea")
        self.assertEqual(event["before"]["boundary"], "pre_execution")
        self.assertEqual(event["after"]["boundary"], "post_execution")
        self.assertEqual(event["before"]["pc"], "0x8000")
        self.assertEqual(event["after"]["pc"], "0x8002")
        self.assertEqual(event["cycle_before"], 100)
        self.assertEqual(event["cycle_after"], 106)
        self.assertEqual(event["decoded"]["mnemonic"], "unknown")
        self.assertEqual(event["decoded"]["address_mode"], "unknown")
        self.assertEqual(event["reads"][0]["attribution"], "unattributed")
        self.assertEqual(event["reads"][0]["evidence"][0]["kind"], "emulator_metadata")
        self.assertEqual(event["evidence"][0]["kind"], "observed_runtime")
        self.assertEqual(event["step"]["boundary"], "return")

    def test_artifact_is_bounded_jsonl_and_export_is_confined(self) -> None:
        self.manager.start("it1")
        self.manager.step("it1", 1)
        self.manager.stop("it1")
        exported = self.manager.export("it1")
        artifact = exported["data"]["artifact"]
        self.assertEqual(artifact["relative_path"], "instr-traces/it1.jsonl")
        self.assertEqual(artifact["mediaType"], "application/x-ndjson")
        path = Path(self.temp.name) / artifact["relative_path"]
        self.assertTrue(path.is_file())
        self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(artifact["sha256"], contracts.hash_bytes(path.read_bytes()))

    def test_pagination_is_bounded(self) -> None:
        self.manager.start("it1")
        self.bridge.steps = [_step_response(index) for index in range(1, 4)]
        self.manager.step("it1", 3)
        page = self.manager.get("it1", offset=1, limit=2)["data"]["page"]
        self.assertEqual(page["total"], 3)
        self.assertEqual([item["sequence"] for item in page["items"]], [2, 3])
        self.assertNotIn("next_offset", page)
        with self.assertRaises(contracts.ContractError):
            self.manager.get("it1", 0, 1001)


class TestTruncationAndCancellation(_Fixture):
    def test_backend_truncation_and_dropped_events_are_explicit(self) -> None:
        self.bridge.steps = [_step_response(1, truncated=True, dropped_events=3, dropped=2)]
        self.manager.start("it1")
        result = self.manager.step("it1", 1)
        self.assertEqual(result["status"], "partial")
        self.assertTrue(result["data"]["truncated"])
        self.assertGreaterEqual(result["data"]["dropped_events"], 3)
        self.assertEqual(result["data"]["events"][0]["step"]["dropped_accesses"], 2)
        stopped = self.manager.stop("it1")["data"]
        self.assertTrue(stopped["truncated"])

    def test_artifact_byte_cap_stops_writing_instead_of_growing(self) -> None:
        manager = TraceManager(self.backend, self.temp.name, max_artifact_bytes=64)
        manager.start("it1")
        self.bridge.steps = [_step_response(index) for index in range(1, 4)]
        result = manager.step("it1", 3)
        self.assertTrue(result["data"]["truncated"])
        self.assertEqual(result["data"]["events_written"] if "events_written" in result["data"] else 0, 0)
        self.assertGreater(result["data"]["dropped_events"], 0)
        manager.stop("it1")
        artifact = manager.export("it1")["data"]["artifact"]
        self.assertLessEqual(artifact["size"], 64)
        manager.delete("it1")

    def test_cancellation_flag_prevents_further_steps(self) -> None:
        self.manager.start("it1")
        cancelled = self.manager.cancel("it1")["data"]
        self.assertTrue(cancelled["cancelled"])
        self.assertFalse(cancelled["active"])
        step_calls = len([item for item in self.bridge.calls if item[0] == "INSTR_TRACE_STEP"])
        with self.assertRaises(AnalysisError) as caught:
            self.manager.step("it1", 1)
        self.assertEqual(caught.exception.code, "cancellation")
        self.assertEqual(len([item for item in self.bridge.calls if item[0] == "INSTR_TRACE_STEP"]), step_calls)

    def test_trace_count_cap_is_explicit(self) -> None:
        manager = TraceManager(self.backend, self.temp.name, max_traces=1)
        manager.start("it1")
        with self.assertRaises(AnalysisError) as caught:
            manager.start("it2")
        self.assertEqual(caught.exception.code, "resource_limit_exceeded")
        self.assertEqual(len([item for item in self.bridge.calls if item[0] == "INSTR_TRACE_START"]), 1)
        manager.delete("it1")


class TestBridgeHardeningSource(_Fixture):
    """Static source checks: Lua is executed only by the real-emulator probe."""

    def test_auth_handshake_and_no_commands_before_auth(self) -> None:
        source = BRIDGE.read_text(encoding="utf-8")
        self.assertIn('os.getenv("MESEN_MCP_TOKEN")', source)
        self.assertIn('peer:send("READY\\t" .. bridge_token .. "\\n")', source)
        self.assertLess(source.index('peer:send("READY\\t"'), source.index("confirm_authentication(auth_line)"))
        self.assertIn('line ~= "AUTH_OK"', source)
        self.assertIn('send_line("ERR\\tbridge authentication failed")', source)
        self.assertRegex(source, r"local function handle_command\(name, rest\)\s*\n\s*if not authenticated then")
        self.assertNotIn("command == bridge_token", source)

    def test_write_gate_and_bounded_capacities(self) -> None:
        source = BRIDGE.read_text(encoding="utf-8")
        self.assertIn('os.getenv("MESEN_ALLOW_WRITES") == "1"', source)
        self.assertGreaterEqual(source.count("writes are disabled by MESEN_ALLOW_WRITES"), 2)
        self.assertIn("MAX_ACTIVE_TRACES = 8", source)
        self.assertIn("MAX_SAVESTATES = 8", source)
        self.assertIn("SAVESTATE_TOTAL_BUDGET", source)
        self.assertIn("at most 8 active traces may be active", source)
        self.assertIn("at most 8 savestates may be active", source)

    def test_genuine_instruction_step_is_used(self) -> None:
        source = BRIDGE.read_text(encoding="utf-8")
        self.assertIn("pcall(emu.step, 1, emu.stepType.step, ct)", source)
        step_branch = source.split('name == "INSTR_TRACE_STEP"', 1)[1].split('elseif name == "INSTR_TRACE_STOP"', 1)[0]
        self.assertIn("emu.stepType.step", step_branch)
        self.assertNotIn("ppuFrame", step_branch)
        for name in ("INSTR_TRACE_START", "INSTR_TRACE_STEP", "INSTR_TRACE_STOP", "INSTR_TRACE_STATUS"):
            self.assertIn('name == "' + name + '"', source)
        self.assertIn("unsupported_emulator_capability: emu.step(stepType.step) is unavailable", source)
        self.assertNotIn("finish_instr_step()", step_branch)
        self.assertRegex(source, r'\n  if instr_step_pending then\n'
                                r'    instr_step_pending\.boundary = "code_break"\n'
                                r'    finish_instr_step\(\)\n'
                                r'    -- Match frame-step semantics: hold this boundary until the client\n'
                                r'    -- acknowledges it, then resume for the next queued request\.\n'
                                r'    wait_for_frame_ack\(\)\n')


if __name__ == "__main__":
    unittest.main()
