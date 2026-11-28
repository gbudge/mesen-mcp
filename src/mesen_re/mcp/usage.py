"""Documented JSON-RPC examples for tool discovery and client documentation."""

from __future__ import annotations

import copy
from typing import Any


def _call(request_id: int, name: str, arguments: dict[str, Any], purpose: str) -> dict[str, Any]:
    return {
        "purpose": purpose,
        "request": {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    }


def usage_examples() -> list[dict[str, Any]]:
    """Return fresh worked examples covering every reverse-engineering group.

    Each ``tools/call`` example is validated against the registry by the unit
    tests, so documentation cannot drift into impossible argument shapes.
    """
    examples: list[dict[str, Any]] = [
        {
            "purpose": "Discover the advertised tool surface.",
            "request": {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        },
        _call(2, "capabilities_get", {}, "Inspect supported CPUs, mappings, traces, versions, and limitations."),
        _call(3, "analysis_create", {
            "session": "run1", "name": "smw-analysis", "cpu": "snes", "mapping": "lorom",
        }, "Create a project bound to a session or ROM."),
        _call(4, "analysis_snapshot", {
            "analysis_id": "an_demo", "label": "after-reset", "session": "run1",
        }, "Record deterministic inputs and evidence."),
        _call(5, "address_translate", {
            "analysis_id": "an_demo", "address": "0x008000", "direction": "logical_to_physical",
        }, "Translate an address with verified or explicitly inferred mapping."),
        _call(6, "memory_map", {
            "analysis_id": "an_demo", "cpu": "snes", "include_aliases": True, "limit": 50,
        }, "Read bounded MemoryRegion records."),
        _call(7, "disassemble", {
            "session": "run1", "analysis_id": "an_demo", "address": "0x008000", "length": 64,
        }, "Decode a bounded byte window into Instruction records."),
        _call(8, "disassemble_rom", {
            "analysis_id": "an_demo", "cpu": "snes", "mapping": "lorom",
            "offset": 0, "length": 256, "entry_points": ["0x008000"],
        }, "Decode ROM bytes from declared entry points."),
        _call(9, "disassemble_spc", {
            "analysis_id": "an_demo", "address": "0x0200", "length": 64,
        }, "Decode SPC700 code with SPC-specific state conventions."),
        _call(10, "disassembly_export", {
            "analysis_id": "an_demo", "output_name": "smw-disassembly", "format": "jsonl",
        }, "Write a managed disassembly artifact."),
        _call(11, "instruction_trace_start", {
            "session": "run1", "analysis_id": "an_demo", "cpu": "snes",
            "trigger": "address", "trigger_address": "0x008000", "frames": 30,
            "max_events": 512,
        }, "Start a bounded instruction trace."),
        _call(12, "instruction_trace_get", {
            "trace_id": "it_demo", "offset": 0, "limit": 25,
        }, "Read a bounded TraceEvent window."),
        _call(13, "instruction_trace_export", {
            "trace_id": "it_demo", "output_name": "smw-trace", "format": "jsonl",
        }, "Export a trace with hashes and dropped-event metadata."),
        _call(14, "function_discover", {
            "analysis_id": "an_demo", "cpu": "snes",
            "sources": ["cdl", "entry_points"], "entry_points": ["0x008000"],
        }, "Discover function candidates with explicit evidence."),
        _call(15, "function_analyse", {
            "function_id": "fn_demo", "levels": ["cfg", "stack"], "create_job": True,
        }, "Run bounded function analysis asynchronously."),
        _call(16, "control_flow_graph", {
            "function_id": "fn_demo", "format": "mermaid",
        }, "Render a CFG with unresolved edges retained."),
        _call(17, "call_graph", {
            "analysis_id": "an_demo", "root_function_id": "fn_demo", "depth": 2,
        }, "Traverse callers and callees to a fixed depth."),
        _call(18, "cross_references", {
            "analysis_id": "an_demo", "target": "0x008000", "limit": 50,
        }, "List bounded CrossReference records."),
        _call(19, "symbol_create", {
            "analysis_id": "an_demo", "kind": "function", "name": "Main", "address": "0x008000",
        }, "Add a user-supplied symbol with explicit evidence."),
        _call(20, "symbol_update", {
            "symbol_id": "sym_demo", "expected_revision": 1, "name": "GameMain",
        }, "Update a symbol with optimistic concurrency."),
        _call(21, "symbol_import", {
            "analysis_id": "an_demo",
            "symbols": [{"kind": "function", "name": "Main", "address": "0x008000"}],
            "strict": True,
        }, "Import bounded user-supplied symbols."),
        _call(22, "ir_generate", {
            "function_id": "fn_demo", "level": "typed", "unresolved_policy": "mark",
        }, "Lift a function to bounded contract IR."),
        _call(23, "decompile_function", {
            "function_id": "fn_demo", "language": "pseudo", "unresolved_policy": "annotate",
        }, "Produce annotated pseudo-C with no invented values."),
        _call(24, "coverage_get", {
            "analysis_id": "an_demo", "source": "merged", "kind": "executed", "limit": 50,
        }, "Read bounded coverage records with source semantics."),
        _call(25, "coverage_merge", {
            "analysis_id": "an_demo", "sources": ["cdl", "trace"], "mode": "union",
        }, "Merge declared coverage sources deterministically."),
        _call(26, "analysis_job_status", {
            "job_id": "job_demo", "include_events": True,
        }, "Poll a bounded job without blocking the MCP loop."),
        _call(27, "analysis_export", {
            "analysis_id": "an_demo", "output_name": "smw-analysis", "format": "json",
        }, "Export an analysis inside the server-owned state directory."),
    ]
    return copy.deepcopy(examples)


__all__ = ["usage_examples"]
