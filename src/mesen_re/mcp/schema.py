"""JSON Schema building blocks for the Mesen reverse-engineering tools.

The helpers in this module mirror ``server._tool`` without importing the server.
Every generated definition uses the same ``name`` / ``description`` /
``inputSchema`` / ``outputSchema`` / ``annotations`` shape, and every input
schema starts with the optional ``session`` argument used by the existing MCP
surface.  Argument validation is performed by ``validation.validate_tool_args``
outside this module; schemas therefore avoid JSON Schema keywords the validator
does not implement.
"""

from __future__ import annotations

import copy
from typing import Any

SAFE_NAME_PATTERN = r"^[A-Za-z0-9_.-]+$"
SESSION_PATTERN = r"^[A-Za-z0-9_.-]+$|^\*$"
ADDRESS_PATTERN = r"^(0[xX][0-9A-Fa-f]{1,16}|[0-9]{1,20})$"
B64_PATTERN = r"^[A-Za-z0-9+/]*={0,2}$"

MAX_ADDRESS = 0xFFFFFFFFFFFFFFFF
MAX_PAGE = 1000
MAX_BYTES = 4096
MAX_EXPORT_BYTES = 1024 * 1024

CPUS = ("snes", "spc", "nes", "pce", "gba")
CARTRIDGE_MAPPINGS = (
    "auto", "lorom", "hirom", "exlorom", "exhirom", "sa1", "spc7110", "sdd1", "other",
)
ACCESS_KINDS = ("read", "write", "exec", "read_write")
EVIDENCE_KINDS = (
    "observed_runtime", "emulator_metadata", "cdl_metadata", "static_deduction",
    "heuristic", "user_supplied", "unknown",
)
ANALYSIS_STATES = ("created", "running", "ready", "stale", "failed", "archived")
JOB_STATES = ("queued", "running", "succeeded", "failed", "cancelled", "timeout")
TRACE_STATES = ("recording", "stopped", "exported", "failed")
SYMBOL_KINDS = ("function", "label", "variable", "constant", "data", "table")
FUNCTION_DISCOVERY_SOURCES = ("cdl", "entry_points", "call_graph", "emulation", "heuristic")
FEATURE_NAMES = (
    "disassemble", "instruction_trace", "function_discovery", "ir_generate",
    "decompile", "coverage_merge", "symbol_import",
)

# Tools that change emulator, analysis, job, or managed-artifact state.  Exports
# are mutating because they write inside the server-owned state directory.
MUTATING_NAMES = frozenset({
    # Existing surface (kept identical to server.py for the merged registry).
    "session_start", "session_pause", "session_resume", "session_shutdown",
    "reset", "controller_input", "input_set", "frame_advance", "trace_frames",
    "savestate_create", "savestate_restore", "memory_write", "cpu_state_set",
    "watch_add", "watch_clear", "breakpoint_add", "breakpoint_clear",
    "trace_start", "trace_stop", "cdl_start", "cdl_stop", "cdl_export",
    "frame_export",
    # Reverse-engineering surface.
    "analysis_create", "analysis_snapshot", "analysis_export", "analysis_delete",
    "analysis_job_cancel", "disassembly_export", "instruction_trace_start",
    "instruction_trace_stop", "instruction_trace_export", "instruction_trace_delete",
    "function_discover", "function_analyse", "symbol_create", "symbol_update",
    "symbol_delete", "symbol_import", "symbol_export", "ir_generate", "ir_export",
    "decompile_function", "decompile_export", "coverage_merge",
})
DESTRUCTIVE_NAMES = frozenset({
    "session_shutdown", "reset", "analysis_delete", "analysis_job_cancel",
    "instruction_trace_delete", "symbol_delete",
})
IDEMPOTENT_NAMES = frozenset({
    # Existing read-only surface.
    "session_status", "screen_capture", "raw_screen", "runtime_info",
    "cpu_state", "console_state", "rom_info", "memory_read", "memory_dump",
    "watch_list", "breakpoint_list", "trace_list", "cdl_get", "input_get",
    "graphics_extract", "sound_extract",
    # Reverse-engineering read-only surface.
    "capabilities_get", "analysis_status", "analysis_list", "analysis_compare",
    "analysis_job_status", "address_translate", "memory_map", "disassemble",
    "disassemble_rom", "disassemble_spc", "instruction_trace_list",
    "instruction_trace_get", "function_list", "function_get", "function_disassemble",
    "control_flow_graph", "call_graph", "cross_references", "symbol_get",
    "symbol_list", "coverage_get",
})


def _fresh(spec: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(spec)


def session_property() -> dict[str, Any]:
    return {
        "type": "string",
        "minLength": 1,
        "maxLength": 64,
        "pattern": SESSION_PATTERN,
        "description": (
            "Named session to address; omit for the default active session. "
            "Pass '*' only where the tool documents an all-sessions operation."
        ),
    }


def address_property(description: str = "Address to inspect.") -> dict[str, Any]:
    return {
        "type": ["integer", "string"],
        "pattern": ADDRESS_PATTERN,
        "minimum": 0,
        "maximum": MAX_ADDRESS,
        "minLength": 1,
        "maxLength": 20,
        "description": description + " Integers or decimal/0x-prefixed strings are accepted; booleans are not.",
    }


def id_property(prefix: str, description: str) -> dict[str, Any]:
    return {
        "type": "string",
        "pattern": rf"^{prefix}_[A-Za-z0-9_-]{{1,64}}$",
        "description": description,
    }


def output_name_property(default: str) -> dict[str, Any]:
    return {
        "type": "string",
        "minLength": 1,
        "maxLength": 64,
        "pattern": SAFE_NAME_PATTERN,
        "default": default,
        "description": (
            "Safe filename for a managed artifact inside the server-owned state "
            "directory; paths, separators, and absolute names are never accepted."
        ),
    }


def page_properties(*, limit: int = 100) -> dict[str, Any]:
    return {
        "offset": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_ADDRESS,
            "default": 0,
            "description": "Zero-indexed starting position for bounded result paging.",
        },
        "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_PAGE,
            "default": limit,
            "description": f"Maximum number of records in this response (1..{MAX_PAGE}).",
        },
    }


def cpu_property(description: str) -> dict[str, Any]:
    return {
        "type": "string",
        "enum": list(CPUS),
        "description": description + " capabilities_get reports which CPUs actually have a backend.",
    }


def mapping_property(description: str) -> dict[str, Any]:
    return {
        "type": "string",
        "enum": list(CARTRIDGE_MAPPINGS),
        "description": description + " capabilities_get reports which mappings are supported.",
    }


def _tool(
    name: str,
    description: str,
    properties: dict[str, Any],
    required: list[str] | None = None,
) -> dict[str, Any]:
    """Return one tool definition with the existing server's annotation shape."""
    spec: dict[str, Any] = {
        "type": "object",
        "properties": {"session": session_property(), **{
            key: _fresh(value) for key, value in properties.items()
        }},
        "additionalProperties": False,
    }
    if required:
        spec["required"] = list(required)
    return {
        "name": name,
        "description": description,
        "inputSchema": spec,
        "outputSchema": {"type": "object"},
        "annotations": {
            "readOnlyHint": name not in MUTATING_NAMES,
            "destructiveHint": name in DESTRUCTIVE_NAMES,
            "idempotentHint": name in IDEMPOTENT_NAMES,
            "openWorldHint": False,
        },
    }


__all__ = [
    "ACCESS_KINDS", "ADDRESS_PATTERN", "ANALYSIS_STATES", "B64_PATTERN",
    "CARTRIDGE_MAPPINGS", "CPUS", "EVIDENCE_KINDS", "FEATURE_NAMES",
    "FUNCTION_DISCOVERY_SOURCES", "IDEMPOTENT_NAMES", "JOB_STATES",
    "MAX_ADDRESS", "MAX_BYTES", "MAX_EXPORT_BYTES", "MAX_PAGE",
    "MUTATING_NAMES", "SAFE_NAME_PATTERN", "SESSION_PATTERN",
    "SYMBOL_KINDS", "TRACE_STATES", "address_property", "cpu_property",
    "id_property", "mapping_property", "output_name_property", "page_properties",
    "session_property", "_tool",
]
