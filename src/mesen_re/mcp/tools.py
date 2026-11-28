"""Complete MCP tool registry for Mesen emulation and reverse engineering.

``TOOLS`` contains the preserved legacy emulator surface followed by the new
reverse-engineering surface.  A0 can either replace ``server.TOOLS`` with this
list or call :func:`merge_tools` with the existing list; do not blindly
concatenate ``TOOLS`` to ``server.TOOLS`` because that would duplicate names.

Definitions deliberately use only the JSON Schema keywords implemented by
``validation.validate_tool_args``: ``type`` (including a list of types),
``enum``, string length/pattern checks, numeric bounds, object
``additionalProperties``, and array item/length/uniqueness checks.
"""

from __future__ import annotations

from typing import Any

from ..contracts import ACCESS_KINDS
from .capabilities import CAPABILITIES_DESCRIPTION
from .schema import (
    ANALYSIS_STATES,
    B64_PATTERN,
    CPUS,
    FUNCTION_DISCOVERY_SOURCES,
    MAX_BYTES,
    MAX_EXPORT_BYTES,
    SYMBOL_KINDS,
    TRACE_STATES,
    _tool,
    address_property,
    cpu_property,
    id_property,
    mapping_property,
    output_name_property,
    page_properties,
)


def _bool(default: bool, description: str) -> dict[str, Any]:
    return {"type": "boolean", "default": default, "description": description}


def _enum(values: tuple[str, ...] | list[str], default: str | None, description: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "type": "string",
        "enum": list(values),
        "description": description,
    }
    if default is not None:
        result["default"] = default
    return result


def _string(
    *,
    default: str | None = None,
    min_length: int = 1,
    max_length: int = 256,
    pattern: str | None = None,
    description: str,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "type": "string",
        "minLength": min_length,
        "maxLength": max_length,
        "description": description,
    }
    if pattern is not None:
        result["pattern"] = pattern
    if default is not None:
        result["default"] = default
    return result


def _integer(
    *,
    default: int | None = None,
    minimum: int,
    maximum: int,
    description: str,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "type": "integer",
        "minimum": minimum,
        "maximum": maximum,
        "description": description,
    }
    if default is not None:
        result["default"] = default
    return result


def _bytes_length(default: int, description: str, *, maximum: int = MAX_BYTES) -> dict[str, Any]:
    return _integer(
        default=default, minimum=1, maximum=maximum,
        description=description + f" Bounded to 1..{maximum} bytes per call.",
    )


def _metadata_object(description: str) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": {"type": ["string", "integer", "number", "boolean"]},
        "description": description,
    }


_EVIDENCE_ARRAY = {
    "type": "array",
    "items": {
        "type": "object",
        "additionalProperties": {"type": ["string", "integer", "number", "boolean"]},
    },
    "maxItems": 64,
    "description": (
        "Optional user_supplied evidence records. A backend must preserve their "
        "source and never promote them to observed_runtime evidence."
    ),
}

# ---------------------------------------------------------------------------
# Preserved legacy emulator tools (names/schemas match the current server).
# ---------------------------------------------------------------------------

_ALL_BUTTONS = [
    "A", "B", "Down", "I", "II", "L", "Left", "R", "Right",
    "Select", "Start", "Up", "X", "Y",
]
_LEGACY_ADDRESS = {
    "type": "integer", "minimum": 0, "maximum": 0xFFFFFF,
    "description": "Address in the selected named memory region.",
}
_LEGACY_PORT = {
    "type": "integer", "minimum": 0, "maximum": 5, "default": 0,
    "description": "Controller port to address.",
}
_LEGACY_SUBPORT = {
    "type": "integer", "minimum": 0, "maximum": 7, "default": 0,
    "description": "Controller subport to address.",
}
_LEGACY_MEMORY_TYPES = sorted({
    "snesMemory", "snesWorkRam", "snesSaveRam", "snesPrgRom", "snesVideoRam",
    "snesSpriteRam", "snesCgRam", "snesRegister", "spcRam", "spcRom",
    "spcDspRegisters", "dspProgramRom", "dspDataRom", "dspDataRam",
    "nesMemory", "nesPpuMemory", "nesPrgRom", "nesChrRom", "nesInternalRam",
    "nesNametableRam", "nesPaletteRam", "nesSpriteRam", "nesSecondarySpriteRam",
    "pceMemory", "pcePrgRom", "pceWorkRam", "pceCdromRam", "pceCardRam",
    "pceAdpcmRam", "pceArcadeCardRam", "pceVideoRam", "pceSpriteRam", "pcePaletteRam",
    "gbaMemory", "gbaPrgRom", "gbaIntWorkRam", "gbaExtWorkRam",
})
_LEGACY_CDL_TYPES = sorted({
    "snesPrgRom", "nesPrgRom", "nesChrRom", "pcePrgRom", "gbaPrgRom",
})

LEGACY_TOOLS = [
    _tool(
        "session_start",
        "Launch a managed, headless MesenCE session for an allowlisted SNES, NES, PC Engine, or GBA ROM. Omit session to reuse the default session for the same ROM; pass a name to launch an isolated concurrent session.",
        {"rom_path": {"type": "string", "minLength": 1,
                      "description": "Absolute path under MESEN_ROM_ROOTS (.sfc, .smc, .nes, .fds, .pce, .sgx, .cue, .gba, or a bounded ZIP with one ROM)."},
         "hold": _bool(False, "Hold before the first frame so watches, breakpoints, CDL markers, and input latches can be armed before game code runs.")},
        ["rom_path"],
    ),
    _tool("session_status", "Report session state, ROM path, PID, frame, and console. Pass session='*' to list all managed sessions.", {}),
    _tool("screen_capture", "Capture the current rendered frame as an inline PNG image.", {}),
    _tool("raw_screen", "Read Mesen's console-output ARGB8888 buffer with dimensions, frame index, and SHA-256; this is not native PPU palette data.", {}),
    _tool(
        "frame_export",
        "Write the current console frame as a P6 RGB file inside the session's state directory and return its path, frame, and SHA-256. Never writes to an arbitrary caller-supplied path.",
        {"output_name": output_name_property("frame")},
    ),
    _tool("runtime_info", "Read console, region, clock rate, screen size, surface size, and observed input metadata. A separate read may advance frames.", {}),
    _tool("reset", "Reset the selected session using Mesen's reset API; invalidates in-memory save-state IDs.", {}),
    _tool("rom_info", "Read Mesen's ROM metadata for the selected session.", {}),
    _tool("console_state", "Read Mesen's full serialized scalar console state for the selected session.", {}),
    _tool(
        "controller_input",
        "Press named controller buttons for an exact bounded number of emulated frames, then release them.",
        {"buttons": {"type": "array", "items": {"type": "string", "enum": _ALL_BUTTONS}, "minItems": 1, "uniqueItems": True,
                     "description": "Named controller buttons to press for the requested frames."},
         "duration_frames": _integer(default=15, minimum=1, maximum=300, description="Exact number of emulated frames to hold the buttons."),
         "port": _LEGACY_PORT, "subport": _LEGACY_SUBPORT},
        ["buttons"],
    ),
    _tool(
        "input_set",
        "Set a persistent emulated controller latch for a port/subport. Use false values or an empty object to clear. This changes controller state, not program memory.",
        {"port": _LEGACY_PORT, "subport": _LEGACY_SUBPORT,
         "buttons": {"type": "object", "additionalProperties": {"type": "boolean"}, "description": "Controller button names mapped to pressed/released."}},
    ),
    _tool("input_get", "Read desired and polled input state for a port/subport.", {"port": _LEGACY_PORT, "subport": _LEGACY_SUBPORT}),
    _tool(
        "frame_advance",
        "Advance exact video frames, optionally resetting first. End-frame raw capture is fail-closed on boundary/frame mismatch; a breakpoint may stop the step early and is reported in the result.",
        {"frames": _integer(default=1, minimum=1, maximum=300, description="Exact emulated frames to advance."),
         "capture_raw": _bool(False, "Capture the ARGB8888 console buffer at the frame boundary."),
         "capture_mode": _enum(["end_frame", "code_break"], None, "Capture boundary; end_frame is the fail-closed default for raw capture."),
         "capture_bundle": _bool(False, "SNES only: capture full WRAM, VRAM, CGRAM, and OAM in the end-frame callback."),
         "reset": _bool(False, "Reset the session before stepping the requested frames.")},
    ),
    _tool(
        "trace_frames",
        "SNES only: read two selected work-RAM bytes and one OAM sprite's X/Y at consecutive end-frame events.",
        {"frames": _integer(minimum=1, maximum=300, description="Number of end-frame samples."),
         "x_address": _integer(minimum=0, maximum=131071, description="Work-RAM byte holding sprite X."),
         "y_address": _integer(minimum=0, maximum=131071, description="Work-RAM byte holding sprite Y."),
         "sprite_slot": _integer(minimum=0, maximum=127, description="OAM sprite slot to sample.")},
        ["frames", "x_address", "y_address", "sprite_slot"],
    ),
    _tool("trace_start", "Start a generic trace window with frame, master-clock, and CPU-cycle start markers for a CPU.",
          {"cpu_type": _enum(sorted(CPUS), None, "CPU whose trace markers are recorded.")}),
    _tool("trace_stop", "Stop a generic trace window and report elapsed frames, master clocks, and CPU cycles.",
          {"trace_id": _string(pattern=r"^t\d+$", description="Generic trace ID returned by trace_start.")}, ["trace_id"]),
    _tool("trace_list", "List active generic trace windows.", {}),
    _tool("savestate_create", "SNES only: create an in-memory save state valid until reset or shutdown.", {}),
    _tool("savestate_restore", "SNES only: restore an in-memory save state created in this session.",
          {"savestate_id": _string(description="Session-local save-state ID.")}, ["savestate_id"]),
    _tool("cpu_state", "Read serialized CPU registers for the selected CPU, defaulting to the console's main CPU.",
          {"cpu_type": _enum(sorted(CPUS), None, "CPU whose registers are read.")}),
    _tool(
        "cpu_state_set",
        "Opt-in state mutation: update CPU registers. Requires MESEN_ALLOW_WRITES=1.",
        {"cpu_type": _enum(sorted(CPUS), None, "CPU whose registers are updated."),
         "state": {"type": "object", "minProperties": 1,
                   "additionalProperties": {"type": ["boolean", "integer", "string"]},
                   "description": "Register values to update; never applied implicitly."}},
        ["state"],
    ),
    _tool(
        "memory_read",
        "Read up to 256 bytes from a named memory region of the selected console without modifying it.",
        {"memory_type": _enum(_LEGACY_MEMORY_TYPES, None, "Named Mesen memory region."),
         "address": _LEGACY_ADDRESS,
         "length": _integer(default=16, minimum=1, maximum=256, description="Byte count to read.")},
        ["memory_type", "address"],
    ),
    _tool(
        "memory_dump",
        "Export a read-only memory region as base64 with SHA-256 metadata, limited to 1 MiB per call.",
        {"memory_type": _enum(_LEGACY_MEMORY_TYPES, None, "Named Mesen memory region."),
         "address": {**_LEGACY_ADDRESS, "default": 0},
         "length": _integer(minimum=1, maximum=1024 * 1024, description="Byte count to export.")},
        ["memory_type", "length"],
    ),
    _tool(
        "memory_write",
        "Opt-in state mutation: write bytes to a named memory region. Requires MESEN_ALLOW_WRITES=1.",
        {"memory_type": _enum(_LEGACY_MEMORY_TYPES, None, "Named Mesen memory region."),
         "address": _LEGACY_ADDRESS,
         "bytes": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255},
                   "minItems": 1, "maxItems": 4096, "description": "Byte values to write."}},
        ["memory_type", "address", "bytes"],
    ),
    _tool(
        "graphics_extract",
        "SNES only: export VRAM, CGRAM, and OAM bytes plus a decoded PNG atlas of 8x8 planar tiles.",
        {"bpp": {"type": "integer", "enum": [2, 4, 8], "default": 4, "description": "Bits per pixel for the tile atlas."},
         "palette_index": _integer(default=0, minimum=0, maximum=15, description="CGRAM palette index."),
         "columns": _integer(default=16, minimum=1, maximum=64, description="Tile columns in the atlas.")},
    ),
    _tool("sound_extract", "SNES only: export a standard SPC v0.30 snapshot and BRR samples referenced by active DSP voices.", {}),
    _tool(
        "watch_add",
        "Watch a bounded memory range for reads, writes, or instruction fetches; records up to 256 hits.",
        {"memory_type": _enum(_LEGACY_MEMORY_TYPES, None, "Named Mesen memory region."),
         "address": _LEGACY_ADDRESS,
         "length": _integer(default=1, minimum=1, maximum=256, description="Bytes in the watched range."),
         "access": _enum(["read", "write", "exec"], "write", "Access type that triggers the watch.")},
        ["memory_type", "address"],
    ),
    _tool("watch_list", "List active memory watches and their bounded event history.", {}),
    _tool("watch_clear", "Remove one memory watch, or all watches and events when watch_id is omitted.",
          {"watch_id": _string(pattern=r"^w\d+$", description="Watch ID to remove.")}),
    _tool(
        "breakpoint_add",
        "Add a bounded memory breakpoint. A hit can make frame_advance stop early and return breakpoint_hit.",
        {"memory_type": _enum(_LEGACY_MEMORY_TYPES, None, "Named Mesen memory region."),
         "address": _LEGACY_ADDRESS,
         "length": _integer(default=1, minimum=1, maximum=4096, description="Bytes in the breakpoint range."),
         "access": _enum(["read", "write", "exec"], "exec", "Access type that triggers the breakpoint."),
         "cpu_type": _enum(sorted(CPUS), None, "CPU to instrument.")},
        ["memory_type", "address"],
    ),
    _tool("breakpoint_list", "List active breakpoints and their bounded event history.", {}),
    _tool("breakpoint_clear", "Remove one breakpoint, or all breakpoints and events when breakpoint_id is omitted.",
          {"breakpoint_id": _string(pattern=r"^b\d+$", description="Breakpoint ID to remove.")}),
    _tool("cdl_start", "Mark the session's CDL coverage window as active. Mesen collects CDL continuously; this does not enable or disable its logger.", {}),
    _tool("cdl_stop", "Mark the session's CDL coverage window as inactive. Mesen keeps collecting internally.", {}),
    _tool(
        "cdl_get",
        "Read a zero-indexed window of Mesen's code/data logger table. Flags are emulator-collected metadata, not proof of execution; NES CHR bit 0 means drawn, not CPU code.",
        {"memory_type": _enum(_LEGACY_CDL_TYPES, None, "PRG or CHR region to read."),
         "offset": _integer(default=0, minimum=0, maximum=0xFFFFFF, description="Zero-indexed byte offset into the CDL table."),
         "length": _integer(default=256, minimum=1, maximum=4 * 1024 * 1024, description="Window length in bytes.")},
    ),
    _tool(
        "cdl_export",
        "Export the full CDL table for a PRG/CHR region as JSON inside the server-owned state directory. Never writes to an arbitrary caller-supplied path.",
        {"memory_type": _enum(_LEGACY_CDL_TYPES, None, "PRG or CHR region to export."),
         "output_name": output_name_property("cdl")},
    ),
    _tool("session_pause", "Release controller buttons and pause the selected managed Mesen process.", {}),
    _tool("session_resume", "Resume the selected managed Mesen process.", {}),
    _tool("session_shutdown", "Stop only Mesen processes owned by this server. Pass session='*' to stop all sessions.", {}),
]

# ---------------------------------------------------------------------------
# New reverse-engineering tools.
# ---------------------------------------------------------------------------

_ANALYSIS_ID = id_property("an", "Analysis project ID owning the requested data.")
_JOB_ID = id_property("job", "Bounded analysis job ID.")
_TRACE_ID = id_property("it", "Instruction-trace ID.")
_FUNCTION_ID = id_property("fn", "Function ID within an analysis project.")
_SYMBOL_ID = id_property("sym", "Symbol ID within an analysis project.")
_SNAPSHOT_ID = id_property("snap", "Analysis snapshot ID.")
_PAGE = page_properties()
_SMALL_PAGE = page_properties(limit=50)
_OFFSET_LIMIT = {**_PAGE}
_FORMAT_JSON = _enum(["json", "jsonl"], "json", "Structured export format.")
_FORMAT_TRACE = _enum(["json", "jsonl", "csv"], "jsonl", "Bounded trace export format.")
_FORMAT_SYMBOL = _enum(["json", "jsonl", "csv", "sym"], "json", "Symbol exchange format.")
_PROCESSOR_STATE = _metadata_object(
    "CPU-specific decoder state (for example m, x, e, pb, db for the 65C816 or p, dp for the SPC700). Missing required state must fail explicitly."
)

RE_TOOLS = [
    _tool("capabilities_get", CAPABILITIES_DESCRIPTION, {
        "include_unsupported": _bool(True, "Include explicit unsupported CPUs, mappings, and features."),
        "refresh": _bool(False, "Re-read emulator metadata instead of using the last cached announcement."),
    }),
    _tool(
        "analysis_create",
        "Create an analysis project bound to a ROM or emulator session. The result is a ToolResult carrying provenance and bounded limits.",
        {"name": _string(min_length=1, max_length=128, description="Client-supplied project name; not a filesystem path."),
         "rom_path": _string(min_length=1, max_length=1024, description="Optional absolute ROM path under MESEN_ROM_ROOTS for offline analysis."),
         "cpu": cpu_property("CPU whose code is analysed; omit to infer it from the session or ROM header."),
         "mapping": mapping_property("Cartridge mapping supplied by the client or inferred from the header."),
         "metadata": _metadata_object("Optional client metadata; never treated as evidence."),
         "evidence": _EVIDENCE_ARRAY},
        ["name"],
    ),
    _tool(
        "analysis_status",
        "Report an analysis project's state, source identity, input hash, job summary, and explicit limitations.",
        {"analysis_id": _ANALYSIS_ID,
         "include_jobs": _bool(False, "Include a bounded summary of recent jobs for this project.")},
        ["analysis_id"],
    ),
    _tool(
        "analysis_list",
        "List analysis projects with bounded paging; never returns unbounded in-memory result sets.",
        {"state": _enum(ANALYSIS_STATES, None, "Filter by analysis state."), **_PAGE},
    ),
    _tool(
        "analysis_snapshot",
        "Record a deterministic snapshot of analysis inputs and evidence for later comparison; stale inputs must be reported, not silently reused.",
        {"analysis_id": _ANALYSIS_ID,
         "label": _string(min_length=1, max_length=128, description="Stable client label for the snapshot."),
         "inputs": _metadata_object("Input values to hash; omit to capture the project's current declared inputs."),
         "note": _string(min_length=0, max_length=2048, description="Optional human note; user-supplied only."),
         "force": _bool(False, "Allow a snapshot even when current inputs differ from the project baseline."),
         "evidence": _EVIDENCE_ARRAY},
        ["analysis_id", "label"],
    ),
    _tool(
        "analysis_compare",
        "Compare two snapshots, analyses, functions, or coverage sets and report differences with their evidence and confidence.",
        {"left_id": _string(min_length=1, max_length=96, description="Left snapshot, analysis, function, or coverage ID."),
         "right_id": _string(min_length=1, max_length=96, description="Right snapshot, analysis, function, or coverage ID."),
         "kind": _enum(["snapshots", "analyses", "functions", "coverage"], "snapshots", "Kind of records being compared."),
         **_SMALL_PAGE},
        ["left_id", "right_id"],
    ),
    _tool(
        "analysis_export",
        "Export an analysis project as JSON inside the server-owned state directory, including evidence and limitations.",
        {"analysis_id": _ANALYSIS_ID,
         "output_name": output_name_property("analysis"),
         "format": _FORMAT_JSON,
         "include_evidence": _bool(True, "Include evidence records in the exported document.")},
        ["analysis_id"],
    ),
    _tool(
        "analysis_delete",
        "Delete an analysis project and its managed artifacts. Requires confirm=true; this is destructive and cannot be undone.",
        {"analysis_id": _ANALYSIS_ID,
         "confirm": _bool(False, "Must be true before any project or artifact is removed.")},
        ["analysis_id"],
    ),
    _tool(
        "analysis_job_status",
        "Read the state, progress, deadline, cancellation reason, and structured errors of one bounded analysis job.",
        {"job_id": _JOB_ID,
         "analysis_id": _ANALYSIS_ID,
         "include_events": _bool(False, "Include a bounded tail of job progress events.")},
        ["job_id"],
    ),
    _tool(
        "analysis_job_cancel",
        "Request cancellation of one analysis job. Cancellation is explicit and reports a cancellation StructuredError.",
        {"job_id": _JOB_ID,
         "reason": _string(min_length=0, max_length=256, description="Optional client reason for cancellation.")},
        ["job_id"],
    ),
    _tool(
        "address_translate",
        "Translate an address between logical, physical, file, and ROM/RAM spaces using verified emulator mapping or an explicit header inference; never guess silently.",
        {"address": address_property("Address to translate."),
         "analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU whose address space is used."),
         "space": _enum(["logical", "physical", "file", "rom", "ram"], "logical", "Address space of the supplied address."),
         "direction": _enum(["logical_to_physical", "physical_to_logical", "file_to_logical", "logical_to_file"], "logical_to_physical", "Translation direction."),
         "mapping": mapping_property("Override the detected cartridge mapping.")},
        ["address"],
    ),
    _tool(
        "memory_map",
        "List bounded MemoryRegion records for an analysis or session, including aliases, hardware regions, and mapping provenance.",
        {"analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU whose memory map is listed."),
         "include_aliases": _bool(True, "Include mirror/alias ranges."),
         "include_hardware": _bool(True, "Include hardware register ranges."),
         **_SMALL_PAGE},
    ),
    _tool(
        "disassemble",
        "Decode a bounded byte window into contract Instruction records. Ambiguous processor state and invalid boundaries must fail explicitly.",
        {"address": address_property("First instruction address."),
         "session": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": r"^[A-Za-z0-9_.-]+$",
                     "description": "Named emulator session providing the bytes; omit for offline analysis input."},
         "analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU whose instruction set is used."),
         "length": _bytes_length(256, "Number of source bytes to decode."),
         "state": _PROCESSOR_STATE,
         "resolve_targets": _bool(True, "Resolve branch and jump targets when evidence permits."),
         "include_evidence": _bool(True, "Attach evidence records to each instruction."),
         **_PAGE},
        ["address"],
    ),
    _tool(
        "disassemble_rom",
        "Decode a bounded ROM range using a declared mapping and entry points. Flags are candidates unless backed by CDL or runtime evidence.",
        {"analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU whose instruction set is used."),
         "mapping": mapping_property("Cartridge mapping used to locate the range."),
         "offset": _integer(default=0, minimum=0, maximum=MAX_EXPORT_BYTES, description="File-relative byte offset."),
         "length": _bytes_length(MAX_BYTES, "Number of ROM bytes to decode."),
         "entry_points": {"type": "array", "items": address_property("Entry point address."), "maxItems": 256,
                          "description": "Known entry points used to seed exact instruction boundaries."},
         "state": _PROCESSOR_STATE,
         "exact_boundaries_only": _bool(True, "Fail on ambiguous starts instead of guessing boundaries."),
         "page_offset": _integer(default=0, minimum=0, maximum=1000,
                                 description="Zero-indexed starting position for result paging."),
         "limit": _integer(default=100, minimum=1, maximum=1000,
                           description="Maximum number of disassembled instructions in this response.")},
    ),
    _tool(
        "disassemble_spc",
        "Decode SPC700 code from a session SPC RAM or an analysis snapshot with SPC-specific DSP state recorded separately.",
        {"address": address_property("SPC700 program address (16-bit)."),
         "analysis_id": _ANALYSIS_ID,
         "length": _bytes_length(256, "Number of SPC RAM bytes to decode.", maximum=4096),
         "dsp_state": _metadata_object("Optional SPC/DSP register context; never inferred silently."),
         "resolve_targets": _bool(True, "Resolve SPC branch and call targets."),
         **_PAGE},
        ["address"],
    ),
    _tool(
        "disassembly_export",
        "Export bounded decoded instructions as a managed artifact inside the state directory.",
        {"analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU filter for exported instructions."),
         "address": address_property("Optional first address to export."),
         "length": _bytes_length(4096, "Optional byte window to export."),
         "output_name": output_name_property("disassembly"),
         "format": _enum(["json", "jsonl", "txt"], "jsonl", "Disassembly export format."),
         "include_evidence": _bool(True, "Include evidence records in the export.")},
    ),
    _tool(
        "instruction_trace_start",
        "Start a bounded instruction trace with explicit event limits and frame/clock/cycle markers. Tracing is opt-in and fails closed when a backend cannot honour the limits.",
        {"session": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": r"^[A-Za-z0-9_.-]+$",
                     "description": "Named session to trace; omit for the default session."},
         "analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU to trace."),
         "label": _string(min_length=1, max_length=128, description="Client label for the trace."),
         "trigger": _enum(["immediate", "breakpoint", "address", "frame"], "immediate", "When the trace starts recording."),
         "trigger_address": address_property("Address or breakpoint used by the address/breakpoint trigger."),
         "frames": _integer(default=1, minimum=1, maximum=300, description="Exact emulated frames to record."),
         "max_events": _integer(default=1024, minimum=1, maximum=1024, description="Hard cap on retained trace events; capacity is at most 1024."),
         "include_state": _bool(True, "Record before/after CPU state with explicit boundaries."),
         "include_memory_access": _bool(False, "Record reads and writes; increases event size."),
         "drop_policy": _enum(["fail_closed"], "fail_closed", "Behaviour when max_events is reached; events are never silently discarded.")},
    ),
    _tool(
        "instruction_trace_stop",
        "Stop an instruction trace and return its bounded summary, frame/clock/cycle span, and dropped-event count.",
        {"trace_id": _TRACE_ID,
         "reason": _string(min_length=0, max_length=256, description="Optional client reason for stopping.")},
        ["trace_id"],
    ),
    _tool(
        "instruction_trace_list",
        "List instruction traces with bounded paging and explicit states; no trace data is returned here.",
        {"analysis_id": _ANALYSIS_ID,
         "state": _enum(TRACE_STATES, None, "Filter by trace state."),
         **_SMALL_PAGE},
    ),
    _tool(
        "instruction_trace_get",
        "Read a bounded window of TraceEvent records from a stopped or recording trace with its reported frame identity.",
        {"trace_id": _TRACE_ID,
         "cpu": cpu_property("Optional CPU filter for trace events."),
         "include_raw": _bool(True, "Include bytes_b64 and bytes_hex for each event."),
         "include_evidence": _bool(True, "Include evidence records for each event."),
         **_PAGE},
        ["trace_id"],
    ),
    _tool(
        "instruction_trace_export",
        "Export a bounded instruction trace to a managed artifact with its hashes and dropped-event metadata.",
        {"trace_id": _TRACE_ID,
         "output_name": output_name_property("trace"),
         "format": _FORMAT_TRACE,
         "include_evidence": _bool(True, "Include evidence records in the export.")},
        ["trace_id"],
    ),
    _tool(
        "instruction_trace_delete",
        "Delete a trace and its managed artifact. Requires confirm=true; this is destructive.",
        {"trace_id": _TRACE_ID,
         "confirm": _bool(False, "Must be true before any trace or artifact is removed.")},
        ["trace_id"],
    ),
    _tool(
        "function_discover",
        "Discover function candidates from CDL metadata, entry points, call graph, and runtime evidence. Heuristics are reported as candidates with confidence, never promoted silently.",
        {"analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU whose functions are discovered."),
         "sources": {"type": "array", "items": _enum(FUNCTION_DISCOVERY_SOURCES, None, "Discovery source."),
                     "minItems": 1, "maxItems": len(FUNCTION_DISCOVERY_SOURCES), "uniqueItems": True,
                     "default": ["cdl", "entry_points"], "description": "Evidence sources used to seed function candidates."},
         "entry_points": {"type": "array", "items": address_property("Known entry point."), "maxItems": 256,
                          "description": "Additional exact entry points supplied by the client."},
         "max_functions": _integer(default=1000, minimum=1, maximum=10000, description="Hard cap on discovered candidates."),
         "confidence_min": {"type": "integer", "minimum": 0, "maximum": 100, "default": 40,
                            "description": "Minimum confidence in hundredths; heuristics default below observed facts."},
         **_PAGE},
        ["analysis_id"],
    ),
    _tool(
        "function_list",
        "List bounded Function records with confidence evidence and explicit candidate status.",
        {"analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU filter for functions."),
         "confidence_min": {"type": "integer", "minimum": 0, "maximum": 100, "default": 0,
                            "description": "Minimum confidence in hundredths."},
         "sort": _enum(["address", "confidence", "name"], "address", "Stable sort key."),
         **_PAGE},
        ["analysis_id"],
    ),
    _tool(
        "function_get",
        "Read one Function record including ranges, callers, callees, registers, and evidence.",
        {"function_id": _FUNCTION_ID,
         "include_evidence": _bool(True, "Include evidence records.")},
        ["function_id"],
    ),
    _tool(
        "function_disassemble",
        "Read bounded decoded instructions for one function with exact instruction boundaries and unresolved targets retained.",
        {"function_id": _FUNCTION_ID,
         "include_bytes": _bool(True, "Include raw bytes_b64 and bytes_hex."),
         "resolve_targets": _bool(True, "Resolve targets when the evidence supports it."),
         **_PAGE},
        ["function_id"],
    ),
    _tool(
        "function_analyse",
        "Run bounded stack, register, memory, and hardware-interaction analysis for one function; optionally return a job ID instead of blocking.",
        {"function_id": _FUNCTION_ID,
         "levels": {"type": "array",
                    "items": _enum(["cfg", "stack", "registers", "memory", "hardware"], None, "Analysis level."),
                    "minItems": 1, "maxItems": 5, "uniqueItems": True,
                    "default": ["cfg", "stack"], "description": "Analyses to run; results stay heuristic unless evidenced."},
         "max_instructions": _integer(default=1000, minimum=1, maximum=10000, description="Hard instruction cap."),
         "create_job": _bool(False, "Return a bounded job ID when the backend supports asynchronous analysis.")},
        ["function_id"],
    ),
    _tool(
        "control_flow_graph",
        "Return a bounded control-flow graph for one function in JSON, DOT, or Mermaid form with unresolved edges marked explicitly.",
        {"function_id": _FUNCTION_ID,
         "format": _enum(["json", "dot", "mermaid"], "json", "Graph encoding."),
         "include_evidence": _bool(False, "Include graph-edge evidence records."),
         **_SMALL_PAGE},
        ["function_id"],
    ),
    _tool(
        "call_graph",
        "Return a bounded caller/callee graph for an analysis project with a fixed traversal depth and explicit unresolved targets.",
        {"analysis_id": _ANALYSIS_ID,
         "root_function_id": _FUNCTION_ID,
         "depth": _integer(default=2, minimum=0, maximum=16, description="Maximum traversal depth."),
         "direction": _enum(["callers", "callees", "both"], "both", "Traversal direction."),
         **_SMALL_PAGE},
        ["analysis_id"],
    ),
    _tool(
        "cross_references",
        "List bounded CrossReference records for a target address or all known targets, distinguishing observed accesses from static deductions.",
        {"analysis_id": _ANALYSIS_ID,
         "target": address_property("Optional target address; omit to list all known references."),
         "cpu": cpu_property("CPU filter for references."),
         "access": _enum(ACCESS_KINDS, None, "Filter by access kind."),
         "include_unresolved": _bool(True, "Include unresolved expressions with their raw text."),
         **_PAGE},
        ["analysis_id"],
    ),
    _tool(
        "symbol_create",
        "Create a user-supplied Symbol with explicit evidence kind and revision; user annotations are never promoted to observed facts.",
        {"analysis_id": _ANALYSIS_ID,
         "kind": _enum(SYMBOL_KINDS, None, "Symbol kind."),
         "name": _string(min_length=1, max_length=128, description="Symbol name."),
         "address": address_property("Optional address associated with the symbol."),
         "cpu": cpu_property("CPU whose address space contains the symbol."),
         "space": _enum(["logical", "physical", "file", "rom", "ram"], None, "Address space of the symbol."),
         "value": {"type": ["integer", "string", "boolean"], "description": "Optional constant value."},
         "comment": _string(min_length=0, max_length=2048, description="Optional user comment."),
         "evidence": _EVIDENCE_ARRAY},
        ["analysis_id", "kind", "name"],
    ),
    _tool(
        "symbol_get",
        "Read one Symbol with its revision and evidence records.",
        {"symbol_id": _SYMBOL_ID,
         "include_evidence": _bool(True, "Include evidence records.")},
        ["symbol_id"],
    ),
    _tool(
        "symbol_update",
        "Update a Symbol with optimistic concurrency via expected_revision; a mismatched revision must fail with revision_conflict.",
        {"symbol_id": _SYMBOL_ID,
         "expected_revision": _integer(minimum=1, maximum=1000000, description="Revision the client last observed."),
         "kind": _enum(SYMBOL_KINDS, None, "Replacement symbol kind."),
         "name": _string(min_length=1, max_length=128, description="Replacement symbol name."),
         "address": address_property("Replacement address."),
         "value": {"type": ["integer", "string", "boolean"], "description": "Replacement constant value."},
         "comment": _string(min_length=0, max_length=2048, description="Replacement user comment."),
         "evidence": _EVIDENCE_ARRAY},
        ["symbol_id", "expected_revision"],
    ),
    _tool(
        "symbol_delete",
        "Delete one Symbol. Requires confirm=true and the expected revision; this is destructive.",
        {"symbol_id": _SYMBOL_ID,
         "expected_revision": _integer(minimum=1, maximum=1000000, description="Revision the client last observed."),
         "confirm": _bool(False, "Must be true before the symbol is removed.")},
        ["symbol_id", "expected_revision"],
    ),
    _tool(
        "symbol_list",
        "List bounded Symbol records with optional kind, CPU, and name-prefix filters.",
        {"analysis_id": _ANALYSIS_ID,
         "kind": _enum(SYMBOL_KINDS, None, "Filter by symbol kind."),
         "cpu": cpu_property("CPU filter for symbols."),
         "name_prefix": _string(min_length=1, max_length=128, description="Case-sensitive name prefix filter."),
         **_PAGE},
        ["analysis_id"],
    ),
    _tool(
        "symbol_import",
        "Import at most 1000 user-supplied symbols inline or as bounded base64 content. Strict mode rejects unknown fields instead of silently dropping them.",
        {"analysis_id": _ANALYSIS_ID,
         "symbols": {"type": "array", "items": _EVIDENCE_ARRAY["items"], "maxItems": 1000,
                     "description": "Inline symbol records with contract-compatible fields."},
         "content_b64": _string(min_length=1, max_length=1398104, pattern=B64_PATTERN,
                                description="Base64-encoded import document, at most 1 MiB decoded."),
         "format": _FORMAT_SYMBOL,
         "strict": _bool(True, "Reject unknown or malformed records instead of skipping them."),
         "dry_run": _bool(False, "Validate without creating or updating symbols.")},
        ["analysis_id"],
    ),
    _tool(
        "symbol_export",
        "Export bounded symbols as a managed artifact with their revisions and optional evidence records.",
        {"analysis_id": _ANALYSIS_ID,
         "output_name": output_name_property("symbols"),
         "format": _FORMAT_SYMBOL,
         "include_evidence": _bool(False, "Include evidence records in the export."),
         **_SMALL_PAGE},
        ["analysis_id"],
    ),
    _tool(
        "ir_generate",
        "Lift one function into bounded contract IR nodes, marking unresolved operations explicitly instead of inventing semantics.",
        {"function_id": _FUNCTION_ID,
         "level": _enum(["canonical", "typed", "ssa"], "canonical", "IR detail level."),
         "max_nodes": _integer(default=1000, minimum=1, maximum=5000, description="Hard cap on emitted IR nodes."),
         "unresolved_policy": _enum(["fail", "mark"], "mark", "Behaviour for unresolved instructions."),
         "create_job": _bool(False, "Return a bounded job ID when the backend supports asynchronous lifting.")},
        ["function_id"],
    ),
    _tool(
        "ir_export",
        "Export a function's IR as a managed artifact containing provenance, unresolved nodes, and CFG references.",
        {"function_id": _FUNCTION_ID,
         "output_name": output_name_property("ir"),
         "format": _enum(["json", "jsonl", "graphviz"], "json", "IR export format."),
         "include_evidence": _bool(True, "Include evidence records in the export.")},
        ["function_id"],
    ),
    _tool(
        "decompile_function",
        "Produce bounded pseudo-C or C-like text for one function. Unresolved values are annotated, never guessed or silently omitted.",
        {"function_id": _FUNCTION_ID,
         "language": _enum(["c_like", "pseudo"], "pseudo", "Decompiler output dialect."),
         "max_lines": _integer(default=500, minimum=1, maximum=5000, description="Hard cap on generated lines."),
         "unresolved_policy": _enum(["fail", "annotate"], "annotate", "Behaviour for unresolved expressions."),
         "create_job": _bool(False, "Return a bounded job ID when the backend supports asynchronous decompilation.")},
        ["function_id"],
    ),
    _tool(
        "decompile_export",
        "Export decompiled text and optional IR provenance as a managed artifact.",
        {"function_id": _FUNCTION_ID,
         "output_name": output_name_property("decompile"),
         "format": _enum(["txt", "json", "md"], "txt", "Decompilation export format."),
         "include_ir": _bool(False, "Include the IR nodes used to produce the text.")},
        ["function_id"],
    ),
    _tool(
        "coverage_get",
        "Read bounded coverage records from CDL, instruction traces, or an explicitly merged source. Covered bytes are a metric, not execution coverage or an instruction count.",
        {"analysis_id": _ANALYSIS_ID,
         "cpu": cpu_property("CPU filter for coverage records."),
         "kind": _enum(["executed", "data_read", "data_write", "covered_bytes"], "executed", "Coverage record kind."),
         "source": _enum(["cdl", "trace", "merged"], "merged", "Coverage source; cdl flags are emulator metadata, not execution proof."),
         "include_regions": _bool(True, "Include region summaries alongside bounded records."),
         **_SMALL_PAGE},
        ["analysis_id"],
    ),
    _tool(
        "coverage_merge",
        "Merge selected coverage sources into a deterministic project record with explicit snapshot IDs and a bounded job option.",
        {"analysis_id": _ANALYSIS_ID,
         "sources": {"type": "array", "items": _enum(["cdl", "trace", "user"], None, "Coverage source."),
                     "minItems": 1, "maxItems": 3, "uniqueItems": True,
                     "default": ["cdl", "trace"], "description": "Sources included in the merge."},
         "mode": _enum(["union", "intersection", "weighted"], "union", "Merge operation."),
         "snapshot_ids": {"type": "array", "items": _SNAPSHOT_ID,
                          "maxItems": 64, "description": "Optional snapshots to constrain the merge."},
         "create_job": _bool(False, "Return a bounded job ID when the backend supports asynchronous merging."),
         "note": _string(min_length=0, max_length=2048, description="Optional user note.")},
        ["analysis_id"],
    ),
]

# The complete registry.  A0 must not concatenate this list to server.TOOLS.
TOOLS = [*LEGACY_TOOLS, *RE_TOOLS]
ALL_TOOLS = TOOLS


def merge_tools(existing_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return ``existing_tools`` plus RE tools, preserving order and uniqueness.

    This is the safe integration path when A0 keeps a local copy of
    ``server.TOOLS``.  Existing definitions are authoritative for duplicate
    names; the new definitions are only appended when a name is not already
    present.
    """
    merged = [dict(tool) for tool in existing_tools]
    seen: set[str] = set()
    for tool in merged:
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("existing tool definitions must have a name")
        if name in seen:
            raise ValueError(f"duplicate existing tool name: {name}")
        seen.add(name)
    for tool in RE_TOOLS:
        if tool["name"] not in seen:
            merged.append(dict(tool))
            seen.add(tool["name"])
    return merged


def get_tool_names() -> list[str]:
    """Return the ordered names of the reverse-engineering tools."""
    return [str(tool["name"]) for tool in RE_TOOLS]


__all__ = [
    "ALL_TOOLS",
    "LEGACY_TOOLS",
    "RE_TOOLS",
    "TOOLS",
    "get_tool_names",
    "merge_tools",
]
