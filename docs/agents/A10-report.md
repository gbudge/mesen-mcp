# A10 Report — MCP Integration, Packaging and Documentation

**Agent:** A10 (MCP tool definitions, capability negotiation, packaging/docs)
**Repository:** `/home/budgeg/build/mesen-mcp`
**Owned files:** `src/mesen_re/mcp/**`, `tests/unit/test_mcp_tools.py`, this report
**Read-only inputs:** `src/server.py`, `src/bridge.lua`, `src/mesen_re/contracts.py`, `src/mesen_re/errors.py`, `src/mesen_re/arch/base.py`, `docs/CONTRACTS.md`
**Version:** initial delivery, 2026-11-28

## 1. Summary

The complete MCP registry now contains the preserved 39-tool emulator surface
plus 43 new reverse-engineering tools. Tool schemas use only the JSON Schema
keywords supported by `validation.validate_tool_args`, all outputs are wrapped
in `contracts.ToolResult` through `wrap_result`, capability advertisement is
explicit about unsupported CPUs/mappings/features, and dispatch is a thin,
validating router to A0-injected services. No server, bridge, contract, error,
or architecture file was modified.

## 2. A0 wiring instructions — important

`mesen_re.mcp.TOOLS` is the **complete** registry (`LEGACY_TOOLS + RE_TOOLS`).

A0 must use exactly one of these safe integration forms:

```python
from mesen_re.mcp import TOOLS             # complete list
# or
from mesen_re.mcp import merge_tools
TOOLS = merge_tools(EXISTING_SERVER_TOOLS) # deduplicating merge
```

Do **not** write `TOOLS = server.TOOLS + mcp.TOOLS`: that would advertise the
legacy tools twice. `RE_TOOLS` is exported separately when only the new surface
is needed. `merge_tools(existing)` treats existing definitions as authoritative
for duplicate names and rejects duplicate names inside `existing`.

`dispatch(tool_name, arguments, services)` expects a mapping whose values are
callables accepting the validated arguments as keyword arguments. A0 remains
responsible for constructing those services and converting a raised
`AnalysisError` into the existing JSON-RPC `isError` response path.

## 3. Tool inventory

### 3.1 Preserved emulator tools (39)

`session_start`, `session_status`, `screen_capture`, `raw_screen`,
`frame_export`, `runtime_info`, `reset`, `rom_info`, `console_state`,
`controller_input`, `input_set`, `input_get`, `frame_advance`, `trace_frames`,
`trace_start`, `trace_stop`, `trace_list`, `savestate_create`,
`savestate_restore`, `cpu_state`, `cpu_state_set`, `memory_read`, `memory_dump`,
`memory_write`, `graphics_extract`, `sound_extract`, `watch_add`, `watch_list`,
`watch_clear`, `breakpoint_add`, `breakpoint_list`, `breakpoint_clear`,
`cdl_start`, `cdl_stop`, `cdl_get`, `cdl_export`, `session_pause`,
`session_resume`, `session_shutdown`.

These definitions are local copies because importing `server.py` was forbidden.
A few properties gained `description` text; names, required keys, types, bounds,
defaults, and behaviour remain compatible with the existing server. A0 can keep
its own definitions by using `merge_tools`.

### 3.2 New reverse-engineering tools (43)

| Group | Tools | Scope / notes |
| --- | --- | --- |
| Capabilities | `capabilities_get` | Global/advisory; exposes explicit unsupported sets. |
| Projects and jobs | `analysis_create`, `analysis_status`, `analysis_list`, `analysis_snapshot`, `analysis_compare`, `analysis_export`, `analysis_delete`, `analysis_job_status`, `analysis_job_cancel` | `analysis_id` and/or `job_id`; bounded paging; delete/cancel require confirmation or explicit cancellation. |
| Addresses and mapping | `address_translate`, `memory_map` | `session` and/or `analysis_id`, `cpu`, `mapping`; translation direction is an enum. |
| Disassembly | `disassemble`, `disassemble_rom`, `disassemble_spc`, `disassembly_export` | 1..4096 bytes per call, paged results, explicit processor state, safe `output_name`. |
| Instruction traces | `instruction_trace_start`, `instruction_trace_stop`, `instruction_trace_list`, `instruction_trace_get`, `instruction_trace_export`, `instruction_trace_delete` | Bounded 1..300 frames and 1..1024 retained events; `fail_closed` only; delete is destructive. |
| Functions and graphs | `function_discover`, `function_list`, `function_get`, `function_disassemble`, `function_analyse`, `control_flow_graph`, `call_graph`, `cross_references` | `function_id`/`analysis_id`; discovery sources and confidence are explicit; bounded graph depth and paging. |
| Symbols | `symbol_create`, `symbol_get`, `symbol_update`, `symbol_delete`, `symbol_list`, `symbol_import`, `symbol_export` | Optimistic concurrency via `expected_revision`; import cap 1000 records or 1 MiB base64; strict mode rejects unknown fields. |
| IR and decompilation | `ir_generate`, `ir_export`, `decompile_function`, `decompile_export` | Bounded nodes/lines; unresolved values are marked or annotated, never invented. |
| Coverage | `coverage_get`, `coverage_merge` | Source enum (`cdl`, `trace`, `merged`); descriptions state that covered bytes are a metric, not execution coverage. |

### 3.3 Public API

```python
from mesen_re.mcp import (
    ALL_TOOLS, LEGACY_TOOLS, RE_TOOLS, TOOLS,
    build_capabilities, dispatch, merge_tools, usage_examples, wrap_result,
)
```

`usage_examples()` returns fresh JSON-RPC `tools/list` and `tools/call` examples
covering capabilities, projects, disassembly, tracing, functions, graphs,
symbols, IR, decompilation, coverage, and jobs. Every `tools/call` example is
validated by the unit tests.

## 4. Schema conventions

* Every definition has `name`, `description`, `inputSchema`, `outputSchema =
  {"type": "object"}`, and the same four annotations as `server._tool`:
  `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint=false`.
* Every `inputSchema` is `type: object`, `additionalProperties: false`, and
  includes the optional `session` string. Tools that address projects or jobs
  additionally expose `analysis_id`, `job_id`, `trace_id`, `function_id`, or
  `symbol_id` with anchored ID patterns.
* Addresses accept integers or decimal/`0x` strings, reject booleans, and are
  bounded to the 64-bit unsigned range. Decoder state can be supplied as a
  typed object; missing required CPU state must fail explicitly at the backend.
* Large results use `offset` (non-negative) and `limit` (1..1000, default 100;
  50 for denser summaries). Byte windows are capped at 4096 bytes per call.
* Artifact exports accept only `output_name` matching
  `^[A-Za-z0-9_.-]+$` (1..64 characters). A0 must still confine writes to the
  server-owned state directory and should reject `"."`/`".."` defensively.
* Enums cover CPUs (`snes`, `spc`, `nes`, `pce`, `gba`), cartridge mappings,
  access kinds, evidence kinds, analysis/job/trace states, symbol kinds, discovery
  sources, export formats, and merge modes. Confidence thresholds are expressed
  as integer hundredths (0..100) and must be divided by 100 before comparing to
  `contracts` confidence values.
* `required` arrays contain only declared property names. Defaults were checked
  against their own schemas by the tests. Unknown keys are rejected by the
  shared validator with its existing typo suggestions.

## 5. Capability negotiation

`build_capabilities(available_backends, emulator_info)` returns a `ToolResult`
whose `data` includes:

* `cpus.supported` / `cpus.unsupported`;
* `cartridge_mappings.supported` / `.unsupported` / `.detected`;
* `trace_capabilities` (native instruction trace, bounded ring, before/after
  state, frame/clock/cycle markers, `max_events`, drop policy, per-backend view);
* `features` and `unsupported_features` for disassemble, instruction trace,
  function discovery, IR, decompilation, coverage merge, and symbol import;
* `backends` with per-backend CPUs, mappings, features, versions, and
  limitations;
* `versions` (contract, schema, emulator, server, backends);
* `emulator` fields actually reported by `emulator_info`, plus
  `reported_fields`; and
* `limitations` plus warnings for an undeclared detected mapping.

Nothing is promoted to supported unless a backend explicitly advertises it.
`available_backends` may be a mapping of backend name to capability dict, a
list of backend names, a list of capability dicts with `name`/`id`, or `None`.
Unknown CPU/mapping names are ignored but listed in `limitations`. Missing
`emulator_info` yields `unknown` provenance instead of fabricated metadata.

## 6. Results, errors, and dispatch

* `wrap_result(data, ...)` returns a `ToolResult` with `status` (`ok` or
  `partial`), `data`, non-empty `provenance`, optional `limitations`, and
  optional `warnings`. If a service already returns a `ToolResult`, its status
  and metadata are preserved; missing provenance is filled with an explicit
  low-confidence `unknown` record rather than left empty.
* `dispatch` validates with `validate_tool_args`, converts unknown tool names
  and validation failures to `AnalysisError("invalid_arguments", ...)`, reports
  missing/non-callable services as `backend_failure`, wraps service argument
  `TypeError`/`ValueError` as `internal_error`, and re-raises service-raised
  `AnalysisError` unchanged. It never imports `server.py`.
* Structured error codes are the shared `contracts.ERROR_CODES` values exposed
  through `mesen_re.errors.AnalysisError.as_dict()`.

## 7. Assumptions

1. New analysis services are injected by A0; this package does not start threads,
   open databases, or touch the emulator.
2. `session` identifies an emulator-owned source, while `analysis_id` identifies
   an offline/project source. When both are supplied, the backend must choose
   one deterministically and record it in provenance.
3. CDL flags remain emulator metadata; `covered_bytes` is a metric, and NES CHR
   `drawn` marks are never reported as executed CPU code.
4. Heuristic function candidates, IR nodes, and decompiled text remain partial
   or attributed as `heuristic`/`static_deduction` until runtime evidence exists.
5. Exports are written only to managed state directories; `output_name` is a
   filename, never a path.
6. Native instruction tracing is opt-in and must fail closed if a backend cannot
   honour `max_events`, frame bounds, or the declared drop policy.

## 8. Verification

Commands run from the repository root:

```sh
.venv/bin/ruff check --select E4,E7,E9,F src/mesen_re/mcp tests/unit/test_mcp_tools.py
.venv/bin/ruff check --select B src/mesen_re/mcp tests/unit/test_mcp_tools.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. .venv/bin/python -m unittest tests.unit.test_mcp_tools -v
```

Results:

* Ruff (`E4,E7,E9,F` and `B`): **all checks passed** for owned files.
* Targeted unit suite: **23 tests, all passing**.
* Full `make unit-test`: the 23 A10 tests passed in the combined run. The run
  itself failed because other agents' in-progress files had failures/errors
  outside A10 ownership (persistence/hex formatting, graph/xref tests, trace
  and analysis modules). These were not modified or worked around.
* Full `make lint`: still reported issues in other agents' files; A10 files were
  clean under the same selected rules.

## 9. Limitations and follow-ups for A0

* `LEGACY_TOOLS` is a snapshot copy of the current `server.TOOLS`; if the legacy
  surface changes after integration, A0 should prefer `merge_tools` over
  replacing its own definitions.
* Schemas declare capabilities but do not implement services. Backends must
  enforce adapter-level safety: analysis/project isolation, job deadlines,
  import validation, export confinement, and `MESEN_ALLOW_WRITES` remain
  outside this layer.
* `dispatch` does not emit JSON-RPC itself. A0 must translate `AnalysisError`
  to the existing `isError` response and keep stdout protocol-pure.
* The `session` pattern still permits `"."`/`".."` for compatibility with the
  existing surface. A0 should apply the A12-02 state-directory fix in the
  session manager; this registry cannot enforce it through JSON Schema alone.
* Response-size budgeting for large exports belongs in the service layer;
  schemas bound count fields but cannot measure serialized bytes.
