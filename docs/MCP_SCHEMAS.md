# MCP schemas and shared contracts

This document describes the wire conventions, shared encodings, validation rules, and result/error schemas used by the Mesen MCP server. It is explanatory documentation; the authoritative definitions are:

- `src/server.py` — legacy tool definitions, JSON-RPC loop, content wrapping.
- `src/mesen_re/mcp/tools.py`, `src/mesen_re/mcp/schema.py` — the 43 reverse-engineering tool schemas and shared property helpers.
- `src/mesen_re/contracts.py` and `docs/CONTRACTS.md` — contract versions, evidence model, model factories, error codes, `Page`, and `ToolResult`.
- `src/validation.py` — the schema keywords the server actually enforces.
- `src/mesen_re/services.py`, `src/mesen_re/mcp/capabilities.py`, `src/mesen_re/mcp/dispatch.py`, `src/mesen_re/mcp/result.py` — facade behavior and result normalization.

Use `tools/list` for the authoritative per-tool `inputSchema`. An MCP host may prefix tool names with the server id.

## Versions and registry

- Contract version: `1.0.0` (`CONTRACT_VERSION`).
- Contract record schema version: `1` (`SCHEMA_VERSION`).
- MCP `serverInfo.version`: `0.2.0` (development metadata; contract version is the compatibility key).
- Tool count: **82** unique names — **39 legacy** plus **43 reverse engineering**. `src/server.py` keeps its 39 legacy definitions authoritative and calls `re_mcp.merge_tools(TOOLS)` once to append the RE tools; do not concatenate `mesen_re.mcp.TOOLS` onto `server.TOOLS`.
- Every tool definition has `name`, `description`, `inputSchema`, `outputSchema: {"type": "object"}`, and `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint: false`).
- Every input schema has an optional `session` property and `additionalProperties: false`.

## Wire envelope

The server reads line-delimited JSON-RPC 2.0 from stdin and writes protocol-pure JSON lines to stdout. Diagnostics go to stderr.

### Successful `tools/call`

Normal tool results are wrapped as:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "content": [{"type": "text", "text": "<json.dumps(result)>"}],
    "structuredContent": result
  }
}
```

`result` is the tool's raw return value. For RE tools it is a `ToolResult` envelope (below). For legacy tools it is the plugin's object.

Image payloads are special-cased: a `mimeType: "image/png"` or `png_mime_type: "image/png"` dictionary is emitted as an MCP image content block plus a JSON text summary; `structuredContent` is the summary, not the base64 image.

### Tool errors

A tool failure is a JSON-RPC success response carrying a tool error result:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "isError": true,
    "content": [{"type": "text", "text": "<message>"}]
  }
}
```

RE `AnalysisError` failures are surfaced as `"<code>: <message>"`; the stable code vocabulary is listed below. A `StructuredError` record also appears as a payload field in specific places, notably `analysis_job_cancel`'s `cancellation` field, job `error` fields, and mapping failure details.

### JSON-RPC protocol errors

Top-level errors use the standard error object `{"code": ..., "message": ...}`:

- `-32600` — invalid request or oversized request line.
- `-32601` — method not found.
- `-32700` — parse error.
- `-32000` — response exceeded the configured MCP byte budget; use bounded retrieval or artifacts.
- `-32603` — internal plugin error.

Notifications (requests without `id`) receive no response.

## Input validation

`validation.validate_tool_args` deliberately implements only the schema keywords used by this project:

- `type` (including lists such as `["integer", "string"]`), `enum`, `minLength`, `maxLength`, `pattern`, `minimum`, `maximum`, `minProperties`, `additionalProperties` as a schema, `minItems`, `maxItems`, `items`, and `uniqueItems`.
- Type checks use exact Python types. `true` is never accepted as `integer` or `number`; `enum` membership also distinguishes booleans from numbers.
- `arguments: null` is treated as `{}`. Unknown argument names are always rejected, with a close-match suggestion when possible. Missing `required` names are rejected. Declared `default` values are injected into the cleaned arguments.
- Schemas avoid JSON Schema features the validator does not implement; clients should not assume `$ref`, `oneOf`, `format`, or `patternProperties` support.

### Common input properties

| Property | Contract |
| --- | --- |
| `session` | Optional string, length 1–64; matches `^[A-Za-z0-9_.-]+$` or `^\*$`. Omit for the default active session. `*` is only documented for `session_status(session="*")` and `session_shutdown(session="*")`. |
| RE address inputs | JSON integer or decimal/`0x`-prefixed string. String forms match `0[xX][0-9A-Fa-f]{1,16}` or `[0-9]{1,20}` (length 1–20), range `0..0xFFFFFFFFFFFFFFFF`. Booleans are rejected. Canonical outputs use uppercase hex such as `0x008000`. |
| Legacy address inputs | JSON integer, `0..0xFFFFFF`, interpreted inside the named memory region. Legacy and RE address encodings are intentionally different. |
| RE IDs | `analysis_id` `an_[A-Za-z0-9_-]{1,64}`, `job_id` `job_...`, `trace_id` `it_...`, `function_id` `fn_...`, `symbol_id` `sym_...`, `snapshot_id` `snap_...`. `analysis_compare` uses generic 1–96 character `left_id`/`right_id` strings. |
| `output_name` | Safe filename, length 1–64, pattern `^[A-Za-z0-9_.-]+$`. No paths, separators, absolute names, `.`, or `..`. Files are written only inside the server-owned state directory. |
| Paging | `offset >= 0` (schema maximum `0xFFFFFFFFFFFFFFFF`) and `limit` 1–1000. Default `limit` is 100 for most tools and 50 for small-page tools (`analysis_compare`, `memory_map`, trace list, graph tools, `coverage_get`, `symbol_export`). |
| Bytes | Legacy `memory_write.bytes`: integers 0–255, 1–4096 items. RE byte normalization accepts raw bytes, hex strings, or `{"b64": ...}` / `{"hex": ...}` objects. Instruction and trace records expose both `bytes_b64` and lowercase `bytes_hex`. |
| Enums | CPUs `snes`, `spc`, `nes`, `pce`, `gba`; mappings `auto`, `lorom`, `hirom`, `exlorom`, `exhirom`, `sa1`, `spc7110`, `sdd1`, `other`; access `read`, `write`, `exec`, `read_write`; evidence kinds below; analysis states `created`, `running`, `ready`, `stale`, `failed`, `archived`; job states `queued`, `running`, `succeeded`, `failed`, `cancelled`, `timeout`; trace states `recording`, `stopped`, `exported`, `failed`; symbol kinds `function`, `label`, `variable`, `constant`, `data`, `table`. |

Limits defined in `src/mesen_re/mcp/schema.py`: `MAX_ADDRESS = 0xFFFFFFFFFFFFFFFF`, `MAX_PAGE = 1000`, `MAX_BYTES = 4096`, `MAX_EXPORT_BYTES = 1024 * 1024`.

## Result envelope

Every RE tool result is normalized by `wrap_result` to:

```json
{
  "schema": "ToolResult",
  "schema_version": 1,
  "contract_version": "1.0.0",
  "status": "ok",
  "data": {},
  "provenance": [],
  "limitations": [],
  "warnings": []
}
```

- `status` is exactly `ok` or `partial`. There is no `complete` status. `partial` must be used when results are truncated, heuristic, unresolved, stale-overridden, or otherwise not complete.
- `data` is the tool-specific payload; it may be a contract record, a `Page`, a managed artifact reference, or a nested object.
- `provenance` is a list of `Evidence` records. `wrap_result` never leaves it empty: if a service omits provenance, it inserts a low-confidence `kind: "unknown"`, `source: "mcp"` (or `"service_facade"` at the facade layer), `confidence: 0.0` record with an explicit "presentation metadata" detail.
- `limitations` and `warnings` are optional, deduplicated, and sorted. They are client-visible contract text, not free-form logs.
- If a service already returns a `ToolResult`, its status, limitations, and warnings are preserved; missing version fields are filled in.

### `Page`

Bounded collections use:

```json
{
  "schema": "Page",
  "schema_version": 1,
  "items": [],
  "offset": 0,
  "limit": 100,
  "total": 0,
  "next_offset": 100
}
```

`next_offset` is present only when more items remain. Page windows are zero-indexed and half-open: `items = source[offset:offset + limit]`. Use `next_offset` until it is absent; do not treat a short page as proof that no more records exist in tools that prefilter or cap their source.

### Managed exports

Exports write only inside `state_dir` and normally return a `ManagedExport`:

```json
{
  "schema": "ManagedExport",
  "schema_version": 1,
  "relative_path": "exports/analysis.json",
  "media_type": "application/json",
  "size": 1234,
  "sha256": "..."
}
```

Export tools add context fields such as `analysis_id`, `function_id`, `trace_id`, `format`, `symbol_count`, `node_count`, or `instruction_count`. Trace exports instead return an `ArtifactReference` (`artifact_id`, `kind`, `mediaType`, `relative_path`, `sha256`, `size`, `metadata`). `output_name` is never a host path.

## Deterministic encoding and ordering

- Deterministic JSON uses `sort_keys=True`, compact separators `(",", ":")`, and `ensure_ascii=True`. `hash_canonical` is SHA-256 over that encoding.
- `ToolResult.limitations` and `.warnings`, graph edge/blocks sets, aliases, unresolved targets, symbol caller/callee/flag lists, IR unresolved node IDs, coverage addresses, and capability lists are sorted or deduplicated by the contract factories and facade.
- Storage ordering: projects, snapshots, jobs, and artifacts use `created_at` then stable ID; symbols sort addresses with null addresses last, then `address`, then `id`.
- Facade ordering: `function_list` sorts by `address` (default), `confidence` (descending then ID), or `name` (ID/entry); `call_graph` sorts nodes by ID and edges by `(source, target, label)`; `instruction_trace_list` sorts by `trace_id`; `coverage_merge` sorts merged addresses numerically before hex encoding.
- Frame stepping, input, and traces use exact emulated frames, never wall-clock time. Compare reported frame numbers, CPU state, and hashes rather than host timing.

## Evidence, provenance, and state boundaries

### `Evidence`

```json
{
  "schema": "Evidence",
  "schema_version": 1,
  "kind": "observed_runtime",
  "source": "mesen.cpu_state",
  "confidence": 1.0,
  "detail": "...",
  "session": "default",
  "snapshot_id": "snap_...",
  "frame": 123,
  "sequence": 42,
  "backend_version": "2.2.1"
}
```

Only `schema`, `schema_version`, `kind`, `source`, and `confidence` are always present; the remaining fields are included when supplied. `source` is required. Confidence is rounded to four decimals and constrained to `[0.0, 1.0]`.

| Kind | Meaning | Default confidence |
| --- | --- | ---: |
| `observed_runtime` | Directly observed in an emulator run. | `1.0` |
| `emulator_metadata` | Reported by Mesen, such as CPU state or mapping metadata. | `1.0` |
| `cdl_metadata` | Mesen CDL flag metadata; not proof of instruction execution. | `0.9` |
| `static_deduction` | Deterministically derived from bytes, vectors, or mapping. | `0.8` |
| `heuristic` | Candidate requiring confirmation; never silently promoted. | `0.4` |
| `user_supplied` | Annotation supplied by the client. | `1.0` |
| `unknown` | Explicitly unresolved. | `0.0` |

`user_supplied` evidence remains an annotation; symbol creation/import and user notes are never promoted to observed runtime facts. Heuristic function candidates stay candidates even when another source is selected. CDL flags and `counts.coveredBytes` are covered-byte metadata, not executed-instruction counts.

### State and instruction records

- `CpuState` has `cpu`, `registers`, `flags`, `boundary`, and optional `pc`, `frame`, `cycle`, `master_clock`, `raw`. `boundary` is `pre_execution`, `post_execution`, or `unknown`; generic frame samples use `unknown` and boundaries are never mixed.
- `Instruction` has canonical `address`, `bytes_b64`, `bytes_hex`, `opcode`, `mnemonic`, `address_mode`, `length` (0–8), `control_flow`, `ambiguous`, `state_context`, `effects`, `targets` (`resolved`/`unresolved`), `memory_access`, `evidence`, and `operands`; `disassembly` is optional. `control_flow` values are `sequential`, `conditional_branch`, `unconditional_branch`, `call`, `return`, `interrupt`, `indirect_jump`, `computed`, `halt`, `unknown`.
- `TraceEvent` has `sequence`, `cpu`, canonical `address`, both byte encodings, `before`/`after` state, `reads`, `writes`, `evidence`, and optional `decoded`, `frame`, `cycle_before`, `cycle_after`, `master_clock`, `control_target`, `interrupt`.
- `Address` records carry canonical `logical`/`physical` strings, optional `cpu`, `space`, `region`, sorted `aliases`, `mapping_source`, `confidence`, `note`, and `evidence`. `mapping_source` is one of `verified_emulator`, `header_inferred`, `user_override`, `unknown`.
- `GraphEdge.kind` is `static`, `dynamic`, `heuristic`, or `unresolved`; unresolved edges must not be assigned a numeric target. `CrossReference.access` uses the shared access enum; unresolved expressions remain textual.
- `capabilities_get` reports only backend-advertised CPUs, mappings, features, trace limits, and versions. Unsupported items are listed explicitly; tool presence in `tools/list` is not proof of backend support.

## Structured error codes

`AnalysisError(code, message, details?, recoverable?)` produces `StructuredError`:

```json
{
  "schema": "StructuredError",
  "schema_version": 1,
  "code": "unresolved_target",
  "message": "...",
  "recoverable": false,
  "details": {}
}
```

`details` is optional. Stable `code` values:

| Code | Typical meaning |
| --- | --- |
| `invalid_arguments` | Schema validation failure or illegal request combination. |
| `unsupported_cpu` | No decoder/discovery backend for the requested CPU. |
| `unsupported_cartridge_mapping` | Mapping cannot be handled by a backend. |
| `unsupported_emulator_capability` | Feature, direction, trigger, or policy is not implemented/advertised. |
| `ambiguous_processor_state` | Decoder lacks required CPU state. |
| `unmapped_address` | No verified mapping rule for the address. |
| `unresolved_target` | Ambiguous or unresolved branch/call/address target. |
| `invalid_instruction_boundary` | Instruction start cannot be established safely. |
| `stale_snapshot` | Supplied inputs differ from the project baseline without `force`. |
| `missing_session` | Named emulator session is absent. |
| `missing_analysis_project` | Unknown analysis, function owner, or job owner. |
| `resource_limit_exceeded` | Bounded cap exceeded (bytes, events, nodes, lines, symbols). Job submission uses this code when the 64-entry queue is full. |
| `trace_overflow` | Reserved trace overflow code; current trace code paths mostly use `resource_limit_exceeded` or `dropped_events`. |
| `timeout` | Bounded operation exceeded its deadline. A job's 30 s clock starts at submission; its status record reports `queue_wait_seconds`, emits a `timed_out` event, and ends with terminal status `timeout` and error code `timeout`. Checks are cooperative checkpoints, so a single long call is not preempted. |
| `cancellation` | Explicit job/trace cancellation. |
| `revision_conflict` | Optimistic symbol update/delete revision mismatch. |
| `backend_failure` | Backend/plugin/storage failure. |
| `incomplete_analysis` | Required disassembly, trace, or stopped-trace state is missing. |
| `internal_error` | Contract/internal consistency failure. |

Not every backend emits every code; the vocabulary is stable.

## Per-tool payload schemas

The table below lists the primary `ToolResult.data` schema for each RE tool and its most important constraints. Fields not listed here are defined by `tools/list` and the named contract factory.

| Tool | Primary `data` schema and constraints |
| --- | --- |
| `capabilities_get` | `Capabilities`: supported/unsupported CPUs, mappings, features, trace capabilities, backend versions, emulator info, limitations; `include_unsupported` is accepted but the facade always lists unsupported items. |
| `analysis_create` | `AnalysisProject`; identity is the ROM SHA-256, metadata is not evidence. Needs `rom_path` or a live session. |
| `analysis_status` | `AnalysisProject`; `include_jobs=true` adds bounded `AnalysisJob` summaries. |
| `analysis_list` | `Page` of `AnalysisProject`; optional state filter. |
| `analysis_snapshot` | `AnalysisSnapshot` plus `label` and `stale_inputs_overridden`; `input_hash` is canonical over `inputs`. |
| `analysis_compare` | `Page` containing one `SnapshotComparison`, `AnalysisComparison`, `FunctionComparison`, or `CoverageComparison`. `left_id`/`right_id` are generic strings. |
| `analysis_export` | `ManagedExport` plus `analysis_id`; `format` is `json` or `jsonl`. |
| `analysis_delete` | `ProjectDeletion`; requires `confirm=true`; cascades to managed artifacts. |
| `analysis_job_status` | `AnalysisJob`; `include_events=true` appends a bounded event tail. |
| `analysis_job_cancel` | `AnalysisJob` plus `reason` and a `cancellation` `StructuredError`. |
| `address_translate` | `Address` on success; `unmapped_address`/`unresolved_target` structured errors on failure. Only logical↔physical directions are implemented; file/ROM/RAM spaces fail closed. |
| `memory_map` | `Page` of `MemoryRegion` plus `mapping_source`; alias/hardware filtering. |
| `disassemble` | `DisassemblyPage`: `Page` of `Instruction` plus decoder `source`; can be `partial`. |
| `disassemble_rom` | `DisassemblyPage` plus `file_offset` and `logical_start`; `offset` is the ROM file offset and `page_offset` controls paging. |
| `disassemble_spc` | `DisassemblyPage`; DSP state is recorded but not inferred. |
| `disassembly_export` | `ManagedExport` plus `instruction_count`; requires a prior disassembly in the analysis state. |
| `instruction_trace_start` | Bounded trace start/step summary with `trace_id`, `frames_requested`, `analysis_id`, and `trigger_address`; only `immediate` and `fail_closed` are implemented. |
| `instruction_trace_stop` | Trace summary (`trace_id`, counts, dropped events, limitations). |
| `instruction_trace_list` | `Page` of trace summaries sorted by `trace_id`; no event data. |
| `instruction_trace_get` | Bounded trace event window with `include_raw`/`include_evidence` filtering. The facade normalizes `items`/`events`; `TraceManager` stores recent events under `page.items`, so verify the returned shape. |
| `instruction_trace_export` | `ArtifactReference` plus `format`, `include_evidence`, and `trace_id`; trace must be stopped. |
| `instruction_trace_delete` | `{"trace_id": ..., "deleted": true}`; requires `confirm=true`. |
| `function_discover` | `Page` of `Function` plus `analysis_id` and discovery `source`; candidates are confidence-filtered and capped. |
| `function_list` | `Page` of `Function`; stable `sort` is `address`, `confidence`, or `name`. |
| `function_get` | `Function` plus `analysis_id`. |
| `function_disassemble` | `Page` of `Instruction` plus `function_id` and `analysis_id`. |
| `function_analyse` | `FunctionAnalysis`; optional `create_job=true` returns an `AnalysisJob` instead. |
| `control_flow_graph` | `ControlFlowGraphResult`; JSON mode pages `basic_blocks` and `edges`, DOT/Mermaid mode returns bounded `text`. |
| `call_graph` | `CallGraphResult` with paged `nodes`/`edges`, `depth`, `direction`, and unresolved edges. |
| `cross_references` | `Page` of `CrossReference` plus `index_summary`; query is capped at 1000 matches before paging. |
| `symbol_create` | `Symbol` plus `analysis_id`; user annotation and evidence kind are preserved. |
| `symbol_get` | `Symbol` plus `analysis_id`. |
| `symbol_update` | `Symbol` plus `changed_fields`; stale revision fails with `revision_conflict`. |
| `symbol_delete` | `SymbolDeletion`; requires `expected_revision` and `confirm=true`. |
| `symbol_list` | `Page` of `Symbol`; null addresses sort last. |
| `symbol_import` | `SymbolImportResult` plus format/strict/on_conflict/dry_run metadata; at most 1000 symbols and 1 MiB decoded. |
| `symbol_export` | `ManagedExport` plus `format` and `symbol_count`; `offset`/`limit` are declared but currently ignored by the facade. |
| `ir_generate` | `IRGenerationResult` with `IntermediateRepresentation`, `node_count`, and `unresolved_count`. `typed`/`ssa` are accepted but canonical IR is returned with a limitation. |
| `ir_export` | `ManagedExport` plus `node_count`; formats `json`, `jsonl`, `graphviz`; capped at 5000 nodes. |
| `decompile_function` | `DecompilationResult` with `dialect`, `backend_language`, `code`, `result`, `unresolved_count`; both MCP dialects map to backend language `c`. |
| `decompile_export` | `ManagedExport` plus `format` and `include_ir`; formats `txt`, `json`, `md`. |
| `coverage_get` | `CoverageResult` with a `Page` of `CoverageRecord` and a coverage `report`; CDL records are `covered_bytes` metadata. |
| `coverage_merge` | `CoverageMerge` with sorted addresses, per-source counts, `input_hash`, and an `ArtifactReference`; `weighted` is rejected because no weights are exposed. |

### Legacy result shapes and constraints

Legacy tools retain their existing plugin result shapes above the MCP content
wrapper; they do not use `ToolResult`. Fields marked "bridge-defined" are
returned by Mesen or `bridge.lua` and are listed by name without inventing
additional types.

| Tool | Primary `result` fields and constraints |
| --- | --- |
| `session_start` | Session status: `session`, `state` (`paused`, `held`, or `running`), `held`, `rom_path`, `pid`, `frame`, `console`. At most 8 managed sessions. |
| `session_status` | One session status, or with `session="*"` an object with `sessions` containing status records. |
| `session_pause` | Session status; releases controller buttons and stops only the owned child. |
| `session_resume` | Session status; also releases the initial `hold` when present. |
| `session_shutdown` | `stopped`, `pid`, and usually `session`; with `session="*"` returns `stopped` plus `sessions` of `{session, pid}`. Only server-owned sessions stop. |
| `reset` | Bridge-defined result with `reset=true` and `frame`; clears in-memory save states and releases the hold. |
| `rom_info` | `session`, `configured_rom_path`, `console`, and bridge-defined `rom_info`. |
| `runtime_info` | Bridge-defined `frame`, `console`, `region`, `clock_rate`, `screen_size`, `surface`, `input`; a separate read may advance frames. |
| `console_state` | `session`, `console`, and bridge-defined scalar `state`. |
| `controller_input` | `buttons`, `duration_frames`, `port`, `subport`, `frames`, optional `start_frame`/`frame`, `released=true`. Exactly 1–300 frames, then release; the session is held at a code-break boundary. |
| `input_set` | `session` plus bridge-defined `port`, `subport`, `buttons`, `active`; a controller latch only. |
| `input_get` | `session` plus bridge-defined `port`, `subport`, `desired`, `polled`. |
| `frame_advance` | Step result with `frames_advanced`, `start_frame`, `frame`; `reset=true` adds `reset`, and a breakpoint stop adds `breakpoint_stopped`. Raw capture adds `width`, `height`, `format="ARGB8888"`, `capture_source`, `sha256`, base64 `data`, and optional sampled PC/WRAM hashes, `end_frame_bundle` with base64 and SHA-256 for `workram`/`vram`/`cgram`/`oam`, plus PPU/breakpoint metadata. Fail-closed on boundary, frame index, capture source, or missing bundle. |
| `trace_frames` | `frames_advanced`, `start_frame`, `frame`, `samples`; SNES only, 1–300 frames, WRAM `x_address`/`y_address` ≤131071, `sprite_slot` ≤127. Samples are validated as one frame-aligned row per requested frame. |
| `trace_start` | `session` plus a bridge-defined trace record with `trace_id` (`t...`), `cpu_type`, `start_frame`, `start_master_clock`, optional `start_cpu_cycles`, `active=true`; at most 8 generic traces per session. |
| `trace_stop` | `session` plus a stopped trace record with end markers, `elapsed_frames`, `elapsed_master_clocks`, optional `elapsed_cpu_cycles`, `active=false`. |
| `trace_list` | `session` plus a `traces` array of active records; no instruction events. |
| `screen_capture` | MCP image content of type `image/png`; `structuredContent` is `{"mimeType": "image/png"}`. |
| `raw_screen` | `width`, `height`, `frame`, `format="ARGB8888"`, `capture_source`, `sha256`, base64 `data`; current console output, not native palette indices. |
| `frame_export` | `session`, `format="P6"`, `output_name`, `path`, `relative_path`, `state_dir`, `frame`, `capture_source`, `width`, `height`, `bytes`, `sha256`, `argb_sha256`, `note`; writes only `state_dir/exports/<output_name>.p6`. |
| `graphics_extract` | `format="SNES planar tiles"`, `bpp`, `tile_count`, `tile_size=[8, 8]`, `columns`, `rows`, `palette_index`, `palette_rgb`, VRAM/CGRAM/OAM SHA-256 and base64 blobs, `png`, `png_mime_type`; image block plus JSON summary. |
| `sound_extract` | `format="SPC v0.30"`, `length`, `sha256`, `spc_base64`, `spc_mime_type`, `active_voice_samples`, `brr_samples`, `notes`; a point-in-time SPC snapshot, not a WAV recording. |
| `cpu_state` | `cpu`, `console`, and bridge-defined `registers` keyed by register names. |
| `cpu_state_set` | `session` plus a bridge-defined result with `updated=true`; adds `mutated=true` and `write_opt_in="MESEN_ALLOW_WRITES=1"`. |
| `memory_read` | Bridge-defined `memory_type`, `address`, `length`, space-separated uppercase `hex`, `bytes`; at most 256 bytes in the named region. |
| `memory_dump` | `memory_type`, `address`, `length`, `sha256`, `data_base64`, `encoding="base64"`; at most 1 MiB per call. |
| `memory_write` | `session` plus a bridge-defined result with `written=true`; adds `mutated=true` and `write_opt_in="MESEN_ALLOW_WRITES=1"`. Accepts 1–4096 byte values from 0–255. |
| `watch_add` | Bridge-defined `watch_id` (`w...`), `memory_type`, `address`, `length`, `access`, `active=true`; at most 8 watches, 256 bytes each, and 256 retained events. |
| `watch_list` | Bridge-defined `watches`, `events`, `dropped_events`. |
| `watch_clear` | Bridge-defined `removed`, `active_watches`; omitting `watch_id` clears all watches and buffered events. |
| `breakpoint_add` | `session` plus `breakpoint_id` (`b...`), `memory_type`, `address`, `length`, `access`, `active=true`; at most 8 breakpoints of at most 4096 bytes. A hit can stop `frame_advance` early. |
| `breakpoint_list` | `session` plus `breakpoints`, `events`; retained events are bounded. |
| `breakpoint_clear` | `session` plus `removed`, `active_breakpoints`; omitting `breakpoint_id` clears all. |
| `cdl_start` | `session`, `active=true`, `note`; marks a coverage window but does not toggle Mesen's continuous collection. |
| `cdl_stop` | `session`, `active=false`; Mesen keeps collecting internally. |
| `cdl_get` | `session`, `memory_type`, `offset`, `length`, `active`, `entries`, `counts`, `entries_truncated`, `summary_ranges`, `summary_ranges_truncated`, `sample_ranges`, `note`. Window is zero-indexed; at most 4096 entries and 4096 summary ranges are retained. `summary_ranges_truncated` counts additional range changes after the cap while `counts` still cover every byte. Flags are metadata, not execution proof. |
| `cdl_export` | `session`, `memory_type`, `memory_size`, `path`, `active`, `sha256`, `counts`, `summary_ranges` (result field is the range count), `summary_ranges_truncated`, `note`; writes only `state_dir/cdl-exports/<output_name>.json`. The file payload carries the bounded summary list as `summary` and the truncation counter as `summaryRangesTruncated`; publication uses an exclusive temp file, `fsync` and `os.replace`. |
| `savestate_create` | Bridge-defined `savestate_id` (`s...`), `created=true`, `frame`, `state_size`, `state_header_hex`; SNES only, at most 8 states and bounded bytes per session. |
| `savestate_restore` | Bridge-defined `savestate_id`, `restored=true`, `frame`; the ID must exist in the selected session. |

Legacy memory names come from the console's declared region set; `memory_write`
and `cpu_state_set` require `MESEN_ALLOW_WRITES=1`. Frame stepping, controller
input, and both trace families hold at a stable boundary until the next control
request acknowledges it. Save states are session-local and invalidated by
`reset` or shutdown.

## Known implementation caveats

These are current implementation facts, not interface guarantees to build new semantics on:

- `analysis_id` is the MCP-facing `project_id`; the facade passes it unchanged to the A9 `ProjectStore`. The RE schemas declare an `an_...` pattern, but `ProjectStore` currently generates `proj_<uuid>` IDs. Use the exact ID returned by `analysis_create`; do not hard-code either prefix when persisting client state.
- `disassemble_rom` uses `offset` as a file offset; `page_offset` controls result paging; `exact_boundaries_only` is accepted but ignored by the facade.
- `symbol_export` declares `offset`/`limit`, but the facade does not apply them.
- `instruction_trace_start` rejects triggers other than `immediate` and policies other than `fail_closed`.
- `ir_generate` non-canonical levels return canonical IR with an explicit limitation.
- `decompile_function` accepts `c_like`/`pseudo` and maps both to the A8 backend language `c`; pseudocode is not recovered source.
- `coverage_merge(mode="weighted")` is rejected; use `union` or `intersection`.
- `address_translate` file-space directions (`file_to_logical`, `logical_to_file`) and file/ROM/RAM source spaces fail closed with `unsupported_emulator_capability`.
- `instruction_trace_get` should be treated as a bounded view; full trace data is the managed artifact from `instruction_trace_export`.

No ROMs, emulator binaries, save RAM, savestate blobs, RE databases/traces/exports, or extracted game assets belong in the repository. Generated captures and logs that contain game content are local evidence only.
