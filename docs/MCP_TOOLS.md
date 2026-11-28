# MCP tool surface

This document lists the complete tool surface exposed by `src/server.py`.
`server.TOOLS` is the legacy registry from `src/server.py` merged with the 43
reverse-engineering tools from `src/mesen_re/mcp/tools.py` via
`re_mcp.merge_tools()`. There are **82 tools: 39 legacy + 43 reverse
engineering**, with no duplicate names. An MCP host may prefix local names
with the server id (for example `mesen_`).

Every tool accepts an optional `session` string. Omit it for the default active
session; pass the same string consistently for a named session. The legacy
wildcard forms are `session_status(session="*")` and
`session_shutdown(session="*")`. Watches, breakpoints, generic traces,
instruction traces, input latches, CDL markers, and save states are
session-local.

Arguments not marked required have the defaults shown in the authoritative
schemas. Names and defaults below come from `src/server.py` (`TOOLS`) and
`src/mesen_re/mcp/tools.py` (`LEGACY_TOOLS`, `RE_TOOLS`).

## Preserved legacy tools (39)

### Session and lifecycle (9)

| Tool | Purpose and key arguments |
| --- | --- |
| `session_start` | Launch a managed headless MesenCE session for an allowlisted ROM. `rom_path` (required, absolute under `MESEN_ROM_ROOTS`), `hold=false`. |
| `session_status` | Report state, ROM path, PID, frame, and console. `session="*"` lists all managed sessions. |
| `session_pause` | Release controller buttons and pause the selected managed process. |
| `session_resume` | Resume the selected process and release an initial `hold`. |
| `session_shutdown` | Stop only server-owned Mesen processes. `session="*"` stops all sessions. |
| `reset` | Reset via Mesen's reset API; invalidates in-memory save-state IDs. |
| `rom_info` | Read Mesen ROM metadata for the selected session. |
| `runtime_info` | Read console, region, clock rate, screen/surface size, and observed input metadata. A separate read may advance frames. |
| `console_state` | Read Mesen's full serialized scalar console state. |

### Execution and input (8)

| Tool | Purpose and key arguments |
| --- | --- |
| `controller_input` | Press buttons for exact emulated frames, then release. `buttons` (required, unique names), `duration_frames=15` (1–300), `port=0`, `subport=0`. |
| `input_set` | Set a persistent emulated controller latch. `port=0`, `subport=0`, `buttons={name: bool}`; changes controller state, not program memory. |
| `input_get` | Read desired and polled input state. `port=0`, `subport=0`. |
| `frame_advance` | Advance exact frames. `frames=1` (1–300), `capture_raw=false`, `capture_mode` (`end_frame`/`code_break`), `capture_bundle=false`, `reset=false`. A breakpoint can stop the step early. |
| `trace_frames` | SNES only: sample two WRAM bytes and one OAM sprite X/Y per end frame. Required: `frames`, `x_address`, `y_address`, `sprite_slot`. |
| `trace_start` | Start a generic frame/master-clock/CPU-cycle trace window. `cpu_type?`. |
| `trace_stop` | Stop a generic trace. `trace_id` (required, `t\d+`). |
| `trace_list` | List active generic trace windows. |

### Output and assets (5)

| Tool | Purpose and key arguments |
| --- | --- |
| `screen_capture` | Inline PNG of the current rendered frame. |
| `raw_screen` | Mesen console-output ARGB8888 buffer with dimensions, frame, and SHA-256; not native PPU palette data. |
| `frame_export` | Write current console output as P6 RGB under `state_dir/exports`. `output_name="frame"` (safe filename only). |
| `graphics_extract` | SNES only: VRAM/CGRAM/OAM plus a decoded 8×8 planar tile atlas. `bpp=4` (2/4/8), `palette_index=0`, `columns=16`. |
| `sound_extract` | SNES only: SPC v0.30 snapshot and BRR samples referenced by active DSP voices. |

### Inspection and debugging (11)

| Tool | Purpose and key arguments |
| --- | --- |
| `cpu_state` | Read CPU registers. `cpu_type?` (`snes`, `spc`, `nes`, `pce`, `gba`). |
| `cpu_state_set` | Opt-in register mutation; requires `MESEN_ALLOW_WRITES=1`. `state` (required object), `cpu_type?`. |
| `memory_read` | Read up to 256 bytes from a named region. `memory_type`, `address` (required), `length=16`. |
| `memory_dump` | Export up to 1 MiB as base64 with SHA-256. `memory_type`, `length` (required), `address=0`. |
| `memory_write` | Opt-in byte write; requires `MESEN_ALLOW_WRITES=1`. `memory_type`, `address`, `bytes` (1–4096, required). |
| `watch_add` | Watch a bounded range. `memory_type`, `address` (required), `length=1` (≤256), `access="write"` (`read`/`write`/`exec`). |
| `watch_list` | List active watches and their bounded event history. |
| `watch_clear` | Remove one watch (`watch_id`, `w\d+`) or all watches when omitted. |
| `breakpoint_add` | Add a bounded breakpoint. `memory_type`, `address` (required), `length=1` (≤4096), `access="exec"`, `cpu_type?`. |
| `breakpoint_list` | List breakpoints and bounded event history. |
| `breakpoint_clear` | Remove one breakpoint (`breakpoint_id`, `b\d+`) or all when omitted. |

### Code/data logger (4)

| Tool | Purpose and key arguments |
| --- | --- |
| `cdl_start` | Mark the CDL coverage window active; Mesen collects continuously. |
| `cdl_stop` | Mark the window inactive; Mesen keeps collecting internally. |
| `cdl_get` | Read a zero-indexed CDL window. `memory_type?` (PRG/CHR), `offset=0`, `length=256`. Flags are emulator metadata, not execution proof; NES CHR bit 0 means `drawn`. |
| `cdl_export` | Export a PRG/CHR CDL table as JSON inside the state directory. `memory_type?`, `output_name="cdl"`. |

### Replay (2)

| Tool | Purpose and key arguments |
| --- | --- |
| `savestate_create` | SNES only: create an in-memory save state valid until reset/shutdown. |
| `savestate_restore` | SNES only: restore a session-local save state. `savestate_id` (required). |

Save-state restore is not a universal pixel-repeatability guarantee: equal
captured memory does not prove equal ARGB output, and fresh starts can differ
in work RAM even when pixels match. Fail such replays rather than equating the
two.

## Reverse-engineering tools (43)

### Authoritative registry order

1. `capabilities_get`
2. `analysis_create`
3. `analysis_status`
4. `analysis_list`
5. `analysis_snapshot`
6. `analysis_compare`
7. `analysis_export`
8. `analysis_delete`
9. `analysis_job_status`
10. `analysis_job_cancel`
11. `address_translate`
12. `memory_map`
13. `disassemble`
14. `disassemble_rom`
15. `disassemble_spc`
16. `disassembly_export`
17. `instruction_trace_start`
18. `instruction_trace_stop`
19. `instruction_trace_list`
20. `instruction_trace_get`
21. `instruction_trace_export`
22. `instruction_trace_delete`
23. `function_discover`
24. `function_list`
25. `function_get`
26. `function_disassemble`
27. `function_analyse`
28. `control_flow_graph`
29. `call_graph`
30. `cross_references`
31. `symbol_create`
32. `symbol_get`
33. `symbol_update`
34. `symbol_delete`
35. `symbol_list`
36. `symbol_import`
37. `symbol_export`
38. `ir_generate`
39. `ir_export`
40. `decompile_function`
41. `decompile_export`
42. `coverage_get`
43. `coverage_merge`

### Capabilities (1)

| Tool | Purpose and key arguments |
| --- | --- |
| `capabilities_get` | Report advertised CPUs, mappings, features, backends, versions, and explicit limitations. `include_unsupported=true`, `refresh=false`. Support is never inferred from tool presence. |

### Analysis projects and jobs (9)

| Tool | Purpose and key arguments |
| --- | --- |
| `analysis_create` | Create a project bound to a session or ROM. `name` (required), `rom_path?`, `cpu?`, `mapping?`, `metadata?`, `evidence?`. |
| `analysis_status` | Report state, source identity, input hash, and job summary. `analysis_id` (required), `include_jobs=false`. |
| `analysis_list` | List projects with bounded paging. `state?`, `offset=0`, `limit=100`. |
| `analysis_snapshot` | Record a deterministic input/evidence snapshot. `analysis_id`, `label` (required), `inputs?`, `note?`, `force=false`, `evidence?`. Stale inputs fail unless forced. |
| `analysis_compare` | Compare snapshots, analyses, functions, or coverage. `left_id`, `right_id` (required), `kind="snapshots"`, `offset=0`, `limit=50`. |
| `analysis_export` | Export a project as JSON/JSONL inside the state directory. `analysis_id` (required), `output_name="analysis"`, `format="json"`, `include_evidence=true`. |
| `analysis_delete` | Destructive: delete a project and managed artifacts. `analysis_id` (required), `confirm=false` (must be true). |
| `analysis_job_status` | Poll one bounded job. `job_id` (required), `analysis_id?`, `include_events=false`. |
| `analysis_job_cancel` | Request cancellation; reports a `cancellation` StructuredError. `job_id` (required), `reason=""`. |

`analysis_id` is the MCP-facing project identifier; the facade passes it
unchanged to the A9 `ProjectStore` as `project_id`. Use the identifier returned
by `analysis_create`.

### Address and mapping (2)

| Tool | Purpose and key arguments |
| --- | --- |
| `address_translate` | Translate with verified mapping or explicit header inference; never guess silently. `address` (required), `analysis_id?`, `cpu?`, `space="logical"`, `direction="logical_to_physical"`, `mapping?`. Only `logical_to_physical` and `physical_to_logical` are implemented; `file_to_logical`, `logical_to_file`, and file/ROM/RAM source spaces fail closed. |
| `memory_map` | List bounded `MemoryRegion` records with aliases and mapping provenance. `analysis_id?`, `cpu?`, `include_aliases=true`, `include_hardware=true`, `offset=0`, `limit=50`. |

### Disassembly (4)

| Tool | Purpose and key arguments |
| --- | --- |
| `disassemble` | Decode a bounded window to contract `Instruction` records. `address` (required), `session?`, `analysis_id?`, `cpu?`, `length=256`, `state?`, `resolve_targets=true`, `include_evidence=true`, `offset=0`, `limit=100`. |
| `disassemble_rom` | Decode a ROM range using a declared mapping and entry points. `analysis_id?`, `cpu?`, `mapping?`, `offset=0` (file offset), `length=4096`, `entry_points?`, `state?`, `exact_boundaries_only=true`, `page_offset=0`, `limit=100`. |
| `disassemble_spc` | Decode SPC700 code from SPC RAM or an analysis snapshot. `address` (required), `analysis_id?`, `length=256` (≤4096), `dsp_state?`, `resolve_targets=true`, `offset=0`, `limit=100`. DSP semantics are not inferred. |
| `disassembly_export` | Export decoded instructions to a managed artifact. `analysis_id?`, `cpu?`, `address?`, `length=4096`, `output_name="disassembly"`, `format="jsonl"` (`json`/`jsonl`/`txt`), `include_evidence=true`. |

### Instruction traces (6)

| Tool | Purpose and key arguments |
| --- | --- |
| `instruction_trace_start` | Start a bounded, opt-in instruction trace with frame/clock/cycle markers. `session?`, `analysis_id?`, `cpu?`, `label="trace"`, `trigger="immediate"`, `trigger_address?`, `frames=1`, `max_events=1024`, `include_state=true`, `include_memory_access=false`, `drop_policy="fail_closed"`. Only `immediate` and `fail_closed` are implemented; the backend bounds retained events to at most 1024. |
| `instruction_trace_stop` | Stop and summarize one trace. `trace_id` (required), `reason=""`. |
| `instruction_trace_list` | List traces with states, bounded paging, no event data. `analysis_id?`, `state?`, `offset=0`, `limit=50`. |
| `instruction_trace_get` | Read a bounded `TraceEvent` window. `trace_id` (required), `cpu?`, `include_raw=true`, `include_evidence=true`, `offset=0`, `limit=100`. |
| `instruction_trace_export` | Export a trace with hashes and dropped-event metadata. `trace_id` (required), `output_name="trace"`, `format="jsonl"` (`json`/`jsonl`/`csv`), `include_evidence=true`. |
| `instruction_trace_delete` | Destructive: delete a trace and managed artifact. `trace_id` (required), `confirm=false` (must be true). |

### Functions, graphs, and references (8)

| Tool | Purpose and key arguments |
| --- | --- |
| `function_discover` | Discover candidates from CDL, entry points, call graph, emulation, or heuristics; heuristics stay candidates. `analysis_id` (required), `cpu?`, `sources=["cdl","entry_points"]`, `entry_points?`, `max_functions=1000`, `confidence_min=40`, `offset=0`, `limit=100`. |
| `function_list` | List bounded `Function` records with confidence. `analysis_id` (required), `cpu?`, `confidence_min=0`, `sort="address"` (`address`/`confidence`/`name`), `offset=0`, `limit=100`. |
| `function_get` | Read one function with ranges, callers/callees, registers, and evidence. `function_id` (required), `include_evidence=true`. |
| `function_disassemble` | Read bounded decoded instructions for one function. `function_id` (required), `include_bytes=true`, `resolve_targets=true`, `offset=0`, `limit=100`. |
| `function_analyse` | Bounded stack/register/memory/hardware analysis; optional job. `function_id` (required), `levels=["cfg","stack"]`, `max_instructions=1000`, `create_job=false`. |
| `control_flow_graph` | Return a bounded CFG as JSON, DOT, or Mermaid. `function_id` (required), `format="json"`, `include_evidence=false`, `offset=0`, `limit=50`. |
| `call_graph` | Return a bounded caller/callee graph. `analysis_id` (required), `root_function_id?`, `depth=2` (0–16), `direction="both"` (`callers`/`callees`/`both`), `offset=0`, `limit=50`. |
| `cross_references` | List bounded `CrossReference` records, distinguishing observed access from static deduction. `analysis_id` (required), `target?`, `cpu?`, `access?`, `include_unresolved=true`, `offset=0`, `limit=100`. |

### Symbols (7)

| Tool | Purpose and key arguments |
| --- | --- |
| `symbol_create` | Create a user-supplied symbol; never promoted to observed fact. `analysis_id`, `kind`, `name` (required), `address?`, `cpu?`, `space?`, `value?`, `comment?`, `evidence?`. |
| `symbol_get` | Read one symbol with revision and evidence. `symbol_id` (required), `include_evidence=true`. |
| `symbol_update` | Optimistic update; mismatched revision fails with `revision_conflict`. `symbol_id`, `expected_revision` (required), plus replacement `kind?`, `name?`, `address?`, `value?`, `comment?`, `evidence?`. |
| `symbol_delete` | Destructive delete with revision check. `symbol_id`, `expected_revision` (required), `confirm=false` (must be true). |
| `symbol_list` | List symbols with filters. `analysis_id` (required), `kind?`, `cpu?`, `name_prefix?`, `offset=0`, `limit=100`. |
| `symbol_import` | Import ≤1000 inline or base64 symbols; strict mode rejects unknown fields. `analysis_id` (required), `symbols?` or `content_b64?`, `format="json"` (`json`/`jsonl`/`csv`/`sym`), `strict=true`, `dry_run=false`. |
| `symbol_export` | Export a symbol bundle to a managed artifact. `analysis_id` (required), `output_name="symbols"`, `format="json"`, `include_evidence=false`, `offset=0`, `limit=50` (paging declared by the schema but not applied by the facade). |

### IR and decompilation (4)

| Tool | Purpose and key arguments |
| --- | --- |
| `ir_generate` | Lift a function to bounded contract IR; unresolved operations are marked. `function_id` (required), `level="canonical"` (`canonical`/`typed`/`ssa`), `max_nodes=1000`, `unresolved_policy="mark"` (`mark`/`fail`), `create_job=false`. Non-canonical levels currently return canonical IR with a limitation. |
| `ir_export` | Export IR with provenance and CFG references. `function_id` (required), `output_name="ir"`, `format="json"` (`json`/`jsonl`/`graphviz`), `include_evidence=true`. |
| `decompile_function` | Produce bounded pseudo-C text with annotated unresolved values. `function_id` (required), `language="pseudo"` (`pseudo`/`c_like`), `max_lines=500`, `unresolved_policy="annotate"` (`annotate`/`fail`), `create_job=false`. Both MCP dialects map to A8's `c` backend language. |
| `decompile_export` | Export decompiled text or IR provenance. `function_id` (required), `output_name="decompile"`, `format="txt"` (`txt`/`json`/`md`), `include_ir=false`. |

### Coverage (2)

| Tool | Purpose and key arguments |
| --- | --- |
| `coverage_get` | Read bounded coverage records from CDL, traces, or merged sources. `analysis_id` (required), `cpu?`, `kind="executed"` (`executed`/`data_read`/`data_write`/`covered_bytes`), `source="merged"` (`cdl`/`trace`/`merged`), `include_regions=true`, `offset=0`, `limit=50`. `coveredBytes` is a covered-byte metric, not execution coverage or an executed-instruction count. |
| `coverage_merge` | Merge sources into a deterministic project record/artifact. `analysis_id` (required), `sources=["cdl","trace"]` (subset of `cdl`/`trace`/`user`), `mode="union"` (`union`/`intersection`/`weighted`), `snapshot_ids?`, `create_job=false`, `note?`. `weighted` is rejected because no weights are exposed. |

## Cross-cutting contracts

- All tools are declared with `outputSchema: {"type": "object"}` and
  annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
  `openWorldHint: false`).
- RE results use the `ToolResult` envelope with `schema`, `schema_version`,
  `contract_version`, `status`, `data`, `provenance`, and optional
  `limitations`/`warnings`. See [MCP_SCHEMAS.md](MCP_SCHEMAS.md).
- `memory_write` and `cpu_state_set` are available only when the server was
  started with `MESEN_ALLOW_WRITES=1`; they are never applied implicitly.
- Exports use managed names only. `output_name` is a safe filename inside the
  server-owned state directory; no caller-supplied host path is accepted.
- CDL flags and `counts.coveredBytes` are emulator-collected metadata, not a
  disassembler result, execution proof, or executed-instruction count.
- `address_translate` supports `logical_to_physical` and
  `physical_to_logical` only; all file-space directions fail closed.
- The decompiler facade accepts `c_like`/`pseudo` and maps both to the A8
  backend language `c`; pseudocode is not recovered source.
