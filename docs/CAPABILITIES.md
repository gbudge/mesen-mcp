# Mesen MCP capabilities

This repository is a standalone stdio MCP server for MesenCE 2.2.1 with an
added deterministic reverse-engineering (RE) extension. Version identity is
`0.2.0` in `pyproject.toml` and MCP `serverInfo`; it is development metadata
only, not a release.

## Tool surface

The advertised surface is **39 preserved legacy emulator tools + 43 new RE
tools = 82 tools**. `src/server.py` keeps its own legacy `_tool(...)` definitions
as authoritative and calls `re_mcp.merge_tools(TOOLS)`, where `merge_tools` is
defined in `src/mesen_re/mcp/tools.py` and exported as
`src.mesen_re.mcp.merge_tools`, so duplicates are not advertised. New tools are
dispatched through `ServiceFacade` in `src/mesen_re/services.py`, built by
`build_services(plugin)` and injected into `dispatch` in
`src/mesen_re/mcp/dispatch.py`. All new results use
shared contracts v1.0.0 (`CONTRACT_VERSION = "1.0.0"` in
`src/mesen_re/contracts.py`, summarised in `docs/CONTRACTS.md`).

### Preserved emulator tools (39)

- Session: `session_start`, `session_status`, `session_pause`, `session_resume`,
  `session_shutdown`, `reset`, `rom_info`, `runtime_info`, `console_state`.
- Execution/input: `controller_input`, `input_set`, `input_get`, `frame_advance`,
  `trace_frames`, `trace_start`, `trace_stop`, `trace_list`.
- Output/assets: `screen_capture`, `raw_screen`, `frame_export`,
  `graphics_extract`, `sound_extract`.
- Inspection/debugging: `cpu_state`, `cpu_state_set`, `memory_read`,
  `memory_dump`, `memory_write`, `watch_add`, `watch_list`, `watch_clear`,
  `breakpoint_add`, `breakpoint_list`, `breakpoint_clear`.
- CDL: `cdl_start`, `cdl_stop`, `cdl_get`, `cdl_export`.
- Replay: `savestate_create`, `savestate_restore`.

### New reverse-engineering tools (43)

| Group | Tools |
| --- | --- |
| Capabilities | `capabilities_get` |
| Projects/jobs | `analysis_create`, `analysis_status`, `analysis_list`, `analysis_snapshot`, `analysis_compare`, `analysis_export`, `analysis_delete`, `analysis_job_status`, `analysis_job_cancel` |
| Addresses/mapping | `address_translate`, `memory_map` |
| Disassembly | `disassemble`, `disassemble_rom`, `disassemble_spc`, `disassembly_export` |
| Instruction traces | `instruction_trace_start`, `instruction_trace_stop`, `instruction_trace_list`, `instruction_trace_get`, `instruction_trace_export`, `instruction_trace_delete` |
| Functions/graphs | `function_discover`, `function_list`, `function_get`, `function_disassemble`, `function_analyse`, `control_flow_graph`, `call_graph`, `cross_references` |
| Symbols | `symbol_create`, `symbol_get`, `symbol_update`, `symbol_delete`, `symbol_list`, `symbol_import`, `symbol_export` |
| IR/decompilation | `ir_generate`, `ir_export`, `decompile_function`, `decompile_export` |
| Coverage | `coverage_get`, `coverage_merge` |

## Implemented emulator capabilities

- Headless SNES, NES, PC Engine (including CUE CD sessions) and GBA sessions;
  named concurrent sessions with session-local watches, breakpoints, traces,
  input latches, CDL markers and save states.
- Exact emulated-frame control: `frame_advance` and `controller_input` accept
  1–300 frames, never wall-clock durations. `frame_advance(reset=true, frames=N)`
  resets first and invalidates in-memory save-state IDs. Breakpoints can stop a
  step early and are reported rather than silently treated as completed frames.
- `session_start(hold=true)` holds at the initial start-frame boundary so setup
  calls can be armed before game code runs; `session_resume` or an execution
  request releases it.
- Fail-closed console-output ARGB8888 capture via
  `frame_advance(capture_raw=true, capture_mode="end_frame")`, including the
  `start_frame + frames == frame` check. `capture_bundle=true` requires raw
  end-frame mode and captures full WRAM (131072 bytes), VRAM (65536), CGRAM
  (512) and OAM (544), plus PC and the first 4096 bytes of WRAM hashed in the
  same end-frame callback. `frame_export` writes state-directory-only P6 RGB.
- Bounded memory reads/dumps, named-memory aliases, CPU state for supported
  CPUs, watches, breakpoints, generic frame/clock/cycle traces, CDL windows and
  exports, SPC v0.30 snapshots with referenced BRR samples, and SNES tile
  atlases.
- Genuine instruction traces use `emu.step(1, emu.stepType.step, cpuType)` with
  explicit `pre_execution` / `post_execution` snapshots, bounded buffers,
  pagination, JSONL artifacts and cooperative cancellation. The older
  `trace_frames`/`trace_start`/`trace_stop`/`trace_list` tools remain generic
  frame/clock/cycle tools, not instruction traces.
- Default surface is read-only. `memory_write` and `cpu_state_set` require the
  server process to be started with `MESEN_ALLOW_WRITES=1`; `input_set` changes
  emulated controller state only, never program memory.

## Implemented analysis capabilities

- `src/mesen_re/arch/snes/**`: deterministic, stateless WDC 65C816 decoder for
  all 256 opcodes, canonical disassembly, static semantic effects, interrupt
  vectors and bounded `decode_stream`. Width-dependent instructions require
  explicit processor state.
- `src/mesen_re/arch/spc/**`: deterministic SPC700 decoder for all 256 opcodes,
  strict SPC v0.30 parsing (`SpcSnapshot`, `decode_aram`), ARAM wrapping, IPL
  overlay handling, memory hints and evidence-bounded region classification.
- `src/mesen_re/mapping/**`: SNES cartridge detection (LoROM, HiROM, ExLoROM,
  ExHiROM), logical/physical translation and ranges, generated memory regions,
  and caller-supplied verified mapping metadata. Enhancement-chip cartridges
  fail closed.
- `src/mesen_re/analysis/**`: recursive-descent disassembly with preserved M/X
  interpretations, function discovery and summaries, coverage reporting with
  explicit denominators, `build_cfg`, `build_call_graph`, graph export
  (`json`/`dot`/`mermaid`), cross-reference indexing and paged queries.
- `src/mesen_re/ir/**`: architecture-neutral IR lifting, conservative constant
  folding and dead-operation elimination, C-like/TypeScript-oriented and
  canonical IR renderings, and deterministic exports.
- `src/mesen_re/storage/**`: provisional versioned SQLite persistence for
  projects, snapshots, symbols, artifacts and jobs under `MESEN_STATE_DIR`,
  plus deterministic cache keys and lossless canonical symbol JSON bundles.
  Jobs are cooperative/cancellable (`request_cancel`, `is_cancelled`) and are
  never killed by the store. The facade uses 4 bounded workers, a 64-entry queue
  with `put_nowait` overflow (`resource_limit_exceeded`), a 1000-entry retained
  direct index, and a 30 s deadline that starts at submission, reports
  `queue_wait_seconds`, ends in terminal status `timeout`, and is checked
  cooperatively. The stdio server now uses short registry locks, per-session locks, and a
  bounded 8-worker request pool; metadata replies are inline and JSON-RPC
  responses are id-matched, so they may arrive out of order. Inline
  `session_status` is a cached, non-blocking snapshot with no bridge I/O, and
  RE instruction traces take the owning session's lock rather than a global lock.
- `src/mesen_re/mcp/capabilities.py`: explicit, advisory capability reporting
  for CPUs, cartridge mappings, trace features and unsupported features;
  nothing is promoted to supported without a backend declaration.

## Limitations (explicit)

- MesenCE 2.2.1's Lua API has **no canonical disassembly, native `TraceRow`
  output, callstack, CFG/graph, IR or decompiler APIs**. Python decoders and
  pseudocode are independent analysis, not Mesen-canonical output. No functions,
  cross-references, semantics or resolved targets are fabricated: results are
  `observed_runtime`, `emulator_metadata`, `cdl_metadata`, `static_deduction`,
  `heuristic`, `user_supplied` or `unknown`, with `partial` tool results where
  appropriate.
- CDL flags are emulator-collected metadata, not a disassembler result or proof
  that a byte executed as an instruction. `coveredBytes` is a covered-byte
  metric, not execution coverage. NES CHR marks can be drawn CHR, never executed
  CPU code. `cdl_get` and `cdl_export` report `summary_ranges_truncated` when the
  4096-range cap is hit; counts still cover every byte. A 16 MiB synthetic ROM
  exercised maximum-length bridge dumps, single exports, and concurrent exports;
  see `/tmp/opencode/cdl-worst-path.json`.
- Save-state restore is not a universal pixel-repeatability guarantee: equal
  memory does not prove equal ARGB output, and fresh starts can differ in work
  RAM even when pixels match; fail such replays instead of equating them.
- Static decoding cannot resolve indirect pointer values, stack bytes, vector
  handlers or return addresses from bytes alone; `decode_stream` is a bounded
  linear sweep, not a control-flow walker. Semantics do not execute code,
  compute result values or model cycle timing.
- Header-based cartridge detection is heuristic for unusual boards and copier
  prefixes; BigLoROM/SpecialLoROM above 4 MiB and enhancement-chip bus decoding
  are not modelled. SPC/ARAM disassembly is identity-mapped with no SPC banking.
- Graph analysis does not decode data sections or pointer-table values and does
  not resolve cross-CPU aliases; jump tables and inferred function ranges are
  candidates. IR pseudocode makes no source-equivalence or type-recovery claim;
  BCD, flags and hardware effects stay explicit or opaque.
- Instruction-trace memory callbacks are observed in a single-step window but
  are labelled `emulator_metadata` / `unattributed`; they are not proof that a
  particular fetched instruction caused them. SPC instruction stepping was not
  validated in the real-emulator probe.
- Analysis persistence is a provisional design (`docs/DECISIONS.md`, D-007 and
  D-011): there is no downgrade path, no result memoisation table, no external
  symbol-format adapters, and no session column; isolation depends on managed
  roots and `project_id`.
- Docker deployment is **stdio-only**. `Dockerfile` and `docker-compose.yml`
  publish no host port and define no Traefik route for the core server; ROMs and
  the Mesen binary are mounted read-only.

## Validation record

Recorded final validation: **149 tests pass in `src/` and 241 in `tests/`**
(two separate discovery roots; 390 test cases across both); coverage is
**`TOTAL 11812 statements, 1655 missed, 85.99%`** with `fail_under = 80` in
`pyproject.toml`; `make quality`, `make sca`, `make sast`, and `uv lock --check`
pass; the final opt-in real-emulator smoke report
(`/tmp/opencode/smoke-final2.json`) is `status: pass`, **45/45 checks**
using an original synthetic LoROM test ROM with NMI `0x801A`. CDL worst-path,
RE performance, and eight-session load evidence are recorded under
`/tmp/opencode/` and summarized in `docs/VALIDATION_REPORT.md`. Historical
independent dispositions are A11 INCOMPLETE 95/100 and A12-03 CLOSED at
93/100 with no open High; A12-04 is also closed. Publishing and human sign-off
are deleted requirements, not pending gates. Generated ROMs, captures, logs and
game content are local evidence, not repository material. No publication, tag,
push, PR, or release was performed for the `0.2.0` development identity.
