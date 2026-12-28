# AGENTS

## Architecture

This repo is a standalone stdio MCP server for MesenCE 2.2.1.

- `src/server.py` reads line-delimited JSON-RPC from stdin and writes protocol-pure JSON lines to stdout; diagnostics go to stderr. It implements `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
- The Python server launches and owns a headless MesenCE `--testRunner` process. `src/bridge.lua` runs inside that process, connects to a private loopback port, and is the only command endpoint. The server signals only its own child (POSIX `SIGSTOP`/`SIGCONT`).
- ROMs must be absolute paths under `MESEN_ROM_ROOTS` (default `./roms`). Emulator state is isolated under `MESEN_STATE_DIR`; unrelated Mesen processes are never attached to.
- `skills/` contains prompt-side usage guides and a small dependency-free stdio client helper. `scripts/` contains developer and optional real-emulator tooling.
- `src/mesen_re/**` is the stdlib-only reverse-engineering core (mapping, decoding, analysis, IR, graphs, symbols, coverage, SQLite persistence, instruction traces). `ServiceFacade` in `src/mesen_re/services.py` is the only join between MCP dispatch and those packages; it never writes stdout or accepts caller-chosen export paths.
- RE schemas live in `src/mesen_re/mcp/`. `src/server.py` keeps its 39 legacy definitions authoritative and calls `merge_tools` once to append the 43 RE tools (82 total); never concatenate `mesen_re.mcp.TOOLS` onto `server.TOOLS`. `src/mesen_re/contracts.py` and `docs/CONTRACTS.md` own encodings, evidence kinds, error codes, and `ToolResult`; import them rather than forking them.

## Sessions and permissions

- Every tool accepts an optional `session` string. Omit it to use the default active session; pass the same string consistently to address a named session. `session_start` with `session` names a newly launched emulator. `session_status(session="*")` lists all sessions and `session_shutdown(session="*")` stops all sessions. The `session_status` tool returns a cached, non-blocking snapshot and never performs bridge I/O; a session whose lock is busy is reported as `state="busy"`. The Python `MesenPlugin.status()` method remains bridge-backed for host-side callers. Watches, breakpoints, traces, CDL markers/data, input latches, and save states are session-local.
- The default surface is read-only. `memory_write` and `cpu_state_set` are available only when the server process is started with `MESEN_ALLOW_WRITES=1`; do not patch RAM or registers implicitly. `input_set` changes emulated controller state, not program memory.
- `session_shutdown` stops only sessions owned by this server; client cleanup also ends the stdio loop and shuts them down.
- RE projects, instruction traces, jobs, symbols, and caches are keyed by analysis project or emulator session and cached on the plugin; shutdown cleans up owned traces. `capabilities_get` reports only backend-advertised CPUs/mappings/features and lists unsupported ones; tool presence in `tools/list` is not proof of backend support.

## Determinism rules

- Duration is measured in exact emulated frames, never milliseconds or wall-clock time. `frame_advance` accepts 1–300 frames; `controller_input` accepts 1–300 frames and releases buttons after the requested count.
- Startup forces unfiltered video, no bilinear interpolation, zero-initialized SNES RAM, frame skipping disabled, and an attached port-1 controller. Compare observed frame number, CPU state, and hashes rather than host timing or private Mesen settings.
- Ordinary SNES frame stepping, bounded input, frame tracing, and sequence capture hold inside the final `endFrame` callback; setup reads run there without an extra emulated frame. Instruction tracing and explicit `code_break` capture still hold at a code-break boundary. Reset completes at Mesen's reset event. Save states use an exec callback and `SIGSTOP` on the owned child. An unverifiable step stops the unsafe owned session rather than reusing it.
- `frame_advance(reset=true, frames=N)` resets first and then steps N frames. `reset` invalidates in-memory save-state IDs.
- `session_start(hold=true)` holds at the initial start-frame boundary before game code runs. Setup calls are serviced while `state="held"`; `session_resume` releases explicitly and any execution request releases automatically. Mesen may label that boundary frame `1`, so verify stability instead of assuming zero.
- `frame_advance` may return `breakpoint_hit`; that step did not simply complete its requested frames. Inspect the hit, then clear or resume before assuming a deterministic frame count.
- Save-state restore is not a universal pixel-repeatability guarantee. Equal captured memory does not prove equal ARGB output; fail such replays rather than equating the two. Fresh starts can also differ in work RAM even when pixels match.

## Tool map

Use these local tool names (an MCP host may prefix them with its server id). OpenCode V2 Code Mode groups them as `tools.mesen.<name>` in `execute`; leave the server's `codemode` unset (default `true`) instead of publishing all 82 as native provider tools. See `README.md` → `Configure Craft Anything` → `OpenCode host configuration`.

- Session: `session_start`, `session_status`, `session_pause`, `session_resume`, `session_shutdown`, `reset`, `rom_info`, `runtime_info`, `console_state`.
- Execution and input: `controller_input`, `input_set`, `input_get`, `frame_advance`, `trace_frames`, `trace_start`, `trace_stop`, `trace_list`.
- Output and assets: `screen_capture`, `raw_screen`, `frame_export`, `graphics_extract`, `sound_extract`.
- Inspection and debugging: `cpu_state`, `cpu_state_set`, `memory_read`, `memory_dump`, `memory_write`, `watch_add`, `watch_list`, `watch_clear`, `breakpoint_add`, `breakpoint_list`, `breakpoint_clear`.
- CDL: `cdl_start`, `cdl_stop`, `cdl_get`, `cdl_export`.
- Replay: `savestate_create`, `savestate_restore`.
- Reverse engineering (43 new; 82 total): `capabilities_get`, `analysis_create`, `analysis_status`, `analysis_list`, `analysis_snapshot`, `analysis_compare`, `analysis_export`, `analysis_delete`, `analysis_job_status`, `analysis_job_cancel`, `address_translate`, `memory_map`, `disassemble`, `disassemble_rom`, `disassemble_spc`, `disassembly_export`, `instruction_trace_start`, `instruction_trace_stop`, `instruction_trace_list`, `instruction_trace_get`, `instruction_trace_export`, `instruction_trace_delete`, `function_discover`, `function_list`, `function_get`, `function_disassemble`, `function_analyse`, `control_flow_graph`, `call_graph`, `cross_references`, `symbol_create`, `symbol_get`, `symbol_update`, `symbol_delete`, `symbol_list`, `symbol_import`, `symbol_export`, `ir_generate`, `ir_export`, `decompile_function`, `decompile_export`, `coverage_get`, `coverage_merge`.

Signatures, in addition to the optional `session`:

- `session_start(rom_path, hold=false)`; `frame_advance(frames=1, capture_raw=false, capture_mode?, capture_bundle=false, reset=false)`, where `capture_mode` defaults to `end_frame` for raw capture and `code_break` otherwise.
- `controller_input(buttons, duration_frames=15, port=0, subport=0)`; `input_set(port=0, subport=0, buttons={name: bool})`; `input_get(port=0, subport=0)`.
- `trace_frames(frames, x_address, y_address, sprite_slot)`; `trace_start(cpu_type?)`, `trace_stop(trace_id)`, `trace_list()`.
- `memory_read(memory_type, address, length=16)` (max 256 bytes); `memory_dump(memory_type, address=0, length)` (max 1 MiB per call); `memory_write(memory_type, address, bytes)` (opt-in).
- `cpu_state(cpu_type?)`; `cpu_state_set(cpu_type?, state)` (opt-in); `watch_add(memory_type, address, length=1, access='write')`; `watch_list()`; `watch_clear(watch_id?)`; `breakpoint_add(memory_type, address, length=1, access='exec', cpu_type?)`; `breakpoint_list()`; `breakpoint_clear(breakpoint_id?)`.
- `cdl_start()`, `cdl_stop()`; `cdl_get(memory_type?, offset=0, length=256)`; `cdl_export(memory_type?, output_name='cdl')`.
- `frame_export(output_name='frame')` writes `state_dir/exports/<output_name>.p6` from the current console-output ARGB buffer and returns its frame, byte count, and SHA-256; `output_name` is a safe filename, not a path.
- `capabilities_get(include_unsupported=true, refresh=false)`; `analysis_create(name, rom_path?, cpu?, mapping?)`; `analysis_status(analysis_id, include_jobs?)`; `disassemble(address, session?, analysis_id?, cpu?, length=256)`; `instruction_trace_start(session?, label, cpu?, frames=1, max_events=1024, include_memory_access=false, drop_policy='fail_closed')`; `instruction_trace_get(trace_id, offset=0, limit=100)`; `analysis_job_status(job_id, analysis_id?, include_events?)`; `analysis_job_cancel(job_id, reason?)`. Use `tools/list` for authoritative schemas.

## Watches and breakpoints

- Watches are bounded: at most 8 active, each covering at most 256 bytes, with at most 256 retained events. Later hits are counted in `dropped_events`. Access is `read`, `write`, or `exec`; IDs look like `w1`. `watch_clear()` with no ID clears all watches and buffered events.
- `watch_add` registers `emu.addMemoryCallback` on the live memory region selected by `callback_mem_type` in `src/bridge.lua`. `*Debug` aliases are preferred for ordinary reads but not for callbacks because debug views do not reliably report CPU writes; watch events remain emulator metadata, not instruction attribution.
- Breakpoints are returned by `breakpoint_add`, listed by `breakpoint_list`, and removed individually with `breakpoint_clear(breakpoint_id)` or all at once with `breakpoint_clear()`. An exec breakpoint can make `frame_advance` stop early with `breakpoint_hit`; handle that before continuing.

## Raw capture and atomic bundle invariants

- `raw_screen` is Mesen's console-output ARGB8888 buffer, not native PPU palette indices. It may advance after a separate step, so use the frame it reports.
- `frame_export` writes a P6 RGB file from that same ARGB buffer (alpha discarded) inside the session state directory. It is a current-frame export, not an atomic step result; use a paused session or `frame_advance(capture_raw=true, capture_mode='end_frame')` when exact comparison matters.
- For frame-aligned capture use `frame_advance(capture_raw=true, capture_mode='end_frame')`. The server fails closed if the capture boundary or frame index (`start_frame + frames == frame`) is wrong; `code_break` is an explicit diagnostic mode.
- `capture_bundle=true` requires `capture_raw=true` and end-frame mode. The atomic bundle contains full WRAM (131072 bytes), VRAM (65536), CGRAM (512), and OAM (544), plus PC and the first 4096 bytes of WRAM hashed at the same end-frame callback. Do not mix an earlier RAM sample with a later framebuffer.

## CDL semantics

- `cdl_start`/`cdl_stop` mark a session's intended coverage window. Mesen's Lua API has no logger on/off switch; collection is continuous.
- `cdl_get` exposes Mesen's code/data logger table via a zero-indexed window: entry 0 describes the first byte of the requested `offset`/`length` window. `memory_type` defaults to the loaded console's PRG ROM region (`snesPrgRom`, `nesPrgRom`, `pcePrgRom`, or `gbaPrgRom`).
- Entry flags are `code`, `data`, `jumpTarget`, and `subEntryPoint`. Treat them as emulator-collected metadata, not a disassembler result or proof that every marked byte has been executed as an instruction.
- `counts.coveredBytes` is a covered-byte metric, not execution coverage or an executed-instruction count. Summarize flags separately and say what each number means.
- `cdl_export` writes JSON only inside the session's `state_dir/cdl-exports` directory; `output_name` is a safe filename, not a path. Summary ranges are bounded by `MAX_CDL_RANGES = 4096`; `cdl_get` reports `summary_ranges_truncated` and `cdl_export` writes a bounded summary plus `summaryRangesTruncated` through an exclusive temp file, `fsync`, and `os.replace`. Counts cover every byte before any cap decision.
- NES CHR nuance: CHR pattern-table entries can be marked from the drawn bit. Drawn CHR is not CPU code execution; never interpret a CHR `code` mark as an executed instruction or infer which CPU instruction caused a drawn tile.

## Reverse-engineering rules

- Analysis backends currently advertise SNES and SPC only; NES/PCE/GBA have no RE analysis backend, though the legacy emulator tools still support them. Capabilities are backend-declared, never inferred from the merged tool list.
- `instruction_trace_*` uses `emu.step(..., emu.stepType.step, cpuType)` with explicit `pre_execution`/`post_execution` state; legacy `trace_*` remain frame/clock/cycle tools. Decoded mnemonics come from independent Python decoders, not Mesen canonical output. SPC stepping is implemented but only SNES was exercised on a real emulator. Only `trigger="immediate"` and `drop_policy="fail_closed"` are implemented.
- CDL stays `cdl_metadata`; `coverage_*` preserves evidence kinds and never calls covered bytes an executed-instruction count.
- Long analyses return job IDs when `create_job=true`; poll `analysis_job_status` and call `analysis_job_cancel` explicitly. Jobs use a bounded executor (4 workers, queue 64, retained direct index 1000); queued entries stay resolvable until dequeue/reject, queue overflow fails with `resource_limit_exceeded`, and the 30 s deadline starts at submission, reports `queue_wait_seconds`, ends in terminal status `timeout`, and is a cooperative checkpoint that cannot preempt a long call. SIGTERM/SIGINT set `shutdown_requested` for cooperative shutdown, not job cancellation. Managed session teardown purges that session's instruction traces through `ServiceFacade.release_session()`. Exports and SQLite state stay under `MESEN_STATE_DIR`.
- The stdio loop uses a short-lived registry lock, per-session locks, and a bounded 8-worker request pool. `initialize`, `ping`, `tools/list`, and `session_status` answer inline; `session_status` is a cached non-blocking snapshot, while other tool calls run in workers and may return out of request order, so clients must match JSON-RPC replies by `id`. `_STDOUT_LOCK` serializes stdout, `session_start` reserves ids before slow launch, and `cdl_export` does summarization/encoding/file writes outside the session lock. RE instruction tracing uses `_locked_session` per command; no global plugin lock alias remains. A12-04 (CDL materialization) is closed; see `docs/final/` for the historical A12-03 revalidation disposition. The user deleted publishing and human sign-off as requirements; neither is a gate here, and no release, tag, push, PR, or publication was performed.
- Version `0.2.0` in `pyproject.toml` and MCP `serverInfo` is development metadata; no release, tag, push, PR, or publication was performed.

## Privacy

Never commit ROMs, emulator binaries/firmware, save RAM, savestate blobs, RE analysis databases/traces/exports, or extracted game assets. Keep real ROMs outside the repo and allowlist them with `MESEN_ROM_ROOTS`; pass paths only via `MESEN_TEST_ROM` or an explicit absolute path. Generated captures, CDL exports, and logs that contain game content are local evidence, not repository material.

## Local verification

Mock-backed tests need no ROM: `make setup && make unit-test && make coverage && make quality && make sca && make sast` (`make test` adds the UI applicability check; `make doc` and `make version` refresh/show docs and version metadata). Final gates: `make unit-test` passes 149 tests in `src/` and 241 in `tests/` (two separate discovery roots; 390 test cases across both); `make coverage` reports `TOTAL 11812 statements, 1655 missed, 85.99%` against `fail_under = 80`; `make quality`, `make sca`, `make sast`, and `uv lock --check` pass. The opt-in real-emulator smoke test is `MESEN_TEST_ROM=/abs/game.sfc python3 scripts/integration_smoke.py` (or `--rom /abs/game.sfc`); on headless Linux wrap it with `xvfb-run -a`. The final report `/tmp/opencode/smoke-final2.json` is `status: pass`, 45/45 checks, using the synthetic ROM with NMI vector `0x801A`. It skips cleanly when no ROM is supplied. CDL worst-path evidence, the RE performance baseline, and the eight-session load proof are recorded in `/tmp/opencode/`. The historical independent dispositions are A11 INCOMPLETE 95/100 and A12-03 CLOSED at 93/100 with no open High. Publishing and human sign-off are deleted requirements, not pending gates. See `docs/VALIDATION_REPORT.md`.
