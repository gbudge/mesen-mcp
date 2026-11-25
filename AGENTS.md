# AGENTS

## Architecture

This repo is a standalone stdio MCP server for MesenCE 2.2.1.

- `src/server.py` reads line-delimited JSON-RPC from stdin and writes protocol-pure JSON lines to stdout; diagnostics go to stderr. It implements `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
- The Python server launches and owns a headless MesenCE `--testRunner` process. `src/bridge.lua` runs inside that process, connects to a private loopback port, and is the only command endpoint. The server signals only its own child (POSIX `SIGSTOP`/`SIGCONT`).
- ROMs must be absolute paths under `MESEN_ROM_ROOTS` (default `./roms`). Emulator state is isolated under `MESEN_STATE_DIR`; unrelated Mesen processes are never attached to.
- `skills/` contains prompt-side usage guides and a small dependency-free stdio client helper. `scripts/` contains developer and optional real-emulator tooling.

## Sessions and permissions

- Every tool accepts an optional `session` string. Omit it to use the default active session; pass the same string consistently to address a named session. `session_start` with `session` names a newly launched emulator. `session_status(session="*")` lists all sessions and `session_shutdown(session="*")` stops all sessions. Watches, breakpoints, traces, CDL markers/data, input latches, and save states are session-local.
- The default surface is read-only. `memory_write` and `cpu_state_set` are available only when the server process is started with `MESEN_ALLOW_WRITES=1`; do not patch RAM or registers implicitly. `input_set` changes emulated controller state, not program memory.
- `session_shutdown` stops only sessions owned by this server; client cleanup also ends the stdio loop and shuts them down.

## Determinism rules

- Duration is measured in exact emulated frames, never milliseconds or wall-clock time. `frame_advance` accepts 1–300 frames; `controller_input` accepts 1–300 frames and releases buttons after the requested count.
- Startup forces unfiltered video, no bilinear interpolation, zero-initialized SNES RAM, frame skipping disabled, and an attached port-1 controller. Compare observed frame number, CPU state, and hashes rather than host timing or private Mesen settings.
- After frame stepping, input, and tracing, Mesen is held at a stable code-break boundary until the next control request acknowledges it. Save-state operations are held after an exec callback and by `SIGSTOP` on the owned child until completion. A failed step is treated as unsafe: the unresponsive owned session is stopped rather than reused.
- `frame_advance(reset=true, frames=N)` resets first and then steps N frames. `reset` invalidates in-memory save-state IDs.
- `session_start(hold=true)` holds at the initial start-frame boundary before game code runs. Setup calls are serviced while `state="held"`; `session_resume` releases explicitly and any execution request releases automatically. Mesen may label that boundary frame `1`, so verify stability instead of assuming zero.
- `frame_advance` may return `breakpoint_hit`; that step did not simply complete its requested frames. Inspect the hit, then clear or resume before assuming a deterministic frame count.
- Save-state restore is not a universal pixel-repeatability guarantee. Equal captured memory does not prove equal ARGB output; fail such replays rather than equating the two. Fresh starts can also differ in work RAM even when pixels match.

## Tool map

Use these local tool names (an MCP host may prefix them with its server id):

- Session: `session_start`, `session_status`, `session_pause`, `session_resume`, `session_shutdown`, `reset`, `rom_info`, `runtime_info`, `console_state`.
- Execution and input: `controller_input`, `input_set`, `input_get`, `frame_advance`, `trace_frames`, `trace_start`, `trace_stop`, `trace_list`.
- Output and assets: `screen_capture`, `raw_screen`, `frame_export`, `graphics_extract`, `sound_extract`.
- Inspection and debugging: `cpu_state`, `cpu_state_set`, `memory_read`, `memory_dump`, `memory_write`, `watch_add`, `watch_list`, `watch_clear`, `breakpoint_add`, `breakpoint_list`, `breakpoint_clear`.
- CDL: `cdl_start`, `cdl_stop`, `cdl_get`, `cdl_export`.
- Replay: `savestate_create`, `savestate_restore`.

Signatures, in addition to the optional `session`:

- `session_start(rom_path, hold=false)`; `frame_advance(frames=1, capture_raw=false, capture_mode?, capture_bundle=false, reset=false)`, where `capture_mode` defaults to `end_frame` for raw capture and `code_break` otherwise.
- `controller_input(buttons, duration_frames=15, port=0, subport=0)`; `input_set(port=0, subport=0, buttons={name: bool})`; `input_get(port=0, subport=0)`.
- `trace_frames(frames, x_address, y_address, sprite_slot)`; `trace_start(cpu_type?)`, `trace_stop(trace_id)`, `trace_list()`.
- `memory_read(memory_type, address, length=16)` (max 256 bytes); `memory_dump(memory_type, address=0, length)` (max 1 MiB per call); `memory_write(memory_type, address, bytes)` (opt-in).
- `cpu_state(cpu_type?)`; `cpu_state_set(cpu_type?, state)` (opt-in); `watch_add(memory_type, address, length=1, access='write')`; `watch_list()`; `watch_clear(watch_id?)`; `breakpoint_add(memory_type, address, length=1, access='exec', cpu_type?)`; `breakpoint_list()`; `breakpoint_clear(breakpoint_id?)`.
- `cdl_start()`, `cdl_stop()`; `cdl_get(memory_type?, offset=0, length=256)`; `cdl_export(memory_type?, output_name='cdl')`.
- `frame_export(output_name='frame')` writes `state_dir/exports/<output_name>.p6` from the current console-output ARGB buffer and returns its frame, byte count, and SHA-256; `output_name` is a safe filename, not a path.

## Watches and breakpoints

- Watches are bounded: at most 8 active, each covering at most 256 bytes, with at most 256 retained events. Later hits are counted in `dropped_events`. Access is `read`, `write`, or `exec`; IDs look like `w1`. `watch_clear()` with no ID clears all watches and buffered events.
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
- `cdl_export` writes JSON only inside the session's `state_dir/cdl-exports` directory; `output_name` is a safe filename, not a path.
- NES CHR nuance: CHR pattern-table entries can be marked from the drawn bit. Drawn CHR is not CPU code execution; never interpret a CHR `code` mark as an executed instruction or infer which CPU instruction caused a drawn tile.

## Privacy

Never commit ROMs, emulator binaries/firmware, save RAM, savestate blobs, or extracted game assets. Keep real ROMs outside the repo and allowlist them with `MESEN_ROM_ROOTS`; pass paths only via `MESEN_TEST_ROM` or an explicit absolute path. Generated captures and logs that contain game content are local evidence, not repository material.

## Local verification

Mock-backed tests need no ROM: `make setup && make unit-test && make coverage`. The real-emulator smoke test is opt-in: `MESEN_TEST_ROM=/abs/game.sfc python3 scripts/integration_smoke.py` (or `--rom /abs/game.sfc`). It skips cleanly when no ROM is supplied.
