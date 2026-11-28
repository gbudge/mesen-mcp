# Mesen MCP architecture

This is a standalone stdio MCP server for MesenCE 2.2.1 with deterministic
reverse-engineering analysis. Python owns the protocol, transport, sessions and
owned emulator children; Lua exists only as the emulator-side command endpoint.
The `0.2.0` identity in `pyproject.toml` and MCP `serverInfo` is development
metadata only.

## Layers

| Layer | Code | Responsibility |
| --- | --- | --- |
| MCP protocol/transport | `src/server.py` | Line-delimited JSON-RPC on stdin/stdout (`initialize`, `ping`, `tools/list`, `tools/call`); id-less notifications such as `notifications/initialized` get no response. Diagnostics go to stderr; stdout stays protocol-pure. |
| Tool presentation | `src/mesen_re/mcp/tools.py`, `schema.py`, `dispatch.py`, `result.py`, `capabilities.py`, `usage.py` | 39 legacy tool definitions plus 43 RE definitions, JSON Schema-compatible arguments, `merge_tools`, validating `dispatch`, `ToolResult` wrapping and explicit capabilities. |
| Service boundary | `src/mesen_re/services.py` | `ServiceFacade` binds every RE tool name to a callable; `build_services(plugin)` injects them into `src/server.py`. It owns per-analysis in-memory state, trace managers, export confinement and job threads. |
| Shared contracts | `src/mesen_re/contracts.py`, `src/mesen_re/errors.py`, `docs/CONTRACTS.md` | Contracts v1.0.0: canonical hex addresses, base64/hex bytes, evidence kinds, model factories, pagination, `ToolResult`, `AnalysisError` codes. |
| Emulator bridge | `src/server.py` (`Bridge`, `Session`, `MesenPlugin`) and `src/bridge.lua` | Owned headless Mesen process, private loopback RPC, Lua callbacks, exact-frame control, capture, input, watches, breakpoints, CDL and save states. |
| Analysis backends | `src/mesen_re/arch/**`, `mapping/**`, `analysis/**`, `ir/**`, `trace/**` | Independent SNES/SPC decoding, mapping, disassembly/functions/graphs/xrefs/coverage, IR/decompilation and instruction tracing. All are Python stdlib only. |
| Persistence | `src/mesen_re/storage/**` | Provisional versioned SQLite `ProjectStore`, deterministic `cache_key`, symbols, artifacts and job records. |
| Deployment/docs | `Dockerfile`, `docker-compose.yml`, `Makefile`, `README.md`, `docs/DECISIONS.md` | stdio-only container, developer verification recipes and decision history. |

The server's final tool list is built as `TOOLS = re_mcp.merge_tools(TOOLS)`
(`src/server.py`). `merge_tools` in `src/mesen_re/mcp/tools.py` treats existing
legacy definitions as authoritative and appends only new names; concatenating
`server.TOOLS + mcp.TOOLS` would duplicate tools and is not used.

## Data flow

1. `serve()` in `src/server.py` reads one JSON-RPC line, enforces the 1 MiB
   request-line limit and dispatches by `method`. Responses are capped at
   16 MiB.
2. For `tools/call`, `_dispatch()` finds the merged tool spec and validates
   `arguments` with `validation.validate_tool_args`. Legacy names map directly
   to `MesenPlugin` methods. Everything else goes to `re_mcp.dispatch(name,
   args, _re_services_for(plugin))`; `AnalysisError` is surfaced through the
   existing `isError` JSON-RPC path.
3. `ServiceFacade` translates validated arguments into backend calls. Emulator
   evidence comes from the session's `Bridge`; offline evidence comes from
   ROM bytes, caller records or persisted projects. Results are wrapped with
   `contracts.tool_result`: `status` is `ok` or `partial`, with provenance,
   limitations and warnings preserved.
4. For emulator-backed reads, Python sends a tab-delimited command on the
   private loopback socket and `src/bridge.lua` answers with `OK`, `JSON`,
   `STATUS`, `RAW`, `BIN` or `ERR` frames. Only the Lua bridge touches the
   Mesen debugger API.
5. Instruction tracing uses `INSTR_TRACE_START`/`STEP`/`STOP`/`STATUS`/`READ`
   commands. `INSTR_TRACE_STEP` takes pre-state and raw bytes, calls
   `emu.step(1, emu.stepType.step, cpuType)`, and the `codeBreak` callback owns
   the post-state response. The client sends `FRAME_ACK` before the next
   command; `Bridge.call_after_frame_ack` queues that acknowledgement with the
   request.

## Ownership and isolation

- `session_start(rom_path, hold=false)` launches
  `<Mesen> --testRunner --timeout=86400 <src/bridge.lua> <game_file>` with
  stdin/stdout/stderr redirected away from MCP stdout. The Python server owns
  that child only; it never attaches to an unrelated Mesen process.
- `Bridge` binds an ephemeral `127.0.0.1` listener, passes `MESEN_MCP_PORT` and
  a high-entropy `MESEN_MCP_TOKEN` only into its own child environment. Lua
  connects and sends `READY\t<token>`; Python verifies it and replies exactly
  `AUTH_OK`; Lua refuses every command until authenticated. A wrong token,
  replay or second response closes the channel.
- Each named session gets a private `XDG_CONFIG_HOME` under
  `MESEN_STATE_DIR/sessions/<session>`; the resolved state root must be a
  strict direct child and must not be a symlink. `session="*"` lists or stops
  only sessions owned by this server. Watches, breakpoints, generic traces,
  instruction traces, CDL markers, input latches and save states are
  session-local.
- ROM paths must be absolute and inside `MESEN_ROM_ROOTS` (default `./roms`);
  state lives under `MESEN_STATE_DIR` (default
  `~/.local/state/craft-anything-mesen`). ROMs, emulator binaries/firmware,
  save RAM, savestate blobs and extracted assets are private inputs/evidence,
  never repository material.

## Safety and determinism invariants

- Duration is exact emulated frames, never wall-clock time: `frame_advance`
  accepts 1–300 frames and `controller_input` accepts 1–300 frames and then
  releases buttons. Startup forces unfiltered video, no bilinear interpolation,
  zero-initialized SNES RAM, frame skipping disabled where exposed and an
  attached port-1 controller.
- `session_start(hold=true)` holds at the initial start-frame boundary.
  Setup calls are serviced while `state="held"`; `session_resume` releases
  explicitly and execution requests release automatically. Mesen may label the
  boundary frame `1`, so stability is verified rather than assuming frame 0.
- After stepping, input and tracing, the owned process is held at a stable code
  break until the next control request. Save-state operations use an exec
  callback plus POSIX `SIGSTOP`/`SIGCONT` on the owned child; an unresponsive
  owned session is stopped rather than reused.
- Raw capture is Mesen's console-output ARGB8888 buffer, not native PPU palette
  indices. `frame_advance(capture_raw=true, capture_mode="end_frame")` fails
  closed on a wrong boundary or `start_frame + frames != frame`.
  `capture_bundle=true` requires end-frame mode and keeps WRAM (131072), VRAM
  (65536), CGRAM (512), OAM (544), PC and the first 4096 WRAM bytes hashed in
  one end-frame callback; the Python layer rejects a mismatched sample.
- The default surface is read-only. `memory_write` and `cpu_state_set` are
  available only with `MESEN_ALLOW_WRITES=1` and are never used implicitly;
  `input_set` changes controller state only. Exports accept a safe
  `output_name`, never an arbitrary host path, and stay inside the state
  directory.
- Bounds are explicit: 8 sessions, 8 watches/breakpoints/generic traces/save
  states/instruction traces, 256-byte reads, 1 MiB dumps, 4096 retained CDL
  entries and 4096 summary ranges (`MAX_CDL_RANGES`), and bounded trace buffers
  with `dropped_events` / truncation counts. `cdl_get` reports
  `summary_ranges_truncated`; `cdl_export` writes a bounded summary plus
  `summaryRangesTruncated` atomically inside the state directory while counts
  cover every byte.
- Analysis fails closed on unsupported CPU, mapping or emulator capability,
  ambiguous processor state and unmapped addresses. Evidence kinds
  (`observed_runtime`, `emulator_metadata`, `cdl_metadata`,
  `static_deduction`, `heuristic`, `user_supplied`, `unknown`) stay distinct;
  CDL is metadata and save-state restore is not a universal pixel-repeatability
  guarantee. No exact-looking fallback fabricates functions, xrefs or
  semantics.

## Persistence and jobs

`ServiceFacade.__init__` creates `ProjectStore(state_dir / "analysis")`.
`src/mesen_re/storage/_sqlite.py` defines a versioned schema
(`DB_SCHEMA_VERSION = 1`), WAL, busy timeout, foreign keys and transactional
reads/writes. Projects, immutable snapshots, revisioned symbols, artifacts and
jobs live in `<state_dir>/analysis/analysis.sqlite3`; artifacts are generated
files under `<state_dir>/analysis/artifacts/`, never caller-named paths.
Separate roots and `analysis_id`/`project_id` values provide isolation. This is
a **provisional** design in `docs/DECISIONS.md` (D-007 and D-011), outside the
repository.

Long-running RE work uses `ServiceFacade._submit_job`: a `jobs` row is created,
a bounded pool of 4 daemon workers consumes a `queue.Queue(maxsize=64)` via
`put_nowait`, and a 1000-entry direct job index keeps `analysis_job_status` and
`analysis_job_cancel` resolvable. Queue overflow marks the job failed with
`resource_limit_exceeded` and raises to the caller; queued index entries are
pinned until dequeue/reject. `check_cancel()` reads `is_cancelled` cooperatively
and applies a 30 s deadline that raises `timeout` with a `timed_out` event.
`analysis_job_cancel` sets a flag; the store never kills a worker thread. The
deadline starts when the job is submitted, includes queue wait in
`queue_wait_seconds`, and ends in terminal status `timeout`. Deadline checks are
checkpoint-based rather than preemptive. The stdio loop now separates registry
metadata from session state: `_registry_lock` is held only for short session
lookups/allocation, every managed session owns an `RLock`, and `serve()` reads
stdin continuously while dispatching `tools/call` work in a bounded 8-worker
pool. `initialize`, `ping`, `tools/list`, and `session_status` are answered
inline so metadata stays responsive while all request workers are blocked. The
inline `session_status` uses `status_snapshot()`, which acquires the session
lock non-blockingly, never calls the bridge, and reports `state="busy"` for a
held session. The Python-only `MesenPlugin.status()` method remains bridge-backed
for callers that explicitly want refreshed emulator state. `_STDOUT_LOCK`
serializes JSON lines; responses may be out of request order and clients match
them by `id`. `cdl_export` holds the session lock only for bridge collection,
then summarizes, encodes, and writes the atomic file outside it. RE
instruction-trace commands go through `_locked_session` on each step, so no
global plugin lock is held across bridge I/O. When a managed session is
forgotten, `MesenPlugin._forget_session()` calls
`ServiceFacade.release_session()` to purge that session's trace managers and
traces before the ID can be reused.

## Where to look

- Protocol, sessions, legacy tools and resource limits: `src/server.py`.
- Emulator command surface, callbacks and Lua-side gates: `src/bridge.lua`.
- Tool names/schemas/merge/dispatch/capabilities: `src/mesen_re/mcp/`.
- Tool-to-backend wiring and job orchestration: `src/mesen_re/services.py`.
- CPU decoders: `src/mesen_re/arch/snes/` and `src/mesen_re/arch/spc/`.
- Mapping: `src/mesen_re/mapping/` (`detect_cartridge`, `build_memory_map`,
  `translate`, `translate_range`, `verified_mapping`).
- Disassembly/functions/graphs/xrefs/coverage: `src/mesen_re/analysis/`.
- IR and pseudocode: `src/mesen_re/ir/`.
- Raw instruction trace transport and manager: `src/mesen_re/trace/`.
- Persistence, symbols and artifacts: `src/mesen_re/storage/`.
- Evidence/encoding rules and error codes: `docs/CONTRACTS.md`.
- Verified implementation limits: `docs/baseline/A1-api-report.md`,
  `docs/agents/A2-report.md` through `docs/agents/A10-report.md`, and
  `docs/DECISIONS.md`.

## Deployment and verification

`Dockerfile` installs only headless runtime libraries and runs
`python3 -B src/server.py`; `docker-compose.yml` keeps `stdin_open: true`,
`tty: false`, read-only ROM/emulator mounts and a persistent state volume. It
publishes no host port and needs no Traefik route because the core server is
stdio-only.

Recorded final validation: 149 tests pass in `src/` and 241 in `tests/` (two
separate discovery roots, 390 test cases across both), coverage reports
`TOTAL 11812 statements, 1655 missed, 85.99%` with `fail_under = 80`,
`make quality`/`sca`/`sast` and `uv lock --check` pass, and the final opt-in
real-emulator smoke report (`/tmp/opencode/smoke-final2.json`) is
`status: pass`, 45/45 checks with an original synthetic LoROM test ROM using
NMI `0x801A`. CDL worst-path, RE performance, and eight-session load evidence
are recorded under `/tmp/opencode/` and summarized in `docs/VALIDATION_REPORT.md`.
The historical independent dispositions are A11 INCOMPLETE 95/100 and A12-03
CLOSED at 93/100 with no open High; A12-04 is also closed. Publishing and human
sign-off are deleted requirements, not pending gates. No commit, tag, release,
push, PR, or publication was performed.
