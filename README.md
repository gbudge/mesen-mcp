# Mesen MCP plugin for Craft Anything

Standalone stdio MCP server for headless MesenCE 2.2.1. This is an external
plugin; it does not add tools to Craft Anything's built-in source or registry.

The server launches and owns one or more Mesen `--testRunner` processes. Each
process runs `src/bridge.lua`, which connects to a private random loopback port
and is the only command endpoint. The Lua bridge presents a one-time token in
`READY\t<token>` before any command is serviced; Python verifies it and replies
`AUTH_OK`. Mesen stdout/stderr never enters MCP stdout, the server signals only
processes it created, and it never attaches to unrelated emulator instances.
Frame stepping, controller duration, traces, and replay are measured in exact
emulated frames rather than host time.

Transport is **stdio only**, both on the host and in Docker: there is no HTTP
listener, published host port, or Traefik route. Version `0.2.0` in
`pyproject.toml` and MCP `serverInfo` is development metadata. The user deleted
publishing and release approval as requirements for this work; no commit, push,
tag, PR, release, or publication was performed.

The local surface is the **evidence-grade** combination of Mesen's debugger API
with fail-closed capture checks. It exposes 82 tools: 39 legacy emulator tools
plus 43 reverse-engineering tools described below. The historical independent
dispositions are A11 INCOMPLETE 95/100 and A12-03 CLOSED at 93/100 with no open
High. All local gates pass, including CDL worst-path evidence, an RE performance
baseline, and an eight-session real-emulator load run. The user also deleted
human/external sign-off as a requirement; defects will be evaluated over time
and fixed as they arise. A narrow OpenCode stdio host/client check has passed;
see `docs/VALIDATION_REPORT.md`.

- SNES, NES, PC Engine (including CD-ROM² cue sheets), and GBA sessions.
- Named concurrent sessions with isolated state directories; omitting `session`
  continues to address the default active session.
- Central argument validation, protocol-version negotiation, tool annotations,
  and structured output schemas.
- CPU state for main, SPC, NES, PC Engine, and GBA CPUs; bounded memory reads;
  named-memory aliases for each supported console; watches; breakpoints; generic
  frame/clock/cycle trace windows; CDL markers, reads, and exports.
- Controller input latches, port/subport addressing, and bounded button presses
  that are applied from Mesen's `inputPolled` callback and released after an
  exact number of frames.
- Atomic end-frame ARGB8888 capture with fail-closed frame-boundary checks. The
  optional bundle captures full SNES WRAM, VRAM, CGRAM, and OAM plus PC and the
  same-boundary 4 KiB state sample inside one end-frame callback.
- In-memory save states, raw SPC snapshots with referenced BRR samples, and
  decoded SNES tile atlases.

The default surface is read-only with respect to emulated program state.
`memory_write` and `cpu_state_set` are available only when the server process is
started with `MESEN_ALLOW_WRITES=1`; they are never used implicitly.
`input_set` changes emulated controller state, not program memory. CDL exports
are written only inside the server-owned session state directory; callers cannot
supply arbitrary filesystem paths.

## Sessions and deterministic control

Every tool accepts an optional `session` string. Omit it to use the default
active session, or pass the same name consistently to address a named session.
`session_status(session="*")` lists all sessions and
`session_shutdown(session="*")` stops all sessions owned by this server. The
`session_status` tool is a cached, non-blocking snapshot: it never performs
bridge I/O and reports `state="busy"` when a session lock is held. Watches,
breakpoints, traces, input latches, CDL markers, and save states are
session-local. Stale or unknown IDs fail; IDs are never reused within a session.

`frame_advance(frames=N)` advances exactly N frames. `reset=true` resets first,
then performs an ordinary exact frame step, and invalidates save-state IDs. A
breakpoint can stop a step early; the result then includes `breakpoint_hit` and
`breakpoint_stopped`, and the requested frame count must not be assumed.

`session_start(hold=true)` stops at the initial start-frame boundary before game
code runs. The session reports `state="held"`; watches, breakpoints, CDL markers,
and input latches can be armed in that state. `session_resume()` releases the
hold explicitly, and any execution request (`frame_advance`, `controller_input`,
`trace_frames`, `reset`) releases it automatically. Mesen may report that initial
boundary as frame `1`; compare the held frame before and after setup rather than
assuming a zero frame counter.

Startup writes a private Mesen settings file with unfiltered video, bilinear
interpolation disabled, zero-initialized RAM, frame skipping disabled where
exposed, deterministic NES mapper/CPU-PPU alignment where exposed, and an
attached port-1 controller. Compare observed frame number, CPU state, and
hashes rather than host timing or private Mesen settings.

After ordinary SNES frame stepping, input, and frame tracing, Mesen is held
inside an exact `endFrame` callback until the next control request. This avoids
`codeBreak` arriving a frame late while the CPU is waiting for an interrupt.
Instruction tracing and explicit `capture_mode="code_break"` still use a
code-break boundary. Save-state operations are held after an exec callback and
use a `SIGSTOP` on the owned child until completion. A failed or unverifiable
step stops only the unsafe owned session.

Save-state restore is not a universal pixel-repeatability guarantee. Equal
captured memory does not prove equal ARGB output, and fresh starts can differ in
work RAM even when pixels match. Fail such replays rather than equating the two.

## Capture and asset semantics

`raw_screen` returns Mesen's console-output ARGB8888 buffer with width, height,
reported frame, and SHA-256. It is rendered output, **not** native SNES PPU
palette/index state; a separate read from a running session may observe a
different frame. For frame-aligned evidence use
`frame_advance(capture_raw=true, capture_mode="end_frame")`. The server fails
closed if the capture boundary or `start_frame + frames == frame` check fails;
`capture_mode="code_break"` is an explicit diagnostic mode.

`frame_export(output_name)` writes the current console frame as a P6 RGB file
inside the session's `state_dir/exports` and returns its path, frame, byte count,
and SHA-256. It accepts only a safe 1–64 character filename, never an arbitrary
host path, and derives RGB from the same ARGB8888 console buffer used by
`raw_screen` by discarding alpha. Use a paused session or a frame-aligned capture
when exact file comparison matters.

`frame_advance(capture_raw=true, capture_bundle=true)` requires end-frame mode
and captures ARGB, PC, the sampled 4 KiB of work RAM, full WRAM (131072 bytes),
VRAM (65536), CGRAM (512), and OAM (544) in the same end-frame callback. Earlier
builds paired end-frame ARGB with a later RAM sample; those hashes were not an
atomic state record.

For a real-emulator regression using an original, generated WAI/NMI SNES ROM,
run on headless Linux:

```sh
MESEN_BIN=/absolute/path/to/Mesen xvfb-run -a python3 scripts/frame_boundary_smoke.py
```

It checks a 45+1 advance,
60-frame atomic capture, repeated single frames, held setup calls, input,
tracing, reset, and breakpoint interruption without shipping a ROM.

`memory_dump` returns up to 1 MiB of a named region as base64 with SHA-256
metadata; repeat with adjusted addresses for larger regions. `graphics_extract`
captures VRAM, CGRAM, and OAM together and renders all VRAM as an 8x8 planar
tile atlas in 2bpp, 4bpp, or 8bpp with a selected CGRAM palette.
`sound_extract` returns a 66,048-byte SPC v0.30 snapshot and raw BRR samples
referenced by current DSP voice SRCN registers. These are sound-chip/sample
assets, not a rendered WAV; Mesen's exposed Lua API has no audio-stream
recording function.

## Code/data logger (CDL)

`cdl_start` and `cdl_stop` mark a session's intended coverage window. Mesen's
Lua API has no CDL on/off switch; collection is continuous. `cdl_get` reads a
zero-indexed window: entry 0 describes byte `offset` of the requested memory
type. `cdl_export` writes a full JSON map for a PRG/CHR region inside the
session state directory. Summary ranges are bounded by `MAX_CDL_RANGES = 4096`;
`cdl_get` and `cdl_export` report a `summary_ranges_truncated` count (the export
file uses `summaryRangesTruncated`) while counts still cover every byte. Export
publication is atomic (exclusive temp file, `fsync`, `os.replace`).

For non-CHR regions the flags are `code`, `data`, `jumpTarget`, and
`subEntryPoint`. They are emulator-collected metadata, not a disassembler result
or proof that a byte was executed as an instruction. `counts.coveredBytes` is a
covered-byte metric, not execution coverage or an executed-instruction count;
summarize the flags separately. For NES CHR ROM, bit `0x01` means `drawn`, so
the bridge reports `drawn`/`drawnBytes` and never calls it executed code.

## Reverse engineering (43 new tools)

`tools/list` reports 82 local tool names: the 39 legacy tools in the next section
plus the 43 tools below. An MCP host may prefix any name with its server id, for
example `mesen_`.

| Group | New tools |
| --- | --- |
| Capabilities and projects | `capabilities_get`, `analysis_create`, `analysis_status`, `analysis_list`, `analysis_snapshot`, `analysis_compare`, `analysis_export`, `analysis_delete`, `analysis_job_status`, `analysis_job_cancel` |
| Mapping and disassembly | `address_translate`, `memory_map`, `disassemble`, `disassemble_rom`, `disassemble_spc`, `disassembly_export` |
| Instruction traces | `instruction_trace_start`, `instruction_trace_stop`, `instruction_trace_list`, `instruction_trace_get`, `instruction_trace_export`, `instruction_trace_delete` |
| Functions and graphs | `function_discover`, `function_list`, `function_get`, `function_disassemble`, `function_analyse`, `control_flow_graph`, `call_graph`, `cross_references` |
| Symbols | `symbol_create`, `symbol_get`, `symbol_update`, `symbol_delete`, `symbol_list`, `symbol_import`, `symbol_export` |
| IR and decompilation | `ir_generate`, `ir_export`, `decompile_function`, `decompile_export` |
| Coverage | `coverage_get`, `coverage_merge` |

Use `capabilities_get` for discovery. Capabilities are **advertised by injected
backends, never inferred from the presence of a tool schema**: the result reports
supported/unsupported CPUs, cartridge mappings, features, backends, versions,
and limitations. The current analysis backends advertise SNES and SPC only;
NES, PC Engine, and GBA remain supported by the legacy emulator tools but have no
RE analysis backend. SPC instruction stepping is implemented, but only SNES
stepping was exercised on a real emulator.

Other boundaries worth knowing before calling these tools:

- `analysis_create` binds a project to a live session ROM or an allowlisted
  absolute `rom_path`. Projects, traces, symbols, jobs, and SQLite state live
  under `MESEN_STATE_DIR`; exports go only into server-owned state directories.
  `*_delete` tools require `confirm=true`.
- Disassembly and decompilation are independent Python output, **not** Mesen
  canonical text. `docs/CONTRACTS.md` owns address/binary encodings, evidence
  kinds, error codes, and `ToolResult` provenance; `docs/DECISIONS.md` records
  the architectural decisions.
- Legacy `trace_*` tools remain frame/clock/cycle tools. `instruction_trace_*`
  uses Mesen `emu.step(..., stepType.step, cpuType)` with explicit
  `pre_execution`/`post_execution` state and bounded buffers. Only
  `trigger="immediate"` and `drop_policy="fail_closed"` are implemented; other
  schema values fail explicitly instead of silently degrading.
- Long operations can return a job ID when `create_job=true`. Use
  `analysis_job_status` and `analysis_job_cancel`; cancellation is explicit and
  reported as a `cancellation` structured error, not inferred from process
  shutdown. The bounded executor has 4 workers, a 64-entry queue and a 1000-entry
  retained job index; queued jobs remain resolvable until dequeue/reject, queue
  overflow returns `resource_limit_exceeded`, and the cooperative 30 s deadline
  returns `timeout` with a `timed_out` event. The deadline excludes queue wait
  and is checkpoint-based rather than preemptive. MCP requests use short registry
  locks, per-session locks, an 8-worker pool, and id-matched out-of-order replies;
  metadata answers inline while tool workers are busy. RE instruction-trace
  commands use the owning session's lock, never a global plugin lock.
- `src/server.py` keeps the legacy tool definitions authoritative and merges the
  RE schemas with `merge_tools`, so names are never duplicated. The injected
  `ServiceFacade` is the only place that joins MCP dispatch to analysis, trace,
  and storage backends; it never writes stdout or accepts caller-chosen export
  paths.

Example requests (see `tools/list` for full schemas):

```json
{"name":"mesen_capabilities_get","arguments":{"session":"run1"}}
{"name":"mesen_analysis_create","arguments":{"session":"run1","name":"run1-analysis"}}
{"name":"mesen_disassemble","arguments":{"session":"run1","address":"0x008000","length":256}}
{"name":"mesen_instruction_trace_start","arguments":{"session":"run1","label":"boot","cpu":"snes","frames":10}}
{"name":"mesen_analysis_job_status","arguments":{"analysis_id":"<id>","job_id":"<id>"}}
```

The prompt-side guides in `skills/mesen-emulator`, `skills/mesen-debug`, and
`skills/mesen-codedata` show capability discovery and RE workflows using the
same dependency-free stdio helper.

## Legacy tools (39)

Local tool names are listed below. An MCP host may prefix them with the server
id, for example `mesen_`. Together with the RE section above this is the full
82-tool registry.

| Group | Tools |
| --- | --- |
| Session | `session_start`, `session_status`, `session_pause`, `session_resume`, `session_shutdown`, `reset`, `rom_info`, `runtime_info`, `console_state` |
| Execution and input | `controller_input`, `input_set`, `input_get`, `frame_advance`, `trace_frames`, `trace_start`, `trace_stop`, `trace_list` |
| Output and assets | `screen_capture`, `raw_screen`, `frame_export`, `graphics_extract`, `sound_extract` |
| Inspection and debugging | `cpu_state`, `cpu_state_set`, `memory_read`, `memory_dump`, `memory_write`, `watch_add`, `watch_list`, `watch_clear`, `breakpoint_add`, `breakpoint_list`, `breakpoint_clear` |
| CDL | `cdl_start`, `cdl_stop`, `cdl_get`, `cdl_export` |
| Replay | `savestate_create`, `savestate_restore` |

Key signatures, in addition to the optional `session`:

- `session_start(rom_path, hold=false)`; `frame_advance(frames=1, capture_raw=false, capture_mode?, capture_bundle=false, reset=false)`, where `capture_mode` defaults to `end_frame` for raw capture and `code_break` otherwise.
- `frame_export(output_name='frame')` writes `state_dir/exports/<output_name>.p6` and returns its hash and frame metadata.
- `controller_input(buttons, duration_frames=15, port=0, subport=0)`; `input_set(port=0, subport=0, buttons={name: bool})`; `input_get(port=0, subport=0)`.
- `trace_frames(frames, x_address, y_address, sprite_slot)`; `trace_start(cpu_type?)`; `trace_stop(trace_id)`; `trace_list()`.
- `memory_read(memory_type, address, length=16)` (max 256 bytes); `memory_dump(memory_type, address=0, length)` (max 1 MiB); `memory_write(memory_type, address, bytes)` (opt-in).
- `cpu_state(cpu_type?)`; `cpu_state_set(cpu_type?, state)` (opt-in).
- `watch_add(memory_type, address, length=1, access='write')`; `watch_clear(watch_id?)`.
- `breakpoint_add(memory_type, address, length=1, access='exec', cpu_type?)`; `breakpoint_clear(breakpoint_id?)`.
- `cdl_get(memory_type?, offset=0, length=256)`; `cdl_export(memory_type?, output_name='cdl')`.
- `savestate_create()`; `savestate_restore(savestate_id)`.

Watches are bounded to eight active ranges of at most 256 bytes each and retain
at most 256 events; later hits are counted in `dropped_events`. Breakpoints are
bounded to eight active ranges of at most 4096 bytes and also retain a bounded
event history. Invalid argument names are rejected centrally with
typo suggestions.

Compared with other Mesen MCP designs, this server supports both useful
workflows in safer forms: frame output is available inline
(`screen_capture`, `raw_screen`) and as a state-directory-only P6 file
(`frame_export`), never at an arbitrary caller path; CDL exports are likewise
confined to `state_dir/cdl-exports`. A session can also be held before game code
runs with `session_start(hold=true)`, or instrumented from
`frame_advance(reset=true, frames=N)` without a startup hold. Both paths preserve
session-local state and explicit release semantics.

Example MCP requests:

```json
{"name":"mesen_session_start","arguments":{"session":"run1","rom_path":"/absolute/path/to/game.sfc"}}
{"name":"mesen_frame_advance","arguments":{"session":"run1","frames":120,"capture_raw":true}}
{"name":"mesen_controller_input","arguments":{"session":"run1","buttons":["A"],"duration_frames":12}}
{"name":"mesen_breakpoint_add","arguments":{"session":"run1","memory_type":"snesPrgRom","address":32768}}
{"name":"mesen_cdl_start","arguments":{"session":"run1"}}
{"name":"mesen_cdl_get","arguments":{"session":"run1","memory_type":"snesPrgRom","offset":0,"length":4096}}
{"name":"mesen_cdl_export","arguments":{"session":"run1","output_name":"run1-prg"}}
{"name":"mesen_frame_export","arguments":{"session":"run1","output_name":"run1-frame"}}
{"name":"mesen_session_start","arguments":{"session":"armed","rom_path":"/absolute/path/to/game.sfc","hold":true}}
{"name":"mesen_watch_add","arguments":{"session":"armed","memory_type":"snesWorkRam","address":0,"length":256}}
{"name":"mesen_session_resume","arguments":{"session":"armed"}}
```

The prompt-side guides in `skills/mesen-emulator`, `skills/mesen-debug`, and
`skills/mesen-codedata` explain legacy and RE workflows, including capability
discovery. The dependency-free helper at
`skills/mesen-emulator/scripts/mesen_client.py` starts the server over stdio,
performs the MCP `initialize` handshake, calls tools, and exposes `list_tools()`;
it adds no runtime dependencies.

## Dependencies

### MCP server runtime

- Python 3.11+ and its standard library only. The server has no third-party
  Python runtime dependencies; `uv` and the locked dev tools are needed only
  for development, tests, audits, and quality checks.
- A compatible MesenCE binary, validated against 2.2.1, that supports
  `--testRunner` and LuaSocket (`socket.core`). `make setup` downloads the
  official published release into `mesen/`; set `MESEN_BIN` to use another
  build. The build must be able to load `src/bridge.lua` and open a loopback
  TCP socket from inside the emulator process.
- A writable state directory. It defaults to
  `~/.local/state/craft-anything-mesen`; set `MESEN_STATE_DIR` to a writable
  path in a container. It holds per-session Mesen homes and settings,
  extracted ZIP ROMs, `exports/*.p6`, `cdl-exports/*.json`, instruction-trace
  JSONL files, the RE analysis SQLite database under `analysis/`, and capture
  evidence.
- ROMs and optional firmware supplied by the user through `MESEN_ROM_ROOTS`
  and, for PC Engine CD, `MESEN_FIRMWARE_ROOTS` / `MESEN_PCECD_FIRMWARE`.
  These are private inputs, not repository dependencies.
- No external network is needed at runtime. The only socket is a private
  loopback connection between this server and its own Mesen child. HTTPS to
  GitHub is needed only when `make setup` downloads a MesenCE release.
- `MESEN_ALLOW_WRITES=1` is required only if `memory_write` or
  `cpu_state_set` will be used.

### Headless emulator operations

- Headless execution uses Mesen's `--testRunner` script mode. Each session
  launches `<Mesen> --testRunner --timeout=86400 <bridge.lua> <rom>` with
  stdin, stdout, and stderr redirected to `/dev/null`; emulator output never
  enters MCP stdout. The server does not start or attach to any other Mesen
  instance.
- `src/bridge.lua` runs inside that Mesen process and connects to a private
  random loopback port supplied through `MESEN_MCP_PORT`. `XDG_CONFIG_HOME`
  points at a session-private config folder with Lua I/O and network access
  enabled; normal Mesen settings are not modified.
- Deterministic frame stepping, pause/resume, and save-state holds use POSIX
  process signals (`SIGSTOP` / `SIGCONT`) on the owned child. These controls
  require Linux/POSIX; platforms without those signals cannot use them.
- Screenshot and raw-frame tools (`screen_capture`, `raw_screen`,
  `frame_export`, and `frame_advance(capture_raw=true, ...)`) read Mesen's
  rendered console buffer through `emu.getScreenBuffer()` /
  `emu.takeScreenshot()`. This is offscreen rendering inside the `--testRunner`
  process, not a browser and not a visible window, but Mesen's video backend
  may still want a display driver. The server does **not** launch Xvfb, set
  `DISPLAY`, or choose an SDL video driver. In a minimal Debian/Ubuntu
  container, the tested headless setup supplies Xvfb with `xauth`; see the
  package list below. The wrapper itself never attaches to a display or to
  another emulator process.
- There is no browser or web UI in this server: Playwright, Chromium, and an
  HTTP server are not dependencies. `make ui-test` reports N/A for the same
  reason.
- The checked Linux MesenCE release is a self-contained single-file executable
  (`ldd` shows only `libc`, `libm`, and `libz`), but runtime testing in a
  minimal Debian/Ubuntu container requires additional packages for headless
  capture:

  ```sh
  apt-get update && apt-get install -y \
    libgcc-s1 libx11-6 libsdl2-2.0-0 xvfb xauth
  ```

  `xvfb` and `xauth` provide the display backend; the other three are native
  runtime libraries loaded by Mesen/SDL. Custom or framework-dependent Mesen
  builds may add further requirements; supply those with `MESEN_BIN`. The
  bridge still requires LuaSocket support inside Mesen.

### Development and verification dependencies

- [uv](https://docs.astral.sh/uv/) with the locked `pyproject.toml` /
  `uv.lock` dev group: Ruff, mypy, Bandit, pip-audit, and coverage. CI runs
  `make test quality`.
- Mock-backed tests need no ROM. The opt-in real-emulator smoke test needs a
  user-supplied ROM, an executable Mesen binary, and the same
  allowlist/headless environment described above.

## Requirements

- Python 3.11+, [uv](https://docs.astral.sh/uv/) for locked developer tools, and
  a compatible Mesen executable. `make setup` restores development dependencies
  and downloads a published MesenCE compiled binary release asset when needed;
  it skips the download if `MESEN_BIN` or a local installation exists. The
  emulator lifecycle is verified on Linux and uses POSIX process signals.
- A private Mesen config folder is used per session, with Lua I/O and network
  access enabled only for the managed test-runner process. Normal Mesen settings
  are not changed.
- A ROM directory allowlist. By default the server uses `roms/` in its current
  working directory. Set `MESEN_ROM_ROOTS` to one or more existing directories
  separated by the platform path separator. ROM paths sent to tools must be
  absolute and inside those roots. Supported extensions are `.sfc`, `.smc`,
  `.nes`, `.fds`, `.pce`, `.sgx`, `.cue`, `.gba`, and a bounded ZIP containing
  exactly one ROM. CUE track files must stay inside the CUE's directory.
- PC Engine CD sessions require a user-supplied System Card 3 image. Set
  `MESEN_PCECD_FIRMWARE` to a file inside `MESEN_FIRMWARE_ROOTS` (which defaults
  to the ROM roots). The server copies it only into that session's private
  Mesen home.
- Optional: set `MESEN_PCE_TURBOTAP=1` for two-player PC Engine sessions whose
  controllers are addressed as `port=0, subport=0/1`. Stock MesenCE 2.2.1 may
  require the upstream Lua input-subport fix for three-argument `setInput`; this
  repo does not vendor emulator patches.
- `MESEN_ALLOW_WRITES=1` only when intentionally enabling `memory_write` and
  `cpu_state_set`.

From the repository root, `make setup` installs the matching MesenCE binary
under `mesen/`. The server uses `mesen/Mesen` on Linux,
`mesen/Mesen.app/Contents/MacOS/Mesen` on macOS, or `mesen/Mesen.exe` on Windows
relative to its own source directory. Set `MESEN_BIN` to use a different build.
`make clean` removes generated Python bytecode and coverage data but preserves
`mesen/`; `make reset` runs `clean` then `setup`. The published Linux binary
used here is self-contained; custom Mesen builds may have additional native or
.NET runtime requirements.

## Configure Craft Anything

In a parent Craft Anything deployment with Compose, the image can package this
plugin at `/plugins/mesen-mcp`, mount the supplied Mesen binary at
`/runtime/Mesen`, and mount read-only projects at `/roms`. The parent
deployment's `ca` entrypoint can preconfigure the plugin as the `mesen` MCP
server:

```toml
[[plugins.mcp]]
id = "mesen"
name = "Mesen"
command = "python3"
args = ["/plugins/mesen-mcp/src/server.py"]
env = {
  MESEN_BIN = "/runtime/Mesen",
  MESEN_ROM_ROOTS = "/roms",
  MESEN_STATE_DIR = "/tmp/craft-anything-mesen"
}
consent = true
```

Keep `consent = true`: starting, stepping, input, pausing, resuming, and
stopping the emulator require approval for each plugin call. In another MCP
client, enable the `mesen` toolset or point it directly at
`src/server.py`.

### OpenCode host configuration

OpenCode V2 should leave `codemode` unset, which means its default `true`.
Code Mode groups this server's 82 tools under the `mesen` server and calls
them from `execute` as `tools.mesen.<local_tool_name>(...)`; the local names
and schemas in this document are unchanged.

```jsonc title="~/.config/opencode/opencode.json"
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "mesen": {
        "type": "local",
        "command": ["python3", "-B", "/absolute/path/to/mesen-mcp/src/server.py"],
        "cwd": "/absolute/path/to/mesen-mcp",
        "protocol": "legacy",
        "environment": {
          "MESEN_BIN": "/absolute/path/to/Mesen",
          "MESEN_ROM_ROOTS": "/absolute/rom/root",
          "MESEN_STATE_DIR": "/writable/state/dir"
        }
      }
    }
  }
}
```

Do not set `"codemode": false` for normal use. That publishes all 82 tool
schemas as native provider tools and has been observed to break `openai/...`
sessions through the ChatGPT backend. Set it only if a specific project needs
native direct tools and uses a provider that tolerates them. A project-level
override replaces the whole `mesen` server object, so repeat every required
field in the override.

Docker follows the same stdio-only model. `Dockerfile` installs the headless
runtime libraries and `CMD ["python3", "-B", "src/server.py"]`;
`docker-compose.yml` sets `stdin_open: true`, mounts ROMs and the Mesen binary
read-only, and publishes no host port or Traefik route. Attach an MCP client to
the container stdio (for example `docker compose run --rm -i mesen-mcp`) instead
of calling an HTTP endpoint. `make start` likewise runs the server in the
foreground; clients own the process, so `make stop` and `make restart` are
blocked by design.

## Tests and verification

Mock-backed tests need no ROM:

```sh
make setup
make unit-test
make coverage
make quality
make sca
make sast
```

`make unit-test` runs both `src/` and `tests/` suites; `make test` adds the UI
applicability check and coverage. `make coverage` collects both suites and
enforces the `fail_under = 80` floor in `pyproject.toml` (at least 80%); the
final recorded report is **`TOTAL 11812 statements, 1655 missed, 85.99%`**.
Final validation for this tree: **149 tests pass in `src/`** and **239 tests
pass in `tests/`** (two separate discovery roots; 388 test cases across both),
and `make quality`, `make sca`, `make sast`, and `uv lock --check` pass. Tests cover ROM allowlisting,
bounded ZIP and CUE handling, private deterministic settings, multi-session
isolation, exact frame/input semantics, fail-closed capture, breakpoints,
watches, generic traces, CDL markers and metadata, opt-in writes, protocol
negotiation, the 43 RE tools and their contracts, and centralized validation.

The real-emulator smoke test is opt-in and skips cleanly without a ROM. On
headless Linux, wrap it with `xvfb-run -a`; the server itself never starts Xvfb
or sets `DISPLAY`:

```sh
xvfb-run -a env \
  MESEN_ROM_ROOTS=/absolute/rom/directory \
  MESEN_TEST_ROM=/absolute/rom/directory/game.sfc \
  MESEN_BIN=/absolute/path/to/Mesen \
  python3 scripts/integration_smoke.py
```

It prints one structured JSON report and exits non-zero if any check fails. The
final real MesenCE 2.2.1 smoke report is
`/tmp/opencode/smoke-final2.json`: `status: pass`, 45/45 checks, from
`xvfb-run -a env MESEN_ROM_ROOTS=/tmp/opencode
MESEN_TEST_ROM=/tmp/opencode/mcp-instr-test.sfc python3
scripts/integration_smoke.py`. The synthetic ROM uses NMI vector `0x801A`, with
reset/IRQ at `0x8000`. Earlier runs against `smbas.sfc` completed bounded replay
and input scenarios; those results demonstrate those scenarios only, not
universal game determinism or native PPU palette parity.

## Privacy and licensing

Never commit ROMs, emulator binaries/firmware, save RAM, savestate blobs, CDL
exports, RE analysis databases/traces/exports, captured game content, or
extracted assets. Keep real ROMs outside the repo and pass them only through
`MESEN_ROM_ROOTS` plus `MESEN_TEST_ROM` or an explicit absolute path. State-dir
artifacts are local evidence, not repository material.

This wrapper is original code and does not vendor Mesen's GPL sources or third
party patches. The emulator binary remains a separate user-supplied dependency.

## Documentation map

Present in this tree:

- [Architecture](docs/ARCHITECTURE.md), [MCP tools](docs/MCP_TOOLS.md), and [MCP schemas](docs/MCP_SCHEMAS.md)
- [Capabilities](docs/CAPABILITIES.md) and [shared RE contracts](docs/CONTRACTS.md)
- [Architecture decisions](docs/DECISIONS.md) and [requirements traceability](docs/REQUIREMENTS_TRACEABILITY.md)
- [Testing](docs/TESTING.md), [validation report](docs/VALIDATION_REPORT.md), [engineering report](docs/engineering-report.md), and [generated Make targets](docs/make-targets.md)
- [Change log](docs/CHANGELOG.md) and [A0 consolidated handoff report](docs/agents/A0-report.md)
- Independent final reports: [A11](docs/final/A11-final-report.md), [A11 revalidation](docs/final/A11-revalidation.md), [A11 post-fix](docs/final/A11-post-fix-revalidation.md), [A12](docs/final/A12-final-report.md), and [A12 revalidation](docs/final/A12-revalidation.md)
- API evidence in [A1 baseline](docs/baseline/A1-api-report.md) and the tracing report in [A4](docs/agents/A4-report.md)

Use `tools/list` for authoritative per-tool input schemas and
[shared RE contracts](docs/CONTRACTS.md) for record shapes. Final gate numbers
are in the linked validation report; historical baseline and interim review
files are retained for provenance.

## Makefile commands

```sh
make help       # List available targets and their descriptions
make test       # Run unit tests, UI applicability check, and coverage
make doc        # Regenerate docs/make-targets.md from Makefile annotations
```
