# Mesen MCP plugin for Craft Anything

Standalone stdio MCP server. This is an external plugin; it does not add tools to Craft Anything's built-in source or registry.

It uses MesenCE 2.2.1's documented `--testRunner` entry point and Lua API (`inputPolled`, `setInput`, `getState`, `getCpuState`, `read`, `getMemorySize`, memory callbacks, frame stepping, and save states). The Lua bridge listens only on a random `127.0.0.1` port. The server starts and signals only its own Mesen child process. Pause/resume use `SIGSTOP`/`SIGCONT` on that owned child. Controller duration and frame advancement are expressed in emulated frames, not estimated milliseconds. Input calls complete only after the requested frames have elapsed and the buttons are released. Input and frame advancement hold Mesen at a `codeBreak` boundary until the next control request acknowledges and resumes it; if frame advancement never responds, the plugin terminates the unresponsive owned session so subsequent calls do not hang on a stale bridge. Save states are held in Mesen memory and are scoped to the current session.

The read-only debugger surface includes CPU state, bounded reads from named SNES memory regions, and access watches (`read`, `write`, or `exec`). Watches cover at most 256 bytes each, are limited to eight active watches, and retain at most 256 events total; later hits are counted in `dropped_events`. Events include the access, address/value, frame, and CPU PC/bank/cycle when available. No memory-write tool is exposed, so these debugger tools inspect the running game without patching RAM or ROM.

`reset` uses Mesen's Lua reset API on the owned session and invalidates MCP
save-state IDs. Save-state creation reports the opaque Mesen blob's byte count
and first 16 bytes in hex for format fingerprinting; the blob remains in
memory and is not exported. `raw_screen` exports Mesen's console output buffer as
ARGB8888 bytes, with width, height, reported frame, and SHA-256. This is
pixel output, **not** native SNES PPU palette/index state; the output may
advance between a separate frame-step call and capture, so its reported frame
must be used when comparing frames. For frame-aligned capture use
`frame_advance` with `capture_raw: true`; it captures at the end-frame
boundary by default (`capture_mode: "code_break"` is available explicitly
for diagnosis). A missing or wrong-frame end-frame capture fails closed rather
than silently substituting the code-break buffer. Neither command changes the ROM.

`frame_advance(capture_raw=true,capture_bundle=true)` captures ARGB, PC,
the sampled 4 KiB of work RAM, and full WRAM/VRAM/CGRAM/OAM *inside the same
end-frame callback*. Earlier capture builds paired end-frame ARGB with a
later code-break RAM sample; their hashes were not an atomic state record.
`trace_frames` returns consecutive end-frame readings for two specified
work-RAM byte offsets and one OAM sprite slot during a single frame-step.
Those offsets are caller hypotheses, not identified gameplay fields.
Save-state restore still does **not** imply pixel-repeatability for every
scene: a four-game pilot exposed intermittent restored-state raw ARGB
differences with identical captured memory and state traces. Fail such
replays rather than equating bundle equality with framebuffer equality.
`runtime_info` reports Mesen's effective region, clock rate, output/visible
dimensions and overscan; it is not a replacement for recording private
settings (such as the configured video filter).
`frame_advance(capture_raw=true)` also hashes a same-boundary observable-state
sample: SNES PC encoded as little-endian uint32 followed by the first 4096 bytes
of SNES work RAM. `sampled_state_sha256` and `sampled_workram_sha256` are
SHA-256 digests of that sample; this is not a complete emulator save-state or
an identified gameplay-state schema. Fresh starts can differ in work RAM even
when the same frame produces matching console-output pixels.

Read-only asset exports are also available. `memory_dump` returns up to 1 MiB of a named region as base64 with SHA-256 metadata (repeat with adjusted address for larger regions). `graphics_extract` captures VRAM, CGRAM, and OAM together, includes the raw bytes as base64, and renders all VRAM as an 8x8 planar tile atlas in 2bpp, 4bpp, or 8bpp with a selected CGRAM palette. `sound_extract` returns a standard 66,048-byte SPC v0.30 snapshot and raw BRR samples referenced by current DSP voice SRCN registers. These are sound-chip/sample assets, not a rendered WAV; Mesen's exposed Lua API has no audio-stream recording function. The SPC snapshot can be saved directly as a `.spc` file; the BRR sample entries can be saved as `.brr`.

Example MCP calls:

```json
{"name":"mesen_cpu_state","arguments":{}}
{"name":"mesen_frame_advance","arguments":{"frames":1}}
{"name":"mesen_frame_advance","arguments":{"frames":120,"capture_raw":true}}
{"name":"mesen_reset","arguments":{}}
{"name":"mesen_raw_screen","arguments":{}}
{"name":"mesen_controller_input","arguments":{"buttons":["A"],"duration_frames":12}}
{"name":"mesen_savestate_create","arguments":{}}
{"name":"mesen_savestate_restore","arguments":{"savestate_id":"s1"}}
{"name":"mesen_memory_read","arguments":{"memory_type":"snesWorkRam","address":0,"length":16}}
{"name":"mesen_memory_dump","arguments":{"memory_type":"snesVideoRam","address":0,"length":65536}}
{"name":"mesen_graphics_extract","arguments":{"bpp":4,"palette_index":0,"columns":16}}
{"name":"mesen_sound_extract","arguments":{}}
{"name":"mesen_watch_add","arguments":{"memory_type":"snesWorkRam","address":0,"length":16,"access":"write"}}
{"name":"mesen_watch_list","arguments":{}}
{"name":"mesen_watch_clear","arguments":{}}
```

`cpu_state` returns Mesen's scalar CPU state (including registers such as `a`, `x`, `y`, `pc`, `k`, `sp`, `ps`, and `cycleCount`). Watch callbacks observe actual emulated CPU accesses; debugger-side memory reads are separate inspection requests.

## Requirements

- Python 3.11+, [uv](https://docs.astral.sh/uv/) for the locked developer tools, and a compatible Mesen executable. `make setup` restores the development dependencies from `uv.lock` and downloads the latest [MesenCE](https://github.com/nesdev-org/MesenCE/releases) **compiled binary release asset**, not the source archive: Linux x64/ARM64, macOS Intel/Apple Silicon, or Windows (2.2.1 at the time of writing). It skips downloading when an executable `MESEN_BIN` override or a local installation already exists. The MCP server's actual emulator lifecycle has only been verified on Linux and uses POSIX process signals; downloading a binary on macOS or Windows does not imply the whole MCP server is supported there.
- A private Mesen config folder is used, with Lua I/O and network access enabled only for this managed test-runner process. The normal Mesen settings are not changed.
- A ROM directory allowlist. By default, the server uses `roms/` in its **current working directory** (the directory from which the MCP client launches it); create that directory before starting the server. Set `MESEN_ROM_ROOTS` to override the default with one or more existing directories separated by the platform path separator. Only existing `.sfc`, `.smc`, or `.zip` files under these roots are accepted. A ZIP must contain exactly one bounded-size SNES ROM; it is extracted to plugin state and the original archive is left untouched.
- Craft Anything configured to start a local stdio MCP server.

Mesen's test runner is headless; it does not need X11 or `xvfb-run`. It runs at maximum emulation speed rather than displaying a normal interactive Mesen window. The capture tool returns the emulator-rendered frame as PNG.

For example, if an MCP client launches the server with `/home/you/mygame` as its working directory and does not set `MESEN_ROM_ROOTS`, the default allowlist is `/home/you/mygame/roms`. An MCP configuration that sets `MESEN_ROM_ROOTS` (including the parent Compose example below) overrides this default. ROM paths sent to the tools must still be absolute.

From this repository root, run `make setup` to restore the locked development environment and install the matching MesenCE binary under `mesen/`. The MCP server uses `mesen/Mesen` on Linux, `mesen/Mesen.app/Contents/MacOS/Mesen` on macOS, or `mesen/Mesen.exe` on Windows, relative to its own source directory regardless of the client's working directory. Set `MESEN_BIN` to an executable path to use a different build instead; `make setup` then verifies that override without downloading anything. `make clean` removes generated Python bytecode and coverage data but preserves `mesen/`. `make reset` runs `clean` then `setup`; an existing executable is retained, not upgraded. First-time emulator installation requires network access to GitHub and a binary release asset with a published SHA-256 digest. MesenCE's Linux and macOS release notes also require SDL2 to be installed separately.

## Configure Craft Anything

In a parent Craft Anything deployment with Compose, the image packages this plugin at `/plugins/mesen-mcp`; that deployment mounts the supplied Mesen binary at `/runtime/Mesen` and `crafty-projects` read-only at `/roms`. This repository does not contain a Compose file. The parent deployment's `ca` OpenCode entrypoint preconfigures the plugin as the `mesen` MCP server alongside Craft Anything, using `MESEN_BIN`, `MESEN_ROM_ROOTS`, and an ephemeral writable `MESEN_STATE_DIR` under `/tmp`. Its tools are available with the `mesen_` prefix.

Regular `ca` runs also retain OpenCode's session database per working directory. The launcher hashes the current directory and mounts its OpenCode data under `~/.local/share/opencode-craft/<directory-key>`; rerunning `ca` from that directory resumes the same session history without mixing it with another directory. `ca --no-sync` remains a clean-room run and does not persist/use these sessions.

Add the plugin to Craft Anything's config:

```toml
[[plugins.mcp]]
id = "mesen"
name = "Mesen"
command = "python3"
args = ["/plugins/mesen-mcp/server.py"]
env = {
  MESEN_BIN = "/runtime/Mesen",
  MESEN_ROM_ROOTS = "/roms",
  MESEN_STATE_DIR = "/tmp/craft-anything-mesen"
}
consent = true
```

Or add it using the CLI from the parent Craft Anything deployment's Compose directory (that environment supplies those same runtime variables):

```sh
docker compose run --rm craft-anything plugins-add \
  --id mesen --name Mesen --command python3 \
  --args '["/plugins/mesen-mcp/server.py"]' \
  --env '{"MESEN_BIN":"/runtime/Mesen","MESEN_ROM_ROOTS":"/roms","MESEN_STATE_DIR":"/tmp/craft-anything-mesen"}'
```

Keep `consent = true`: starting, sending input to, pausing, resuming, and stopping the emulator all require approval for each plugin call.

From that same Compose directory, refresh and enable the plugin with:

```sh
docker compose run --rm craft-anything plugins-refresh --allow-run
docker compose run --rm craft-anything plugins-list
```

The Compose OpenCode service starts Craft Anything MCP in Deep mode with all toolsets, so the names below are offered there. In another MCP client, enable the **`mesen` toolset**. Craft Anything prefixes server tool names with the plugin id. The exact names are:

- `mesen_session_start`
- `mesen_session_status`
- `mesen_screen_capture`
- `mesen_raw_screen`
- `mesen_runtime_info`
- `mesen_reset`
- `mesen_controller_input`
- `mesen_frame_advance`
- `mesen_savestate_create`
- `mesen_savestate_restore`
- `mesen_cpu_state`
- `mesen_memory_read`
- `mesen_memory_dump`
- `mesen_graphics_extract`
- `mesen_sound_extract`
- `mesen_watch_add`
- `mesen_watch_list`
- `mesen_watch_clear`
- `mesen_session_pause`
- `mesen_session_resume`
- `mesen_session_shutdown`

The server manages one session at a time. Repeating `session_start` for the same ROM returns that session; a different ROM is refused until shutdown. It does not attach to or inspect unrelated Mesen processes.

## Tests and verification

From the repository root, restore the locked development dependencies, then run the mock-backed unit tests and production coverage:

```sh
make setup
make unit-test
make coverage
```

`make unit-test` runs both `src/` and `tests/` suites. `make coverage` runs both again under coverage and enforces the configured minimum in `pyproject.toml`; it does not use the earlier `make unit-test` result as coverage data. The mock-backed tests cover platform-specific emulator setup, Mesen path defaults and overrides, ROM-root defaults and overrides, ROM allowlisting, duplicate prevention, private unfiltered video settings, button validation, exact frame-duration input, frame advancement/resume and timeout recovery, reset and atomic raw-screen capture/transport, runtime-info responses, replay restore after inspection, and save-state lifecycle, as well as screenshot shape, CPU state, bounded reads and dumps, graphics extraction, SPC snapshot shape, and watches. Earlier real MesenCE 2.2.1 runs against `smbas.sfc` completed three repetitions of two bounded scenarios: restore → advance 120 frames → CPU/screenshot/status (frame 124, PC 32895, PNG SHA-256 `cbf36c32e7e76beb55a00caa9f48ef796b646e0c17fc7a650528c92486b3d360`), and restore → hold A for 12 frames → advance 10 frames → CPU/screenshot (input frames 4–16, step frames 17–27, PC 35787, PNG SHA-256 `30b016bf2271c93cfb7de4388c8914d5fac3079236d7cd0fb66449d82effb622`). A newer three-process run also captured identical 256×239 ARGB output at frame 123 inside `frame_advance(capture_raw=true)` (SHA-256 `5c37dd388e09ee490b9ad9e8aabc75bee2655bd94ad40a2674bbe07b3f0e844e`). These are bounded scenarios, not universal game determinism or native PPU palette parity.

## Makefile commands

Run these from the repository root:

```sh
make help       # List available targets and their descriptions
make test       # Run unit tests, UI applicability check, and coverage
make doc        # Regenerate docs/make-targets.md from Makefile target annotations
```

`make doc` maintains the generated target reference at a fixed 100-column width; see [CONTRIBUTING.md](CONTRIBUTING.md) for the locked uv workflow and direct `unittest` commands. Do not hand-edit the generated target reference.
