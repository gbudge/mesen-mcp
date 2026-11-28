---
name: mesen-emulator
description: Load and control headless MesenCE sessions for SNES, NES, PC Engine, or GBA, including exact frame stepping, controller input, CPU state, bounded memory reads, ROM metadata, and frame-aligned capture.
---

# Mesen emulator control

Use the local tool names below (an MCP host may add a `mesen_` prefix). Every tool accepts an optional `session`; omit it for the default active session or pass the same string to all calls for a named session.

The helper at `skills/mesen-emulator/scripts/mesen_client.py` starts `src/server.py` over stdio and returns `structuredContent` from each tool call. Set `MESEN_MCP_REPO` when launching it from outside this repo. It is dependency-free; `Mesen.list_tools()` enumerates the merged 82-tool registry (39 legacy + 43 reverse-engineering tools), while `capabilities_get` reports which CPUs, mappings, and features backends actually advertise. Never infer support from the tool names alone.

## Start, identify, and stop

```python
from mesen_client import Mesen

with Mesen() as m:  # context manager closes the server and owned emulator
    started = m.tool(
        "session_start",
        session="run1",
        rom_path="/absolute/path/to/user_game.sfc",  # must be ROM-root allowlisted
    )
    print(started)
    print(m.tool("rom_info", session="run1"))
    print(m.tool("runtime_info", session="run1"))
    print(m.tool("session_status", session="run1"))
    # m.tool("session_shutdown", session="run1") is also explicit and idempotent.
```

Do not guess ROM paths: use an absolute path inside `MESEN_ROM_ROOTS`, supplied by the user. `rom_info` describes the loaded image; `runtime_info` reports effective emulator/video state, not private Mesen settings.

To arm watches, breakpoints, CDL markers, or input latches before game code runs, start with `hold=true`, arm instrumentation while `session_status` reports `state="held"`, then call `session_resume()` or let the first execution request release the hold automatically. Mesen may report the held boundary as frame `1`; verify the frame stays unchanged during setup rather than expecting zero.

## Reset, frame stepping, and input

```python
with Mesen() as m:
    m.tool("session_start", session="run1", rom_path=rom_path)

    # Reset first, then take exactly one emulated video frame.
    step = m.tool("frame_advance", session="run1", reset=True, frames=1)
    if step.get("breakpoint_hit"):
        print("stopped at a breakpoint instead of completing the step", step)
        # Inspect breakpoint_list, then clear or resume before stepping again.

    # Hold A for exactly 12 frames, then release automatically.
    print(m.tool("controller_input", session="run1", buttons=["A"], duration_frames=12))

    # Direct controller state uses a bool map; always release what you set.
    m.tool("input_set", session="run1", port=0, subport=0, buttons={"A": True})
    print(m.tool("input_get", session="run1", port=0, subport=0))
    m.tool("input_set", session="run1", port=0, subport=0, buttons={"A": False})

    print(m.tool("frame_advance", session="run1", frames=30))
    m.tool("session_pause", session="run1")
    m.tool("session_resume", session="run1")
```

Durations are emulated frames, never milliseconds. `frame_advance` can return `breakpoint_hit`; never assume `frames` completed when that key is present. `reset` invalidates previous save-state IDs.

## CPU and memory inspection

```python
with Mesen() as m:
    m.tool("session_start", session="run1", rom_path=rom_path)
    m.tool("frame_advance", session="run1", frames=1)

    cpu = m.tool("cpu_state", session="run1")
    registers = cpu.get("registers", cpu)
    print(registers.get("pc"), registers.get("k"), registers.get("cycleCount"))

    print(m.tool("memory_read", session="run1",
                 memory_type="snesWorkRam", address=0, length=16))

    dump = m.tool("memory_dump", session="run1",
                  memory_type="snesVideoRam", address=0, length=65536)
    print(dump["length"], dump["sha256"])  # raw bytes are base64 in data_base64
```

`memory_read` is limited to 256 bytes; `memory_dump` to 1 MiB per call (repeat with adjusted addresses for larger regions). Named memory types include `snesMemory`, `snesWorkRam`, `snesSaveRam`, `snesPrgRom`, `snesVideoRam`, `snesSpriteRam`, `snesCgRam`, `snesRegister`, `spcRam`, `spcRom`, and DSP regions.

`memory_write` and `cpu_state_set` modify emulator state and are rejected unless the server was started with `MESEN_ALLOW_WRITES=1`. Keep them out of normal inspection flows.

## Reverse-engineering surface

Discovery comes first: the tool list shows what can be called, and
`capabilities_get` says what is actually supported. The current analysis
backends advertise SNES and SPC only; NES, PC Engine, and GBA sessions are still
valid for the legacy emulator tools but have no RE analysis backend.

```python
with Mesen() as m:
    s = "run1"
    m.tool("session_start", session=s, rom_path=rom_path)
    names = {tool["name"] for tool in m.list_tools()}
    print("capabilities_get" in names, len(names))

    caps = m.tool("capabilities_get", session=s)["data"]
    print(caps["features"], caps["unsupported_features"])
    print(caps["trace_capabilities"])

    project = m.tool("analysis_create", session=s, name="run1-analysis")["data"]
    print(project["id"])
```

`analysis_create` binds a project to the session's ROM, or to an allowlisted
absolute `rom_path` for offline work. Exports and the analysis database stay in
the server-owned state directory. See `skills/mesen-debug/SKILL.md` for
instruction traces and jobs, and `skills/mesen-codedata/SKILL.md` for CDL-derived
coverage rules.

## Capture

```python
with Mesen() as m:
    m.tool("session_start", session="run1", rom_path=rom_path)
    raw = m.tool("frame_advance", session="run1", frames=1,
                 capture_raw=True, capture_mode="end_frame", capture_bundle=True)
    print(raw["frame"], raw["start_frame"], raw["sha256"])
    print(raw["end_frame_bundle"]["workram"]["sha256"])

    # PNG images live in MCP content, not structuredContent.
    reply = m.tool_raw("screen_capture", session="run1")
    print(reply["content"][0]["mimeType"])

    # P6 files are written only inside the session's state directory.
    exported = m.tool("frame_export", session="run1", output_name="frame-1")
    print(exported["path"], exported["sha256"], exported["frame"])
```

`raw_screen` is console-output ARGB8888 pixels, not native PPU palette indices. Use frame-aligned `frame_advance(capture_raw=true, ...)` for comparisons and trust only its reported frame. `frame_export` writes current console-output ARGB as P6 RGB (alpha discarded) under `state_dir/exports`; it never accepts an arbitrary host path and is not an atomic step result. `capture_bundle=true` requires end-frame mode and gives WRAM, VRAM, CGRAM, and OAM captured in the same callback.
