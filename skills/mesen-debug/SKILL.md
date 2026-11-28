---
name: mesen-debug
description: Debug a live MesenCE session with watches, breakpoints, execution traces, CPU registers, bounded memory reads, optional writes, and CDL handoff.
---

# Mesen debugging

Use local tool names (`mesen_` prefixes are added by MCP hosts). Pass the optional `session` on every call to keep a named emulator isolated. See `skills/mesen-emulator/SKILL.md` for loading and stepping basics.

```python
from mesen_client import Mesen, MesenClientError

with Mesen() as m:
    s = "debug"
    m.tool("session_start", session=s, rom_path=rom_path)
    m.tool("frame_advance", session=s, reset=True, frames=1)
```

## Watches

Watches observe real emulated accesses; they are not ordinary memory reads. At most 8 watches may be active, each spans at most 256 bytes, and only 256 events are retained (`dropped_events` counts the rest).

```python
with Mesen() as m:
    s = "debug"
    watch = m.tool("watch_add", session=s, memory_type="snesWorkRam",
                   address=0, length=256, access="write")
    m.tool("frame_advance", session=s, frames=60)

    result = m.tool("watch_list", session=s)
    print(result.get("events"), result.get("dropped_events"))
    print(result.get("watches"))

    m.tool("watch_clear", session=s, watch_id=watch.get("watch_id", "w1"))
    # Or clear every watch and buffered event: m.tool("watch_clear", session=s)
```

Event fields can include `watch_id`, `access`, `address`, `value`, `frame`, `pc`, `bank`, and `cycle`. Use `read`, `write`, or `exec` as the access filter.

## Breakpoints and `breakpoint_hit`

```python
with Mesen() as m:
    s = "debug"
    cpu = m.tool("cpu_state", session=s)
    regs = cpu.get("registers", cpu)
    pc = int(regs.get("pc", regs.get("PC", 0)))
    bank = int(regs.get("k", regs.get("K", regs.get("bank", 0))))
    address = (bank << 16) | pc  # confirm the address form returned by breakpoint_list

    bp = m.tool("breakpoint_add", session=s, memory_type="snesMemory",
                address=address, length=1, access="exec")
    bp_id = bp.get("breakpoint_id", bp.get("id"))
    print(m.tool("breakpoint_list", session=s))

    hit = None
    for _ in range(8):
        step = m.tool("frame_advance", session=s, frames=30)
        if step.get("breakpoint_hit"):
            hit = step
            break
    print("hit:", hit)

    m.tool("breakpoint_clear", session=s, breakpoint_id=bp_id)
    # No argument clears all breakpoints for the session.
```

A `breakpoint_hit` means the step stopped early. Do not treat it as an ordinary 30-frame completion; inspect `breakpoint_list`, then clear or resume before the next deterministic measurement.

## Traces

```python
with Mesen() as m:
    s = "debug"
    started = m.tool("trace_start", session=s, cpu_type="snes")
    trace_id = started.get("trace_id")

    m.tool("frame_advance", session=s, frames=30)
    print(m.tool("trace_list", session=s))

    m.tool("trace_stop", session=s, trace_id=trace_id)

    # Bounded end-frame sampling of chosen work-RAM bytes and one OAM sprite:
    sampled = m.tool("trace_frames", session=s, frames=10,
                     x_address=0, y_address=1, sprite_slot=0)
    print(sampled.get("samples"))
```

`trace_stop` requires the ID returned by `trace_start`. The addresses in `trace_frames` are caller hypotheses, not identified game fields.

## Instruction traces and analysis jobs

The legacy `trace_*` tools record frame/clock/cycle markers. The separate
`instruction_trace_*` tools record bounded `emu.step(..., stepType.step, ...)`
events with explicit `pre_execution`/`post_execution` state. Check
`capabilities_get` first: tool names alone do not advertise backend support,
and unsupported features are listed explicitly.

```python
with Mesen() as m:
    s = "debug"
    caps = m.tool("capabilities_get", session=s)["data"]
    print(caps["features"]["instruction_trace"], caps["trace_capabilities"])

    started = m.tool("instruction_trace_start", session=s, label="boot",
                     cpu="snes", frames=10, max_events=1000)["data"]
    trace_id = started["trace_id"]
    window = m.tool("instruction_trace_get", session=s, trace_id=trace_id,
                    limit=50)["data"]
    print(window["items"])
    m.tool("instruction_trace_stop", session=s, trace_id=trace_id)
```

Only `trigger="immediate"` and `drop_policy="fail_closed"` are implemented;
other schema values fail explicitly. Decoded mnemonics come from the
independent Python decoder, not Mesen canonical output. SPC stepping is
implemented but only SNES stepping was exercised on a real emulator. Memory
accesses recorded by these traces remain unattributed emulator metadata.

Long-running operations (`function_analyse`, `ir_generate`,
`decompile_function`, `coverage_merge`) accept `create_job=true`. Poll the
returned `job_id` with `analysis_job_status` and stop it explicitly with
`analysis_job_cancel`; process shutdown is not job cancellation. All analysis
projects, jobs, traces, and exports stay inside the server-owned state
directory.

## Registers and memory

```python
with Mesen() as m:
    s = "debug"
    state = m.tool("cpu_state", session=s)
    print(state.get("registers", state))

    print(m.tool("memory_read", session=s, memory_type="snesPrgRom",
                 address=0x8000, length=32))

    # These mutate state and require MESEN_ALLOW_WRITES=1 on the server:
    # m.tool("memory_write", session=s, memory_type="snesWorkRam",
    #        address=0x0000, bytes=[0x00, 0x01])
    # m.tool("cpu_state_set", session=s, state=modified_state)
```

Prefer read-only inspection. `memory_read` is capped at 256 bytes; use `memory_dump` (1 MiB per call) for larger snapshots.

## CDL routing

Code/data questions belong in the code-data workflow, not in generic memory reads:

```python
with Mesen() as m:
    m.tool("cdl_start", session="debug")
    m.tool("frame_advance", session="debug", frames=60)
    window = m.tool("cdl_get", session="debug", memory_type="snesPrgRom",
                    offset=0, length=4096)
    print(window["active"], window["counts"])
    exported = m.tool("cdl_export", session="debug", memory_type="snesPrgRom",
                      output_name="debug-prg")
    print(exported["path"], exported["sha256"])
    m.tool("cdl_stop", session="debug")
```

`cdl_start`/`cdl_stop` are session-local window markers; Mesen collects CDL
continuously. Keep the returned entry flags distinct from raw memory bytes and
from `counts.coveredBytes`. See `skills/mesen-codedata/SKILL.md` for
interpretation rules.

## Failure handling

`Mesen.tool` raises `MesenClientError` when the MCP reply has `isError` or a JSON-RPC error. A failed `frame_advance` may have caused the server to stop its own unresponsive session; call `session_status` before reusing it.

```python
try:
    m.tool("frame_advance", session="debug", frames=1)
except MesenClientError as exc:
    print("step failed:", exc)
    print(m.tool("session_status", session="debug"))
```
