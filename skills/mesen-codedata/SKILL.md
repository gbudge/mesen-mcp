---
name: mesen-codedata
description: Retrieve and summarize Mesen CDL code/data metadata, mark coverage windows, export CDL snapshots, and interpret coveredBytes and NES CHR drawn-bit marks correctly.
---

# Mesen code/data logger (CDL)

CDL is emulator-collected metadata about memory bytes. It is not a disassembly,
not proof of instruction execution, and not a replacement for CPU traces. Use
local tool names; add the optional `session` to target a named emulator. The RE
`coverage_*` tools can aggregate CDL with traces and user input, but they keep
those evidence kinds distinct. Check `capabilities_get` for advertised support
(`features.coverage_merge`, `unsupported_features`) before relying on merged
results; tool names alone are not capability evidence.

```python
from mesen_client import Mesen

with Mesen() as m:
    m.tool("session_start", session="cdl", rom_path=rom_path)
    m.tool("frame_advance", session="cdl", reset=True, frames=1)
```

## Mark the coverage window

```python
with Mesen() as m:
    print(m.tool("cdl_start", session="cdl"))
    m.tool("frame_advance", session="cdl", frames=120)
    print(m.tool("cdl_stop", session="cdl"))
```

Mesen's Lua API has no CDL on/off switch. Collection is continuous inside
Mesen; `cdl_start` and `cdl_stop` only mark the session's intended evidence
window. They are session-local and appear as `active` in `cdl_get` and
`cdl_export` results.

## Get a zero-indexed window

```python
with Mesen() as m:
    result = m.tool("cdl_get", session="cdl", memory_type="snesPrgRom",
                    offset=0, length=4096)
    entries = result.get("entries", [])
    counts = result.get("counts", {})

    flags = ("code", "data", "jumpTarget", "subEntryPoint")
    per_flag = {
        flag: sum(1 for item in entries if isinstance(item, dict) and item.get(flag))
        for flag in flags
    }
    marked = sum(1 for item in entries if isinstance(item, dict)
                 and any(item.get(flag) for flag in flags))
    print({"window": [result["offset"], result["offset"] + len(entries) - 1],
           "active": result.get("active"), "counts": counts,
           "per_flag": per_flag, "marked": marked})
```

The Lua CDL table is zero-indexed: entry `i` describes byte `offset + i` in the
requested memory type. The default `memory_type` is the loaded console's PRG
ROM region: `snesPrgRom`, `nesPrgRom`, `pcePrgRom`, or `gbaPrgRom`. Pass it
explicitly for CHR ROM or when comparing regions. Entry flags are `code`,
`data`, `jumpTarget`, and `subEntryPoint`.

## `coveredBytes` is not execution coverage

```python
with Mesen() as m:
    result = m.tool("cdl_get", session="cdl", offset=0, length=4096)
    counts = result.get("counts", {})
    print({
        "coveredBytes": counts.get("coveredBytes"),
        "meaning": "emulator covered-byte metric, not an executed-instruction count",
    })
```

Do not report `coveredBytes` as "bytes executed", "code coverage", or an
instruction total. Count the four flags separately and state the window they
came from. A flag mark means Mesen recorded that kind of reference; `code`
marks still do not prove a byte was fetched as an instruction.

## RE coverage aggregation

`coverage_get` and `coverage_merge` are analysis tools, not new emulator data.
They attach evidence kinds to records and keep CDL marks separate from trace
observations:

```python
with Mesen() as m:
    s = "cdl"
    caps = m.tool("capabilities_get", session=s)["data"]
    print(caps["features"]["coverage_merge"])

    project = m.tool("analysis_create", session=s, name="cdl-project")["data"]
    analysis_id = project["id"]
    result = m.tool("coverage_get", session=s, analysis_id=analysis_id,
                    source="cdl", kind="covered_bytes")["data"]
    print(result["source"], result["kind"], result["records"])
```

A `covered_bytes` record sourced from `cdl` still means emulator metadata. Only
records sourced from a real instruction trace may be described as observed
execution, and even those carry their own limitations. `coverage_merge` can
return a job when `create_job=true`; use `analysis_job_status` and
`analysis_job_cancel` rather than assuming a synchronous result. Exports stay
inside the server-owned state directory.

## Grow CDL with a breakpoint-driven step

```python
with Mesen() as m:
    s = "cdl"
    before = m.tool("cdl_get", session=s, offset=0, length=4096)

    cpu = m.tool("cpu_state", session=s)
    regs = cpu.get("registers", cpu)
    pc = int(regs.get("pc", regs.get("PC", 0)))
    bank = int(regs.get("k", regs.get("K", regs.get("bank", 0))))
    bp = m.tool("breakpoint_add", session=s, memory_type="snesMemory",
                address=(bank << 16) | pc, length=1, access="exec")

    step = m.tool("frame_advance", session=s, frames=60)
    after = m.tool("cdl_get", session=s, offset=0, length=4096)
    print({"breakpoint_hit": bool(step.get("breakpoint_hit")),
           "before": before.get("counts", {}).get("coveredBytes"),
           "after": after.get("counts", {}).get("coveredBytes")})

    m.tool("breakpoint_clear", session=s, breakpoint_id=bp.get("breakpoint_id"))
```

Compare like-for-like windows and memory types. If the window does not grow,
say so; do not infer that execution did not happen elsewhere.

## Export

```python
with Mesen() as m:
    exported = m.tool("cdl_export", session="cdl", memory_type="snesPrgRom",
                      output_name="prg-after-boot")
    print(exported)  # report the returned path, sha256, and counts
```

`output_name` is a safe filename (letters, digits, `_`, `.`, `-`), not a path.
The server appends `.json` and writes only inside the session's private state
directory. CDL exports and captured game data can be ROM-specific; keep them
out of commits.

## NES CHR nuance

For NES CHR pattern-table regions, CDL marks can come from the **drawn bit**
rather than from CPU program references. A CHR entry marked `code` is not
evidence that the CPU executed that byte, and a drawn tile does not identify
which CPU instruction caused it. The server reports `drawn` and `drawnBytes`
for `nesChrRom`, with `codeBytes` and `dataBytes` left at zero. Use CPU traces
and breakpoints for execution questions; use CHR CDL only as drawing-related
metadata.
