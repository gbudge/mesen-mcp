# A1 API baseline report — MesenCE 2.2.1 Lua/native compatibility

**Agent:** A1, Repository and Emulator API Specialist  
**Date:** 2026-11-28  
**Repository state:** HEAD `dde087188eb314a2dd6f78a60600d29f51d871c2`  
**Scope:** PHASE 0 investigation only. No implementation files were changed by this agent.

## 0. Top summary

### 0.1 Verdict

- **VERIFIED:** The pinned emulator is MesenCE **2.2.1**, source tag commit `20ba206cef5ba207c21203176d02cb9f43dda9fb`. The installed `mesen/Mesen` binary is a stripped x86-64 ELF containing both the `2.2.1` version string and that commit hash.
- **VERIFIED:** MesenCE 2.2.1's documented Lua API exposes memory reads/writes, CPU-relative/absolute address translation, read/write/exec memory callbacks, event callbacks, CPU state tables, CPU cycle and master-clock counters, access counters, CDL byte flags, stepping, `breakExecution`, `resume`, `stop`, and in-memory savestates.
- **VERIFIED:** The Lua API registry contains **no** disassembler, instruction-record, trace-logger, call-stack/graph, IR, decompiler, or expression-evaluation function. In particular there is no `emu.disassemble`, `emu.getExecutionTrace`, `emu.getCallstack`, or `emu.setTraceOptions` in 2.2.1.
- **VERIFIED:** The core has native `ITraceLogger` / `TraceRow` machinery and per-CPU trace loggers, but this report found **no Lua binding** to them. A separate MesenCE fork exposes them as native MCP tools, which is evidence that native extension is possible but is **not** compatible with the pinned unmodified binary.
- **VERIFIED at API/source level; UNVERIFIED at runtime:** A deterministic **raw instruction trace** is feasible in pure Lua by installing `exec` memory callbacks, snapshotting `getCpuState` / clocks / frame, and decoding operands outside or inside Lua. It was not executed against real ROM because no ROM was supplied.
- **VERIFIED:** Canonical Mesen disassembly text, labels, native trace-logger rows, callstack/graph APIs, and IR/decompiler output require a **native extension** or an external reverse-engineering layer; they are not available from the pinned Lua API.
- **VERIFIED:** The fallback path is to keep the existing exact-frame MCP surface and add bounded raw exec events plus CDL/counter metadata, clearly labelled as emulator-observed records rather than canonical disassembly or proof of decompilation.

### 0.2 Compatibility matrix

| Capability | Pinned 2.2.1 Lua | Native extension / fork | Status |
|---|---|---|---|
| Exact-frame advancement | Yes, via `emu.step(frames, emu.stepType.ppuFrame)` and existing bridge | Also possible | **VERIFIED** |
| Per-instruction pre-exec callback (S-CPU) | Yes, `exec` memory callback with `cpuType.snes` | Not required | **VERIFIED** |
| Per-instruction pre-exec callback (SPC) | Yes, `exec` memory callback with `cpuType.spc` and `spcMemory`/`spcRam` | Not required | **VERIFIED** |
| Raw opcode, PC/bank, register snapshot | Yes, callback `(address, value)` plus `getCpuState` | Not required | **VERIFIED at API level / UNVERIFIED runtime** |
| Canonical Mesen disassembly text | No Lua API | Yes in native fork via disassembler bridge | **VERIFIED** |
| Native execution-trace rows / trace-file | No Lua API | Yes in native fork via `ITraceLogger` | **VERIFIED** |
| Access counters (`execCount`, last-exec clock) | Yes | Not required | **VERIFIED** |
| CDL flags and zero-indexed byte map | Yes | Also native fork has richer CDL tools | **VERIFIED** |
| Callstack / CFG graph | No Lua API | Native fork has `mesen_get_callstack`; CFG still external | **VERIFIED** |
| IR / decompiler | No API | No API found in pinned core or fork docs | **VERIFIED absence in inspected surfaces / UNVERIFIED globally** |
| Savestate create/load | Yes, restricted to `exec` callback on default CPU | Also native | **VERIFIED** |
| CDL save/load file | No Lua API | Native fork has `mesen_cdl_file` | **VERIFIED** |

### 0.3 Non-negotiable preservation rules

Any later implementation must preserve these existing semantics:

1. Duration is measured in **exact emulated frames**, never milliseconds or wall-clock time. `frame_advance` accepts 1–300 frames; `controller_input` accepts 1–300 frames (`README.md:10-11`, `README.md:49-60`, `src/server.py:1265-1284`).
2. `frame_advance(reset=true, frames=N)` resets first, then steps N frames; it invalidates in-memory savestate IDs (`README.md:49-52`, `src/server.py:1302-1309`).
3. `session_start(hold=true)` holds at the initial start-frame boundary; setup calls are serviced while held; execution releases explicitly or automatically (`README.md:54-60`, `src/bridge.lua:39-41`, `src/bridge.lua:1073-1080`).
4. Raw capture and atomic bundles must use `frame_advance(capture_raw=true, capture_mode="end_frame")`; the server fails closed if boundary or frame index is wrong (`README.md:81-98`, `src/server.py:1328-1343`).
5. CDL flags are emulator metadata, not a disassembler result or proof that a byte executed as an instruction. `counts.coveredBytes` is a covered-byte metric; NES CHR `code` marks can be drawn CHR, not CPU execution (`README.md:110-121`, `src/server.py:1488-1512`).
6. Watches, breakpoints, traces, CDL markers, input latches, and savestates are session-local; diagnostics stay off stdout; writes remain opt-in.

## 1. Evidence key and method

- **VERIFIED** — directly observed in local files, the pinned binary, or upstream source at tag `2.2.1`.
- **VERIFIED at API/source level; UNVERIFIED at runtime** — the API exists and the call path is present in source, but no real ROM was executed to observe behavior end-to-end.
- **INFERENCE** — reasoned design conclusion based on verified evidence; not a measured runtime result.
- **UNVERIFIED** — no evidence obtained, or evidence was inaccessible in this phase.

Methods used:

- Local repository inspection: `git rev-parse HEAD`, `git status --short`, direct reads/greps of `src/server.py`, `src/bridge.lua`, `README.md`, `docs/engineering-report.md`.
- Binary inspection: `file`, `readelf -h`, `strings -a mesen/Mesen`. The saved string dump was `/tmp/opencode/mesen_strings.txt`; embedded Lua documentation appeared around lines `542400-542900`.
- Upstream source review: direct fetch of `https://raw.githubusercontent.com/nesdev-org/MesenCE/2.2.1/...` files. Citations below use GitHub blob URLs with the same line numbers.
- GitHub API metadata for tags and licenses. `websearch` was unavailable in this session (HTTP 402), so direct `webfetch` / HTTP `fetch()` to GitHub endpoints was used.
- **No real emulator Lua probe was executed** because no ROM was supplied. Section 15 provides executable snippets and expected outcomes; they are labelled as unexecuted.

## 2. Repository and pinned binary baseline

### 2.1 Repository

- **VERIFIED:** `src/server.py:2` describes the service as a stdio MCP plugin for a MesenCE 2.2.1 headless SNES session.
- **VERIFIED:** The Python server owns a local loopback TCP bridge; Mesen's Lua callback is the only command endpoint (`src/server.py:150`).
- **VERIFIED:** Startup command and environment are explicit at `src/server.py:749-767`:
  - `MESEN_MCP_PORT`
  - `MESEN_MCP_HOLD_START`
  - isolated `XDG_CONFIG_HOME`
  - `mesen/Mesen --testRunner --timeout=86400 <bridge.lua> <game_file>`
- **VERIFIED:** Existing bridge callbacks are registered at `src/bridge.lua:1072-1164`:
  - `inputPolled`
  - `startFrame`
  - `endFrame`
  - `codeBreak`
- **VERIFIED:** Existing exec callbacks are used for savestate operations and breakpoints (`src/bridge.lua:429-483`, `src/bridge.lua:767-794`).
- **VERIFIED:** Existing generic tracing is frame/field sampling, not instruction disassembly: `trace_frames(frames, x_address, y_address, sprite_slot)` samples WRAM and OAM at `endFrame` (`src/bridge.lua:410-428`, `src/bridge.lua:1081-1093`; `src/server.py:1354-1388`).

### 2.2 Pinned emulator identity

- **VERIFIED:** `file mesen/Mesen` reports `ELF 64-bit LSB pie executable, x86-64 ... stripped`; `readelf -h` confirms `DYN`, `x86-64`, GNU/Linux 3.2.0.
- **VERIFIED:** `strings -a mesen/Mesen` contains `2.2.1\2.2.1+20ba206cef5ba207c21203176d02cb9f43dda9fb` (saved dump line `33279`).
- **VERIFIED:** GitHub tags API `https://api.github.com/repos/nesdev-org/MesenCE/tags?per_page=20` maps tag `2.2.1` to commit `20ba206cef5ba207c21203176d02cb9f43dda9fb`.
- **VERIFIED:** The binary embeds `Mesen.Debugger.Documentation.LuaDocumentation.json` (saved dump lines `108321-108322`), which is the source of the embedded API documentation strings used in this report.

### 2.3 Headless `--testRunner` restrictions

- **VERIFIED:** Upstream command-line help states `--testRunner [lua script] [rom file]` runs a Lua script headlessly ([CommandLineHelper.cs:180-190](https://github.com/nesdev-org/MesenCE/blob/2.2.1/UI/Utilities/CommandLineHelper.cs#L180-L190)).
- **VERIFIED:** `Program.Main` routes to `TestRunner.Run(args)` when `--testRunner` is present ([Program.cs:74-75](https://github.com/nesdev-org/MesenCE/blob/2.2.1/UI/Program.cs#L74-L75)).
- **VERIFIED:** Test runner behavior:
  - disables saving settings,
  - requires exactly one ROM,
  - initializes the emulator with no GUI handles,
  - pauses,
  - enables `ConsoleMode`,
  - loads the ROM,
  - loads each Lua script via `DebugApi.LoadScript`,
  - enables `MaximumSpeed`,
  - resumes,
  - waits on a wall-clock stopwatch only for process lifetime, then stops ([TestRunner.cs:16-66](https://github.com/nesdev-org/MesenCE/blob/2.2.1/UI/Utilities/TestRunner.cs#L16-L66)).
- **INFERENCE:** The wall-clock loop in `TestRunner` is a process lifetime guard, not a tracing clock. Deterministic behavior must still be expressed in emulated frames and stable code-break boundaries, as the current bridge does.
- **UNVERIFIED:** No GUI-dependent Lua API was probed under `--testRunner`. Drawing/screen APIs exist, but this report does not claim they behave identically to GUI mode.

## 3. Existing MCP capability baseline

The current server/tool map already covers a broad read-only surface:

- Session: `session_start`, `session_status`, `session_pause`, `session_resume`, `session_shutdown`, `reset`, `rom_info`, `runtime_info`, `console_state`.
- Execution/input: `controller_input`, `input_set`, `input_get`, `frame_advance`, `trace_frames`, `trace_start`, `trace_stop`, `trace_list`.
- Output/assets: `screen_capture`, `raw_screen`, `frame_export`, `graphics_extract`, `sound_extract`.
- Inspection: `cpu_state`, `memory_read`, `memory_dump`, watches and breakpoints.
- CDL: `cdl_start`, `cdl_stop`, `cdl_get`, `cdl_export`.
- Replay: `savestate_create`, `savestate_restore`.
- Opt-in writes: `memory_write`, `cpu_state_set` only with `MESEN_ALLOW_WRITES=1` (`src/server.py:476`, `src/server.py:538-539`, `src/server.py:1749-1798`).

**VERIFIED:** None of these existing tools exposes instruction-level disassembly, IR, decompilation, CFG/graph output, or native trace-logger rows.

## 4. Documented Lua API surface in 2.2.1

### 4.1 Registry

**VERIFIED:** The Lua API registry is at [LuaApi.cpp:90-168](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L90-L168). It includes:

| Area | Functions |
|---|---|
| Memory | `getMemorySize`, `read`, `write`, `read16`, `write16`, `read32`, `write32`, legacy `readWord`/`writeWord`, `convertAddress`, `getLabelAddress` |
| Callbacks | `addMemoryCallback`, `removeMemoryCallback`, `addEventCallback`, `removeEventCallback` |
| Drawing | `measureString`, `drawString`, `drawPixel`, `drawLine`, `drawRectangle`, `clearScreen`, `getScreenSize`, `getDrawSurfaceSize`, `getScreenBuffer`, `setScreenBuffer`, `getPixel`, `selectDrawSurface` |
| Input/logging | `getMouseState`, `log`, `displayMessage`, `isKeyPressed`, `getInput`, `setInput`, `takeScreenshot` |
| Execution | `reset`, `stop`, `breakExecution`, `resume`, `step`, `rewind` |
| Counters/CDL | `getAccessCounters`, `resetAccessCounters`, `getCdlData` |
| Persistence/misc | `addCheat`, `clearCheats`, `createSavestate`, `loadSavestate`, `getState`, `setState`, `getCpuState`, `setCpuState`, `getCpuCycleCount`, `getMasterClock`, `getScriptDataFolder`, `getRomInfo`, `getLogWindowLog` |

### 4.2 Absent functions

**VERIFIED:** The embedded Lua documentation function-name list in `/tmp/opencode/mesen_strings.txt:542400-542900` and the registry both lack:

- `disassemble`, `getDisassembly`, `peekDisassembly`
- `getExecutionTrace`, `setTraceOptions`, `clearExecutionTrace`, `startLogTraceToFile`, `stopLogTraceToFile`
- `getCallstack`
- `evaluateExpression`
- any IR/decompiler/CFG entry point
- any CDL `save`/`load` file API

**VERIFIED:** Native trace-logger machinery exists in the core ([ITraceLogger.h:5-38](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/ITraceLogger.h#L5-L38), [SnesCpuTraceLogger.cpp:37-64](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/SNES/Debugger/TraceLogger/SnesCpuTraceLogger.cpp#L37-L64), [SpcTraceLogger.cpp:33-50](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/SNES/Debugger/TraceLogger/SpcTraceLogger.cpp#L33-L50)), but no Lua binding was found.

### 4.3 Enums relevant to tracing

**VERIFIED:** Embedded documentation reports:

- `callbackType`: `read`, `write`, `exec`; `exec` means “callback is called when the CPU starts executing an instruction” (`/tmp/opencode/mesen_strings.txt:542823-542828`; source enum validation at [LuaApi.cpp:405-430](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L405-L430)).
- `cpuType`: `snes`, `spc`, `necDsp`, `sa1`, `cx4`, `st018`, `gameboy`, `nes`, `pce`, `sms`, `gba`, `ws` (`/tmp/opencode/mesen_strings.txt:542855-542872`; source registry/enum handling at [LuaApi.cpp:1105-1120](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L1105-L1120)).
- `counterType`: `readCount`, `writeCount`, `execCount`, `lastReadClock`, `lastWriteClock`, `lastExecClock` (`/tmp/opencode/mesen_strings.txt:542845-542854`).
- `stepType`: `step`, `stepOut`, `stepOver`, `cpuCycleStep`, `ppuStep`, `ppuScanline`, `ppuFrame`, `specificScanline`, `runToNmi`, `runToIrq` (`/tmp/opencode/mesen_strings.txt:542997-543007`).
- `eventType`: `nmi`, `irq`, `startFrame`, `endFrame`, `reset`, `scriptEnded`, `inputPolled`, `stateLoaded`, `stateSaved`, `codeBreak` (`/tmp/opencode/mesen_strings.txt:542877-542887`).

## 5. CPU and APU instruction callbacks

### 5.1 Registration and callback arguments

**VERIFIED:** `emu.addMemoryCallback(callback, callbackType, startAddress, endAddress, cpuType, memoryType)` is implemented at [LuaApi.cpp:405-430](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L405-L430):

- defaults: `memType` from context, `cpuType` from context, `endAddress = startAddress`;
- validates non-negative start, `start <= end`, callback/memory/CPU enums, and callback reference;
- registers via `_context->RegisterMemoryCallback(...)`.

**VERIFIED:** Embedded docs (`/tmp/opencode/mesen_strings.txt:542500-542510`) state the callback receives `(address, value)`, reads are reported after the read, writes before the write, and **an integer return value replaces the value**. Therefore tracing callbacks must return nothing.

**VERIFIED:** Invocation is at [ScriptingContext.cpp:349-394](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/ScriptingContext.cpp#L349-L394):

- skips callbacks for other CPU types (`lines 360-362`);
- matches relative memory by CPU-relative address/type, otherwise matches the absolute address ([ScriptingContext.cpp:343-345](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/ScriptingContext.cpp#L343-L345));
- calls Lua with two integer arguments (`lines 379-383`);
- if the callback returns an integer, overwrites the emulated value (`lines 386-390`).

### 5.2 Exec callback dispatch

**VERIFIED:** `Debugger::ProcessInstruction` calls per-CPU debugger processing first, then dispatches `ExecOpCode` to scripts if CPU memory callbacks are enabled ([Debugger.cpp:216-254](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/Debugger.cpp#L216-L254)).

**VERIFIED:** `ScriptManager::ProcessMemoryOperation` maps both `ExecOpCode` and `ExecOperand` to `CallbackType::Exec` ([ScriptManager.h:40-72](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/ScriptManager.h#L40-L72)).

### 5.3 Main CPU (S-CPU / 65816)

**VERIFIED:** `SnesDebugger::ProcessInstruction` ([SnesDebugger.cpp:144-161](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/SNES/Debugger/SnesDebugger.cpp#L144-L161)):

- reads `state.K << 16 | state.PC` into `pc`;
- peeks the opcode via `_memoryMappings->Peek(pc)`;
- builds `MemoryOperationInfo(pc, opCode, ExecOpCode, _cpuMemType)`;
- stores it in `InstructionProgress.LastMemOperation`;
- records `InstructionProgress.StartCycle = state.CycleCount`.

**VERIFIED:** `SnesCpu::Exec` calls `ProcessInstruction<Snes>()` before `RunOp()` ([SnesCpu.cpp:29-40](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/SNES/SnesCpu.cpp#L29-L40)).

**VERIFIED at API/source level:** Therefore an `exec` callback registered for `cpuType.snes` and `memType.snesMemory` observes a **pre-instruction** record: CPU-bank PC, opcode byte, and the CPU state snapshot at the time the instruction begins.

### 5.4 SPC / APU

**VERIFIED:** `Spc::ProcessCycle` calls `_emu->ProcessInstruction<CpuType::Spc>()` before `_opCode = GetOpCode()` ([Spc.Instructions.cpp:25-36](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/SNES/Spc.Instructions.cpp#L25-L36)).

**VERIFIED:** `SpcDebugger::ProcessInstruction` ([SpcDebugger.cpp:55-63](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/SNES/Debugger/SpcDebugger.cpp#L55-L63)):

- uses `state.PC` as a 16-bit address;
- peeks via `_spc->DebugRead(addr)`;
- sets `MemoryOperationType::ExecOpCode` with `MemoryType::SpcMemory`;
- records `InstructionProgress.StartCycle = state.Cycle`.

**VERIFIED:** SPC absolute mapping is ([Spc.cpp:420-425](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/SNES/Spc.cpp#L420-L425)):

- `addr < 0xFFC0` or IPL disabled → `MemoryType::SpcRam`, address `addr`;
- otherwise → `MemoryType::SpcRom`, address `addr & 0x3F`.

**VERIFIED:** `DebugUtilities::GetCpuMemoryType(Spc)` returns `MemoryType::SpcMemory`, and SPC RAM/ROM/DSP memory types map to `CpuType::Spc` ([DebugUtilities.h:10-25](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/DebugUtilities.h#L10-L25), [DebugUtilities.h:70-74](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/DebugUtilities.h#L70-L74)).

**INFERENCE:** For SPC tracing, prefer `memType.spcMemory` with `cpuType.spc` to receive the CPU-relative 16-bit PC directly. `memType.spcRam` / `spcRom` can also be used because non-relative callbacks are matched against absolute addresses, but they require the caller to reason about IPL mapping.

### 5.5 Callback constraints

- **VERIFIED:** Callback return values mutate memory; tracing callbacks must not return an integer.
- **VERIFIED:** `createSavestate` is allowed only inside an `exec` callback on the default CPU ([ScriptingContext.cpp:254-260](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/ScriptingContext.cpp#L254-L260)); embedded docs state the same (`/tmp/opencode/mesen_strings.txt:542529-542533`).
- **VERIFIED at API/source level; UNVERIFIED runtime:** A callback that performs heavy work or excessive logging can disturb frame stepping. Bounded buffers and stable code-break acknowledgements are required.

## 6. CPU registers, clocks, and state

**VERIFIED:** `getCpuState(cpuType)` serializes the selected CPU via `GetSerializableCpu(cpuType)` into a Lua table ([LuaApi.cpp:1105-1120](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L1105-L1120)). Embedded docs explicitly warn that key names may change between versions (`/tmp/opencode/mesen_strings.txt:542599-542604`).

**VERIFIED:** The existing bridge therefore accesses both naming styles, e.g. `pc or PC`, `k or K`, `cycleCount or CycleCount` (`src/bridge.lua:688-690`, `src/bridge.lua:775-777`).

**VERIFIED:** `getCpuCycleCount(cpuType)` returns the CPU debugger's cycle count or `0` when no debugger exists for that CPU ([LuaApi.cpp:1207-1216](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L1207-L1216)).

**VERIFIED:** `getMasterClock()` returns `_emu->GetMasterClock()` ([LuaApi.cpp:1219-1225](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L1219-L1225)).

**VERIFIED:** `getState()` includes `frameCount` and `masterClock` among serialized emulator state fields (`/tmp/opencode/mesen_strings.txt` around `LuaApi::GetState`; seen in source near [LuaApi.cpp:1096-1102](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L1096-L1102)).

**INFERENCE:** Instruction-trace records should preserve raw counters as raw counters. Do not convert master clock or CPU cycles into instruction counts, and do not replace frame counts with wall-clock durations.

## 7. Memory access, translation, and safe reads

### 7.1 Read/write semantics

**VERIFIED:** `emu.read(address, memoryType, signed)` uses the low byte of the memory type and treats `0x100` as “disable side effects” ([LuaApi.cpp:251-265](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L251-L265)). The third argument is signedness, **not** side-effect suppression.

**VERIFIED:** Embedded docs warn that `memType.[cpuName]` accesses can have side effects and recommend `memType.[cpuName]Debug` values to avoid them (`/tmp/opencode/mesen_strings.txt` around `read`/`write` docs).

**VERIFIED:** The bridge already uses debug aliases where available (`snesWorkRamDebug`, `nesInternalRamDebug`, `pceWorkRamDebug`, `gbaIntWorkRamDebug`, `gbaExtWorkRamDebug`) with fallback to canonical names (`src/bridge.lua:46-62`).

### 7.2 Address translation

**VERIFIED:** `convertAddress(address, memoryType, cpuType)` chooses direction based on `DebugUtilities::IsRelativeMemory(memType)` ([LuaApi.cpp:349-378](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L349-L378)):

- relative CPU memory → absolute ROM/RAM address and type;
- absolute memory → CPU-relative address for the requested CPU;
- returns `nil` when unmapped.

**VERIFIED:** `DebugUtilities::IsRelativeMemory` is true for the CPU-memory enum range ending at `WsMemory` ([DebugUtilities.h:178-186](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/DebugUtilities.h#L178-L186)).

### 7.3 Watchpoints

**VERIFIED:** Watches in the current repo are implemented with `addMemoryCallback` for `read`, `write`, or `exec`, bounded to 8 active watches and 256 bytes each, with 256 retained events (`src/bridge.lua:659-751`; AGENTS tool map). A watch callback records `hit_address`, `value`, frame, PC/bank/cycle when available (`src/bridge.lua:678-692`).

**INFERENCE:** The same callback mechanism can carry instruction records, but instruction traces should be a separate bounded buffer so they do not mix with watch events or breakpoint events.

## 8. Stepping, pause, stop, and code-break behavior

**VERIFIED:** `emu.step(count, stepType, cpuType)` calls `_debugger->Step(cpuType, count, stepType)` and validates count and enums ([LuaApi.cpp:785-801](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L785-L801)).

**VERIFIED:** `emu.breakExecution()` is **not** an immediate freeze; it calls `_debugger->Step(defaultCpuType, 1, StepType::Step)` ([LuaApi.cpp:767-774](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L767-L774)). It requests a break on the next default-CPU instruction.

**VERIFIED:** `emu.resume()` calls `_debugger->Run()` ([LuaApi.cpp:776-783](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L776-L783)).

**VERIFIED:** `emu.stop(exitCode)` sets the emulator stop code and is usable under `--testRunner` ([LuaApi.cpp:759-765](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L759-L765); embedded docs at `/tmp/opencode/mesen_strings.txt:542776-542780`).

**VERIFIED:** The current bridge uses `emu.step(frames, emu.stepType.ppuFrame)` for bounded frame stepping (`src/bridge.lua:408`, `src/bridge.lua:427`), and `codeBreak` to return a stable boundary (`src/bridge.lua:1109-1164`). The Python server then `SIGSTOP`s only its owned child and waits for the next request acknowledgement (`src/server.py:1344-1349`).

**INFERENCE:** An instruction-trace tool must treat `breakpoint_hit` / `codeBreak` as an early stop and must not assume the requested frame count completed. This matches the existing `frame_advance` rule (`README.md:52`, `src/server.py:1324-1327`).

## 9. CDL and access-counter semantics

**VERIFIED:** `getCdlData(memoryType)` errors for unsupported memory types, returns a Lua table indexed **0..size-1**, and reads Mesen's CDL bytes ([LuaApi.cpp:962-985](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L962-L985)). Embedded docs say it works only for some ROM memory types (`/tmp/opencode/mesen_strings.txt:542592-542598`).

**VERIFIED:** The bridge reads `data[address]` directly for zero-indexed offsets (`src/bridge.lua:904-923`), matching the C++ raw indexing.

**VERIFIED:** `getAccessCounters(counterType, memoryType)` returns a zero-indexed table of values selected from read/write/exec counts or last clocks ([LuaApi.cpp:919-952](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L919-L952)). `resetAccessCounters()` resets Mesen's access counters ([LuaApi.cpp:954-960](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/LuaApi.cpp#L954-L960)).

**VERIFIED:** `cdl_start` / `cdl_stop` in this repo mark an intended coverage window only; Mesen's Lua API has no on/off switch and collection is continuous (`README.md:110-113`, `src/server.py:1535-1552`).

**VERIFIED:** CDL flags are parsed as `code`, `data`, `jumpTarget`, `subEntryPoint`, with NES CHR handled as drawn metadata rather than CPU code (`src/server.py:1488-1512`, `README.md:117-121`).

**INFERENCE:** `execCount` and `lastExecClock` are useful cross-checks for instruction trace coverage, but they are per-byte counters, not instruction records. Do not equate `coveredBytes`, `execCount`, or CDL `code` with an executed-instruction count.

## 10. Persistence

### 10.1 Savestates

**VERIFIED:** `createSavestate()` returns a binary string but may only be called from an `exec` memory callback (`/tmp/opencode/mesen_strings.txt:542529-542533`). Source restricts allowance to `CallbackType::Exec` on the default CPU ([ScriptingContext.cpp:254-260](https://github.com/nesdev-org/MesenCE/blob/2.2.1/Core/Debugger/ScriptingContext.cpp#L254-L260)).

**VERIFIED:** The existing bridge implements create/restore as one-shot exec callbacks over the full default CPU range (`src/bridge.lua:429-483`).

**VERIFIED:** Savestates in this MCP server are in-memory, session-local IDs. `reset` invalidates them (`README.md:46`, `README.md:49-52`, `src/server.py:1307-1309`).

**VERIFIED:** Equal captured memory after restore does not prove equal ARGB output; fresh starts can differ in work RAM even when pixels match (AGENTS determinism rules; `README.md` replay caveats).

### 10.2 CDL and frame exports

**VERIFIED:** Pinned Lua has `getCdlData` but no CDL file save/load API. The MCP server exports CDL JSON only inside `state_dir/cdl-exports` with a safe filename (`src/server.py:1585-1599`, `README.md:115-116`, `README.md:159-162`).

**VERIFIED:** `frame_export` writes a P6 RGB file from Mesen's console-output ARGB8888 buffer inside `state_dir/exports`, discarding alpha (`src/server.py:860-912`, `README.md:88-93`).

**INFERENCE:** If persistent reverse-engineering artifacts are needed, write them from the MCP/Python layer under the session state directory rather than expecting a Lua persistence API.

## 11. Native extension comparison

### 11.1 Native trace/disassembly availability in a fork

**VERIFIED:** A separate GitHub repository `sadnescity/MesenCE`, default branch `mcp`, contains native MCP tools that are absent from pinned 2.2.1:

- `UI/Mcp/Tools/DisassemblyTools.cs`
- `UI/Mcp/Tools/TraceTools.cs`
- `UI/Mcp/McpNativeApi.cs`
- `InteropDLL/McpApiWrapper.cpp`
- `UI/Mcp/Consoles/...` handlers

**VERIFIED:** In that fork, `mesen_disassemble` uses `McpNativeApi.PeekDisassembly(...)` ([DisassemblyTools.cs:16-33](https://github.com/sadnescity/MesenCE/blob/mcp/UI/Mcp/Tools/DisassemblyTools.cs#L16-L33)), which bridges to Mesen's internal disassembler via `InteropDLL/McpApiWrapper.cpp` ([McpApiWrapper.cpp:54-112](https://github.com/sadnescity/MesenCE/blob/mcp/InteropDLL/McpApiWrapper.cpp#L54-L112)).

**VERIFIED:** `mesen_get_execution_trace` uses `DebugApi.GetExecutionTrace(...)` over native `TraceRow` structures ([TraceTools.cs:45-73](https://github.com/sadnescity/MesenCE/blob/mcp/UI/Mcp/Tools/TraceTools.cs#L45-L73)), and `mesen_set_trace_options` calls `DebugApi.SetTraceOptions(...)` ([TraceTools.cs:14-42](https://github.com/sadnescity/MesenCE/blob/mcp/UI/Mcp/Tools/TraceTools.cs#L14-L42)).

**VERIFIED:** The companion plugin describes 57 MCP tools including disassembly, tracing, profiling, callstack, expression evaluation, and CDL file save/load ([mesence-claude-plugin README](https://github.com/sadnescity/mesence-claude-plugin/blob/main/README.md), [disassembly skill](https://github.com/sadnescity/mesence-claude-plugin/blob/main/skills/mesen-disassembly/SKILL.md), [debug execution skill](https://github.com/sadnescity/mesence-claude-plugin/blob/main/skills/mesen-debug-execution/SKILL.md)).

**INFERENCE:** This fork is evidence that a native extension is technically viable, but it is a **different emulator build**. The pinned `mesen/Mesen` binary does not expose these MCP tools and cannot be assumed to match the fork's behavior.

### 11.2 Licensing

**VERIFIED:** Upstream `nesdev-org/MesenCE` is GPL-3.0 per GitHub license metadata and its README license section ([README](https://github.com/nesdev-org/MesenCE/blob/2.2.1/README.md)).

**VERIFIED:** `sadnescity/MesenCE` is GPL-3.0 per GitHub license metadata and its README.

**VERIFIED:** `sadnescity/mesence-claude-plugin` has no top-level GitHub license detected by the license API, but its `.claude-plugin/plugin.json` declares `"license": "GPL-3.0"`. Treat the repository license posture as **UNVERIFIED/ambiguous** beyond that declaration.

**INFERENCE:** Any native extension derived from MesenCE should be treated as GPL-3.0 work. Do not copy fork code into this repository or distribute a modified emulator unless the GPL obligations are explicitly accepted. A safer architecture is to keep this MCP server protocol-neutral and optionally point it at a separately built, GPL-compliant emulator endpoint.

## 12. Pure-Lua vs native extension determination

### 12.1 Pure-Lua feasible with pinned 2.2.1

**VERIFIED at API/source level; UNVERIFIED at runtime:** Pure Lua can provide:

1. Pre-instruction opcode/address capture for S-CPU and SPC via `exec` callbacks.
2. Register snapshots via `getCpuState`, with tolerant key handling.
3. Frame, master-clock, and CPU-cycle context via `getState`, `getMasterClock`, and `getCpuCycleCount`.
4. Operand bytes via `emu.read` using debug/no-side-effect memory types where available.
5. Manual instruction decoding for known ISAs, with unknown opcodes preserved as raw bytes.
6. Access counters and CDL metadata for coverage cross-checks.
7. Bounded JSON emission through the existing TCP bridge.

**INFERENCE:** “Pure Lua” here means **no modification to MesenCE**. Decoding may be implemented in Lua or in the Python MCP layer; the important compatibility property is that all emulator observation uses the documented 2.2.1 Lua API.

### 12.2 Pure-Lua gaps

**VERIFIED:** Pure Lua cannot provide:

- Mesen's canonical disassembly text (`$8000: LDA #$42`) because no disassembler is exposed.
- Mesen's trace-logger rows with its `TraceRow` byte code, log output, conditions, labels, and formatting.
- Native callstack, labels, profiler, expression evaluator, CFG/graph, IR, or decompiler APIs.
- CDL file save/load via Lua.
- Any guarantee that a manually decoded instruction matches Mesen's internal disassembly for undocumented/ambiguous encodings.

### 12.3 Native extension required when

A native extension is required if the product must have:

- canonical Mesen disassembly output,
- native execution-trace rows or continuous trace-to-file,
- callstack / profiler / expression evaluation from the debugger,
- CDL file persistence from the emulator,
- graph/IR/decompiler features that depend on debugger internals.

**VERIFIED:** These exist in the native `mcp` fork or internal core; **VERIFIED** they are absent from pinned Lua.

### 12.4 Recommendation

**RECOMMENDATION (INFERENCE, grounded in verified API gaps):**

- Make the pinned, pure-Lua path the default: add a bounded **raw instruction trace** capability using exec callbacks and emit opcode bytes, PC/bank, CPU type, register snapshot, frame, master clock, CPU cycle, and CDL/counter context.
- Decode instructions in a separate, versioned decoder module. Mark uncertain decodes explicitly instead of inventing canonical text.
- Keep the native path optional: if canonical disassembly/trace logger/callstack is required, support a separately built GPL-compliant MesenCE MCP endpoint and negotiate capability at startup.
- Do not replace or reinterpret existing frame/clock/cycle tracing tools. Add instruction tracing as a new session-local, bounded, read-only surface.

## 13. Architecture and fallback plan

### 13.1 Default pure-Lua path

1. **Capture:** Register one-shot or bounded `exec` memory callbacks per requested CPU:
   - `cpuType.snes`, `memType.snesMemory` for S-CPU;
   - `cpuType.spc`, `memType.spcMemory` for SPC;
   - optionally `sa1`, `gsu`, `cx4`, `st018`, `necDsp`, but only after runtime verification.
2. **Record:** For each callback, store a compact record:
   - `cpu`, `address`, `opcode`, `frame`, `masterClock`, `cpuCycle`,
   - tolerant register fields (`pc/PC`, `k/K`, `a/A`, `x/X`, `y/Y`, `sp/SP`, `ps/PS`, etc.).
3. **Decode:** Decode operand length and text in Python/Lua from raw bytes using a versioned 65816/SPC700 table. For 65816, consult M/X flags from the CPU state; if unavailable, fail closed or mark length unknown.
4. **Bound:** Cap records (e.g. 256–4096 per request), stop callbacks after the cap, and report `dropped_records`.
5. **Boundary:** Use existing `emu.step(frames, emu.stepType.ppuFrame)` and `codeBreak` acknowledgement. Never infer a frame count from instruction count.
6. **No mutation:** Callbacks return nothing. Use only read/debug memory types unless the user explicitly opts into writes.
7. **Cross-check:** Optionally include `getAccessCounters(execCount, snesPrgRom)` and CDL flags as metadata, with their existing meanings preserved.

### 13.2 Native optional path

- Add a capability negotiation field such as `native_disassembly: true` only when connected to a native MCP-capable Mesen build.
- Map canonical tools (`disassemble`, `execution_trace`, `callstack`, `profiler`, `cdl_file`) only when the endpoint advertises them.
- Keep GPL obligations isolated from this repository; do not vendor fork code without explicit authorization and license review.

### 13.3 Fallback when decoding is unsupported

- Return raw records with `decoded: false` and `reason`.
- Preserve opcode bytes and register context so an external RE tool can decode later.
- Use CDL and access counters for coverage summaries only, with the exact wording: “metadata, not executed-instruction proof”.
- If a requested CPU has no debugger, `getCpuCycleCount` may return `0`; do not treat that as a valid cycle measurement without checking CPU availability.

## 14. Executable Lua capability probes

The following snippets are **executable Lua** under MesenCE's script loader but were **not executed in this phase** because no ROM was provided. Expected outcomes come from the source citations above and remain **UNVERIFIED at runtime**.

To run a standalone probe: `mesen/Mesen --testRunner /abs/probe.lua /abs/game.sfc` with the same isolated environment conventions as `src/server.py:749-767`. `print` output is not reliable under the MCP server because stdout is `DEVNULL`; use `emu.log(...)` and read `emu.getLogWindowLog()` or connect through the TCP bridge.

### 14.1 Probe: API surface and missing functions

```lua
-- probe_api_surface.lua
local wanted = {
  "read", "read16", "read32", "write", "write16", "write32",
  "getMemorySize", "convertAddress", "getLabelAddress",
  "addMemoryCallback", "removeMemoryCallback",
  "addEventCallback", "removeEventCallback",
  "getAccessCounters", "resetAccessCounters", "getCdlData",
  "getState", "getCpuState", "getCpuCycleCount", "getMasterClock",
  "reset", "stop", "breakExecution", "resume", "step", "rewind",
  "createSavestate", "loadSavestate", "getScriptDataFolder",
  -- Expected absent in 2.2.1:
  "disassemble", "getDisassembly", "peekDisassembly",
  "getExecutionTrace", "setTraceOptions", "clearExecutionTrace",
  "getCallstack", "evaluateExpression",
}

for _, name in ipairs(wanted) do
  emu.log(string.format("api %-24s %s", name, tostring(type(emu[name]))))
end

emu.log("api DONE")
emu.stop(0)
```

**Expected:** all documented functions are `function`; the last eight are `nil`. This would confirm the registry gap at runtime.

### 14.2 Probe: enums and CPU types

```lua
-- probe_enums.lua
local function dump(name, table_value)
  emu.log("enum " .. name)
  if type(table_value) ~= "table" then
    emu.log("  MISSING")
    return
  end
  local keys = {}
  for key in pairs(table_value) do keys[#keys + 1] = key end
  table.sort(keys)
  for _, key in ipairs(keys) do
    emu.log(string.format("  %s=%s", key, tostring(table_value[key])))
  end
end

dump("cpuType", emu.cpuType)
dump("callbackType", emu.callbackType)
dump("counterType", emu.counterType)
dump("stepType", emu.stepType)
dump("eventType", emu.eventType)
dump("memType.selected", {
  snesMemory = emu.memType.snesMemory,
  snesPrgRom = emu.memType.snesPrgRom,
  snesDebug = emu.memType.snesDebug,
  spcMemory = emu.memType.spcMemory,
  spcRam = emu.memType.spcRam,
  spcRom = emu.memType.spcRom,
})

emu.log("enums DONE")
emu.stop(0)
```

**Expected:** `snes`, `spc`, `sa1`, etc.; `read`/`write`/`exec`; `execCount` and last-clock counters; `ppuFrame`; `codeBreak`; and SPC memory types are present.

### 14.3 Probe: S-CPU and SPC exec records

```lua
-- probe_exec_trace.lua
local limit = 8
local seen = {snes = 0, spc = 0}
local refs = {}

local function finish()
  for _, item in ipairs(refs) do
    emu.removeMemoryCallback(item.ref, item.callbackType,
      item.start, item.last, item.cpu, item.mem)
  end
  emu.log(string.format("exec DONE snes=%d spc=%d", seen.snes, seen.spc))
  emu.stop(0)
end

local function field(state, lower, upper)
  if not state then return nil end
  return state[lower] ~= nil and state[lower] or state[upper]
end

local function record(label, cpu, address, opcode)
  local st = emu.getCpuState(cpu)
  local frame = emu.getState().frameCount or 0
  emu.log(string.format(
    "exec %s addr=0x%X opcode=0x%02X pc=%s k=%s a=%s x=%s y=%s sp=%s cycle=%s master=%s frame=%d",
    label, address, opcode or 0,
    tostring(field(st, "pc", "PC")), tostring(field(st, "k", "K")),
    tostring(field(st, "a", "A")), tostring(field(st, "x", "X")),
    tostring(field(st, "y", "Y")), tostring(field(st, "sp", "SP")),
    tostring(emu.getCpuCycleCount(cpu)),
    tostring(emu.getMasterClock()), frame))
  seen[label] = seen[label] + 1
  if seen.snes >= limit and seen.spc >= limit then finish() end
  -- Important: no return value; an integer would overwrite the emulated value.
end

local function add(cpu, mem, label)
  local start, last = 0, 0xFFFFFF
  local ref = emu.addMemoryCallback(function(address, value)
    record(label, cpu, address, value)
  end, emu.callbackType.exec, start, last, cpu, mem)
  refs[#refs + 1] = {
    ref = ref, callbackType = emu.callbackType.exec,
    start = start, last = last, cpu = cpu, mem = mem,
  }
end

add(emu.cpuType.snes, emu.memType.snesMemory, "snes")
add(emu.cpuType.spc,  emu.memType.spcMemory,  "spc")
```

**Expected:** pre-instruction opcode bytes and register snapshots for both CPUs; S-CPU address should be `(K << 16) | PC`; SPC address should be 16-bit `PC`. If the SPC never executes in the chosen ROM/window, `spc` stays below the limit; the probe would need a ROM with active audio code or a longer window.

### 14.4 Probe: address translation and side-effect-safe reads

```lua
-- probe_translate.lua
local cpu = emu.cpuType.snes
local candidates = {
  {address = 0x008000, mem = emu.memType.snesMemory},
  {address = 0x7E0000, mem = emu.memType.snesMemory},
  {address = 0x000000, mem = emu.memType.spcMemory},
  {address = 0x000100, mem = emu.memType.spcRam},
}

for _, item in ipairs(candidates) do
  local abs = emu.convertAddress(item.address, item.mem, cpu)
  if abs then
    emu.log(string.format("translate in=0x%X mem=%d -> out=0x%X type=%d",
      item.address, item.mem, abs.address, abs.memType))
  else
    emu.log(string.format("translate in=0x%X mem=%d -> nil", item.address, item.mem))
  end
end

local read_modes = {
  {"snesWorkRam", emu.memType.snesWorkRam},
  {"snesWorkRamDebug", emu.memType.snesDebug},
}
for _, mode in ipairs(read_modes) do
  local ok, value = pcall(emu.read, 0, mode[2], false)
  emu.log(string.format("read %s ok=%s value=%s",
    mode[1], tostring(ok), tostring(value)))
end

emu.log("translate DONE")
emu.stop(0)
```

**Expected:** CPU-relative addresses translate to absolute ROM/RAM addresses; `snesDebug`/debug variants avoid read side effects. The exact translated values are ROM-dependent.

### 14.5 Probe: access counters and CDL

```lua
-- probe_cdl_counters.lua
local mem = emu.memType.snesPrgRom
local size = emu.getMemorySize(mem)
local cdl = emu.getCdlData(mem)
local exec = emu.getAccessCounters(emu.counterType.execCount, mem)
local last = emu.getAccessCounters(emu.counterType.lastExecClock, mem)

local function at(t, index)
  if type(t) ~= "table" then return nil end
  return t[index] -- C++ writes at index 0, not 1
end

emu.log(string.format("cdl size=%d cdl_type=%s exec_type=%s",
  size, type(cdl), type(exec)))
for _, index in ipairs({0, 1, 2, 0x100, size - 1}) do
  if index >= 0 and index < size then
    emu.log(string.format("byte[%d] cdl=%s exec=%s lastExec=%s",
      index, tostring(at(cdl, index)), tostring(at(exec, index)),
      tostring(at(last, index))))
  end
end

emu.log("cdl DONE")
emu.stop(0)
```

**Expected:** zero-indexed tables; CDL bytes carry flag bits; `execCount` and `lastExecClock` are per-byte counters/timestamps, not instruction rows.

### 14.6 Probe: savestate restriction

```lua
-- probe_savestate.lua
local ref
ref = emu.addMemoryCallback(function()
  emu.removeMemoryCallback(ref, emu.callbackType.exec,
    0, 0xFFFFFF, emu.cpuType.snes, emu.memType.snesMemory)
  local ok, state = pcall(emu.createSavestate)
  emu.log(string.format("savestate ok=%s len=%s",
    tostring(ok), ok and tostring(#state) or tostring(state)))
  emu.log("savestate DONE")
  emu.stop(0)
  -- no return value
end, emu.callbackType.exec, 0, 0xFFFFFF,
    emu.cpuType.snes, emu.memType.snesMemory)
```

**Expected:** successful creation inside an `exec` callback on the default CPU. A direct top-level `emu.createSavestate()` call is expected to fail; it was not probed here.

## 15. Findings, constraints, limitations, and outstanding issues

### 15.1 Findings

1. **Finding — pinned Lua surface is observation-rich but representation-poor.** It can expose raw execution events and state, but not Mesen's semantic representations (disassembly, callstack, CFG, IR/decompiler). Status: **VERIFIED**.
2. **Finding — exec callbacks are genuinely per-instruction.** Both S-CPU and SPC call `ProcessInstruction` before opcode execution, and script dispatch occurs from `Debugger::ProcessInstruction`. Status: **VERIFIED**.
3. **Finding — native semantic APIs exist only outside the pinned binary.** The `mcp` fork provides disassembler/trace tools via native interop; pinned 2.2.1 does not. Status: **VERIFIED**.
4. **Finding — callback mutation is real.** Returning an integer from a memory callback changes the emulated value. Status: **VERIFIED**; risk to pure-Lua tracing is avoided by returning nothing.
5. **Finding — savestate creation is tightly restricted.** Only default-CPU exec callbacks may create savestates. Status: **VERIFIED**.
6. **Finding — CDL/counters are metadata only.** They cannot be promoted to executed-instruction counts. Status: **VERIFIED**.

### 15.2 Constraints

- No ROM was supplied; no real-emulator probe was executed. All runtime expectations are **UNVERIFIED**.
- No implementation files were changed. This report is the only artifact written by this agent.
- `websearch` was unavailable (HTTP 402); direct GitHub HTTP access worked.
- The pinned binary is stripped; embedded documentation strings were used for API descriptions, and upstream tagged source was used for implementation details.
- GPL obligations apply to any native Mesen-derived extension; this report does not authorize vendoring or redistribution.

### 15.3 Limitations of this investigation

- **UNVERIFIED:** Actual `getCpuState` key names for Snes/Spc on a live session.
- **UNVERIFIED:** Runtime callback ordering between S-CPU and SPC exec events within a frame.
- **UNVERIFIED:** Whether all `stepType` values behave identically under `--testRunner`.
- **UNVERIFIED:** Whether drawing/screen Lua APIs are fully usable in headless mode.
- **UNVERIFIED:** Runtime overhead and maximum sustainable exec-callback rate under `MaximumSpeed`.
- **UNVERIFIED:** Any undocumented Lua API not present in embedded docs or registry.
- **UNVERIFIED:** Whether a hidden decompiler/IR exists outside the inspected source tree; none was found in the inspected surfaces.

### 15.4 Outstanding issues for later phases

1. Execute probes 14.1–14.6 with a real SNES ROM containing active SPC code.
2. Build a versioned 65816/SPC700 length/operand decoder and test it against known ROM bytecode.
3. Decide whether canonical Mesen disassembly is a hard requirement. If yes, plan a GPL-compliant native endpoint rather than modifying the pinned binary.
4. Define record caps, dropped-event reporting, and JSON schema for an instruction-trace tool.
5. Define capability negotiation so native-only tools are hidden on pinned 2.2.1.
6. Re-run determinism checks for hold, reset, frame stepping, codeBreak handling, raw capture, and savestate replay after any new trace feature is added.
7. Confirm final licensing review before referencing or copying code from `sadnescity/MesenCE` or its plugin.

## 16. Modified files and final status claim

- **Created by this agent:** `docs/baseline/A1-api-report.md`.
- **Not modified by this agent:** `src/server.py`, `src/bridge.lua`, `src/validation.py`, tests, scripts, README, Makefile, pyproject, or any implementation file.
- The final `git status --short` check is recorded in the session log. Other untracked paths visible at the end (for example `docs/CONTRACTS.md`, `docs/baseline/A11-baseline-report.md`, `docs/baseline/A12-baseline-review.md`, `src/mesen_re/`) were not created or edited by this agent; they belong to parallel work in the shared workspace.
