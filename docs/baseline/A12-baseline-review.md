# A12 Baseline Architecture, Security and Quality Review

**Reviewer:** A12, independent architecture/security/quality reviewer  
**Repository:** `/home/budgeg/build/mesen-mcp`  
**Reviewed commit:** `dde0871` (`initial`)  
**Phase:** PHASE 0 only — no implementation files were modified  
**Method:** source and documentation review only; no ROM, emulator, build, or test execution was performed for this artifact  
**Exclusive writable artifact:** `docs/baseline/A12-baseline-review.md`

## 1. Verdict

**Do not approve addition of the new reverse-engineering subsystems until the five High findings below have design resolutions and named owners.** The current server is a careful, bounded MCP wrapper with several good safety properties, but its trust boundary between the Python server and the Lua bridge is not authenticated, its session directory naming can escape the per-session root, and its synchronous single-lock architecture cannot safely host long-running jobs or native instruction tracing.

Recommended gate: **Conditional / blocked on A12-01 through A12-05**. Medium findings must be explicitly accepted or scheduled before release; they are not justification for shipping unbounded analysis, SQLite, or native-extension work.

Severity scale used in this document:

| Severity | Meaning |
| --- | --- |
| Critical | Host compromise, arbitrary execution, or protocol-integrity loss with no effective gate. Immediate blocker. |
| High | Likely violation of a hard mission constraint under normal use; blocks new subsystem work. |
| Medium | Material correctness, isolation, resource, or evidence gap with bounded or conditional impact. |
| Low | Hygiene, documentation, or non-exploitable ambiguity that should be tracked. |

## 2. Review scope and assumptions

Reviewed source includes `src/server.py`, `src/bridge.lua`, `src/validation.py`, the test suite references needed to corroborate intent, `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `docs/engineering-report.md`, `docs/make-capabilities.json`, `Makefile`, installer/smoke scripts, and prompt-side skills.

Trust assumptions used for this review:

- MCP tool arguments are **untrusted**, even when the MCP client itself is a trusted Craft Anything host.
- ROM, ZIP, CUE, SPC snapshots, future symbol files, and future trace databases are **untrusted data**, not trusted configuration or code.
- `MESEN_BIN`, `MESEN_ROM_ROOTS`, `MESEN_STATE_DIR`, and `MESEN_ALLOW_WRITES` are operator/deployment configuration, not per-tool arguments; abuse of those is a supply-chain or deployment-boundary issue.
- Other local processes are **not** entitled to issue emulator commands merely because they can reach loopback.
- "No fabricated analysis results" means every reported inference must carry its observation source, frame/session identity, and uncertainty; emulator CDL metadata must not be relabelled as execution proof.

## 3. Current architecture and boundaries

### 3.1 Control flow

```text
MCP client / Craft Anything
    |  line-delimited JSON-RPC on stdio
    v
src/server.py  MesenPlugin + Bridge
    |  private loopback TCP, one command per line
    v
src/bridge.lua inside owned MesenCE --testRunner child
    |  Mesen Lua debugger API
    v
emulated console state / ROM / SPC / PPU / CDL
```

Evidence: `src/server.py:1-2`, `src/server.py:149-163`, `src/server.py:467-485`, `src/server.py:754-767`, `src/bridge.lua:1-11`, `README.md:5-11`, `AGENTS.md:3-10`.

### 3.2 Controls that are already sound and must be preserved

These are not findings; they are compatibility invariants for future work.

| Area | Current control | Evidence |
| --- | --- | --- |
| stdout purity | Emulator child stdout/stderr go to `DEVNULL`; server writes only JSON-RPC lines to stdout and diagnostics to stderr. | `src/server.py:761-766`, `src/server.py:2165-2226`; tests at `src/test_server.py:1514-1576` |
| no shell / no caller-supplied Lua | Bridge path is fixed (`HERE / "bridge.lua"`), `Popen` uses an argv list, no `shell=True`, no tool accepts a script path. | `src/server.py:27-28`, `src/server.py:754-767` |
| protocol compatibility | Supports three protocol versions, `tools/list` with schemas/annotations, structured content, image content, and `isError` tool results. | `src/server.py:123`, `src/server.py:1879-1920`, `src/server.py:2092-2110`, `src/server.py:2193-2218` |
| argument validation | Central validator rejects unknown keys, uses exact Python types so `bool` is not an integer, applies defaults, and checks bounds. | `src/validation.py:21-38`, `src/validation.py:62-123`, `src/validation.py:126-172`, `src/server.py:2113-2117` |
| ROM input allowlist | Absolute path required, `resolve(strict=True)`, extension allowlist, `MESEN_ROM_ROOTS` containment, CUE track containment, bounded ZIP with exactly one ROM member. | `src/server.py:632-704`, `src/server.py:2230-2246` |
| write opt-in at Python layer | `memory_write` and `cpu_state_set` call `_require_writes()` before dispatch. | `src/server.py:536-540`, `src/server.py:1744-1745`, `src/server.py:1768-1769` |
| bounded debugger objects | Max 8 sessions, 8 watches, 8 breakpoints, 256-byte watch range, 4096-byte breakpoint range, 256 retained watch/breakpoint events. | `src/server.py:49-55`, `src/bridge.lua:16-33`, `src/bridge.lua:289-295`, `src/bridge.lua:659-839` |
| bridge transport limits | Line limit 256 KiB; PNG 8 MiB; BIN 8 MiB; RAW dimensions and bundle sizes validated before reads. | `src/server.py:44-48`, `src/server.py:56`, `src/server.py:191-220`, `src/server.py:264-373` |
| fail-closed capture | End-frame capture checks capture source, `start_frame + frames == frame`, bundle presence, and bundle/sample consistency; mismatches stop the owned session. | `src/server.py:1324-1349`, `src/bridge.lua:1094-1140` |
| evidence semantics documented | CDL flags are explicitly not execution proof; `coveredBytes` is not coverage percentage; NES CHR drawn bit is not code execution; save-state replay is not pixel-repeatability proof. | `AGENTS.md:61-68`, `README.md:74-76`, `README.md:110-123`, `src/server.py:1537` |
| console gating today | SNES-only tools are gated: raw capture, `graphics_extract`, `sound_extract`, `trace_frames`, savestates. | `src/server.py:558-563`, `src/server.py:1028`, `src/server.py:1088`, `src/server.py:1287-1290`, `src/server.py:1369`, `src/server.py:1398`, `src/server.py:1417` |

## 4. Material findings

### A12-01 — Unauthenticated loopback bridge bypasses Python policy and write opt-in

**Severity: High**

The Python server binds an ephemeral loopback TCP listener and accepts the **first** peer that connects. The only startup check is that the peer sends `READY`. The Lua bridge then exposes a direct command dispatcher whose commands include `MEMORY_WRITE`, `CPU_STATE_SET`, `RESET`, and `QUIT`. The write opt-in is enforced only in the Python tool methods; a process that connects directly to the bridge never touches those gates.

Evidence:

- Listener bind/listen and first-peer acceptance: `src/server.py:152-159`, `src/server.py:165-182`.
- Bridge connects to the supplied port and sends `READY`: `src/bridge.lua:7-11`.
- Direct write command in Lua: `src/bridge.lua:925-949`.
- Direct CPU-state mutation in Lua: `src/bridge.lua:950-973`.
- Direct quit/reset commands: `src/bridge.lua:522-532`, `src/bridge.lua:1012-1016`.
- Python-only write gate: `src/server.py:536-540`, `src/server.py:1744-1745`, `src/server.py:1768-1769`.
- Lua I/O and network access are enabled in the private Mesen profile: `src/server.py:581-584`.

Impact: any local process able to race the Mesen child to the port can control the emulator, mutate memory/registers regardless of `MESEN_ALLOW_WRITES`, impersonate bridge responses to the server, or terminate the session. This violates read-only defaults, session isolation, and "no arbitrary command execution" if new job/native endpoints are added to this channel.

Actionable recommendation:

1. Replace the first-peer TCP model with an authenticated channel. On POSIX prefer a Unix domain socket in the session state directory with `0600` permissions and peer credential checks; otherwise use a high-entropy per-session token/nonce exchanged through the child environment and verified by both sides before any command is accepted.
2. Reject any peer that does not present the exact token; close and fail startup rather than accepting a fallback peer.
3. Enforce capability checks inside Lua too: write/state-set commands must require a capability bit that mirrors `MESEN_ALLOW_WRITES=1`, and new analysis/native commands must have their own explicit capability.
4. Add negative tests: wrong token, early connector, second connector, direct `MEMORY_WRITE` without capability, and replayed `READY`.

### A12-02 — Session IDs `"."` and `".."` escape the per-session state directory

**Severity: High**

Session IDs are validated with `[A-Za-z0-9_.-]{1,64}`, which admits `"."` and `".."`. The named-session state root is `MESEN_STATE_DIR / "sessions" / session_id`; the default session uses `MESEN_STATE_DIR` itself. Therefore `session=".."` or `session="."` resolves to the default state root, sharing/overwriting `xdg-config/MesenCE/settings.json`, `Saves`, and future SQLite/evidence artifacts.

Evidence:

- ID validation: `src/server.py:525-534`.
- Session schema pattern also allows dots: `src/server.py:1869-1876`.
- State root selection: `src/server.py:729-733`.
- Settings and Saves paths derived from that root: `src/server.py:573-616`, `src/server.py:744-748`.
- Default session uses the parent directory: `src/server.py:729`.

Impact: named sessions are not isolated; a caller can collide with the default session or with another dot-named session, corrupt settings, delete Saves in the shared root, and — once a SQLite store is added — write rows/artifacts into the wrong session's database. This is a direct path-traversal/isolation defect despite the absence of `/` in the ID.

Actionable recommendation:

1. Reject `"."`, `".."`, empty, and any ID whose resolved state root is not a strict direct child of `MESEN_STATE_DIR / "sessions"`.
2. Do not use caller text as a filesystem component. Use an opaque generated directory name (for example `ses-0007`) and keep the caller ID in session metadata/DB rows.
3. Refuse to start if the computed state root is a symlink or is not newly owned by the server.
4. Add regression tests for `"."`, `".."`, `"a..b"`, case variants, and collision with the default session.

### A12-03 — One global reentrant lock and synchronous stdio loop cannot safely host long-running jobs

**Severity: High**

`MesenPlugin` owns one `threading.RLock`, and nearly every tool method holds it for the whole operation, including 15-second bridge RPC waits and multi-chunk CDL exports. `serve()` processes stdin one line at a time in the same thread. A slow or breakpoint-blocked session therefore stalls `ping`, `session_status`, and all other sessions.

Evidence:

- Single plugin lock: `src/server.py:482-485`.
- Whole-method lock usage including start/status/frame advance/savestate/CDL: `src/server.py:711`, `src/server.py:837`, `src/server.py:849`, `src/server.py:1265`, `src/server.py:1394`, `src/server.py:1544`.
- RPC timeout and fail-closed discard: `src/server.py:118-122`, `src/server.py:1311-1327`, `src/server.py:804-815`.
- One-line-at-a-time stdio loop: `src/server.py:2181-2227`.

Impact: new long-running jobs (instruction tracing, bulk symbol analysis, batch replay, DB compaction) would block the MCP heartbeat and every concurrent session. There is no job ID, progress, cancellation, deadline, or backpressure contract, so clients cannot distinguish "still running" from "hung".

Actionable recommendation:

1. Introduce a job manager with explicit job IDs, states (`queued`/`running`/`succeeded`/`failed`/`cancelled`), bounded progress events, cancel, and per-job deadlines.
2. Use per-session locks plus a short metadata lock; never hold a global lock across bridge I/O, DB writes, or file exports.
3. Keep the stdio reader responsive: dispatch work to bounded worker threads/processes and emit JSON-RPC responses without allowing worker logs to reach stdout.
4. Add admission control and load tests with all 8 sessions busy; verify `ping` and `session_status` remain responsive and that cancelling one session's job does not affect others.

### A12-04 — CDL reads/exports can materialize millions of dicts and unbounded JSON responses

**Severity: High**

`cdl_get` permits `length` up to `MAX_CDL_BYTES` (4 MiB). `_cdl_summary` creates one dictionary per byte plus range objects, and that entire structure is serialized into one MCP response by `_content`/`_respond`. `cdl_export` reads up to 16 MiB, retains all chunks, then builds the same per-byte-derived summary before writing. No response-size budget or entry cap exists.

Evidence:

- `MAX_CDL_BYTES = 4 MiB`: `src/server.py:53`; schema maximum at `src/server.py:2077-2079`.
- `cdl_get` call and response: `src/server.py:1510-1538`.
- Per-byte summary builder: `src/server.py:1429-1483`.
- `cdl_export` full-region buffering: `src/server.py:1540-1585`.
- Response serialization: `src/server.py:2092-2110`, `src/server.py:2165-2167`.

Impact: a single tool call can allocate hundreds of megabytes and emit a multi-hundred-megabyte JSON line. This defeats bounded-resource requirements, can stall the stdio client, and composes badly across concurrent sessions.

Actionable recommendation:

1. Cap returned `entries` (for example 4096) and require paging for raw windows; return `counts`/`summary_ranges` separately from raw entries.
2. Stream `cdl_export` to a temporary file inside the session state directory, fsync, hash, then atomically rename; do not retain the whole region plus full summary in memory.
3. Add a global response byte budget and fail closed with a structured error when exceeded.
4. Test the maximum legal `length`, a 16 MiB PRG export, and concurrent exports in 8 sessions under a memory limit.

### A12-05 — Trace, savestate, and future native-instruction-trace resources are unbounded

**Severity: High**

`trace_frames` is capped at 300 samples, and watches/breakpoints are bounded, but generic `trace_start` can create unlimited active trace windows: the Lua dispatcher increments `next_trace_id` and stores every trace, while Python has no cap or cleanup beyond explicit `trace_stop`. Savestates are stored as opaque strings in a Lua table with no count or byte limit and no delete tool. A future native instruction tracer must not inherit this pattern.

Evidence:

- Unbounded Lua trace creation: `src/bridge.lua:840-857`; `active_traces` table at `src/bridge.lua:35`.
- Python `session.traces` registry with no cap: `src/server.py:422-423`, `src/server.py:1708-1719`.
- Unbounded savestate table: `src/bridge.lua:21`, `src/bridge.lua:429-483`; Python ID set at `src/server.py:426`, `src/server.py:1394-1427`.
- Contrast with bounded watch/breakpoint/event limits: `src/server.py:49-52`, `src/bridge.lua:16-20`, `src/bridge.lua:289-295`, `src/bridge.lua:779-792`.

Impact: repeated calls can exhaust memory in the emulator child or server. For native instruction tracing, an unbounded ring can also produce multi-gigabyte artifacts and silently drop evidence, leading to fabricated completeness claims.

Actionable recommendation:

1. Set hard per-session and global caps for active traces, savestates, saved trace bytes, and retained instruction records; expose `dropped_records` explicitly rather than silent truncation.
2. Make native tracing opt-in, isolated from the MCP process by a narrow ABI with validated integer handles only; never accept a native library path, Lua source string, shell string, or raw function pointer from tool arguments.
3. Use bounded ring buffers with explicit start/end frame, master clock, CPU cycle, and hash metadata; fail closed on missed records.
4. Add leak tests: 10,000 `trace_start` calls, 10,000 savestates, and a long instruction trace under a memory cap.

### A12-06 — JSON-RPC request and response lines are unbounded

**Severity: Medium**

`serve()` iterates raw stdin lines and calls `json.loads` before any schema validation. There is no maximum input line length, maximum ID length, or maximum response line length. The bundled client accepts responses up to 64 MiB, which is a warning sign rather than a server-side control.

Evidence:

- Unbounded input loop and parse: `src/server.py:2181-2185`.
- Validation happens only after parse/dispatch: `src/server.py:2113-2117`.
- Response write without size accounting: `src/server.py:2165-2178`.
- Client-side 64 MiB line limit: `skills/mesen-emulator/scripts/mesen_client.py:30-31`.

Impact: a malformed or hostile client can force large allocations before any tool policy is applied; large results can break stdio framing for less tolerant MCP hosts.

Actionable recommendation: add a server-side maximum JSON-RPC line (for example 1 MiB), maximum ID/string lengths, and a response byte budget. Reject oversized lines with `-32600`/`-32700` before JSON parsing where possible.

### A12-07 — Signal-handler shutdown can interleave with an in-flight operation

**Severity: Medium**

`SIGTERM`/`SIGINT` handlers call `plugin.shutdown()` and raise `SystemExit` from the main thread. Because the same thread may be inside a `with self.lock` tool operation or bridge RPC, shutdown can stop sessions while a request is mid-flight. The normal end-of-stream path also calls `shutdown()`.

Evidence:

- Signal handlers: `src/server.py:2265-2270`.
- End-of-stream shutdown: `src/server.py:2227`.
- Reentrant global lock: `src/server.py:482-485`.
- Multi-step stop path: `src/server.py:435-464`.

Impact: partial exports, DB transactions interrupted mid-commit, or responses lost during client disconnect. This becomes material once SQLite and long jobs exist.

Actionable recommendation: signal handlers should only set a shutdown flag and wake the dispatcher; perform the single authoritative `shutdown()` after the current job is completed or explicitly cancelled. Make shutdown idempotent and transaction-aware.

### A12-08 — Evidence integrity lacks a canonical provenance manifest; version identity is inconsistent

**Severity: Medium**

The server produces useful hashes for frames, memory dumps, SPC snapshots, CDL exports, and P6 exports, but there is no canonical manifest tying those hashes to the ROM hash, Mesen binary, `bridge.lua`, settings, session ID, frame, tool arguments, schema version, and breakpoint state. Documentation calls the surface "evidence-grade", while `serverInfo.version` is `0.2.0` but `pyproject.toml` and the engineering report describe `0.1.0`. The emulator installer validates a checksum taken from the same GitHub release metadata and does not pin a version.

Evidence:

- "Evidence-grade" claim: `README.md:13-14`.
- Frame hashes/bundle: `src/server.py:317-372`, `src/server.py:898-913`.
- Memory/SPC/CDL hashes: `src/server.py:1007-1014`, `src/server.py:1139-1146`, `src/server.py:1579-1585`.
- Installer checksum source and latest-release selection: `scripts/install_mesen.py:96-126`; disclosure in `docs/engineering-report.md:9` and `docs/make-capabilities.json:38`, `docs/make-capabilities.json:118`.
- Version mismatch: `src/server.py:2204` versus `pyproject.toml:3` and `docs/engineering-report.md:10`.

Impact: artifacts can be individually hashed but not independently reproduced or audited as a set. Version/identity drift can cause a client to mislabel which implementation produced an analysis result.

Actionable recommendation: define a signed-or-hashed evidence manifest written with every export/job, including tool name, canonical arguments, schema version, server version, protocol version, session ID, ROM SHA-256, Mesen binary SHA-256 (when available), `bridge.lua` SHA-256, settings SHA-256, frame/CPU markers, and artifact SHA-256. Align version strings or document the intended difference. Pin and record the emulator version.

### A12-09 — Persistence policy is unsafe/undefined for the planned SQLite and analysis store

**Severity: Medium**

Startup deletes all files in the session's `Saves` directory, savestates are process-local Lua strings, and there is no durable schema, migration, or transaction design. The default session and named sessions share the same parent state directory structure; the dot-ID flaw (A12-02) makes that sharing exploitable. A future SQLite DB needs schema versioning, WAL/busy timeout, one-writer discipline, blob-size limits, per-session scoping, and atomic export/backup.

Evidence:

- Save directory deletion: `src/server.py:744-748`; test asserts deletion at `src/test_server.py:385-393`.
- State directory layout: `README.md:200-204`, `src/server.py:729-733`.
- In-memory savestates: `src/bridge.lua:21`, `src/bridge.lua:429-483`, `src/server.py:1401-1409`.
- No DB/schema/migration code exists in the reviewed tree.

Impact: silent data loss and, once persistence is added, cross-session row leakage, lock contention, or corrupt artifacts after interrupted writes.

Actionable recommendation: document a retention policy; keep durable analysis data in a per-session DB under a canonicalized state root; use schema versions and tested migrations; require WAL, `busy_timeout`, explicit transactions, foreign keys, and bounded blobs; never accept SQL from tool arguments; write temp files and atomically rename.

### A12-10 — Non-SNES guardrails are incomplete for future generic subsystems

**Severity: Medium**

Today's SNES-only tools are gated, but `_memory_types()` falls back to the SNES memory-type set when the reported console is unrecognized. New subsystems must not rely on this fallback or on tool descriptions alone; they should use a console capability registry and explicitly reject unsupported consoles.

Evidence:

- Console-specific memory sets and fallback: `src/server.py:88-117`, `src/server.py:542-549`.
- Generic `_require_console` helper: `src/server.py:558-563`.
- Current gates: `src/server.py:1028`, `src/server.py:1088`, `src/server.py:1287-1290`, `src/server.py:1369`, `src/server.py:1398`, `src/server.py:1417`.
- Requirement context: `README.md:16`, `AGENTS.md:3-10`.

Impact: a new "generic" trace/symbol/DB feature could silently create SNES-shaped rows for NES/PCE/GBA sessions or expose a SNES-only field on the wrong console.

Actionable recommendation: add a typed console capability table (`Snes`, `Nes`, `PcEngine`, `Gba`), reject unknown console instead of defaulting to SNES, and require every new tool to declare allowed consoles in its schema/description and tests.

### A12-11 — Native-extension and emulator supply-chain trust surface is not yet contained

**Severity: Medium**

`MESEN_BIN` may point to any executable; setup installs the latest upstream release and derives its checksum from the same release metadata. The reviewed tree contains no native extension, but the mission explicitly adds instruction-tracing native extensions. Native code must be treated as an untrusted, crashable component with narrow inputs and no implicit host privileges.

Evidence:

- Arbitrary executable override: `src/server.py:2249-2259`; installer override at `scripts/install_mesen.py:80-95`.
- Latest release and metadata checksum: `scripts/install_mesen.py:96-126`.
- Existing disclosures: `docs/engineering-report.md:9`, `docs/engineering-report.md:63`, `docs/make-capabilities.json:38`, `docs/make-capabilities.json:118`.

Impact: a compromised or mistaken native library/binary can read/write host files, print to stdout, crash the server, or influence analysis results. This is a release blocker for native work unless isolation and provenance are demonstrated.

Actionable recommendation: pin/record emulator version and hash; load native extensions only from an operator-controlled allowlist; run tracing workers with least privilege, no network, and write access only to the assigned state directory; capture native stdout/stderr to stderr or files outside protocol fd 1; add crash/restart containment and ABI fuzz tests.

### A12-12 — Validator uses `re.search`, so new schemas must anchor their patterns

**Severity: Medium**

`validate_tool_args` applies string patterns with `re.search`, not `fullmatch`. Existing path-sensitive patterns are anchored with `^...$`, but a future unanchored pattern would accept embedded malicious suffixes.

Evidence:

- Pattern implementation: `src/validation.py:89`.
- Correctly anchored examples: `src/server.py:1874`, `src/server.py:1948`, `src/server.py:2085`, `src/server.py:1723`, `src/server.py:1778`.

Impact: a new symbol-file name, artifact name, or job ID schema could admit `safe/../../escape` or control characters while appearing validated.

Actionable recommendation: require all tool schema patterns to be explicitly anchored; add a validator self-test that rejects embedded separators/trailing junk; consider changing the validator to `fullmatch` in a compatibility-reviewed change.

### A12-13 — Client-visible error strings can disclose host paths and internal details

**Severity: Low**

Tool errors return `str(exc)` directly in MCP content. Existing messages include resolved filesystem paths and OS error text from environment-controlled configuration.

Evidence:

- Error response path: `src/server.py:2215-2216`.
- Path-bearing exceptions: `src/server.py:639-647`, `src/server.py:653-664`, `src/server.py:768-773`, `src/server.py:2255-2258`.

Impact: information disclosure to an MCP client that should not need host layout details; mainly a privacy/hygiene issue in shared deployments.

Actionable recommendation: use stable, categorized client messages with an internal correlation ID; keep detailed path/OS text on stderr.

### A12-14 — Per-call caps compose without a global cross-session budget

**Severity: Medium**

The server allows up to 8 sessions, each with multi-megabyte dumps/exports, bridge buffers, bundle captures, CDL exports, savestates, and watch/breakpoint histories. There is no global byte budget or admission control across sessions.

Evidence:

- `MAX_SESSIONS = 8` and per-call limits: `src/server.py:43-56`.
- Concurrent session creation path: `src/server.py:711-727`.
- Per-session state and bridge buffers: `src/server.py:385-430`, `src/server.py:149-163`.

Impact: individually compliant calls can collectively exhaust host memory/disk/CPU, especially with long jobs and SQLite caches.

Actionable recommendation: add a global budget for retained artifacts, bridge buffers, DB cache, and active jobs; reject or queue new work when the budget is reached; expose usage via an administrative status field without changing existing tool schemas.

## 5. Security boundary assessment

| Boundary | Current strength | Required improvement | Severity |
| --- | --- | --- | --- |
| MCP client → Python | Good schema validation and protocol-pure output; weak input/response line bound. | Add line/ID/response limits before parse. | Medium (A12-06) |
| Python → Lua bridge | Weak: unauthenticated first-peer loopback. | Authenticated channel and capability enforcement in Lua. | High (A12-01) |
| Tool args → filesystem | Mostly safe output names and ROM allowlist; session ID dot flaw. | Canonicalize session roots; reject dot IDs and symlinks. | High (A12-02) |
| ROM/ZIP/CUE/SPC → parsers | ZIP/CUE checks and SPC loops are bounded; future symbol/trace parsers are undefined. | Checked-reader abstraction, length caps, no eval, fuzz untrusted parsers. | Medium (A12-04, A12-05) |
| Native extension → host | No native extension today; emulator binary is operator-supplied. | Allowlist/pin, least privilege, stdout capture, crash isolation. | Medium (A12-11) |
| Session → session | State is nominally session-local; dot IDs collide; global lock serializes and couples failures. | Canonical roots, per-session locks and budgets. | High (A12-02, A12-03) |
| Durable evidence → reader | Hashes exist; provenance manifest absent. | Manifest with versions, inputs, hashes, frame identity. | Medium (A12-08) |
| Child stdout/stderr → MCP stdout | Correctly redirected today. | Extend to native workers/extensions; add regression fuzz. | Medium (A12-11) |

## 6. Resource handling and concurrency review

- **Bounded operations are a real strength.** Frame/input/trace windows are capped at 300, watches/breakpoints at 8, watch event history at 256, memory reads at 256 bytes, dumps at 1 MiB, and bridge binary payloads at 8 MiB (`src/server.py:43-56`, `src/bridge.lua:16-33`). These limits must remain unchanged unless compatibility is explicitly reviewed.
- **Fail-closed session handling is appropriate.** Failed frame/input steps discard only the owned unresponsive session (`src/server.py:804-815`, `src/server.py:1236-1253`, `src/server.py:1311-1327`). Preserve this when adding jobs; never reuse an uncertain session for evidence.
- **The main gap is lifecycle, not individual caps.** There is no job abstraction, no cancellation token, no progress protocol, no global budget, and no per-session lock separation (A12-03, A12-05, A12-14).
- **SQLite needs explicit concurrency policy.** A single DB under a shared state root plus multiple sessions means write contention and accidental cross-session reads unless rows carry session IDs and connections use WAL, busy timeout, and short transactions (A12-09).
- **Signal-driven shutdown is unsafe for transactional work** until it becomes a flag-based, single-owner operation (A12-07).

## 7. Persistence needs

The new platform will need durable storage for at least: session identity/ROM identity, job records and progress, instruction-trace indexes, symbol maps, inferred labels/functions, evidence manifests, and exported artifact references. The current state directory already holds private Mesen homes, extracted ZIP ROMs, `exports/*.p6`, and `cdl-exports/*.json` (`README.md:200-204`), but it has no catalog, retention rules, or integrity chain.

Required design properties before implementation:

1. **Per-session scope** enforced by canonical directory paths and a DB `session_id` column; dot-ID collision (A12-02) must be fixed first.
2. **Schema versioning and migrations** with a compatibility floor for existing deployments.
3. **SQLite safety:** WAL mode, busy timeout, one writer at a time, short transactions, foreign keys, bounded BLOBs, and no caller-supplied SQL.
4. **Atomic artifacts:** write temp files inside the state directory, hash, fsync, then rename; publish DB metadata only after file success.
5. **Retention and privacy:** ROMs, save RAM, savestates, and extracted assets stay outside the repo (`README.md:360-365`, `AGENTS.md:70-72`); define expiry for long jobs and large traces.
6. **No silent destructive start:** replace or document the startup deletion of `Saves` (`src/server.py:744-748`) before durable analysis data is stored nearby.

## 8. Compatibility risks

| Compatibility invariant | Risk from new work | Required check |
| --- | --- | --- |
| Existing tool names/signatures/annotations | New tools changing `TOOLS` ordering, schemas, or `structuredContent` shape can break Craft Anything clients. | Diff `tools/list`; run existing `src/test_server.py:1504-1624` compatibility tests unchanged. |
| Handshake protocol versions | Adding a newer-only field can break negotiation. | Preserve `SUPPORTED_PROTOCOL_VERSIONS` and fallback behavior (`src/server.py:123`, `src/server.py:2193-2205`). |
| Default active session semantics | Job/session managers that require explicit session IDs break omitted-`session` calls. | Preserve `_session_for` behavior (`src/server.py:494-515`). |
| Read-only defaults | New analysis tools may implicitly patch ROM/RAM or persist inferred labels as facts. | Keep `_require_writes()` path and add provenance/uncertainty fields. |
| Image content format | New exports changing base64/image content handling can break clients. | Preserve `_content` behavior (`src/server.py:2092-2110`). |
| Craft Anything config example | New required env vars or writable paths break `/plugins/mesen-mcp` deployment. | Keep current env optional/defaulted and update `README.md:301-326` only additively. |
| Non-SNES consoles | New SNES-specific fields leak into NES/PCE/GBA results. | Capability registry and explicit negative tests (A12-10). |
| Version identity | `0.1.0` vs `0.2.0` mismatch already exists. | Align or record policy before release (A12-08). |

## 9. Risk register

Ratings combine likelihood and impact for the planned enhanced platform, not only the current baseline.

| ID | Risk topic | Trigger / evidence | Rating | Mitigation and verification |
| --- | --- | --- | --- | --- |
| R-01 | Instruction-tracing native extensions | Unbounded generic traces (`src/bridge.lua:840-857`, `src/server.py:1708-1719`); no native ABI or crash boundary today. | High | Opt-in only; narrow integer-handle ABI; bounded ring with `dropped_records`; native stdout redirected; crash isolation; ABI fuzz and long-trace memory tests. Blocks A12-05/A12-11. |
| R-02 | Untrusted ROM / ZIP / CUE / SPC / future symbol data | ROM path and archive checks exist (`src/server.py:632-704`); SPC parser trusts DSP SRCN but bounds blocks (`src/server.py:1092-1151`); no symbol parser exists. | Medium | Shared checked-reader with max line/record/file sizes; reject absolute paths and control characters; no eval/deserialization; fuzz headers, CUE FILE lines, ZIP names, SPC SRCN, and symbol files. |
| R-03 | SQLite concurrency | No DB today; multiple sessions and global lock (`src/server.py:482-485`, `src/server.py:711-727`). | High until designed | WAL, busy timeout, one writer, short transactions, session-scoped rows, bounded BLOBs, migration tests, concurrent 8-session write test, interrupted-write recovery test. |
| R-04 | Path traversal / artifact escape | Session dot-ID bug (A12-02); output names are anchored (`src/server.py:1869-1876`, `src/server.py:1945-1949`, `src/server.py:2081-2085`); ZIP target discards member path (`src/server.py:687-689`). | High | Canonicalize all roots; reject `.`/`..`; symlink refusal; resolved path must remain under state root; negative tests for session IDs, output names, ZIP/CUE/firmware paths. |
| R-05 | Long-running jobs | Synchronous serve loop and 15 s RPC timeout (`src/server.py:2181-2227`, `src/server.py:118-122`). | High | Job manager with IDs, progress, cancel, deadlines, backpressure; per-session locks; responsive `ping` under load; cancellation isolation. |
| R-06 | stdout purity | Current child stdout/stderr are `DEVNULL` (`src/server.py:761-766`) and tests cover protocol lines (`src/test_server.py:1514-1576`); native/worker extensions are future risk. | Medium | Single protocol writer; capture all worker/native fd 1; assert every stdout line parses as JSON under fuzz, crash, and cancellation tests. |
| R-07 | Evidence integrity | Hashes exist but no manifest; version mismatch; unpinned emulator (A12-08). | Medium | Canonical evidence manifest, pinned versions/hashes, frame/CPU identity, observed-vs-inferred labels, fail closed on mismatch, independent replay test. |
| R-08 | Cross-session information leak | Shared global lock and state parent; dot-ID collision; future DB rows. | High | Canonical roots, per-session keys, DB row filtering, negative cross-session access tests. |
| R-09 | Silent destructive persistence | Startup `Saves` deletion (`src/server.py:744-748`). | Medium | Explicit retention policy, opt-in cleanup, backup before migration; test that analysis artifacts are never in a cleanup path. |
| R-10 | Supply-chain/native provenance | Arbitrary `MESEN_BIN`, latest release, metadata checksum (A12-11). | Medium | Pin/record versions and hashes; allowlist native modules; documented provenance; no network in tracing worker. |

## 10. Independent release approval criteria

Approval requires evidence supplied to an independent reviewer (A12 or equivalent), not self-attestation by the implementing agent.

1. **Blocker closure.** A12-01 through A12-05 are resolved in code and architecture with line-referenced diffs and negative tests. No Critical finding is open. No High finding is open without explicit controller acceptance and a compensating control.
2. **Compatibility proof.** `tools/list` before/after diff shows all existing tools and schemas unchanged except additive fields that are demonstrably tolerated; existing unit tests pass unmodified; a Craft Anything-style handshake and default-session flow succeed.
3. **Bridge authentication proof.** A test demonstrates that an unauthenticated local peer cannot issue any command, particularly `MEMORY_WRITE`, `CPU_STATE_SET`, `RESET`, or `QUIT`, and that `MESEN_ALLOW_WRITES=0` blocks writes at both Python and Lua layers.
4. **Session isolation proof.** Canonical state roots for all 8 sessions; negative tests for `.`/`..`, symlinked roots, cross-session reads, and DB row leakage.
5. **Resource and job proof.** Maximum CDL request, maximum trace, maximum savestate count, and long-running job under a memory/CPU limit; `ping`/`session_status` remain responsive; cancellation of one job leaves other sessions intact.
6. **stdout purity proof.** Under fuzzed JSON-RPC, native-trace crash, job cancellation, and emulator stderr noise, every line on fd 1 is a valid JSON-RPC object and all diagnostics appear only on stderr or approved log files.
7. **Untrusted-data proof.** Fuzz/negative tests for ROM, ZIP, CUE, SPC, and symbol inputs; no path escape, no parser panic, no unbounded allocation, and no analysis result produced from malformed input without an explicit error.
8. **Persistence proof.** SQLite schema version and migrations tested; WAL/busy timeout verified under concurrent writers; interrupted transaction leaves no partial evidence; path confinement verified.
9. **Evidence integrity proof.** Every new analysis result includes a manifest with source hashes, versions, frame/session identity, and observed-vs-inferred status; a tampered artifact is detected.
10. **Non-SNES proof.** SNES-only new tools reject NES/PCE/GBA sessions; no new SNES-shaped table/field is populated for those consoles.
11. **Quality gates.** `make unit-test`, `make coverage`, `make quality`, and applicable security checks pass with coverage threshold raised for new code; opt-in real-ROM smoke is reported as evidence only when a ROM is supplied.
12. **Documentation/privacy.** `README.md`, `AGENTS.md`, skills, and capability manifest reflect new tools, limits, persistence, and privacy rules; no ROM, firmware, savestate, extracted asset, or game-content artifact is committed.

## 11. Rubric evidence checklist — 100 points

A12 proposes the following independent weighting. If a controller supplies a different authoritative weighting, map these categories to it without lowering the evidence bars.

Scoring convention: **0** = no evidence; **50%** = design/claim only; **75%** = unit tests present; **100%** = independently reproducible evidence including negative tests and line-referenced source. Any unresolved High finding caps the total at **74**. Any Critical finding, stdout impurity, or arbitrary-command path is an automatic rejection regardless of score.

| Category | Weight | Evidence checklist |
| --- | ---: | --- |
| C1. Compatibility and tool-surface integrity | 15 | `tools/list` diff; unchanged existing schemas/annotations; protocol negotiation matrix; default-session behavior; image/`isError` formats; opt-in write gate; Craft Anything config smoke. |
| C2. Architecture, session and path isolation | 15 | Trust-boundary diagram; authenticated bridge; canonical state roots; dot-ID/symlink rejection; 8-session isolation tests; no cross-session reads; per-session locks. |
| C3. Security boundaries and untrusted input | 20 | No shell/Lua/script injection; ROM/ZIP/CUE/SPC/symbol fuzz results; path traversal negatives; native extension allowlist; least-privilege worker; static/security scan results. |
| C4. Resource governance and long-running jobs | 15 | All caps documented and tested; global budget/admission control; job IDs/progress/cancel/deadline; responsive stdio under load; CDL/trace/savestate maximum-case tests. |
| C5. Determinism and evidence integrity | 15 | Frame-boundary invariants preserved; fail-closed mismatch tests; evidence manifest with hashes/versions/frame identity; observed vs inferred labels; replay caveats retained. |
| C6. Persistence and SQLite safety | 10 | Schema version/migrations; WAL/busy timeout/one writer; bounded BLOBs; atomic temp+rename; session-scoped rows; interrupted-write recovery; retention/privacy policy. |
| C7. Verification quality, docs and operations | 10 | Unit/coverage/quality/security transcripts; opt-in real-ROM smoke status; README/AGENTS/skills/capability updates; no committed game data; release criteria checklist completed. |

Minimum approval score: **90/100**, with no category below 70% of its weight and no open High/Critical finding.

## 12. Final Phase 0 statement

The baseline has a strong foundation: protocol-pure stdio, fixed command surface, central validation, ROM allowlisting, bounded debugger objects, fail-closed capture, and honest documentation of CDL/replay limits. Those properties should be frozen as compatibility tests.

However, the current design is **not ready** to accept native instruction tracing, SQLite-backed analysis, symbol ingestion, or long-running jobs. The unauthenticated Lua command channel, dot-ID state-root escape, global synchronous lock, unbounded CDL/trace/savestate growth, and missing evidence provenance must be resolved first. Approval is withheld pending the criteria in section 10 and the rubric in section 11.
