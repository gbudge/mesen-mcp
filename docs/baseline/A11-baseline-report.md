# A11 Independent Testing & Validation — Phase 0 Baseline Report

**Agent:** A11 (Independent Testing and Validation engineer)  
**Mission:** deterministic SNES reverse-engineering platform for `mesen-mcp`  
**Repository:** `/home/budgeg/build/mesen-mcp`  
**Baseline commit:** `dde087188eb314a2dd6f78a60600d29f51d871c2` (`initial`, committed `2026-11-28T14:45:59+11:00`)  
**Phase:** 0 only — no implementation, test, fixture, or configuration files were modified.  
**Sole writable artifact:** this report (`docs/baseline/A11-baseline-report.md`).

All raw logs from this run are kept outside the repository at
`/tmp/opencode/A11-baseline/` because generated logs/captures are local evidence,
not repository material.

---

## 1. Executive summary

- The existing baseline is healthy for what it currently covers: **168 unit tests
  pass**, **quality checks pass**, **coverage is 91.79%** against a configured
  91% floor, **dependency and Bandit checks pass**, and the opt-in real-emulator
  smoke test skips cleanly when no ROM is supplied.
- The baseline has **no coverage of the mission's new capabilities**. At this
  commit there is no 65C816/SPC700 decoder, instruction-level trace,
  disassembler, function/graph/xref analysis, symbol table, IR/decompiler, or
  analysis-project persistence. The 39 published MCP tools are emulator control,
  inspection, capture, CDL, and replay tools only.
- Current `trace_start`/`trace_stop` are **frame/clock/cycle markers**, and
  `trace_frames` samples two WRAM bytes plus one OAM sprite position. Neither is
  an instruction trace.
- Python coverage excludes `src/bridge.lua` and all Mesen-internal behaviour;
  the 91.79% figure must not be read as emulator or decoder validation.
- The only local ROM-like file is ignored/untracked, zlib-compressed, of unknown
  provenance/licence, and is not referenced by any executed test. It is **not**
  acceptable as an acceptance fixture. No real-emulator run was performed in
  Phase 0; only the clean skip path was exercised.
- A reproducible differential methodology is defined in §4: authoritative ISA
  references → independently authored expected tables/goldens → Mesen
  observations → future implementation output, with all three required to agree.
- Baseline timings are single-run measurements at the exact commit; later phases
  must use the repeated-measure protocol in §5 before claiming performance
  improvements or regressions.

---

## 2. Environment and provenance

### 2.1 Host / toolchain

Recorded at baseline time (`2026-11-28 16:23–16:25 +1100`):

| Item | Observed value |
|---|---|
| Working directory | `/home/budgeg/build/mesen-mcp` |
| Git HEAD | `dde087188eb314a2dd6f78a60600d29f51d871c2` |
| Working tree at start | Clean (`git status --short` produced no output) |
| OS/kernel | Linux `bigbox` `5.15.0-203-generic`, x86_64 |
| CPU | `Intel(R) Core(TM) i9-9900KF CPU @ 3.60GHz` |
| Logical CPUs | `16` (`nproc`) |
| Memory | `62Gi` total, `57Gi` available (`free -h`) |
| Host Python | `Python 3.15.0`, `/home/linuxbrew/.linuxbrew/bin/python3` |
| `uv` | `uv 0.10.0`, `/home/budgeg/.local/bin/uv` |
| uv-managed test Python | `Python 3.13.9 | packaged by Anaconda, Inc. (main, Oct 21 2025, 19:16:10) [GCC 11.2.0]` |
| Locked dev tools | `coverage 7.17.5`, `mypy 1.20.2`, `ruff 0.17.6`, `bandit 1.9.4`, `pip-audit 2.10.1` |
| Mesen binary | `mesen/Mesen`, `83,517,872` bytes, ignored by Git, README records MesenCE 2.2.1 |
| `xvfb-run` | Present at `/usr/bin/xvfb-run` |
| ROM allowlist | Not supplied for baseline; default root is `./roms` |

Tool versions were read from the locked environment with:

```sh
uv run --locked --group dev python -c \
  'import importlib.metadata as m, sys; print("python", sys.version); \
   [print(p, m.version(p)) for p in ("coverage","mypy","ruff","bandit","pip-audit")]'
```

### 2.2 Isolation used for baseline runs

To honour the “do not modify files other than this report” constraint, generated
state was redirected outside the repository:

```sh
COVERAGE_FILE=/tmp/opencode/A11-baseline/.coverage make coverage
RUFF_CACHE_DIR=/tmp/opencode/A11-baseline/ruff-cache \
MYPY_CACHE_DIR=/tmp/opencode/A11-baseline/mypy-cache \
  make quality
```

`make unit-test` and `make coverage` already set `PYTHONDONTWRITEBYTECODE=1`.
No tracked file was changed by A11.

### 2.3 Concurrent-work warning

At the start of the session `git status --short` was empty. After all baseline
suite commands completed (last suite finished `16:24:47 +1100`), the following
**untracked** paths appeared, created by other concurrent work and **not by A11**:

- `docs/CONTRACTS.md` (mtime `16:25:22 +1100`)
- `src/mesen_re/` (`__init__.py`, `contracts.py`, `errors.py`; mtimes
  `16:24:33–16:25:26 +1100`)

Consequences:

1. The suite/coverage/quality results below describe the clean `dde0871` tree;
   they do not validate those later additions.
2. `sca` and `sast` overlapped the creation window but do not scan those paths
   (`sca` audits locked dependencies; `sast` scans `src/server.py` and
   `scripts/install_mesen.py`), so their results remain applicable to the
   baseline files.
3. Later phases must re-run every gate against the then-current tree and must
   explicitly include any new `src/mesen_re/` modules in coverage and type checks.

A11 did not open, edit, move, or delete those files.

---

## 3. Baseline suite results (exact commands and outcomes)

### 3.1 `make unit-test`

Command:

```sh
/usr/bin/time -p -o /tmp/opencode/A11-baseline/unit.time \
  make unit-test > /tmp/opencode/A11-baseline/unit.log 2>&1
```

Result: **PASS**, exit `0`.

| Suite | Tests | Internal duration | Result |
|---|---:|---:|---|
| `python -m unittest discover -s src -p 'test_*.py' -v` | 141 | `0.322s` | `OK` |
| `python -m unittest discover -s tests -p 'test_*.py' -v` | 27 | `1.165s` | `OK` |
| Total | **168** | `1.487s` summed | all OK |

Timing (`/tmp/opencode/A11-baseline/unit.time`):

```text
real 1.69
user 1.37
sys 0.29
```

Module-level test counts parsed from the verbose log:

| Module | Tests |
|---|---:|
| `src/test_server.py` | 91 |
| `src/test_validation.py` | 31 |
| `src/test_install_mesen.py` | 19 |
| `tests/test_make_help.py` | 12 |
| `tests/test_makefile.py` | 9 |
| `tests/test_clean.py` | 6 |

`src/test_server.py` comprises 74 plugin/session tests, 8 bridge protocol tests,
and 9 MCP protocol tests. All emulator responses in these suites are mocked; no
Mesen process is exercised.

### 3.2 `make coverage`

Command:

```sh
COVERAGE_FILE=/tmp/opencode/A11-baseline/.coverage \
/usr/bin/time -p -o /tmp/opencode/A11-baseline/coverage.time \
  make coverage > /tmp/opencode/A11-baseline/coverage.log 2>&1
```

Result: **PASS**, exit `0`. Both suites re-ran successfully: 141 tests in
`0.574s`, 27 tests in `1.086s`.

Timing (`/tmp/opencode/A11-baseline/coverage.time`):

```text
real 2.23
user 1.94
sys 0.27
```

Coverage report, verbatim figures:

| Name | Stmts | Miss | Cover | Missing lines |
|---|---:|---:|---:|---|
| `scripts/clean.py` | 36 | 5 | 86.11% | `46-50` |
| `scripts/make_help.py` | 78 | 1 | 98.72% | `101` |
| `src/server.py` | 1491 | 139 | 90.68% | full list preserved in log |
| `src/validation.py` | 105 | 6 | 94.29% | `54, 71, 90, 101, 110, 142` |
| **TOTAL** | **1840** | **151** | **91.79%** | — |

Also reported: `1 file skipped due to complete coverage`
(`scripts/install_mesen.py`). The configured floor from `pyproject.toml` is
`fail_under = 91`; the baseline clears it by 0.79 percentage points.

### 3.3 `make quality`

Command:

```sh
RUFF_CACHE_DIR=/tmp/opencode/A11-baseline/ruff-cache \
MYPY_CACHE_DIR=/tmp/opencode/A11-baseline/mypy-cache \
/usr/bin/time -p -o /tmp/opencode/A11-baseline/quality.time \
  make quality > /tmp/opencode/A11-baseline/quality.log 2>&1
```

Result: **PASS**, exit `0`.

- `make lint` (`ruff check --select E4,E7,E9,F src scripts tests`): `All checks passed!`
- `make typecheck` (`mypy --follow-imports=silent --ignore-missing-imports src/server.py`): `Success: no issues found in 1 source file`
- `make static` (`ruff check --select B ...`): `All checks passed!`

Timing (`/tmp/opencode/A11-baseline/quality.time`):

```text
real 1.07
user 1.00
sys 0.06
```

### 3.4 Supporting checks

| Command | Result | Timing (real/user/sys) | Evidence |
|---|---|---|---|
| `make ui-test` | `N/A: no browser UI or UI test suite`, exit `0` | not timed (trivial echo) | direct output |
| `make sca` | `No known vulnerabilities found`; `PASS: locked development dependencies audited`, exit `0`; 40 packages resolved; warnings that `--no-deps` is supported but fully hashed pins are recommended | `1.64 / 0.58 / 0.09` | `/tmp/opencode/A11-baseline/sca.log`, `.time` |
| `make sast` | `PASS: Bandit found no medium/high Python findings`, exit `0` | `0.32 / 0.30 / 0.01` | `/tmp/opencode/A11-baseline/sast.log`, `.time` |
| `uv run --locked --group dev python scripts/integration_smoke.py` | Exit `0`, JSON `{"checks": [], "reason": "No ROM supplied; pass --rom or set MESEN_TEST_ROM.", "status": "skipped"}` | not timed | direct output |

`make test` is a composite (`unit-test && ui-test && coverage`); all three of
its constituent targets were run explicitly above. `make ast` is a composite of
the two supporting checks above and also passes by construction. `make all` was
not run because it includes `reset`/`setup` (network-dependent Mesen install)
and is not a fast Phase 0 gate.

### 3.5 Documentation drift observed (not changed)

`docs/engineering-report.md` is a static record from 2026-11-25 and now disagrees
with measured baseline:

| Value | `docs/engineering-report.md` | Measured now |
|---|---:|---:|
| `src/` tests | 85 | 141 |
| `src/server.py` coverage | 92.86% | 90.68% |
| Total coverage | 93.86% | 91.79% |
| Production statements | 1140 | 1840 |

This is a documentation issue, not a test failure; the current report does not
modify that file.

---

## 4. Test/fixture inventory and mission coverage gaps

### 4.1 Existing test surface

| File / artifact | Size / tests | What it actually validates | Emulator involved? |
|---|---:|---|---|
| `src/test_server.py` | 1641 lines, 91 tests | Session lifecycle, ROM roots/allowlists, private settings, named-session isolation, exact frame/input semantics, hold/release, fail-closed capture, atomic bundle, watches, breakpoints, CDL windows/exports, opt-in writes, protocol errors, tool annotations | No — mocked `Popen`, socket, Lua responses |
| `src/test_validation.py` | 365 lines, 31 tests | Central schema validation: types, constraints, defaults, purity, unknown-key suggestions, real `frame_advance`/`controller_input`/`session` schemas | No |
| `src/test_install_mesen.py` | 379 lines, 19 tests | Platform asset selection, redirect/digest checks, ZIP path-traversal/duplicate/symlink/oversize safety, install atomicity | No |
| `tests/test_makefile.py` | 214 lines, 9 tests | Makefile recipe isolation, ordering, fail-fast, missing-`uv` blocking, disposable copies | No |
| `tests/test_make_help.py` | 240 lines, 12 tests | Help rendering determinism, width/color handling, refusal to overwrite human-authored docs | No |
| `tests/test_clean.py` | 111 lines, 6 tests | Bytecode/coverage cleanup and symlink refusal | No |
| `scripts/integration_smoke.py` | 433 lines, opt-in | Real Mesen tool-chain smoke: start/hold, ROM info, memory read, raw bundle, traces, CDL, breakpoints, watches, savestates, P6 export, shutdown | Yes, only when a ROM is supplied |
| `src/bridge.lua` | Lua bridge | Lua-side command endpoint and Mesen debugger API calls | Not covered by Python coverage; no Lua unit tests |
| `tests/fixtures/roms/smbas.sfc` | 2,097,152 bytes; SHA-256 `a9e3e57d591e995e8e0dd228b619b6aed42205eaf55316fa8ff33f236b3a32b3` | zlib-compressed local file; ignored/untracked; not referenced by any executed test | Not used in baseline |

The ROM file's Git status is `!! tests/fixtures/roms/` (ignored) and
`git ls-files` returns nothing for it. README §“Earlier real MesenCE runs …”
records that it was used for earlier manual/bounded replay checks, but its
licence and provenance are not established here. It must not become an
acceptance fixture.

### 4.2 Mission capability gap matrix

| Mission capability | Current state at `dde0871` | Gap / validation consequence |
|---|---|---|
| 65C816 decoder | No decoder module, opcode table, or decode tests in tracked tree | Full gap. No instruction opcode/addressing/flag/next-PC oracle exists. |
| SPC700 decoder | No SPC700 decoder or opcode tests | Full gap. `cpu_state(cpu_type="spc")` and `spcRam` reads exist, but no decode semantics. |
| Instruction tracing | `trace_start` records only frame/master-clock/CPU-cycle markers; `trace_frames` samples WRAM bytes + OAM slot | Full gap for decoded instruction streams. Existing names must not be conflated with instruction traces. |
| Mapping / banks | ROM allowlisting, memory-type aliases, bounded dumps | Partial. No bank/map model, no bank-crossing or header/offset mapping tests. |
| Disassembly | None. CDL flags are explicitly “not a disassembler result” | Full gap. |
| Functions / graphs / xrefs | None | Full gap. No CFG ground truth exists. |
| Symbols | None | Full gap. No symbol persistence or name-resolution tests. |
| IR / decompiler | None | Full gap. No idiom-level equivalence tests. |
| Persistence | Session-local savestates, CDL JSON export, P6 frame export | Partial: no analysis-project/symbol/database persistence, schema versioning, or round-trip tests. |
| MCP tools | 39 tools, all centrally validated; `test_every_declared_tool_dispatches_to_its_handler` enforces dispatch coverage | New analysis tools must be added to `TOOLS`, validation schema tests, dispatch tests, and annotation tests before gates pass. |
| Real-emulator integration | Opt-in smoke exists but baseline only verified the skip path | Full gap for authoritative emulator evidence at this commit. |
| Lua bridge correctness | No direct Lua tests; Python coverage excludes Lua | Gap: bridge command/response semantics rely on mocks. |
| Operational validation | unit/coverage/lint/mypy/static/sca/sast pass | No nightly real-EMU job, no performance regression baseline, no coverage XML/evidence retention. |

### 4.3 Specific Quality issues worth carrying forward

- `make build` (`Makefile` line 34) py-compiles `src/server.py`,
  `src/test_server.py`, `src/test_install_mesen.py`, helper scripts, and the three
  `tests/` modules, but **omits** `src/validation.py`, `src/test_validation.py`,
  `scripts/integration_smoke.py`, and
  `skills/mesen-emulator/scripts/mesen_client.py`. New modules must be added to
  the build syntax check or a dedicated compile-all check must be introduced.
- Coverage has only a 0.79-point margin over the floor. Adding large decoder /
  analysis modules without proportional tests will fail `make coverage`.
- `docs/engineering-report.md` is stale as shown in §3.5.

---

## 5. Acceptance fixture plan and differential validation methodology

All fixtures in this section are **planned**, not created in Phase 0. They must
be legally distributable: authored from scratch for this mission, released under
a permissive licence (CC0-1.0/MIT), with assembly source, build script, binary,
expected data, and provenance metadata. No commercial ROM, no ripped assets, no
music, and no existing `smbas.sfc` derivative may be used.

### 5.1 Fixture set

| Fixture ID | Purpose | Observable contract |
|---|---|---|
| `decode816-legal-v1` | Hand-assembled 65C816 legal opcodes across accumulator/index widths (8/16-bit), direct page, absolute/long, indexed/indirect, stack-relative, relative branches, block move, `JSL/RTL`, `JML` | At fixed frame/PC checkpoints: `cpu_state`, WRAM result bytes, and decoded next-PC/operand width/flag deltas |
| `decode816-boundaries-v1` | Bank wraps, DP wrap, 16-bit index page crossing, `BRK/RTI/COP` vectors, `JWAI/STP`-style halt handling where safe, emulation↔native mode transitions | Verify bank byte behaviour, vector targets, stack contents, and no decoder overrun |
| `decode816-illegal-v1` | Unofficial/undefined opcodes and truncated instruction streams | Decoder must fail closed or label explicitly; emulator must not be assumed to execute these uniformly |
| `decode-spc700-legal-v1` | SPC700 `MOV`/arithmetic/logic/branch/stack/direct-page program driven by a WRAM command byte | Observe `cpu_state(cpu_type="spc")`, `spcRam`, completion flag, and independently expected result bytes |
| `decode-spc700-timing-v1` | SPC timers/serial handshake with deterministic host writes | Verify ordering and bounded frame counts; timing used only as a fixture control, not a wall-clock oracle |
| `trace-instruction-order-v1` | Known instruction sequence with WRAM markers after each instruction | Verify future instruction-trace order, PC, opcode bytes, operand bytes, flags, and cycle deltas against hand-authored list |
| `analysis-cfg-v1` | Straight-line code, conditional loops, indirect jump table, calls/returns, shared tail code | Hand-drawn function ranges, successors, and xrefs; verify graphs/functions/xrefs exactly |
| `ir-decompiler-v1` | Small idioms: 8/16-bit array indexing, switch dispatch, bit test, byte packing | Human-authored pseudocode expectations; compare IR/decompiler output semantically, not textually |
| `symbols-persistence-v1` | Labels for ROM/WRAM/stack/SPC addresses, functions, comments | Save → restart process → load → compare canonical JSON and hash; reject unknown schema versions |
| `determinism-v1` | Fixed reset/frame/input script with no external inputs | Compare frame number, CPU state, memory hashes, and ARGB hashes across fresh starts; fail replay where memory matches but pixels do not |

Each fixture directory (future) should contain:

```text
tests/fixtures/src/<id>.asm
tests/fixtures/build/<id>.sh
tests/fixtures/bin/<id>.sfc
tests/fixtures/expected/<id>.json
tests/fixtures/provenance/<id>.json
```

Provenance must record licence, author, build command, source hash, binary hash,
MesenCE version, tool versions, and the reference document/table used for each
expected value. Hashes are filled in when fixtures are authored; this report
does not invent them.

### 5.2 Independent oracle derivation — no implementation-generated expectations

1. **Reference tables first.** Transcribe opcode → mnemonic, operand length,
   addressing mode, flag effects, and cycle counts from authoritative ISA
   documents: WDC 65C816 data sheet/programming manual for the main CPU and the
   Sony SPC700 user manual for the sound CPU. Cite document/table/page in the
   expected-data provenance file.
2. **Two-person transcription.** Two reviewers independently transcribe the
   relevant opcode rows; a third reconciles differences before any expected file
   is accepted. The table is reviewed as data, not generated from repo code.
3. **Hand-executed expectations.** For each fixture, hand-assemble the bytes and
   hand-compute the register/memory/flag state at each checkpoint. If an
   independent reference interpreter is written for fuzzing, it must live in
   independent test tooling, import no implementation module, and be reviewed
   against the same reference tables.
4. **Real-emulator observation.** Run each fixture through the existing MCP
   surface (`session_start(hold=true)`, `frame_advance(reset=true, frames=N)`,
   `cpu_state`, `memory_dump`, breakpoints, `cdl_export`, frame captures) on
   MesenCE 2.2.1. Record observed PC/registers/WRAM/SPC RAM/hashes. These
   observations validate that the fixture and control model behave as intended;
   they are a second signal, not a replacement for the manual ISA oracle.
5. **Cross-check where available.** If another legally usable emulator or
   independent disassembler (for example a separately licensed bsnes/higan
   build) is available, run the same fixture and compare only semantics both
   tools expose. Record version and any divergence; do not average disagreements.
6. **Lock goldens.** Expected files are human-reviewed and hash-stamped.
   Regeneration requires a provenance update and review; no tool under test may
   write its own acceptance golden.
7. **Triple agreement gate.** For every decoded instruction require agreement on:
   - address/bank and opcode bytes,
   - mnemonic and addressing mode,
   - operand width and decoded operand values,
   - PC after execution,
   - N/V/Z/C/I/D flags touched,
   - cycle count where the reference exposes it,
   - memory/stack side effects at the fixture checkpoint.

   A mismatch between reference table, Mesen observation, and future
   implementation output fails the gate and is triaged with a minimized
   reproducer before any golden is changed.

### 5.3 Differential harness shape

For each fixture and checkpoint:

```text
reference_table_expected  ─┐
human_reviewed_golden      ─┼─> structured diff -> PASS/FAIL + JSON evidence
mesen_observation          ─┤
implementation_output      ─┘
```

The harness should emit a machine-readable diff with fields such as
`fixture_id`, `rom_sha256`, `frame`, `pc`, `field`, `expected`, `observed`,
`source` (`reference`/`mesen`/`implementation`), and `verdict`. Failures must
include the exact bytes and the reference citation. Randomized differential
tests use fixed committed seeds, bounded instruction counts, and the
independent interpreter as oracle; minimised failing seeds become regression
fixtures only after human review.

Negative cases that must be explicit: bank/page/DP wrap, 8/16-bit width
changes, emulation/native mode, unknown opcodes, truncated streams, unmapped
banks, malformed symbol/analysis files, and replay where captured memory matches
but ARGB output differs.

---

## 6. Reproducible performance measurement methodology

### 6.1 Protocol

1. Pin and record `git rev-parse HEAD`, `uv --version`, Python/tool versions, CPU
   model, `nproc`, and memory. Use the same host and no concurrent heavy jobs.
2. Set `PYTHONDONTWRITEBYTECODE=1` and point `COVERAGE_FILE`, `RUFF_CACHE_DIR`,
   `MYPY_CACHE_DIR`, and `PYTHONPYCACHEPREFIX` at an external directory.
3. Use `/usr/bin/time -p -o <artifact>` for process-level wall/user/sys time.
   Capture stdout and stderr separately into retained logs.
4. For in-process decoder/analysis benchmarks use `time.perf_counter()` with one
   warm-up and at least five measured repetitions over fixed inputs (e.g. 1 KiB
   ROM slice, 10,000 decoded instructions, 1 MiB dump). Report median, min, max,
   and p90; do not report a single lucky run as throughput.
5. For emulator work, primary correctness evidence remains the **emulated frame
   number, CPU state, and hashes**. Wall time around MCP calls is a secondary
   performance metric measured over identical `frame_advance(frames=N)` batches
   with the same ROM, settings, and hold state.
6. Store results as JSON including `command`, `env`, `versions`, `commit`,
   `repetitions`, `wall_s`, `user_s`, `sys_s`, `median_s`, `min_s`, `max_s`,
   fixture hashes, and log paths. Compare like-for-like across phases.

### 6.2 Measured Phase 0 baseline (single run, exact)

| Command | Wall (s) | User (s) | Sys (s) | Notes |
|---|---:|---:|---:|---|
| `make unit-test` | 1.69 | 1.37 | 0.29 | 168 tests; internal times 0.322 + 1.165 |
| `make coverage` | 2.23 | 1.94 | 0.27 | 168 tests re-run; internal times 0.574 + 1.086 |
| `make quality` | 1.07 | 1.00 | 0.06 | lint + mypy + static |
| `make sca` | 1.64 | 0.58 | 0.09 | network advisory audit, 40 packages |
| `make sast` | 0.32 | 0.30 | 0.01 | Bandit medium/high |

These are exact observed values, not statistical estimates. No decoder or
analysis throughput baseline exists at this commit because those components do
not exist. Later phases must not compare against invented decoder numbers; they
should establish the first such baseline with the repeated protocol above.

---

## 7. Quality gate enforcement and evidence artifacts

### 7.1 Fast local gate (recommended for every phase)

```sh
COVERAGE_FILE=/tmp/opencode/gates/.coverage \
RUFF_CACHE_DIR=/tmp/opencode/gates/ruff \
MYPY_CACHE_DIR=/tmp/opencode/gates/mypy \
PYTHONPYCACHEPREFIX=/tmp/opencode/gates/pycache \
  make test quality ast

uv lock --check --offline
git diff --check
```

Notes:

- `make test` = `unit-test && ui-test && coverage`; `make quality` = lint +
  typecheck + static; `make ast` = `sca && sast`.
- `make ast` needs advisory/network access or a usable advisory cache.
- `make all` is not a fast gate: it runs `reset`/`setup` and may download Mesen.
- Blocked/N/A targets (`audit`, `release`, `start`/`stop`/`restart` lifecycle,
  `dev`, `major`/`minor`/`patch`) should not be treated as quality gates.

### 7.2 CI gate

Current `.github/workflows/ci.yml` runs `make test quality` on Python 3.13 with
`uv==0.10.0`. Recommended additions for later phases:

```yaml
- name: Verify tests, coverage, quality, and security checks
  run: make test quality ast
- name: Verify lockfile and whitespace
  run: |
    uv lock --check --offline
    git diff --check
```

Add a separate opt-in real-emulator job (not required for every PR) using a
legally distributable fixture:

```sh
MESEN_ROM_ROOTS=/absolute/homebrew-roms \
MESEN_TEST_ROM=/absolute/homebrew-roms/decode816-legal-v1.sfc \
MESEN_BIN=/absolute/path/to/Mesen \
MESEN_STATE_DIR=/tmp/opencode/gates/mesen-state \
  python3 scripts/integration_smoke.py > smoke.json
```

### 7.3 Evidence artifacts to retain per phase

Proposed location for later phases (not created by A11 in Phase 0):
`docs/baseline/evidence/<phase>/` or CI artifact storage.

| Artifact | Producer |
|---|---|
| `unit.log`, `coverage.log`, `quality.log`, `ast.log` | tee of the exact commands above |
| `coverage.xml` / `coverage.json` | `coverage xml` / `coverage json` from the same `COVERAGE_FILE` |
| `timings.txt` / `perf.json` | `/usr/bin/time -p` plus repeated `perf_counter` results |
| `env.json` | commit, host, CPU, Python/`uv`/tool versions, relevant env vars |
| `fixtures.sha256` | hashes of all source, binary, and expected fixture files |
| `differential-<fixture>.json` | per-checkpoint comparison with provenance and verdict |
| `smoke.json` | structured output of `scripts/integration_smoke.py` |
| `gate-summary.md` | pass/fail table, exceptions, and reviewer sign-off |

The Phase 0 equivalents currently live only in `/tmp/opencode/A11-baseline/`
(`unit.log`, `unit.time`, `coverage.log`, `coverage.time`, `quality.log`,
`quality.time`, `sca.log`, `sca.time`, `sast.log`, `sast.time`) and are not copied
into the repository.

---

## 8. Test ownership boundaries

| Area | Owner | Boundary |
|---|---|---|
| Independent validation plan, acceptance fixtures, differential oracles, performance method, final gate evidence | **A11** | This report only in Phase 0; later phases may own `tests/acceptance/` and evidence artifacts after explicit scope approval |
| Existing server/plugin tests | Server implementation owner | `src/test_server.py`, `src/validation.py`, `src/test_validation.py`; A11 does not edit them |
| Installer/tooling tests | Tooling owner | `src/test_install_mesen.py`, `tests/test_makefile.py`, `tests/test_make_help.py`, `tests/test_clean.py` |
| Lua bridge | Emulator-bridge owner | `src/bridge.lua`; needs direct tests or documented mock equivalence for new instruction-trace commands |
| New decoder/disassembly/analysis modules | Respective implementation agents | Own unit tests and module-level documentation; A11 independently derives acceptance expectations |
| Real-emulator integration | Integration owner / operator | Supplies legally distributable ROM, sets `MESEN_ROM_ROOTS`/`MESEN_TEST_ROM`, captures `smoke.json` |
| Concurrent `src/mesen_re/` and `docs/CONTRACTS.md` | Unknown concurrent agent | Not A11-authored; excluded from Phase 0 baseline conclusions and not touched |

Rule: implementation agents never write acceptance goldens; A11 never patches
implementation to make a test pass. Disagreements are resolved by reference
documents and reviewed evidence, then re-run through the full gate.

---

## 9. Dependencies, known limitations, and outstanding issues

### 9.1 Dependencies

- Runtime: Python ≥3.11, `uv`, locked dev tools, MesenCE 2.2.1 supplied
  separately (`scripts/install_mesen.py`); Mesen version is not pinned by
  `uv.lock` and its archive checksum comes from release metadata.
- Headless capture prerequisites recorded from prior user testing:
  `libgcc-s1`, `libx11-6`, `libsdl2-2.0-0`, `xvfb`, `xauth`; `xvfb-run` is
  present on this host.
- Real-emulator work requires an absolute ROM inside `MESEN_ROM_ROOTS`; default
  `./roms` does not contain an allowlisted acceptance ROM.
- `make sca` needs network/advisory access; `make ast` therefore may be
  environment-dependent even though it passed here.

### 9.2 Known limitations

1. **No ISA ground truth exists in the repo**: no opcode tables, no hand-written
   reference expectations, no independent interpreter.
2. **No instruction trace**: existing trace tools are markers/RAM samples.
3. **Coverage scope**: Python-only; `src/bridge.lua`, Mesen internals, and real
   emulator behaviour are outside the 91.79% number.
4. **Integration unverified at baseline**: only the skip path ran; no ROM was
   supplied and no emulator process was launched by A11.
5. **ROM fixture unsuitable**: `smbas.sfc` is ignored/untracked, compressed,
   licence/provenance unknown, and unused by tests.
6. **Build syntax check omits several Python files** (§4.3).
7. **Documentation drift** in `docs/engineering-report.md` (§3.5).
8. **Single-run timings** are exact but not statistically robust (§6).
9. **Concurrent untracked work** appeared after the baseline suites (§2.3).

### 9.3 Outstanding issues for later phases

| ID | Issue | Suggested disposition |
|---|---|---|
| O1 | Build and run an authoritative 65C816/SPC700 opcode reference table with citations and two-reviewer sign-off | Owner: A11 + decoder agents; gate before decoder acceptance |
| O2 | Author legally distributable fixtures and generators listed in §5.1 | Owner: A11; no copyrighted ROMs |
| O3 | Extend build syntax check and coverage to every new module, including any `src/mesen_re/` files | Owner: implementation/tooling; verify with `make build test quality ast` |
| O4 | Add decoded-instruction trace commands and regression-test them against `trace-instruction-order-v1` | Owner: bridge + tracing agents |
| O5 | Establish function/graph/xref/symbol/decompiler ground truth and persistence round-trip tests | Owner: analysis agents; A11 approves goldens |
| O6 | Run the real-emulator smoke and acceptance suite with a homebrew ROM; retain `smoke.json` | Owner: integration owner; opt-in CI job |
| O7 | Refresh `docs/engineering-report.md` and generated capability docs once new capabilities land | Owner: documentation owner |
| O8 | Establish repeated performance baselines (median/min/max) for decoder, trace, and analysis workloads | Owner: A11; use §6 protocol |
| O9 | Reconcile concurrent untracked `src/mesen_re/` and `docs/CONTRACTS.md` into an owned, reviewed change set before treating later gates as authoritative | Owner: mission lead / originating agent |

---

## 10. Phase 0 conclusion

The current repository passes all existing automated gates, but those gates
validate only the pre-existing emulator-control MCP surface. There is no
independent oracle, no instruction-decoding coverage, no analysis/decompiler
coverage, and no real-emulator acceptance evidence at this commit. A11's Phase 0
deliverable is therefore a **measured, reproducible starting line** plus a
concrete fixture/differential/gate plan; no source, test, fixture, or config
file was changed.

Baseline evidence paths:

```text
/tmp/opencode/A11-baseline/unit.log        /tmp/opencode/A11-baseline/unit.time
/tmp/opencode/A11-baseline/coverage.log    /tmp/opencode/A11-baseline/coverage.time
/tmp/opencode/A11-baseline/quality.log     /tmp/opencode/A11-baseline/quality.time
/tmp/opencode/A11-baseline/sca.log         /tmp/opencode/A11-baseline/sca.time
/tmp/opencode/A11-baseline/sast.log        /tmp/opencode/A11-baseline/sast.time
```
