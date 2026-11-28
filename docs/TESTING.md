# Testing instructions

Final local verification guide for `mesen-mcp` 0.2.0. The server is a stdio-only
MCP process; there is no browser UI, HTTP server, distributable package, or ROM
bundled with this repository. All commands below are run from the repository
root.

## 1. Prerequisites and setup

- Python 3.11+, `uv`, and a Linux/POSIX host. Emulator hold/save-state control
  uses `SIGSTOP`/`SIGCONT` on the child process this server created.
- Install locked developer tools and, if absent, a MesenCE binary:

  ```sh
  make setup        # uv sync --locked --group dev, then scripts/install_mesen.py
  make help         # authoritative list of supported recipes
  ```

  `make setup` keeps an existing installation and honours `MESEN_BIN`. No
  network is needed at runtime; network access is needed only for the first
  tool/Mesen download and for advisory lookups in `make sca`.

- Headless capture with MesenCE 2.2.1 was validated on Debian/Ubuntu with
  `libgcc-s1`, `libx11-6`, `libsdl2-2.0-0`, `xvfb`, and `xauth`. The server does
  not start Xvfb or choose an SDL driver; the caller supplies the display
  environment for the optional real-emulator smoke.

## 2. Mock-backed suites (no ROM required)

`make unit-test` runs the two suites sequentially, each with
`PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:.` under the locked dev interpreter.
They can also be run directly:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. \
  python3 -m unittest discover -s src -p 'test_*.py' -q
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. \
  python3 -m unittest discover -s tests -p 'test_*.py' -q
```

Final results are **149 tests OK** in `src/` and **241 tests OK** in `tests/`;
`make unit-test` therefore executes 390 test cases across its two discovery
commands. Report the two suite totals separately rather than combining them
into one discovery root. `make ui-test` reports N/A because no UI exists.

These tests cover ROM allowlisting, bounded ZIP/CUE handling, private
deterministic settings, session isolation, exact frame/input semantics,
fail-closed capture, breakpoints, watches, generic traces, CDL markers and
metadata, opt-in writes, protocol negotiation, Makefile recipes, and
centralized validation. They are mock-backed: they prove server-side logic and
contract handling, **not** real emulator behaviour or Lua execution.

## 3. Coverage

```sh
make coverage
```

The recipe erases prior data, runs the `src/` suite, appends the `tests/` suite,
and reports against `[tool.coverage.report] fail_under = 80` in
`pyproject.toml`. `make help` describes the same 80% floor. Final observation:
**`TOTAL 11812 statements, 1655 missed, 85.99%`**, above the gate.

Coverage measures production Python under `src/` and `scripts/`; test modules
and `scripts/integration_smoke.py` are omitted. It does not measure Lua bridge
execution, emulator internals, or coverage of game ROM code.

## 4. Quality and security gates

```sh
make quality   # Ruff E4/E7/E9/F, mypy, then Ruff B static checks
make sca       # pip-audit on locked dev requirements
make sast      # Bandit -q -ll on server, mesen_re, installer, ROM generator
make ast       # sca + sast
```

Final observations:

- `make quality`: Ruff lint passed; mypy succeeded across 50 source files;
  Ruff bug-prone-pattern (`B`) checks passed.
- `make sca`: `No known vulnerabilities found`. The `--no-deps` warning is
  informational: this recipe intentionally audits the locked dev requirement
  set exported from `uv.lock`, not transitive site-packages.
- `make sast`: no medium/high Python findings. Bandit does not analyse Lua, and
  this repo has no DAST or IAST stage (`make ast` documents that boundary).
- `uv lock --check`: PASS — the lockfile is current with `pyproject.toml`.

`make all` chains reset, build, test, quality, and the application security
checks. Publishing, release approval, version-bump targets, and `audit` are not
requirements for this work; no release, tag, push, PR, or publication was
performed.

## 5. Optional real-emulator smoke (headless Linux)

The smoke test is opt-in and never runs during `make test` or `make all`. Use a
user-supplied ROM, or generate a small original synthetic ROM outside the repo:

```sh
python3 scripts/make_test_rom.py /tmp/opencode/mcp-instr-test.sfc
```

That program contains no game content: LoROM with `RESET` and `IRQ` at `0x8000`,
`NMI` at `0x801A` (the `STA $00` opcode at LoROM file offset `0x1A`), NMI enabled
via `STA $4200`, a `WAI` idle loop, and an NMI handler that writes WRAM `$00` so
watch events are observable. Keep ROMs and captures outside the repository.

Final validated invocation:

```sh
xvfb-run -a env MESEN_ROM_ROOTS=/tmp/opencode \
  MESEN_TEST_ROM=/tmp/opencode/mcp-instr-test.sfc \
  python3 scripts/integration_smoke.py
```

This is the final validated invocation; `MESEN_TEST_ROM=/absolute/path/to/rom.sfc`
may also be supplied as `--rom /absolute/path/to/rom.sfc`. With no ROM supplied
the script prints `{"status": "skipped", ...}` and exits 0. The script emits one
JSON report on stdout and exits non-zero if any check fails; the final report is
`/tmp/opencode/smoke-final2.json` with `status: pass` and 45/45 checks.

The smoke exercises real session start/status/shutdown, ROM info, console
state, memory reads, frame-aligned raw capture with an atomic bundle, reset
and exact frame stepping, trace start/list/stop, input latches, CDL reads,
an exec breakpoint, write watches, save-state create/restore, P6 frame export,
and a held session that is instrumented before explicit resume. Real watch
events required the bridge to register callbacks on the live memory type
(`callback_mem_type`) rather than the debugger-safe read alias; that fix is
present in `src/bridge.lua`.

## 6. Targeted worst-path and load evidence

These are opt-in probes outside `make test`. They generate synthetic data
outside the repository and print JSON to stdout; redirect it to `/tmp/opencode/`
when retaining evidence. On headless Linux, use `xvfb-run -a` for probes that
launch MesenCE.

```sh
python3 scripts/make_cdl16m_rom.py
xvfb-run -a python3 scripts/cdl_worst_path.py > /tmp/opencode/cdl-worst-path.json
python3 scripts/re_performance_baseline.py > /tmp/opencode/re-performance-baseline.json
xvfb-run -a python3 scripts/eight_session_load.py /tmp/opencode/mcp-instr-test.sfc \
  > /tmp/opencode/eight-session-load.json
```

The CDL probe uses the 16 MiB fixture for three maximum-length 4 MiB bridge
windows, two single exports, and two concurrent exports while `ping` and
`session_status` remain responsive. The RE baseline measures decoder and CDL
summary work with fixed synthetic inputs. The load probe starts eight named
sessions and advances 300 frames in each across five rounds while probing
inline metadata. Final observations are summarized in
`docs/VALIDATION_REPORT.md`.

## 7. Environment variables

| Variable | Purpose |
| --- | --- |
| `MESEN_ROM_ROOTS` | Existing directories that allowlist absolute ROM paths. Required for real ROMs. |
| `MESEN_TEST_ROM` | Alternate absolute ROM input for the smoke script. |
| `MESEN_BIN` | Override the MesenCE executable; otherwise `mesen/Mesen` (or platform equivalent) is used. |
| `MESEN_STATE_DIR` | Writable session state root (Mesen homes, exports, CDL exports, captures). |
| `MESEN_ALLOW_WRITES=1` | Opt-in only: enables `memory_write` and `cpu_state_set`. Not needed for the default read-only surface or the smoke. |
| `MESEN_FIRMWARE_ROOTS`, `MESEN_PCECD_FIRMWARE` | User-supplied PC Engine CD System Card allowlist and file. |
| `MESEN_PCE_TURBOTAP=1` | Optional two-player PC Engine controller addressing. |
| `PYTHONPATH=src:.` | Used by unittest/coverage discovery. |
| `PYTHONDONTWRITEBYTECODE=1` | Keeps test runs from writing bytecode caches. |
| `TMPDIR` | Default output location for the synthetic ROM and non-repository scratch files. |

`MESEN_MCP_PORT` and `XDG_CONFIG_HOME` are managed internally per session; callers
should not set them. Never commit ROMs, firmware, save RAM, savestate blobs,
CDL exports, captures, or extracted assets.

## 8. What the evidence does and does not establish

- Mock suites and coverage establish server-side correctness, validation,
  protocol, and configuration behaviour under controlled fixtures.
- Quality/SCA/SAST establish static type/lint hygiene and the absence of known
  advisories or medium/high Python findings in the scanned scope.
- The real smoke establishes that MesenCE 2.2.1, this Lua bridge, and the
  stdio server work together on the tested Linux host for the synthetic SNES
  program: notably observable watch writes, held-session instrumentation,
  frame-boundary capture, breakpoint delivery, CDL reads, save-state restore,
  and state-directory-confined exports.
- It does **not** establish universal determinism for arbitrary games, native
  PPU palette parity, execution of NES/PC Engine/GBA paths in a real emulator,
  source-level disassembly (no canonical Mesen disassembly API is exposed), or
  repeatable pixels after every save-state replay. SPC runtime tracing,
  authentication race/second-connector negatives, and 10,000-call leak matrices
  remain unrun. Mocked eight-worker responsiveness, a real-plugin held-lock
  status probe, maximum-length CDL worst-path evidence, and an eight-session
  real-emulator load run are covered.
- Historical independent dispositions are A11 **INCOMPLETE 95/100** and A12-03
  **CLOSED at 93/100** with no open High; A12-04 is also closed. Publishing and
  human sign-off are deleted requirements, not pending gates. See
  `docs/VALIDATION_REPORT.md` for the final evidence table, independent verdicts,
  and limitations.
