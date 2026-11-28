# Engineering report

Updated 2026-11-28 for the uncommitted `0.2.0` reverse-engineering extension.
`docs/VALIDATION_REPORT.md` is the authoritative gate table; this file is the
compact engineering handoff summary.

## Capability manifest

- Python 3.11+ stdio MCP server for MesenCE 2.2.1, with a Lua bridge owned by
  the Python process.
- Runtime dependencies: Python stdlib only. `uv`, `pyproject.toml`, and
  `uv.lock` provide reproducible developer tooling.
- Tool registry: 39 preserved legacy tools + 43 reverse-engineering tools =
  82 unique names. `src/server.py` owns the legacy definitions and calls
  `re_mcp.merge_tools(TOOLS)` once.
- Version identity: `0.2.0` in `pyproject.toml` and MCP `serverInfo`,
  development metadata only. Publishing and release approval are deleted
  requirements; no publication was performed.
- Container deployment is stdio-only: `Dockerfile` runs `python3 -B
  src/server.py`; `docker-compose.yml` keeps stdin open, disables TTY, mounts
  ROMs and the Mesen binary read-only, persists state, and publishes no host
  port or Traefik route.
- Design decisions are in `docs/DECISIONS.md`; generated target metadata is in
  `docs/make-capabilities.json` and `docs/make-targets.md`.

## Recipe evidence

| Recipe group | Status | Evidence |
| --- | --- | --- |
| `help`, `doc` | PASS | Generated target reference is deterministic; `make doc` refreshes `docs/make-targets.md`. |
| `setup`, `build` | PASS | Locked developer environment installs; Python syntax compilation succeeds. |
| `unit-test` | PASS | 149 tests in `src/` and 241 tests in `tests/`; two discovery roots reported separately (390 test cases across both). |
| `coverage` | PASS | `TOTAL 11812 statements, 1655 missed, 85.99%`; floor is `fail_under = 80`. |
| `lint`, `typecheck`, `static`, `quality` | PASS | Ruff `E4/E7/E9/F`, mypy over 50 source files, and Ruff `B` checks pass. |
| `sca` | PASS | pip-audit finds no known vulnerabilities in locked development dependencies. |
| `sast` | PASS | Bandit recursive scan finds no medium/high Python findings. |
| `ast` | PASS | `sca` plus `sast`. |
| `test` | PASS | `unit-test`, UI applicability check, and coverage; UI is N/A. |
| `version` | PASS | Reports `0.2.0`. |
| `start` | PASS-smoke | Piped `initialize` JSON-RPC request returns the expected protocol response. |
| Docker targets | PASS-config | `docker compose config --quiet` passes; no published port, Traefik route, ROM, or emulator binary is stored in the repo. A full image build was not required for this handoff. |
| `major`, `minor`, `patch`, `release`, `audit` | N/A | Publishing and version bumps are deleted requirements; no verified Cloudflare audit runtime is configured. No external mutation was attempted. |
| `stop`, `restart`, `update` | N/A / preview-only | The MCP client owns the stdio process; `make -n update` is a dry-run preview. |
| `dev` | N/A | No genuine hot-reload mode. |

## Coverage scope

`make coverage` reports **85.99%** (`TOTAL 11812 statements, 1655 missed`)
against an **80%** floor. Coverage measures
production Python under `src/` and `scripts/` across both unittest roots. It
does not measure Lua bridge execution, emulator internals, ROM code, or game
assets.

## Validation and negative checks

- All five local gates were rerun on the final working tree: `make unit-test`,
  `make coverage`, `make quality`, `make sca`, `make sast`.
- The final opt-in real-emulator smoke report
  `/tmp/opencode/smoke-final2.json` is `status: pass`, 45/45 checks
  under `xvfb-run` using an original synthetic LoROM ROM with NMI `0x801A`;
  no commercial ROM or extracted asset was used or stored.
- A12-04 (CDL materialization) is closed with a 4096-range/4096-entry bound,
  truncation counters and atomic bounded export. A12-01, A12-02 and A12-05 are
  closed in source with targeted tests, but negative/leak matrices remain unrun.
  A12-03 is closed: MCP dispatch uses short registry locks, per-session locks,
  an 8-worker request pool, non-blocking cached `session_status`, and
  session-locked RE trace commands; no open High remains. The RE job executor is
  bounded (4 workers, queue 64, retained index 1000, queued entries pinned until
  dequeue/reject, `resource_limit_exceeded` on overflow); the 30 s deadline now
  starts at submission, reports `queue_wait_seconds`, ends in terminal status
  `timeout`, and is checkpoint-based, not preemptive. Managed session teardown
  purges that session's instruction-trace cache.
- Mock suites cover ROM allowlisting, bounded ZIP/CUE handling, private
  settings, session isolation, exact frame/input semantics, fail-closed
  capture, breakpoints, watches, tracing, CDL metadata, opt-in writes,
  protocol negotiation, contracts, persistence, jobs, and cancellation.
- `uv lock --check` and `git diff --check` pass.
- Targeted evidence now recorded: 16 MiB CDL worst-path bridge/export probes
  (`/tmp/opencode/cdl-worst-path.json`), six-repetition RE performance baseline
  (`/tmp/opencode/re-performance-baseline.json`), and five rounds of eight
  sessions advancing 300 frames each (`/tmp/opencode/eight-session-load.json`).
- Not executed: universal commercial-ROM determinism, SPC runtime tracing,
  auth-race/second-connector/replayed-`READY` negative tests, direct Lua write
  denial, 10,000-call leak tests, release publication, and external Cloudflare
  audit.

## Independent review

- A11 final testing report: `docs/final/A11-final-report.md`.
- A11 revalidation addendum: `docs/final/A11-revalidation.md`.
- A12 final architecture/security report (historical, BLOCKED 74/100 while
  A12-04 was still open): `docs/final/A12-final-report.md`.
- A11 post-fix revalidation: `docs/final/A11-post-fix-revalidation.md` —
  historical INCOMPLETE 88/100; its addendum records INCOMPLETE 95/100.
  Stale documentation was one of its findings and is reconciled here.
- A12 post-fix revalidation: `docs/final/A12-revalidation.md` — historical
  BLOCKED 74/100; its addendum records A12-03 CLOSED at 93/100 with no
  open High. The Medium queued-job pruning issue it found has since been fixed
  in source.
- Historical baseline and interim hardening material remain under
  `docs/baseline/` and `docs/reviews/`; where those records are stale,
  `docs/VALIDATION_REPORT.md` and `docs/REQUIREMENTS_TRACEABILITY.md` are
  authoritative. Publishing and human sign-off are deleted requirements, not
  pending gates.

## Change summary

Added the Python `mesen_re` analysis stack, 43 MCP tools, contract-backed
results and evidence, instruction tracing, persistent projects/symbols/jobs,
Docker stdio deployment, a synthetic test-ROM generator, and the final
documentation set. Modified the server integration, Makefile, version identity,
lockfile, README, AGENTS, skills, and bridge hardening. No ROM, emulator
binary, save state, analysis database, capture, or game asset was committed.
