# Engineering report

Generated on 2026-11-25 after the integrated verification run. This file is a static record; `docs/make-targets.md` is generated from the Makefile.

## Capability manifest

- Single Python 3.11+ stdio MCP service with a Lua bridge; no application package manifest or Docker deployment in this repository.
- `uv` + `pyproject.toml` + `uv.lock` provide reproducible developer tooling (coverage, Ruff, mypy, Bandit, pip-audit).
- MesenCE is installed separately by `scripts/install_mesen.py`; its version is not pinned by `uv.lock`, and its archive checksum comes from the same GitHub release metadata.
- `pyproject.toml` version `0.1.0` is development metadata aligned with the MCP `serverInfo` version; no release publication policy exists.
- Detailed decisions are in `docs/make-capabilities.json`.

## Recipe evidence

| Recipe group | Status | Evidence |
|---|---|---|
| `help`, `doc` | PASS | Deterministic generated target reference verified by matching SHA-256 before/after `make doc`; narrow-width and `NO_COLOR` help exercised in tests. |
| `clean`, `setup`, `reset` | PASS via `all` | Cleanup symlink safety tested directly and through a disposable Makefile copy; existing Mesen installation retained during setup. |
| `build` | PASS | `make -j4 all` completed syntax compilation. |
| `unit-test`, `ui-test`, `coverage`, `test` | PASS | 85 `src/` tests and 27 `tests/` tests passed; UI correctly N/A; coverage ran both suites and enforced the threshold. |
| `lint`, `typecheck`, `static`, `quality` | PASS | Locked Ruff and mypy checks completed with no findings. |
| `sca`, `sast`, `ast` | PASS | pip-audit found no known vulnerabilities in locked development dependencies; Bandit found no medium/high Python findings. |
| `all` | PASS | `make -j4 all` exit 0 with deterministic stage order. |
| `version` | PASS | `0.1.0`. |
| `major`, `minor`, `patch`, `release`, `audit` | BLOCKED (2) | No release policy/infrastructure or verified sandboxed Cloudflare audit runtime; no external mutation attempted. |
| `dev` | N/A | No genuine hot-reload mode. |
| `start` | PASS-smoke | A synthetic `initialize` JSON-RPC request returned the expected protocol response. |
| `stop`, `restart` | BLOCKED (2) | The MCP client owns the stdio server process; no unsafe process matching is used. |
| `update` | PASS-preview | `make -n update` exited 0 with no writes to `uv.lock`, `pyproject.toml`, or `.venv`; independently verified. Real dependency update not run. |
| Docker targets | N/A | No Dockerfile or Compose service in this repository. |

## Coverage

`make coverage` and the final `make -j4 all` produced:

- `src/server.py`: 92.86%
- `scripts/make_help.py`: 98.72%
- `scripts/clean.py`: 86.11%
- Total production Python lines: **93.86%** (1140 statements, 70 missed)
- Enforced floor: 91% via `[tool.coverage.report] fail_under`

No emulator integration or Lua execution is represented by the Python coverage figure.

## Validation and negative tests

- Functional: `make -j4 all`, `make coverage`, `make quality`, `make ast`, `make doc`, `make version`, and a piped `make start` initialize request.
- Negative: failed build, failed unit test, missing uv, failed coverage prerequisite, symlinked cleanup paths, symlink preservation of outside files, non-generated documentation overwrite, invalid help widths, malformed release metadata, archive path traversal, untrusted redirects, bad checksums, and unresponsive emulator sessions (mocked).
- `uv lock --check --offline`, `git diff --check`, and JSON validation of `docs/make-capabilities.json` passed.
- Not executed: real emulator gameplay integration (no ROM), actual dependency upgrade, release publication, real Cloudflare agent audit, Docker lifecycle (Docker is not used here).

## Independent review

Six-agent workflow used five specialists plus coordinator. Specialists independently reviewed other owners' implementations. Findings and dispositions:

- High: tests could write to the user's default Mesen state directory or an unrelated sibling file — fixed by isolating state and using a second temporary directory.
- High: `clean` could follow a symlinked `__pycache__` — replaced with `scripts/clean.py`, which refuses symlinked paths; direct and disposable-Make regression tests added.
- High: `make -n update` could execute because `$(MAKE)` appeared on a mutating recipe line — split into separate lines; independent verification confirmed no writes.
- Medium: lockfile declared dependencies while `sca` reported N/A — real hashed-lock pip-audit check added.
- Medium: `tests/` and help/installer code were outside coverage — both test directories and production scripts included; coverage gate enforced.
- Medium: capability manifest and generated target reference were stale — both regenerated and updated.
- Medium: help did not label blocked targets accurately — annotations now state BLOCKED/N/A explicitly.
- Low: help width/color and documentation accuracy checks strengthened; generated documentation hash is stable.
- Disclosed limitation: no verified sandboxed, programmatically invocable Cloudflare security-audit-skill runtime exists here, so `audit` remains BLOCKED; Lua source is outside Bandit's Python-only scope; emulator archive checksum is not independent provenance verification.

All actionable critical and high findings were remediated and revalidated. Remaining limitations are capability/blocked-status disclosures rather than hidden failures.

## Change summary

Added: `pyproject.toml`, `uv.lock`, `Makefile`, `.github/workflows/ci.yml`, `CONTRIBUTING.md`, `scripts/clean.py`, `tests/`, `src/test_install_mesen.py`, and documentation under `docs/`.

Modified: `.gitignore`, `README.md`, `src/server.py`, `src/test_server.py`.

Manual prerequisites: Python 3.11+, `uv`; network access for first MesenCE download, locked tool installation, and pip-audit advisories. Release/audit remain blocked until their infrastructure and authorisation are defined.
