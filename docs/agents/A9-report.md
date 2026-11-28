# A9 report — persistence, symbols and artifacts

Status: implemented and unit-tested. Owner: A9. Shared contract files were
imported only; `src/server.py`, `src/bridge.lua`, `src/mesen_re/contracts.py`,
`src/mesen_re/errors.py` and `docs/CONTRACTS.md` were not modified.

## Files owned

* `src/mesen_re/storage/__init__.py` — public exports.
* `src/mesen_re/storage/_sqlite.py` — connection/transaction primitives, schema
  and migrations, error and validation helpers.
* `src/mesen_re/storage/cache.py` — deterministic cache-key derivation.
* `src/mesen_re/storage/store.py` — `ProjectStore` and all APIs.
* `tests/unit/test_persistence.py` — 34 unit tests.
* `tests/unit/__init__.py` — makes the new test directory discoverable.
* `docs/agents/A9-report.md` — this report.

## Managed directory and database

`ProjectStore(root)` resolves and creates `root` itself as the managed state
directory. No public method accepts a path for a record: callers supply IDs and
JSON-compatible data only.

```
<root>/analysis.sqlite3
<root>/artifacts/<safe-kind>/<art_<uuid>>.bin
```

Every operation opens its own `sqlite3.Connection` with:

* `busy_timeout = 10000` ms, `foreign_keys = ON`, `synchronous = NORMAL`;
* WAL journal mode set once during initialisation (persistent database property);
* an explicit `BEGIN IMMEDIATE` / `COMMIT` for writes and `BEGIN` for consistent
  multi-statement reads; rollback on any exception.

A per-instance `RLock` serialises concurrent schema initialisation. Multiple
`ProjectStore` instances pointed at the same root were tested concurrently.

Schema versioning uses `schema_meta('schema_version')` plus `PRAGMA user_version`.
Version 1 is the initial layout (`DB_SCHEMA_VERSION = 1`); migrations are an
ordered tuple of `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` /
`CREATE TRIGGER IF NOT EXISTS` statements applied inside one transaction, so a
newer database is rejected with `backend_failure` instead of being downgraded or
silently altered.

| Table | Purpose | Key constraints |
| --- | --- | --- |
| `projects` | ROM hash, console, metadata, mutable state | `id` primary key; timestamps |
| `snapshots` | JSON inputs, contract `input_hash`, evidence, note, cache key | FK to projects `ON DELETE CASCADE`; SQLite trigger aborts any `UPDATE` |
| `symbols` | contract fields, revision, origin, manual-field markers | FK cascade; indexed by project/id |
| `artifacts` | contract `ArtifactReference` columns | FK cascade; unique relative path; indexed by project |
| `jobs` | status, payload/result/error JSON, cancellation flag, revision | FK cascade; indexed by project |

Snapshots are immutable at the SQL level as well as by API omission. Returned
dictionaries are deep copies, so caller mutation cannot affect stored data.

## APIs

`from mesen_re.storage import ProjectStore, RevisionConflict, cache_key, ...`

### Projects

* `create_project(rom_sha256, *, console, metadata=None, project_id=None) -> dict`
* `get_project(project_id) -> dict`
* `list_projects(*, filters=None, offset=0, limit=100) -> dict` — filters:
  `rom_sha256`, `console`; returns a contract `Page`.
* `update_project_state(project_id, state: Mapping) -> dict`
* `delete_project(project_id) -> dict` — explicit and irreversible; cascades to
  all child rows and unlinks only the artifact files recorded for that project.

Project dicts use `schema: "AnalysisProject"`, `schema_version`, `id`,
`rom_sha256`, `console`, `metadata`, `state`, and UTC ISO-8601 timestamps.
A missing project raises `AnalysisError("missing_analysis_project")`.

### Snapshots and cache keys

* `create_snapshot(project_id, inputs, evidence=None, note=None) -> dict`
* `get_snapshot(project_id, snapshot_id) -> dict`
* `list_snapshots(project_id, *, offset=0, limit=100) -> dict`
* `compare_snapshots(project_id, a, b) -> dict`

Records come from `contracts.snapshot(...)` with two added fields, `cache_key`
and `created_at`. Comparison is deterministic: sorted changed input keys with
presence flags and both values, canonical-hash equality flags for inputs, cache
key and note, plus evidence added/removed by canonical evidence hash.

`cache_key(*, rom_sha256, cpu_state, memory_snapshot_hash, cartridge_mapping,
decoder_version, analysis_config) -> str` hashes a version-tagged canonical JSON
object containing all six components. Mappings/lists are hashed as JSON; raw
scalars are wrapped as `{"encoding": "raw", ...}` so `"unknown"` cannot collide
with a JSON object; absent components are `{"encoding": "missing"}`.
`cache_key_from_inputs(rom_sha256, inputs)` derives the same key from a snapshot
inputs mapping. `create_snapshot` stores the key computed from the project ROM
hash and the snapshot inputs. Keys contain no wall-clock or session data.

### Symbols

* `create_symbol(project_id, *, kind, name, cpu=None, address=None, space=None,
  value=None, comment=None, evidence_records=None, metadata=None,
  origin="user", revision=1, manual_fields=None, symbol_id=None) -> dict`
* `get_symbol(project_id, symbol_id) -> dict`
* `update_symbol(project_id, symbol_id, expected_revision, *, changes=None,
  origin="user") -> dict`
* `delete_symbol(project_id, symbol_id, expected_revision) -> dict`
* `list_symbols(project_id, *, filters=None, offset=0, limit=100) -> dict` —
  filters: `kind`, `cpu`, `name`, `name_contains`, `address`, `space`, `origin`,
  `min_revision`.
* `bulk_update_symbols(project_id, updates, *, origin="automated",
  preserve_manual=True) -> dict` (alias: `update_symbols_bulk`)
* `import_symbols(project_id, payload, *, origin="automated",
  preserve_manual=True, on_conflict="update"|"skip"|"error",
  overwrite_revisions=False) -> dict`
* `export_symbols(project_id, *, filters=None) -> str`

Records come from `contracts.symbol(...)` plus `project_id`, `origin`,
`manual_fields` and `updated_at`. Addresses are canonicalised through
`contracts.parse_address`. Optimistic concurrency is mandatory for update and
delete: a mismatched `expected_revision` raises `RevisionConflict`, a
`AnalysisError` subclass with `code == "revision_conflict"` and
`details = {symbol_id, expected_revision, actual_revision}`.

Manual annotation preservation: a user-origin write marks explicitly supplied
`name`, `comment`, and `metadata.<key>` entries in `manual_fields`. Automated
updates (including imports and bulk updates) strip those fields and restore the
manual metadata keys from the stored record; all other analysis fields may be
refreshed. Passing `origin="user"` deliberately changes annotations.

Bulk updates and imports are single `BEGIN IMMEDIATE` transactions: any conflict
or validation error rolls back *all* records. Canonical interchange is a
versioned JSON object:

```json
{"schema": "SymbolBundle", "schema_version": 1, "contract_version": "1.0.0",
 "project_id": "...", "symbols": [/* contract Symbol records sorted by id */]}
```

It uses `contracts.json_dumps` (sorted keys, compact separators, ASCII) and has
no timestamps, so export → import → export is byte-identical. The import
`revision` field is the *expected local* revision; a successful update increments
the local revision and does not copy the remote one. `overwrite_revisions=True`
bypasses that check while keeping monotonic local revisions.

**External format adapters: none implemented.** There is no verified external
symbol format specification in this repository, so no lossy `.sym`/IDA/Ghidra
adapter is shipped. The canonical JSON bundle is lossless for records produced
by this store (including manual markers and origin). External adapters would
need a verified spec and an explicit lossiness note before being added.

### Artifacts

* `write_artifact(project_id, kind, content: bytes, *, media_type,
  metadata=None) -> dict` — returns `contracts.artifact_ref(...)`.
* `read_artifact(project_id, artifact_id) -> bytes`
* `get_artifact(project_id, artifact_id) -> dict`, `list_artifacts(project_id,
  *, offset=0, limit=100) -> dict`

`kind` is sanitised to `[a-z0-9_-]`; the filename is a generated
`<artifact_id>.bin`, never caller-supplied. The file is created with
`O_CREAT|O_EXCL` and mode `0600`, flushed and fsynced before the DB row is
inserted; a failed insert unlinks the file. `read_artifact` looks up the row by
`(project_id, artifact_id)`, rejects absolute/`..`/`.`/backslash paths, checks
`Path.resolve()` containment under `artifacts/`, `lstat`s every component to
reject symlinks, opens with `O_NOFOLLOW`, and verifies SHA-256 and byte length
against the row. `delete_project` unlinks recorded files only after the
transaction commits.

### Jobs

* `create_job(project_id, *, kind, payload=None, job_id=None) -> dict`
* `get_job`, `list_jobs(project_id, *, filters=None, offset=0, limit=100)` —
  filters: `kind`, `status`, `cancel_requested`.
* `update_job(project_id, job_id, *, status=None, payload=None, result=None,
  error=None, cancel_requested=None, expected_revision=None) -> dict`
* `request_cancel(project_id, job_id) -> dict`, `is_cancelled(project_id,
  job_id) -> bool`

Statuses are `queued`, `running`, `succeeded`, `failed`, `cancelled`.
`cancel_requested` is an idempotent cooperative flag: workers must read it and
stop themselves; the store never kills a task. An optional `expected_revision`
gives job updates the same conflict protection as symbols.

## Isolation and errors

Child records are always addressed through their `project_id`; looking up an ID
under the wrong project cannot reveal it. Different store roots are different
databases and different artifact directories. Failures use
`mesen_re.errors.AnalysisError` codes from the shared contract:
`invalid_arguments`, `missing_analysis_project`, `revision_conflict`,
`resource_limit_exceeded`, and `backend_failure` (corrupt stored JSON, missing
or tampered artifact files, unsupported schema version).

A10's tool schemas use the name `analysis_id`; A0/A10 adapters must map that to
this API's `project_id` and wrap results with `contracts.tool_result`. No server
or tool-schema code was edited by A9.

## Validation performed

* `PYTHONPATH=src:. python -m unittest tests.unit.test_persistence -v` —
  **34 tests, all passing**. Coverage: project lifecycle and cascade, root and
  schema validation, immutability (including a direct SQL `UPDATE` rejection),
  cache-key sensitivity and missing-component encoding, snapshot comparison,
  symbol CRUD/filters/revision conflicts/manual preservation/bulk rollback/
  import round-trip and validation, artifact write/read/digest/path-symlink/
  traversal/failed-insert cleanup, job lifecycle/cancellation/revision,
  interrupted-transaction consistency, parallel writers through shared and
  separate store instances, and concurrent conflicting updates (exactly one
  winner).
* `ruff check --select E4,E7,E9,F` and `ruff check --select B` on all owned
  Python files — clean.
* `mypy --follow-imports=silent --ignore-missing-imports src/mesen_re/storage`
  — clean.
* Targeted coverage of `src/mesen_re/storage/*` — **94.33%**
  (`_sqlite.py` 93.88%, `store.py` 94.25%).

The repository-wide suite was still being edited by other agents during this
work; unrelated in-progress decoder tests had failures, so no claim is made
about the whole-suite result. My test module passes both alone and under
`unittest discover -s tests -p 'test_persistence.py'`.

## Limitations and handoff notes

* Only schema version 1 exists; there is no downgrade path. Future layouts must
  append a migration tuple entry and bump `DB_SCHEMA_VERSION`.
* There is no `session` column. Isolation is by managed root and `project_id`;
  A10/A0 must give separate roots (or separate project IDs) to separate
  sessions/tenants and must not reuse one project across unrelated sessions.
* Artifacts have no result-cache table: `cache_key` identifies inputs, but the
  store does not memoise analysis outputs. A crash between file creation and DB
  commit can leave an orphan `.bin` file that is inaccessible through the API;
  no automatic garbage collection is performed.
* Job cancellation and deadline enforcement stay with the job runner. This
  store only records flags and state transitions.
* `export_symbols` caps output at 1000 symbols (`resource_limit_exceeded`);
  callers should filter or paginate via `list_symbols`.
* SQLite/WAL assumes a local filesystem. Network filesystems and multiple OS
  processes with incompatible SQLite builds are out of scope.
* `lstat` followed by `open(O_NOFOLLOW)` narrows but does not eliminate
  filesystem TOCTOU races if an attacker can mutate the managed artifacts
  directory concurrently; the directory must remain owner-controlled.
* Timestamps are wall-clock bookkeeping only and never enter cache keys,
  comparisons, or exported bundles.
