"""Internal SQLite primitives for the managed analysis store.

Every connection is short lived: one connection per public operation.  Writers
use ``BEGIN IMMEDIATE`` so concurrent callers serialise at the database rather
than racing a deferred-transaction upgrade.  WAL keeps readers from blocking the
writer, and a busy timeout absorbs brief contention.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping

from ..contracts import hash_canonical
from ..errors import AnalysisError

# Independent from contract record schema versions: this counts database layouts.
# Version 1 is the initial layout and intentionally matches contracts.SCHEMA_VERSION.
DB_SCHEMA_VERSION = 1
BUSY_TIMEOUT_MS = 10_000

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class RevisionConflict(AnalysisError):
    """An optimistic-concurrency check failed for a symbol revision."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__("revision_conflict", message, details=details)


def invalid(message: str, **details: Any) -> AnalysisError:
    return AnalysisError("invalid_arguments", message, details=details)


def missing_project(project_id: str) -> AnalysisError:
    return AnalysisError(
        "missing_analysis_project",
        f"analysis project not found: {project_id}",
        details={"project_id": project_id},
    )


def backend_failure(message: str, **details: Any) -> AnalysisError:
    return AnalysisError("backend_failure", message, details=details)


def require_text(value: Any, label: str, *, max_length: int = 1024) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise invalid(f"{label} must be a non-empty string without NUL bytes")
    if len(value) > max_length:
        raise invalid(f"{label} is too long", limit=max_length)
    return value


def require_identifier(value: Any, label: str) -> str:
    return require_text(value, label, max_length=256)


def require_sha256(value: Any, label: str) -> str:
    text = require_text(value, label, max_length=64)
    if not _SHA256_RE.fullmatch(text):
        raise invalid(f"{label} must be a 64-character hexadecimal SHA-256")
    return text.lower()


def require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise invalid(f"{label} must be an integer >= {minimum}")
    return value


def json_dump(value: Any, label: str) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    except (TypeError, ValueError) as exc:
        raise invalid(f"{label} must be JSON serializable") from exc


def json_load(text: str, label: str) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError) as exc:
        raise backend_failure(f"stored {label} is not valid JSON") from exc


def json_clone(value: Any) -> Any:
    """Deep-copy through JSON so callers cannot mutate stored state by reference."""
    return json_load(json_dump(value, "value"), "value")


def canonical_component(value: Any) -> dict[str, Any]:
    """Encode one cache-key component without conflating raw strings and JSON."""
    if isinstance(value, Mapping) or isinstance(value, (list, tuple)):
        return {"encoding": "json", "sha256": hash_canonical(json_clone(value))}
    if value is None:
        return {"encoding": "missing"}
    if isinstance(value, bool):
        return {"encoding": "raw", "value": value}
    if isinstance(value, (str, int, float)):
        return {"encoding": "raw", "value": value}
    raise invalid("cache-key component must be JSON-compatible")


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(
        str(db_path),
        timeout=BUSY_TIMEOUT_MS / 1000,
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield conn
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    else:
        conn.execute("COMMIT")


_MIGRATIONS: dict[int, tuple[str, ...]] = {
    1: (
        """CREATE TABLE IF NOT EXISTS schema_meta (
               key TEXT PRIMARY KEY,
               value TEXT NOT NULL
           )""",
        """CREATE TABLE IF NOT EXISTS projects (
               id TEXT PRIMARY KEY,
               rom_sha256 TEXT NOT NULL,
               console TEXT NOT NULL,
               metadata_json TEXT NOT NULL,
               state_json TEXT NOT NULL,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
           )""",
        """CREATE TABLE IF NOT EXISTS snapshots (
               id TEXT PRIMARY KEY,
               project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
               inputs_json TEXT NOT NULL,
               input_hash TEXT NOT NULL,
               evidence_json TEXT NOT NULL,
               note TEXT,
               cache_key TEXT NOT NULL,
               created_at TEXT NOT NULL
           )""",
        "CREATE INDEX IF NOT EXISTS snapshots_project_idx ON snapshots(project_id, created_at, id)",
        "CREATE INDEX IF NOT EXISTS snapshots_cache_idx ON snapshots(project_id, cache_key)",
        """CREATE TRIGGER IF NOT EXISTS snapshots_immutable
               BEFORE UPDATE ON snapshots
               BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END""",
        """CREATE TABLE IF NOT EXISTS symbols (
               id TEXT PRIMARY KEY,
               project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
               kind TEXT NOT NULL,
               name TEXT NOT NULL,
               cpu TEXT,
               address TEXT,
               space TEXT,
               value_json TEXT,
               comment TEXT,
               evidence_json TEXT NOT NULL,
               metadata_json TEXT NOT NULL,
               revision INTEGER NOT NULL,
               origin TEXT NOT NULL,
               manual_fields_json TEXT NOT NULL,
               updated_at TEXT NOT NULL
           )""",
        "CREATE INDEX IF NOT EXISTS symbols_project_idx ON symbols(project_id, id)",
        """CREATE TABLE IF NOT EXISTS artifacts (
               artifact_id TEXT PRIMARY KEY,
               project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
               kind TEXT NOT NULL,
               media_type TEXT NOT NULL,
               relative_path TEXT NOT NULL UNIQUE,
               sha256 TEXT NOT NULL,
               size INTEGER NOT NULL,
               metadata_json TEXT NOT NULL,
               created_at TEXT NOT NULL
           )""",
        "CREATE INDEX IF NOT EXISTS artifacts_project_idx ON artifacts(project_id, artifact_id)",
        """CREATE TABLE IF NOT EXISTS jobs (
               id TEXT PRIMARY KEY,
               project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
               kind TEXT NOT NULL,
               status TEXT NOT NULL,
               payload_json TEXT NOT NULL,
               result_json TEXT,
               error_json TEXT,
               cancel_requested INTEGER NOT NULL DEFAULT 0,
               revision INTEGER NOT NULL DEFAULT 1,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
           )""",
        "CREATE INDEX IF NOT EXISTS jobs_project_idx ON jobs(project_id, id)",
    ),
}


def initialize(db_path: Path, lock: threading.RLock) -> None:
    """Create or migrate the schema.  Safe to call from several store instances."""
    with lock:
        with closing(connect(db_path)) as conn:
            # WAL is a persistent database property: set it before any transaction.
            mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                raise backend_failure("could not enable SQLite WAL journal mode")
            with transaction(conn):
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                row = conn.execute(
                    "SELECT value FROM schema_meta WHERE key = 'schema_version'"
                ).fetchone()
                current = int(row[0]) if row is not None else 0
                if current > DB_SCHEMA_VERSION:
                    raise backend_failure(
                        "database schema is newer than this store",
                        found=current,
                        supported=DB_SCHEMA_VERSION,
                    )
                for version in range(current + 1, DB_SCHEMA_VERSION + 1):
                    for statement in _MIGRATIONS[version]:
                        conn.execute(statement)
                    conn.execute(
                        "INSERT INTO schema_meta(key, value) VALUES('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (str(version),),
                    )
                conn.execute(f"PRAGMA user_version = {DB_SCHEMA_VERSION}")
