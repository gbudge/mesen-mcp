"""Transactional, SQLite-backed persistence for reverse-engineering analysis.

All paths are derived from the store root supplied by the caller; tool arguments
only carry identifiers and JSON-compatible data.  Public methods open their own
connection and use explicit transactions, so a store instance is safe to share
between threads.

Dynamic SQL fragments are assembled only from fixed local allowlists; every
caller-supplied value uses a ``?`` parameter. The resulting ``nosec B608``
annotations are limited to those reviewed statements.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import threading
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..contracts import (
    CONTRACT_VERSION,
    SCHEMA_VERSION,
    ContractError,
    artifact_ref,
    hash_canonical,
    json_dumps,
    paginate,
    parse_address,
    snapshot as snapshot_record,
    symbol as symbol_record,
)
from ..errors import AnalysisError
from ._sqlite import (
    RevisionConflict,
    backend_failure,
    connect,
    initialize,
    invalid,
    json_clone,
    json_dump,
    json_load,
    missing_project,
    require_identifier,
    require_int,
    require_sha256,
    require_text,
    transaction,
)
from .cache import cache_key_from_inputs

JOB_STATUSES = frozenset({"queued", "running", "succeeded", "failed", "cancelled", "timeout"})
ORIGINS = frozenset({"user", "automated"})
CONFLICT_MODES = frozenset({"update", "skip", "error"})
SYMBOL_EDIT_FIELDS = frozenset(
    {"kind", "name", "cpu", "address", "space", "value", "comment", "evidence_records", "metadata"}
)
# Only these user-owned fields survive an automated re-analysis.  Other fields
# (address, value, evidence, ...) are analysis results and may be refreshed.
MANUAL_ANNOTATION_FIELDS = frozenset({"name", "comment"})
SYMBOL_FIELDS = SYMBOL_EDIT_FIELDS | {"revision", "origin", "manual_fields", "id"}
# Canonical bundles carry the contract envelope; it is validated but not a field.
SYMBOL_ENVELOPE_FIELDS = frozenset({"schema", "schema_version", "evidence"})
_KIND_RE = re.compile(r"[^a-z0-9_-]+")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _as_json(value: Any, label: str) -> Any:
    return json_load(json_dump(value, label), label)


def _as_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise invalid(f"{label} must be an object")
    return dict(_as_json(value, label))


def _optional_text(value: Any, label: str, *, max_length: int = 4096) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or "\x00" in value:
        raise invalid(f"{label} must be a string or null")
    if len(value) > max_length:
        raise invalid(f"{label} is too long", limit=max_length)
    return value


def _validate_filters(filters: Any, allowed: frozenset[str]) -> dict[str, Any]:
    if filters is None:
        return {}
    values = _as_mapping(filters, "filters")
    unknown = set(values) - allowed
    if unknown:
        raise invalid("unsupported filter keys", keys=sorted(unknown))
    return values


def _manual_markers(fields: Mapping[str, Any], origin: str) -> dict[str, bool]:
    if origin != "user":
        return {}
    markers = {key: True for key in fields if key in MANUAL_ANNOTATION_FIELDS}
    for key in fields.get("metadata", {}):
        markers[f"metadata.{key}"] = True
    return dict(sorted(markers.items()))


def _symbol_fields(values: Any, *, label: str = "symbol", allow_id: bool = False) -> dict[str, Any]:
    """Validate and normalise symbol input fields without touching the database."""
    if not isinstance(values, Mapping):
        raise invalid(f"{label} must be an object")
    if "evidence" in values:
        values = dict(values)
        if "evidence_records" in values:
            raise invalid(f"{label} has both evidence and evidence_records")
        values["evidence_records"] = values.pop("evidence")
    permitted = (SYMBOL_FIELDS if allow_id else SYMBOL_FIELDS - {"id"}) | SYMBOL_ENVELOPE_FIELDS
    unknown = set(values) - permitted
    if unknown:
        raise invalid(f"{label} has unsupported fields", keys=sorted(unknown))
    if values.get("schema", "Symbol") != "Symbol" or values.get(
        "schema_version", SCHEMA_VERSION
    ) != SCHEMA_VERSION:
        raise invalid(f"{label} has an unsupported contract envelope")
    result: dict[str, Any] = {}
    if "id" in values:
        result["id"] = require_identifier(values["id"], "symbol id")
    if "kind" in values:
        result["kind"] = require_text(values["kind"], "symbol kind", max_length=256)
    if "name" in values:
        result["name"] = require_text(values["name"], "symbol name", max_length=512)
    if "cpu" in values:
        result["cpu"] = _optional_text(values["cpu"], "symbol cpu", max_length=64)
    if "address" in values:
        raw = values["address"]
        if raw is None:
            result["address"] = None
        else:
            try:
                result["address"] = f"0x{parse_address(raw):X}"
            except ContractError as exc:
                raise invalid(f"invalid symbol address: {exc}") from exc
    if "space" in values:
        result["space"] = _optional_text(values["space"], "symbol space", max_length=64)
    if "value" in values:
        raw = values["value"]
        if raw is not None and not isinstance(raw, (str, int, bool)):
            raise invalid("symbol value must be a string, integer, boolean, or null")
        result["value"] = raw
    if "comment" in values:
        result["comment"] = _optional_text(values["comment"], "symbol comment")
    if "evidence_records" in values:
        records = values["evidence_records"]
        if records is None:
            records = []
        if not isinstance(records, Sequence) or isinstance(records, (str, bytes, bytearray)):
            raise invalid("symbol evidence_records must be an array")
        result["evidence_records"] = [
            _as_mapping(item, "evidence record") for item in records
        ]
    if "metadata" in values:
        result["metadata"] = _as_mapping(values["metadata"], "symbol metadata")
    if "revision" in values:
        result["revision"] = require_int(values["revision"], "symbol revision", minimum=1)
    if "origin" in values:
        origin = values["origin"]
        if origin not in ORIGINS:
            raise invalid("symbol origin must be 'user' or 'automated'")
        result["origin"] = origin
    if "manual_fields" in values:
        raw = values["manual_fields"]
        if isinstance(raw, Mapping):
            entries = {str(key): bool(flag) for key, flag in raw.items()}
        elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)):
            entries = {str(key): True for key in raw}
        else:
            raise invalid("manual_fields must be an object or array of field names")
        result["manual_fields"] = dict(sorted(entries.items()))
    return result


def _preserve_manual(existing: Mapping[str, Any], changes: Mapping[str, Any]) -> dict[str, Any]:
    """Strip user-owned fields from an automated update."""
    markers = json_load(existing["manual_fields_json"], "manual_fields")
    kept = {key: value for key, value in changes.items() if not markers.get(key)}
    if "metadata" in kept:
        metadata = dict(kept["metadata"])
        old_metadata = json_load(existing["metadata_json"], "metadata")
        for marker, is_manual in markers.items():
            if is_manual and marker.startswith("metadata."):
                key = marker.split(".", 1)[1]
                if key in old_metadata:
                    metadata[key] = old_metadata[key]
                else:
                    metadata.pop(key, None)
        kept["metadata"] = metadata
    return kept


def _row_values(fields: Mapping[str, Any], existing: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build the full column set for an insert or a revisioned update."""
    json_columns = {
        "value": "value_json",
        "evidence_records": "evidence_json",
        "metadata": "metadata_json",
        "manual_fields": "manual_fields_json",
    }

    def current(key: str, default: Any = None) -> Any:
        if key in fields:
            return fields[key]
        if existing is None:
            return default
        column = json_columns.get(key, key)
        raw = existing[column]
        if column in json_columns.values():
            return json_load(raw, key) if raw is not None else default
        return raw

    evidence = current("evidence_records", [])
    metadata = current("metadata", {})
    manual_fields = dict(current("manual_fields", {}))
    values = {
        "kind": current("kind"),
        "name": current("name"),
        "cpu": current("cpu"),
        "address": current("address"),
        "space": current("space"),
        "value_json": None if current("value") is None else json_dump(current("value"), "symbol value"),
        "comment": current("comment"),
        "evidence_json": json_dump(evidence, "evidence_records"),
        "metadata_json": json_dump(metadata, "symbol metadata"),
        "revision": current("revision", 1),
        "origin": current("origin", "user"),
        "manual_fields_json": json_dump(dict(sorted(manual_fields.items())), "manual_fields"),
    }
    if "manual_fields" not in fields:
        markers = _manual_markers(fields, values["origin"])
        if existing is None or values["origin"] == "user":
            manual_fields.update(markers)
            values["manual_fields_json"] = json_dump(dict(sorted(manual_fields.items())), "manual_fields")
    return values


class ProjectStore:
    """A managed state directory with SQLite metadata and contained artifacts."""

    def __init__(self, root: str | Path) -> None:
        try:
            resolved = Path(root).expanduser().resolve()
        except (OSError, TypeError, ValueError) as exc:
            raise invalid("root must be a filesystem path") from exc
        if resolved.exists() and not resolved.is_dir():
            raise invalid("root must be a directory")
        resolved.mkdir(parents=True, exist_ok=True)
        self.root: Path = resolved
        self.db_path: Path = resolved / "analysis.sqlite3"
        self.artifacts_dir: Path = resolved / "artifacts"
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self._init_lock = threading.RLock()
        initialize(self.db_path, self._init_lock)

    def _connect(self) -> Any:
        return connect(self.db_path)

    def _ensure_project(self, conn: Any, project_id: str) -> Any:
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        if row is None:
            raise missing_project(project_id)
        return row

    # ---------------------------------------------------------------- projects

    @staticmethod
    def _project_dict(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "schema": "AnalysisProject",
            "schema_version": SCHEMA_VERSION,
            "id": row["id"],
            "rom_sha256": row["rom_sha256"],
            "console": row["console"],
            "metadata": json_load(row["metadata_json"], "project metadata"),
            "state": json_load(row["state_json"], "project state"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_project(
        self,
        rom_sha256: str,
        *,
        console: str,
        metadata: Mapping[str, Any] | None = None,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        digest = require_sha256(rom_sha256, "rom_sha256")
        console_text = require_text(console, "console", max_length=128)
        meta = _as_mapping(metadata or {}, "metadata")
        new_id = require_identifier(project_id, "project_id") if project_id else _new_id("proj")
        timestamp = _now()
        with closing(self._connect()) as conn, transaction(conn):
            try:
                conn.execute(
                    "INSERT INTO projects(id, rom_sha256, console, metadata_json, state_json, "
                    "created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
                    (
                        new_id,
                        digest,
                        console_text,
                        json_dump(meta, "metadata"),
                        json_dump({}, "state"),
                        timestamp,
                        timestamp,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise invalid("project id already exists") from exc
            row = self._ensure_project(conn, new_id)
            return self._project_dict(row)

    def get_project(self, project_id: str) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            return self._project_dict(self._ensure_project(conn, require_identifier(project_id, "project_id")))

    def list_projects(
        self,
        *,
        filters: Mapping[str, Any] | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        values = _validate_filters(filters, frozenset({"rom_sha256", "console"}))
        clauses: list[str] = []
        args: list[Any] = []
        if "rom_sha256" in values:
            clauses.append("rom_sha256 = ?")
            args.append(require_sha256(values["rom_sha256"], "rom_sha256"))
        if "console" in values:
            clauses.append("console = ?")
            args.append(require_text(values["console"], "console", max_length=128))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT * FROM projects{where} ORDER BY created_at, id", tuple(args)  # nosec B608
            ).fetchall()
        return paginate([self._project_dict(row) for row in rows], offset, limit)

    def update_project_state(self, project_id: str, state: Mapping[str, Any]) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        value = _as_mapping(state, "state")
        with closing(self._connect()) as conn, transaction(conn):
            self._ensure_project(conn, identifier)
            cursor = conn.execute(
                "UPDATE projects SET state_json = ?, updated_at = ? WHERE id = ?",
                (json_dump(value, "state"), _now(), identifier),
            )
            if cursor.rowcount != 1:
                raise backend_failure("project state update affected no rows")
            return self._project_dict(self._ensure_project(conn, identifier))

    def delete_project(self, project_id: str) -> dict[str, Any]:
        """Explicit, irreversible deletion.  Cascades to every child record."""
        identifier = require_identifier(project_id, "project_id")
        with closing(self._connect()) as conn, transaction(conn):
            self._ensure_project(conn, identifier)
            paths = [
                row["relative_path"]
                for row in conn.execute(
                    "SELECT relative_path FROM artifacts WHERE project_id = ?", (identifier,)
                )
            ]
            conn.execute("DELETE FROM projects WHERE id = ?", (identifier,))
        removed = 0
        for relative in paths:
            try:
                target = self._artifact_path(relative, check_symlinks=False)
                if target.is_file() or target.is_symlink():
                    target.unlink()
                    removed += 1
            except (AnalysisError, OSError):
                # The database row is already gone; an unreachable file is inert.
                continue
        return {
            "schema": "ProjectDeletion",
            "schema_version": SCHEMA_VERSION,
            "project_id": identifier,
            "deleted": True,
            "artifact_files_removed": removed,
        }

    # --------------------------------------------------------------- snapshots

    @staticmethod
    def _snapshot_dict(row: Mapping[str, Any]) -> dict[str, Any]:
        result = snapshot_record(
            id=row["id"],
            project_id=row["project_id"],
            inputs=json_load(row["inputs_json"], "snapshot inputs"),
            evidence=json_load(row["evidence_json"], "snapshot evidence"),
            note=row["note"],
        )
        result["cache_key"] = row["cache_key"]
        result["created_at"] = row["created_at"]
        return result

    def create_snapshot(
        self,
        project_id: str,
        inputs: Mapping[str, Any],
        evidence: Sequence[Mapping[str, Any]] | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        inputs_value = _as_mapping(inputs, "inputs")
        evidence_value = _as_json(evidence or [], "evidence")
        if not isinstance(evidence_value, list):
            raise invalid("evidence must be an array")
        note_value = _optional_text(note, "note")
        with closing(self._connect()) as conn, transaction(conn):
            project = self._ensure_project(conn, identifier)
            record = snapshot_record(
                id=_new_id("snap"),
                project_id=identifier,
                inputs=inputs_value,
                evidence=evidence_value,
                note=note_value,
            )
            key = cache_key_from_inputs(project["rom_sha256"], inputs_value)
            conn.execute(
                "INSERT INTO snapshots(id, project_id, inputs_json, input_hash, evidence_json, "
                "note, cache_key, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record["id"],
                    identifier,
                    json_dump(record["inputs"], "snapshot inputs"),
                    record["input_hash"],
                    json_dump(record["evidence"], "snapshot evidence"),
                    note_value,
                    key,
                    _now(),
                ),
            )
            row = conn.execute(
                "SELECT * FROM snapshots WHERE id = ? AND project_id = ?",
                (record["id"], identifier),
            ).fetchone()
            if row is None:
                raise backend_failure("snapshot insert was not visible")
            return self._snapshot_dict(row)

    def _snapshot_row(self, conn: Any, project_id: str, snapshot_id: str) -> Any:
        self._ensure_project(conn, project_id)
        row = conn.execute(
            "SELECT * FROM snapshots WHERE id = ? AND project_id = ?", (snapshot_id, project_id)
        ).fetchone()
        if row is None:
            raise invalid("snapshot not found in this project", snapshot_id=snapshot_id)
        return row

    def get_snapshot(self, project_id: str, snapshot_id: str) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            return self._snapshot_dict(
                self._snapshot_row(
                    conn,
                    require_identifier(project_id, "project_id"),
                    require_identifier(snapshot_id, "snapshot_id"),
                )
            )

    def list_snapshots(
        self, project_id: str, *, offset: int = 0, limit: int = 100
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        with closing(self._connect()) as conn:
            self._ensure_project(conn, identifier)
            rows = conn.execute(
                "SELECT * FROM snapshots WHERE project_id = ? ORDER BY created_at, id",
                (identifier,),
            ).fetchall()
        return paginate([self._snapshot_dict(row) for row in rows], offset, limit)

    def compare_snapshots(self, project_id: str, a: str, b: str) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        with closing(self._connect()) as conn:
            first = self._snapshot_dict(self._snapshot_row(conn, identifier, a))
            second = self._snapshot_dict(self._snapshot_row(conn, identifier, b))
        changed: dict[str, Any] = {}
        for key in sorted(set(first["inputs"]) | set(second["inputs"])):
            in_a, in_b = key in first["inputs"], key in second["inputs"]
            hash_a = hash_canonical(first["inputs"][key]) if in_a else None
            hash_b = hash_canonical(second["inputs"][key]) if in_b else None
            if hash_a != hash_b:
                changed[key] = {
                    "a_present": in_a,
                    "b_present": in_b,
                    "a": json_clone(first["inputs"].get(key)),
                    "b": json_clone(second["inputs"].get(key)),
                }
        evidence_a = [hash_canonical(item) for item in first["evidence"]]
        evidence_b = [hash_canonical(item) for item in second["evidence"]]
        return {
            "schema": "SnapshotComparison",
            "schema_version": SCHEMA_VERSION,
            "project_id": identifier,
            "snapshot_a": first["id"],
            "snapshot_b": second["id"],
            "same_inputs": not changed,
            "input_hash_equal": first["input_hash"] == second["input_hash"],
            "cache_key_equal": first["cache_key"] == second["cache_key"],
            "note_equal": first.get("note") == second.get("note"),
            "changed_inputs": changed,
            "evidence_added": [
                item
                for item, digest in zip(second["evidence"], evidence_b, strict=True)
                if digest not in evidence_a
            ],
            "evidence_removed": [
                item
                for item, digest in zip(first["evidence"], evidence_a, strict=True)
                if digest not in evidence_b
            ],
        }

    # ----------------------------------------------------------------- symbols

    @staticmethod
    def _symbol_dict(row: Mapping[str, Any]) -> dict[str, Any]:
        value = row["value_json"]
        record = symbol_record(
            id=row["id"],
            kind=row["kind"],
            name=row["name"],
            cpu=row["cpu"],
            address_value=int(row["address"], 16) if row["address"] else None,
            space=row["space"],
            value=None if value is None else json_load(value, "symbol value"),
            comment=row["comment"],
            evidence_records=json_load(row["evidence_json"], "symbol evidence"),
            revision=row["revision"],
            metadata=json_load(row["metadata_json"], "symbol metadata"),
        )
        record["project_id"] = row["project_id"]
        record["origin"] = row["origin"]
        record["manual_fields"] = json_load(row["manual_fields_json"], "manual_fields")
        record["updated_at"] = row["updated_at"]
        return record

    def _symbol_row(self, conn: Any, project_id: str, symbol_id: str) -> Any:
        self._ensure_project(conn, project_id)
        row = conn.execute(
            "SELECT * FROM symbols WHERE id = ? AND project_id = ?", (symbol_id, project_id)
        ).fetchone()
        if row is None:
            raise invalid("symbol not found in this project", symbol_id=symbol_id)
        return row

    def create_symbol(
        self,
        project_id: str,
        *,
        kind: str,
        name: str,
        cpu: str | None = None,
        address: int | str | None = None,
        space: str | None = None,
        value: str | int | bool | None = None,
        comment: str | None = None,
        evidence_records: Sequence[Mapping[str, Any]] | None = None,
        metadata: Mapping[str, Any] | None = None,
        origin: str = "user",
        revision: int = 1,
        manual_fields: Mapping[str, Any] | Sequence[str] | None = None,
        symbol_id: str | None = None,
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        supplied: dict[str, Any] = {
            "kind": kind,
            "name": name,
            "cpu": cpu,
            "address": address,
            "space": space,
            "value": value,
            "comment": comment,
            "evidence_records": evidence_records or [],
            "metadata": metadata or {},
            "origin": origin,
            "revision": revision,
        }
        if manual_fields is not None:
            supplied["manual_fields"] = manual_fields
        fields = _symbol_fields(supplied)
        new_id = require_identifier(symbol_id, "symbol_id") if symbol_id else _new_id("sym")
        values = _row_values(fields)
        with closing(self._connect()) as conn, transaction(conn):
            self._ensure_project(conn, identifier)
            try:
                conn.execute(
                    "INSERT INTO symbols(id, project_id, kind, name, cpu, address, space, "
                    "value_json, comment, evidence_json, metadata_json, revision, origin, "
                    "manual_fields_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        new_id,
                        identifier,
                        values["kind"],
                        values["name"],
                        values["cpu"],
                        values["address"],
                        values["space"],
                        values["value_json"],
                        values["comment"],
                        values["evidence_json"],
                        values["metadata_json"],
                        values["revision"],
                        values["origin"],
                        values["manual_fields_json"],
                        _now(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise invalid("symbol id already exists in this project") from exc
            return self._symbol_dict(self._symbol_row(conn, identifier, new_id))

    def get_symbol(self, project_id: str, symbol_id: str) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            return self._symbol_dict(
                self._symbol_row(
                    conn,
                    require_identifier(project_id, "project_id"),
                    require_identifier(symbol_id, "symbol_id"),
                )
            )

    def _apply_symbol_update(
        self,
        conn: Any,
        project_id: str,
        symbol_id: str,
        expected_revision: int,
        changes: Mapping[str, Any],
        *,
        origin: str,
        preserve_manual: bool,
    ) -> dict[str, Any]:
        row = self._symbol_row(conn, project_id, symbol_id)
        actual = require_int(row["revision"], "stored revision", minimum=1)
        if actual != expected_revision:
            raise RevisionConflict(
                "symbol revision conflict",
                details={
                    "symbol_id": symbol_id,
                    "expected_revision": expected_revision,
                    "actual_revision": actual,
                },
            )
        fields = _symbol_fields(dict(changes))
        if origin not in ORIGINS:
            raise invalid("update origin must be 'user' or 'automated'")
        fields["origin"] = origin
        applied = fields
        if origin == "automated" and preserve_manual:
            applied = _preserve_manual(row, fields)
            applied["origin"] = "automated"
        values = _row_values(applied, existing=row)
        values["revision"] = actual + 1
        conn.execute(
            "UPDATE symbols SET kind = ?, name = ?, cpu = ?, address = ?, space = ?, "
            "value_json = ?, comment = ?, evidence_json = ?, metadata_json = ?, revision = ?, "
            "origin = ?, manual_fields_json = ?, updated_at = ? WHERE id = ? AND project_id = ?",
            (
                values["kind"],
                values["name"],
                values["cpu"],
                values["address"],
                values["space"],
                values["value_json"],
                values["comment"],
                values["evidence_json"],
                values["metadata_json"],
                values["revision"],
                values["origin"],
                values["manual_fields_json"],
                _now(),
                symbol_id,
                project_id,
            ),
        )
        return self._symbol_dict(self._symbol_row(conn, project_id, symbol_id))

    def update_symbol(
        self,
        project_id: str,
        symbol_id: str,
        expected_revision: int,
        *,
        changes: Mapping[str, Any] | None = None,
        origin: str = "user",
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        target = require_identifier(symbol_id, "symbol_id")
        revision = require_int(expected_revision, "expected_revision", minimum=1)
        updates = _as_mapping(changes or {}, "changes")
        with closing(self._connect()) as conn, transaction(conn):
            return self._apply_symbol_update(
                conn, identifier, target, revision, updates, origin=origin, preserve_manual=True
            )

    def delete_symbol(self, project_id: str, symbol_id: str, expected_revision: int) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        target = require_identifier(symbol_id, "symbol_id")
        revision = require_int(expected_revision, "expected_revision", minimum=1)
        with closing(self._connect()) as conn, transaction(conn):
            row = self._symbol_row(conn, identifier, target)
            if row["revision"] != revision:
                raise RevisionConflict(
                    "symbol revision conflict on delete",
                    details={
                        "symbol_id": target,
                        "expected_revision": revision,
                        "actual_revision": row["revision"],
                    },
                )
            conn.execute(
                "DELETE FROM symbols WHERE id = ? AND project_id = ?", (target, identifier)
            )
        return {
            "schema": "SymbolDeletion",
            "schema_version": SCHEMA_VERSION,
            "project_id": identifier,
            "symbol_id": target,
            "deleted": True,
        }

    def list_symbols(
        self,
        project_id: str,
        *,
        filters: Mapping[str, Any] | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        values = _validate_filters(
            filters,
            frozenset(
                {"kind", "cpu", "name", "name_contains", "address", "space", "origin", "min_revision"}
            ),
        )
        clauses = ["project_id = ?"]
        args: list[Any] = [identifier]
        for key in ("kind", "cpu", "name", "space", "origin"):
            if key in values:
                clauses.append(f"{key} = ?")
                args.append(require_text(values[key], key, max_length=512))
        if "name_contains" in values:
            clauses.append("instr(name, ?) > 0")
            args.append(require_text(values["name_contains"], "name_contains", max_length=512))
        if "address" in values:
            raw = values["address"]
            try:
                clauses.append("address = ?")
                args.append(f"0x{parse_address(raw):X}" if raw is not None else None)
            except ContractError as exc:
                raise invalid(f"invalid address filter: {exc}") from exc
        if "min_revision" in values:
            clauses.append("revision >= ?")
            args.append(require_int(values["min_revision"], "min_revision", minimum=1))
        with closing(self._connect()) as conn:
            self._ensure_project(conn, identifier)
            rows = conn.execute(
                f"SELECT * FROM symbols WHERE {' AND '.join(clauses)} "  # nosec B608
                "ORDER BY CASE WHEN address IS NULL THEN 1 ELSE 0 END, address, id",
                tuple(args),
            ).fetchall()
        return paginate([self._symbol_dict(row) for row in rows], offset, limit)

    def bulk_update_symbols(
        self,
        project_id: str,
        updates: Sequence[Mapping[str, Any]],
        *,
        origin: str = "automated",
        preserve_manual: bool = True,
    ) -> dict[str, Any]:
        """Apply several revision-checked symbol changes in one transaction."""
        identifier = require_identifier(project_id, "project_id")
        if origin not in ORIGINS:
            raise invalid("update origin must be 'user' or 'automated'")
        if isinstance(updates, (str, bytes, bytearray, Mapping)) or not isinstance(updates, Sequence):
            raise invalid("updates must be an array")
        prepared: list[tuple[str, int, dict[str, Any]]] = []
        for index, update in enumerate(updates):
            item = _as_mapping(update, f"update[{index}]")
            missing = {"id", "expected_revision"} - set(item)
            if missing:
                raise invalid("bulk update is missing fields", index=index, fields=sorted(missing))
            prepared.append(
                (
                    require_identifier(item["id"], "symbol id"),
                    require_int(item["expected_revision"], "expected_revision", minimum=1),
                    _symbol_fields(item.get("changes") or {}),
                )
            )
        with closing(self._connect()) as conn, transaction(conn):
            self._ensure_project(conn, identifier)
            results = [
                self._apply_symbol_update(
                    conn,
                    identifier,
                    target,
                    revision,
                    changes,
                    origin=origin,
                    preserve_manual=preserve_manual,
                )
                for target, revision, changes in prepared
            ]
        return {
            "schema": "SymbolBulkUpdateResult",
            "schema_version": SCHEMA_VERSION,
            "project_id": identifier,
            "updated": len(results),
            "symbols": results,
        }

    update_symbols_bulk = bulk_update_symbols

    @staticmethod
    def _parse_symbol_bundle(payload: Any) -> list[dict[str, Any]]:
        if isinstance(payload, bytes):
            try:
                payload = payload.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise invalid("symbol bundle is not UTF-8") from exc
        if isinstance(payload, str):
            try:
                parsed = json_load(payload, "symbol bundle")
            except AnalysisError as exc:
                raise invalid("symbol bundle is not valid JSON") from exc
        elif isinstance(payload, Mapping):
            parsed = _as_json(payload, "symbol bundle")
        else:
            raise invalid("symbol bundle must be JSON bytes, a JSON string, or an object")
        if not isinstance(parsed, Mapping):
            raise invalid("symbol bundle must be an object")
        if parsed.get("schema") != "SymbolBundle" or parsed.get("schema_version") != SCHEMA_VERSION:
            raise invalid("unsupported symbol bundle schema or version")
        symbols = parsed.get("symbols")
        if not isinstance(symbols, list):
            raise invalid("symbol bundle symbols must be an array")
        return [item for item in symbols]

    def import_symbols(
        self,
        project_id: str,
        payload: bytes | str | Mapping[str, Any],
        *,
        origin: str = "automated",
        preserve_manual: bool = True,
        on_conflict: str = "update",
        overwrite_revisions: bool = False,
    ) -> dict[str, Any]:
        """Import a canonical versioned bundle atomically.

        The bundle's ``revision`` is the expected local revision.  A mismatch is
        a revision conflict unless ``overwrite_revisions`` is set.  A successful
        update increments the local revision; it does not copy the remote one.
        """
        identifier = require_identifier(project_id, "project_id")
        if origin not in ORIGINS:
            raise invalid("import origin must be 'user' or 'automated'")
        if on_conflict not in CONFLICT_MODES:
            raise invalid("on_conflict must be 'update', 'skip', or 'error'")
        records = self._parse_symbol_bundle(payload)
        prepared: list[dict[str, Any]] = []
        for index, record in enumerate(records):
            fields = _symbol_fields(record, label=f"symbols[{index}]", allow_id=True)
            if "id" not in fields:
                raise invalid("imported symbol is missing an id", index=index)
            if "kind" not in fields or "name" not in fields:
                raise invalid("imported symbol needs kind and name", index=index)
            prepared.append(fields)
        inserted = updated = skipped = 0
        with closing(self._connect()) as conn, transaction(conn):
            self._ensure_project(conn, identifier)
            for fields in prepared:
                existing = conn.execute(
                    "SELECT * FROM symbols WHERE id = ? AND project_id = ?",
                    (fields["id"], identifier),
                ).fetchone()
                if existing is not None:
                    if on_conflict == "skip":
                        skipped += 1
                        continue
                    if on_conflict == "error":
                        raise invalid("imported symbol already exists", symbol_id=fields["id"])
                    expected = require_int(fields.get("revision", 1), "symbol revision", minimum=1)
                    if existing["revision"] != expected and not overwrite_revisions:
                        raise RevisionConflict(
                            "symbol revision conflict during import",
                            details={
                                "symbol_id": fields["id"],
                                "expected_revision": expected,
                                "actual_revision": existing["revision"],
                            },
                        )
                    changes = {
                        key: value
                        for key, value in fields.items()
                        if key in SYMBOL_EDIT_FIELDS
                    }
                    self._apply_symbol_update(
                        conn,
                        identifier,
                        fields["id"],
                        existing["revision"],
                        changes,
                        origin=origin,
                        preserve_manual=preserve_manual,
                    )
                    updated += 1
                    continue
                values = _row_values(fields)
                conn.execute(
                    "INSERT INTO symbols(id, project_id, kind, name, cpu, address, space, "
                    "value_json, comment, evidence_json, metadata_json, revision, origin, "
                    "manual_fields_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        fields["id"],
                        identifier,
                        values["kind"],
                        values["name"],
                        values["cpu"],
                        values["address"],
                        values["space"],
                        values["value_json"],
                        values["comment"],
                        values["evidence_json"],
                        values["metadata_json"],
                        values["revision"],
                        values["origin"],
                        values["manual_fields_json"],
                        _now(),
                    ),
                )
                inserted += 1
        return {
            "schema": "SymbolImportResult",
            "schema_version": SCHEMA_VERSION,
            "project_id": identifier,
            "imported": inserted,
            "updated": updated,
            "skipped": skipped,
        }

    def export_symbols(
        self, project_id: str, *, filters: Mapping[str, Any] | None = None
    ) -> str:
        """Return canonical, deterministic JSON suitable for byte-for-byte diffing."""
        page = self.list_symbols(project_id, filters=filters, offset=0, limit=1000)
        symbols = page["items"]
        if page["total"] > 1000:
            raise AnalysisError(
                "resource_limit_exceeded",
                "symbol export exceeds 1000 records; use filters",
                details={"total": page["total"]},
            )
        bundle = {
            "schema": "SymbolBundle",
            "schema_version": SCHEMA_VERSION,
            "contract_version": CONTRACT_VERSION,
            "project_id": require_identifier(project_id, "project_id"),
            "symbols": [
                {key: value for key, value in item.items() if key not in {"project_id", "updated_at"}}
                for item in sorted(symbols, key=lambda item: item["id"])
            ],
        }
        return json_dumps(bundle)

    # ---------------------------------------------------------------- artifacts

    def _artifact_path(self, relative_path: str, *, check_symlinks: bool = True) -> Path:
        if not isinstance(relative_path, str) or not relative_path or "\\" in relative_path:
            raise invalid("artifact path must be a managed relative path")
        parts = Path(relative_path).parts
        if Path(relative_path).is_absolute() or ".." in parts or "." in parts:
            raise invalid("artifact path must be a managed relative path")
        base = self.artifacts_dir.resolve()
        candidate = (base / Path(relative_path)).resolve()
        if candidate == base or not candidate.is_relative_to(base):
            raise invalid("artifact path escapes the managed directory")
        if check_symlinks:
            current = base
            for part in parts:
                current = current / part
                try:
                    info = os.lstat(current)
                except FileNotFoundError as exc:
                    raise invalid("artifact path does not exist") from exc
                if stat.S_ISLNK(info.st_mode):
                    raise invalid("artifact path contains a symlink")
        return candidate

    def _insert_artifact_row(self, conn: Any, ref: Mapping[str, Any], project_id: str) -> None:
        conn.execute(
            "INSERT INTO artifacts(artifact_id, project_id, kind, media_type, relative_path, "
            "sha256, size, metadata_json, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ref["artifact_id"],
                project_id,
                ref["kind"],
                ref["mediaType"],
                ref["relative_path"],
                ref["sha256"],
                ref["size"],
                json_dump(ref["metadata"], "artifact metadata"),
                _now(),
            ),
        )

    def write_artifact(
        self,
        project_id: str,
        kind: str,
        content: bytes | bytearray | memoryview,
        *,
        media_type: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        kind_text = require_text(kind, "kind", max_length=256)
        media = require_text(media_type, "media_type", max_length=256)
        meta = _as_mapping(metadata or {}, "metadata")
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise invalid("artifact content must be bytes")
        data = bytes(content)
        safe_kind = _KIND_RE.sub("_", kind_text.lower()).strip("_")[:64] or "other"
        artifact_id = _new_id("art")
        relative = f"{safe_kind}/{artifact_id}.bin"
        parent = self.artifacts_dir / safe_kind
        parent.mkdir(parents=True, exist_ok=True)
        target = self._artifact_path(relative, check_symlinks=False)
        ref = artifact_ref(
            artifact_id=artifact_id,
            kind=kind_text,
            media_type=media,
            relative_path=relative,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
            metadata=meta,
        )
        try:
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        try:
            with closing(self._connect()) as conn, transaction(conn):
                self._ensure_project(conn, identifier)
                self._insert_artifact_row(conn, ref, identifier)
        except BaseException:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return dict(ref)

    def _artifact_row(self, conn: Any, project_id: str, artifact_id: str) -> Any:
        self._ensure_project(conn, project_id)
        row = conn.execute(
            "SELECT * FROM artifacts WHERE artifact_id = ? AND project_id = ?",
            (artifact_id, project_id),
        ).fetchone()
        if row is None:
            raise invalid("artifact not found in this project", artifact_id=artifact_id)
        return row

    @staticmethod
    def _artifact_dict(row: Mapping[str, Any]) -> dict[str, Any]:
        return artifact_ref(
            artifact_id=row["artifact_id"],
            kind=row["kind"],
            media_type=row["media_type"],
            relative_path=row["relative_path"],
            sha256=row["sha256"],
            size=row["size"],
            metadata=json_load(row["metadata_json"], "artifact metadata"),
        )

    def get_artifact(self, project_id: str, artifact_id: str) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            return self._artifact_dict(
                self._artifact_row(
                    conn,
                    require_identifier(project_id, "project_id"),
                    require_identifier(artifact_id, "artifact_id"),
                )
            )

    def read_artifact(self, project_id: str, artifact_id: str) -> bytes:
        identifier = require_identifier(project_id, "project_id")
        target_id = require_identifier(artifact_id, "artifact_id")
        with closing(self._connect()) as conn:
            row = self._artifact_row(conn, identifier, target_id)
            relative = row["relative_path"]
        target = self._artifact_path(relative)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(target, flags)
        except OSError as exc:
            raise backend_failure("artifact file is unavailable", artifact_id=target_id) from exc
        with os.fdopen(descriptor, "rb") as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != row["sha256"] or len(data) != row["size"]:
            raise backend_failure("artifact content does not match its recorded digest")
        return data

    def list_artifacts(
        self, project_id: str, *, offset: int = 0, limit: int = 100
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        with closing(self._connect()) as conn:
            self._ensure_project(conn, identifier)
            rows = conn.execute(
                "SELECT * FROM artifacts WHERE project_id = ? ORDER BY created_at, artifact_id",
                (identifier,),
            ).fetchall()
        return paginate([self._artifact_dict(row) for row in rows], offset, limit)

    # --------------------------------------------------------------------- jobs

    @staticmethod
    def _job_dict(row: Mapping[str, Any]) -> dict[str, Any]:
        error = row["error_json"]
        return {
            "schema": "AnalysisJob",
            "schema_version": SCHEMA_VERSION,
            "id": row["id"],
            "project_id": row["project_id"],
            "kind": row["kind"],
            "status": row["status"],
            "payload": json_load(row["payload_json"], "job payload"),
            "result": None if row["result_json"] is None else json_load(row["result_json"], "job result"),
            "error": None if error is None else json_load(error, "job error"),
            "cancel_requested": bool(row["cancel_requested"]),
            "revision": row["revision"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _job_row(self, conn: Any, project_id: str, job_id: str) -> Any:
        self._ensure_project(conn, project_id)
        row = conn.execute(
            "SELECT * FROM jobs WHERE id = ? AND project_id = ?", (job_id, project_id)
        ).fetchone()
        if row is None:
            raise invalid("job not found in this project", job_id=job_id)
        return row

    def create_job(
        self,
        project_id: str,
        *,
        kind: str,
        payload: Any = None,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        kind_text = require_text(kind, "kind", max_length=256)
        data = _as_json(payload, "job payload")
        new_id = require_identifier(job_id, "job_id") if job_id else _new_id("job")
        timestamp = _now()
        with closing(self._connect()) as conn, transaction(conn):
            self._ensure_project(conn, identifier)
            conn.execute(
                "INSERT INTO jobs(id, project_id, kind, status, payload_json, result_json, "
                "error_json, cancel_requested, revision, created_at, updated_at) "
                "VALUES(?, ?, ?, ?, ?, NULL, NULL, 0, 1, ?, ?)",
                (new_id, identifier, kind_text, "queued", json_dump(data, "job payload"), timestamp, timestamp),
            )
            return self._job_dict(self._job_row(conn, identifier, new_id))

    def get_job(self, project_id: str, job_id: str) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            return self._job_dict(
                self._job_row(
                    conn,
                    require_identifier(project_id, "project_id"),
                    require_identifier(job_id, "job_id"),
                )
            )

    def list_jobs(
        self,
        project_id: str,
        *,
        filters: Mapping[str, Any] | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        values = _validate_filters(filters, frozenset({"kind", "status", "cancel_requested"}))
        clauses = ["project_id = ?"]
        args: list[Any] = [identifier]
        for key in ("kind", "status"):
            if key in values:
                clauses.append(f"{key} = ?")
                args.append(require_text(values[key], key, max_length=256))
        if "cancel_requested" in values:
            flag = values["cancel_requested"]
            if not isinstance(flag, bool):
                raise invalid("cancel_requested filter must be a boolean")
            clauses.append("cancel_requested = ?")
            args.append(int(flag))
        with closing(self._connect()) as conn:
            self._ensure_project(conn, identifier)
            rows = conn.execute(
                f"SELECT * FROM jobs WHERE {' AND '.join(clauses)} ORDER BY created_at, id",  # nosec B608
                tuple(args),
            ).fetchall()
        return paginate([self._job_dict(row) for row in rows], offset, limit)

    def update_job(
        self,
        project_id: str,
        job_id: str,
        *,
        status: str | None = None,
        payload: Any = None,
        result: Any = None,
        error: Mapping[str, Any] | str | None = None,
        cancel_requested: bool | None = None,
        expected_revision: int | None = None,
    ) -> dict[str, Any]:
        identifier = require_identifier(project_id, "project_id")
        target = require_identifier(job_id, "job_id")
        if status is not None and status not in JOB_STATUSES:
            raise invalid("unsupported job status", status=status)
        if cancel_requested is not None and not isinstance(cancel_requested, bool):
            raise invalid("cancel_requested must be a boolean")
        if error is not None and not isinstance(error, (Mapping, str)):
            raise invalid("job error must be an object or string")
        assignments: dict[str, Any] = {}
        if status is not None:
            assignments["status"] = status
        if payload is not None:
            assignments["payload_json"] = json_dump(_as_json(payload, "job payload"), "job payload")
        if result is not None:
            assignments["result_json"] = json_dump(_as_json(result, "job result"), "job result")
        if error is not None:
            assignments["error_json"] = json_dump(_as_json(error, "job error"), "job error")
        if cancel_requested is not None:
            assignments["cancel_requested"] = int(cancel_requested)
        with closing(self._connect()) as conn, transaction(conn):
            row = self._job_row(conn, identifier, target)
            if expected_revision is not None:
                expected = require_int(expected_revision, "expected_revision", minimum=1)
                if row["revision"] != expected:
                    raise RevisionConflict(
                        "job revision conflict",
                        details={
                            "job_id": target,
                            "expected_revision": expected,
                            "actual_revision": row["revision"],
                        },
                    )
            sets = [f"{key} = ?" for key in assignments]
            sets.extend(["revision = revision + 1", "updated_at = ?"])
            args = list(assignments.values())
            args.extend([_now(), target, identifier])
            conn.execute(f"UPDATE jobs SET {', '.join(sets)} WHERE id = ? AND project_id = ?", tuple(args))  # nosec B608
            return self._job_dict(self._job_row(conn, identifier, target))

    def request_cancel(self, project_id: str, job_id: str) -> dict[str, Any]:
        """Idempotent cancellation flag; workers must observe it cooperatively."""
        return self.update_job(project_id, job_id, cancel_requested=True)

    def is_cancelled(self, project_id: str, job_id: str) -> bool:
        return bool(self.get_job(project_id, job_id)["cancel_requested"])


__all__ = [
    "CONFLICT_MODES",
    "JOB_STATUSES",
    "MANUAL_ANNOTATION_FIELDS",
    "SYMBOL_ENVELOPE_FIELDS",
    "ORIGINS",
    "ProjectStore",
    "RevisionConflict",
    "SYMBOL_EDIT_FIELDS",
    "cache_key_from_inputs",
]
