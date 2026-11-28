"""Unit tests for the managed SQLite analysis store (no emulator required)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import patch

from mesen_re.contracts import SCHEMA_VERSION
from mesen_re.errors import AnalysisError
from mesen_re.storage import (
    DB_SCHEMA_VERSION,
    ProjectStore,
    RevisionConflict,
    cache_key,
    cache_key_from_inputs,
)

ROM_A = "a" * 64
ROM_B = "b" * 64


class StoreTestCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="mesen-persistence-")
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.root = self.tmp / "state"
        self.store = ProjectStore(self.root)
        self.project_id = self.store.create_project(ROM_A, console="snes")["id"]

    def connect_raw(self) -> sqlite3.Connection:
        return sqlite3.connect(self.root / "analysis.sqlite3")

    @contextmanager
    def raw_write(self) -> Any:
        """A deliberately raw write used to simulate corruption/tampering."""
        conn = self.connect_raw()
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


class StoreInitialisationTests(StoreTestCase):
    def test_root_is_created_with_managed_layout(self) -> None:
        self.assertEqual(self.store.root, self.root.resolve())
        self.assertTrue((self.root / "artifacts").is_dir())
        self.assertTrue((self.root / "analysis.sqlite3").is_file())
        with self.raw_write() as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(
                conn.execute("SELECT value FROM schema_meta WHERE key = 'schema_version'").fetchone()[0],
                str(DB_SCHEMA_VERSION),
            )
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], DB_SCHEMA_VERSION)
        with closing(self.store._connect()) as conn:
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 10_000)

    def test_reopening_is_idempotent_and_sees_existing_rows(self) -> None:
        reopened = ProjectStore(self.root)
        self.assertEqual(reopened.get_project(self.project_id)["id"], self.project_id)
        self.assertEqual(reopened.list_projects()["total"], 1)

    def test_rejects_file_root_and_incompatible_schema(self) -> None:
        file_root = self.tmp / "not-a-directory"
        file_root.write_text("x", encoding="utf-8")
        with self.assertRaises(AnalysisError) as raised:
            ProjectStore(file_root)
        self.assertEqual(raised.exception.code, "invalid_arguments")
        with self.raw_write() as conn:
            conn.execute("UPDATE schema_meta SET value = '99' WHERE key = 'schema_version'")
        with self.assertRaises(AnalysisError) as newer:
            ProjectStore(self.root)
        self.assertEqual(newer.exception.code, "backend_failure")

    def test_foreign_keys_cascade_to_all_children(self) -> None:
        symbol_id = self.store.create_symbol(self.project_id, kind="label", name="sprite")["id"]
        snapshot_id = self.store.create_snapshot(self.project_id, {"cpu_state": {"pc": 1}})["id"]
        artifact_id = self.store.write_artifact(
            self.project_id, "capture", b"data", media_type="application/octet-stream"
        )["artifact_id"]
        job_id = self.store.create_job(self.project_id, kind="disassembly")["id"]
        self.store.delete_project(self.project_id)
        with self.assertRaises(AnalysisError):
            self.store.get_project(self.project_id)
        for getter, child_id in (
            (self.store.get_symbol, symbol_id),
            (self.store.get_snapshot, snapshot_id),
            (self.store.get_job, job_id),
        ):
            with self.subTest(child_id=child_id):
                with self.assertRaises(AnalysisError):
                    getter(self.project_id, child_id)
        with self.assertRaises(AnalysisError):
            self.store.get_artifact(self.project_id, artifact_id)
        self.assertEqual(self.store.list_projects()["total"], 0)


class ProjectTests(StoreTestCase):
    def test_lifecycle_state_and_listing(self) -> None:
        created = self.store.get_project(self.project_id)
        self.assertEqual(created["schema"], "AnalysisProject")
        self.assertEqual(created["schema_version"], SCHEMA_VERSION)
        self.assertEqual(created["rom_sha256"], ROM_A)
        self.assertEqual(created["console"], "snes")
        self.assertEqual(created["metadata"], {})
        self.assertEqual(created["state"], {})
        updated = self.store.update_project_state(self.project_id, {"phase": "tracing"})
        self.assertEqual(updated["state"], {"phase": "tracing"})
        second = self.store.create_project(
            ROM_B, console="nes", metadata={"source": "header"}, project_id="proj_manual"
        )
        self.assertEqual(second["id"], "proj_manual")
        self.assertEqual(
            self.store.list_projects(filters={"console": "snes"})["items"][0]["id"],
            self.project_id,
        )
        self.assertEqual(
            self.store.list_projects(filters={"rom_sha256": ROM_B})["total"], 1
        )
        page = self.store.list_projects(offset=1, limit=1)
        self.assertEqual(page["total"], 2)
        self.assertEqual(len(page["items"]), 1)
        self.assertEqual(page["offset"], 1)

    def test_caller_mutations_do_not_affect_stored_metadata_or_state(self) -> None:
        metadata = {"nested": {"flag": True}}
        project = self.store.create_project(ROM_B, console="snes", metadata=metadata)
        metadata["nested"]["flag"] = False
        project["metadata"]["nested"]["flag"] = False
        self.assertEqual(self.store.get_project(project["id"])["metadata"], {"nested": {"flag": True}})
        state = self.store.update_project_state(project["id"], {"a": [1, 2]})["state"]
        state["a"].append(3)
        self.assertEqual(self.store.get_project(project["id"])["state"], {"a": [1, 2]})

    def test_argument_validation_and_missing_project(self) -> None:
        with self.assertRaises(AnalysisError) as bad_hash:
            self.store.create_project("xyz", console="snes")
        self.assertEqual(bad_hash.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError) as missing:
            self.store.get_project("missing")
        self.assertEqual(missing.exception.code, "missing_analysis_project")
        for call in (
            lambda: self.store.get_snapshot(self.project_id, "snap_missing"),
            lambda: self.store.get_symbol(self.project_id, "sym_missing"),
            lambda: self.store.get_job(self.project_id, "job_missing"),
        ):
            with self.subTest(call=call):
                with self.assertRaises(AnalysisError) as raised:
                    call()
                self.assertEqual(raised.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError) as missing:
            self.store.list_projects(filters={"nonsense": 1})
        self.assertEqual(missing.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError) as duplicate:
            self.store.create_project(ROM_B, console="snes", project_id=self.project_id)
        self.assertEqual(duplicate.exception.code, "invalid_arguments")

    def test_delete_project_is_explicit_and_removes_artifact_files(self) -> None:
        ref = self.store.write_artifact(
            self.project_id, "notes", b"payload", media_type="text/plain"
        )
        relative = self.root / "artifacts" / ref["relative_path"]
        self.assertTrue(relative.is_file())
        result = self.store.delete_project(self.project_id)
        self.assertTrue(result["deleted"])
        self.assertEqual(result["artifact_files_removed"], 1)
        self.assertFalse(relative.exists())
        self.assertEqual(self.store.list_projects()["total"], 0)


class CacheKeyTests(StoreTestCase):
    def test_cache_key_is_deterministic_and_sensitive_to_every_component(self) -> None:
        arguments = {
            "rom_sha256": ROM_A,
            "cpu_state": {"pc": "0x008000", "registers": {"A": 1}},
            "memory_snapshot_hash": "c" * 64,
            "cartridge_mapping": {"map": "lorom"},
            "decoder_version": "decoder-2",
            "analysis_config": {"strict": True},
        }
        digest = cache_key(**arguments)
        self.assertEqual(digest, cache_key(**arguments))
        self.assertEqual(len(digest), 64)
        replacements = {
            "rom_sha256": ROM_B,
            "cpu_state": {"pc": 2, "registers": {"A": 1}},
            "memory_snapshot_hash": "d" * 64,
            "cartridge_mapping": {"map": "hirom"},
            "decoder_version": "decoder-3",
            "analysis_config": {"strict": False},
        }
        for key, replacement in replacements.items():
            with self.subTest(component=key):
                changed = dict(arguments)
                changed[key] = replacement
                self.assertNotEqual(digest, cache_key(**changed))

    def test_missing_components_are_explicit_and_raw_strings_do_not_collide(self) -> None:
        complete = cache_key(
            rom_sha256=ROM_A,
            cpu_state={"raw": "unknown"},
            memory_snapshot_hash=None,
            cartridge_mapping=None,
            decoder_version=None,
            analysis_config={},
        )
        self.assertEqual(
            complete,
            cache_key(
                rom_sha256=ROM_A,
                cpu_state={"raw": "unknown"},
                memory_snapshot_hash=None,
                cartridge_mapping=None,
                decoder_version=None,
                analysis_config={},
            ),
        )
        as_string = cache_key(
            rom_sha256=ROM_A,
            cpu_state="unknown",
            memory_snapshot_hash=None,
            cartridge_mapping=None,
            decoder_version=None,
            analysis_config={},
        )
        self.assertNotEqual(complete, as_string)
        from_inputs = cache_key_from_inputs(ROM_A, {"cpu_state": {"pc": 1}})
        self.assertEqual(
            from_inputs,
            cache_key(
                rom_sha256=ROM_A,
                cpu_state={"pc": 1},
                memory_snapshot_hash=None,
                cartridge_mapping=None,
                decoder_version=None,
                analysis_config=None,
            ),
        )
        with self.assertRaises(AnalysisError):
            cache_key(
                rom_sha256=ROM_A,
                cpu_state=object(),
                memory_snapshot_hash=None,
                cartridge_mapping=None,
                decoder_version=None,
                analysis_config=None,
            )
        with self.assertRaises(TypeError):
            cache_key_from_inputs(ROM_A, [])


class SnapshotTests(StoreTestCase):
    def make_snapshot(self, inputs: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.store.create_snapshot(
            self.project_id,
            inputs,
            evidence=kwargs.get("evidence"),
            note=kwargs.get("note"),
        )

    def test_snapshot_records_inputs_evidence_and_cache_key(self) -> None:
        evidence = [{
            "schema": "Evidence",
            "schema_version": SCHEMA_VERSION,
            "kind": "observed_runtime",
            "source": "cpu_state",
            "confidence": 1.0,
        }]
        record = self.make_snapshot(
            {"cpu_state": {"pc": 1}, "memory_snapshot_hash": "d" * 64},
            evidence=evidence,
            note="first",
        )
        self.assertEqual(record["schema"], "AnalysisSnapshot")
        self.assertEqual(record["project_id"], self.project_id)
        self.assertEqual(record["inputs"]["cpu_state"]["pc"], 1)
        self.assertEqual(record["evidence"], evidence)
        self.assertEqual(record["note"], "first")
        self.assertEqual(record["cache_key"], cache_key_from_inputs(ROM_A, record["inputs"]))
        self.assertEqual(len(record["input_hash"]), 64)
        fetched = self.store.get_snapshot(self.project_id, record["id"])
        self.assertEqual(fetched, record)
        self.assertEqual(self.store.list_snapshots(self.project_id)["total"], 1)

    def test_snapshots_are_immutable_in_memory_and_in_sqlite(self) -> None:
        record = self.make_snapshot({"cpu_state": {"pc": 1}})
        record["inputs"]["cpu_state"]["pc"] = 99
        record["evidence"].append({"kind": "forged"})
        self.assertEqual(self.store.get_snapshot(self.project_id, record["id"])["inputs"]["cpu_state"]["pc"], 1)
        with self.raw_write() as conn, self.assertRaises(sqlite3.IntegrityError):
            conn.execute("UPDATE snapshots SET note = 'changed' WHERE id = ?", (record["id"],))
        self.assertNotIn("note", self.store.get_snapshot(self.project_id, record["id"]))

    def test_compare_snapshots_reports_deterministic_differences(self) -> None:
        first = self.make_snapshot(
            {"cpu_state": {"pc": 1}, "unchanged": 7}, note="same"
        )
        second = self.make_snapshot(
            {"cpu_state": {"pc": 2}, "unchanged": 7, "extra": "new"}, note="same"
        )
        comparison = self.store.compare_snapshots(self.project_id, first["id"], second["id"])
        self.assertEqual(comparison["schema"], "SnapshotComparison")
        self.assertFalse(comparison["same_inputs"])
        self.assertFalse(comparison["input_hash_equal"])
        self.assertFalse(comparison["cache_key_equal"])
        self.assertTrue(comparison["note_equal"])
        self.assertEqual(sorted(comparison["changed_inputs"]), ["cpu_state", "extra"])
        self.assertFalse(comparison["changed_inputs"]["extra"]["a_present"])
        self.assertTrue(comparison["changed_inputs"]["extra"]["b_present"])
        identical = self.store.compare_snapshots(self.project_id, first["id"], first["id"])
        self.assertTrue(identical["same_inputs"])
        self.assertEqual(identical["changed_inputs"], {})
        self.assertEqual(identical["evidence_added"], [])

    def test_compare_evidence_changes_and_cross_project_isolation(self) -> None:
        evidence_a = {"kind": "heuristic", "source": "a", "schema": "Evidence", "schema_version": 1}
        evidence_b = {"kind": "heuristic", "source": "b", "schema": "Evidence", "schema_version": 1}
        first = self.make_snapshot({"cpu_state": {}}, evidence=[evidence_a])
        second = self.make_snapshot({"cpu_state": {}}, evidence=[evidence_a, evidence_b])
        comparison = self.store.compare_snapshots(self.project_id, first["id"], second["id"])
        self.assertEqual(comparison["evidence_added"], [evidence_b])
        self.assertEqual(comparison["evidence_removed"], [])
        other = self.store.create_project(ROM_B, console="snes")["id"]
        with self.assertRaises(AnalysisError):
            self.store.get_snapshot(other, first["id"])
        with self.assertRaises(AnalysisError):
            self.store.compare_snapshots(other, first["id"], second["id"])
        with self.assertRaises(AnalysisError) as invalid_inputs:
            self.store.create_snapshot(self.project_id, {"bad": object()})
        self.assertEqual(invalid_inputs.exception.code, "invalid_arguments")


class SymbolTests(StoreTestCase):
    def create_symbol(self, **overrides: Any) -> dict[str, Any]:
        values: dict[str, Any] = {
            "kind": "function",
            "name": "handler",
            "address": "0x008000",
            "comment": "hand annotated",
            "metadata": {"user.note": "keep", "auto": "old"},
            "origin": "user",
            "evidence_records": [{"kind": "heuristic", "source": "cdl"}],
        }
        values.update(overrides)
        return self.store.create_symbol(self.project_id, **values)

    def test_crud_filters_and_revision_conflicts(self) -> None:
        symbol = self.create_symbol()
        self.assertEqual(symbol["schema"], "Symbol")
        self.assertEqual(symbol["address"], "0x8000")
        self.assertEqual(symbol["revision"], 1)
        self.assertEqual(symbol["origin"], "user")
        self.assertEqual(symbol["manual_fields"], {
            "comment": True,
            "metadata.auto": True,
            "metadata.user.note": True,
            "name": True,
        })
        self.assertEqual(self.store.get_symbol(self.project_id, symbol["id"]), symbol)
        updated = self.store.update_symbol(
            self.project_id, symbol["id"], 1, changes={"name": "renamed"}
        )
        self.assertEqual(updated["name"], "renamed")
        self.assertEqual(updated["revision"], 2)
        with self.assertRaises(RevisionConflict) as conflict:
            self.store.update_symbol(
                self.project_id, symbol["id"], 1, changes={"name": "stale"}
            )
        self.assertEqual(conflict.exception.code, "revision_conflict")
        self.assertEqual(conflict.exception.details["actual_revision"], 2)
        with self.assertRaises(AnalysisError) as bad_address:
            self.store.create_symbol(self.project_id, kind="label", name="x", address=-1)
        self.assertEqual(bad_address.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError) as bad_field:
            self.store.update_symbol(self.project_id, symbol["id"], 2, changes={"bogus": 1})
        self.assertEqual(bad_field.exception.code, "invalid_arguments")
        listed = self.store.list_symbols(
            self.project_id,
            filters={"kind": "function", "name_contains": "renam", "min_revision": 2},
        )
        self.assertEqual([item["id"] for item in listed["items"]], [symbol["id"]])
        self.assertEqual(
            self.store.list_symbols(self.project_id, filters={"address": 0x8000})["total"], 1
        )
        self.assertEqual(
            self.store.list_symbols(self.project_id, filters={"origin": "automated"})["total"], 0
        )
        self.assertEqual(
            self.store.list_symbols(self.project_id, filters={"space": "ram"})["total"], 0
        )
        deleted = self.store.delete_symbol(self.project_id, symbol["id"], 2)
        self.assertTrue(deleted["deleted"])
        with self.assertRaises(AnalysisError) as gone:
            self.store.delete_symbol(self.project_id, symbol["id"], 2)
        self.assertEqual(gone.exception.code, "invalid_arguments")
        other = self.store.create_project(ROM_B, console="snes")["id"]
        with self.assertRaises(AnalysisError):
            self.store.get_symbol(other, symbol["id"])

    def test_automated_updates_preserve_manual_annotations(self) -> None:
        symbol = self.create_symbol()
        revised = self.store.update_symbol(
            self.project_id,
            symbol["id"],
            1,
            origin="automated",
            changes={
                "name": "machine-name",
                "comment": "machine comment",
                "metadata": {"user.note": "stolen", "auto": "new"},
                "value": 3,
            },
        )
        self.assertEqual(revised["name"], "handler")
        self.assertEqual(revised["comment"], "hand annotated")
        self.assertEqual(revised["metadata"], {"user.note": "keep", "auto": "old"})
        self.assertEqual(revised["value"], 3)
        self.assertEqual(revised["origin"], "automated")
        self.assertEqual(revised["revision"], 2)
        forced = self.store.update_symbol(
            self.project_id,
            symbol["id"],
            2,
            origin="user",
            changes={"comment": "revised by hand"},
        )
        self.assertEqual(forced["comment"], "revised by hand")
        self.assertEqual(forced["metadata"], {"user.note": "keep", "auto": "old"})
        machine = self.create_symbol(
            kind="function", name="machine", metadata={"auto": "old"}, origin="automated"
        )
        refreshed = self.store.update_symbol(
            self.project_id,
            machine["id"],
            1,
            origin="automated",
            changes={"metadata": {"auto": "new"}},
        )
        self.assertEqual(refreshed["metadata"], {"auto": "new"})

    def test_export_import_round_trip_is_byte_identical(self) -> None:
        first = self.create_symbol(symbol_id="sym_static")
        self.create_symbol(kind="label", name="loop", address=0x9000, origin="automated")
        exported = self.store.export_symbols(self.project_id)
        bundle = json.loads(exported)
        self.assertEqual(bundle["schema"], "SymbolBundle")
        self.assertEqual(bundle["schema_version"], SCHEMA_VERSION)
        ids = [item["id"] for item in bundle["symbols"]]
        self.assertEqual(ids, sorted(ids))
        self.assertIn("sym_static", ids)
        second_root = self.tmp / "import-state"
        second = ProjectStore(second_root)
        second.create_project(ROM_A, console="snes", project_id=self.project_id)
        result = second.import_symbols(self.project_id, exported.encode("utf-8"))
        self.assertEqual((result["imported"], result["updated"], result["skipped"]), (2, 0, 0))
        self.assertEqual(second.export_symbols(self.project_id), exported)
        self.assertEqual(second.get_symbol(self.project_id, "sym_static")["manual_fields"], first["manual_fields"])

    def test_import_conflict_modes_and_revision_override(self) -> None:
        self.create_symbol(symbol_id="sym_import")
        bundle = json.dumps({
            "schema": "SymbolBundle",
            "schema_version": SCHEMA_VERSION,
            "symbols": [
                {
                    "id": "sym_import",
                    "kind": "function",
                    "name": "machine",
                    "revision": 1,
                    "origin": "automated",
                    "metadata": {"auto": "fresh"},
                },
                {
                    "id": "sym_new",
                    "kind": "label",
                    "name": "fresh",
                    "revision": 1,
                },
            ],
        })
        first = self.store.import_symbols(self.project_id, bundle)
        self.assertEqual((first["updated"], first["imported"]), (1, 1))
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_import")["name"], "handler")
        with self.assertRaises(RevisionConflict):
            self.store.import_symbols(self.project_id, bundle)
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_import")["revision"], 2)
        skipped = self.store.import_symbols(self.project_id, bundle, on_conflict="skip")
        self.assertEqual(skipped["skipped"], 2)
        self.assertEqual(skipped["imported"], 0)
        with self.assertRaises(AnalysisError):
            self.store.import_symbols(self.project_id, bundle, on_conflict="error")
        forced = self.store.import_symbols(self.project_id, bundle, overwrite_revisions=True)
        self.assertEqual((forced["updated"], forced["skipped"]), (2, 0))
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_import")["name"], "handler")
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_import")["metadata"]["auto"], "old")

    def test_import_validation_and_no_external_adapters(self) -> None:
        for payload in (
            b"\xff",
            "not json",
            {"schema": "Other", "schema_version": 1, "symbols": []},
            {"schema": "SymbolBundle", "schema_version": 99, "symbols": []},
            {"schema": "SymbolBundle", "schema_version": 1, "symbols": {}},
            {"schema": "SymbolBundle", "schema_version": 1, "symbols": [{"kind": "label"}]},
            {"schema": "SymbolBundle", "schema_version": 1, "symbols": [{
                "id": "sym_x", "kind": "label", "name": "x", "value": {"nested": True}
            }]},
            123,
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(AnalysisError) as raised:
                    self.store.import_symbols(self.project_id, payload)
                self.assertEqual(raised.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError):
            self.store.import_symbols(self.project_id, {"schema": "SymbolBundle", "schema_version": 1, "symbols": []}, origin="guess")
        with self.assertRaises(AnalysisError):
            self.store.import_symbols(self.project_id, {"schema": "SymbolBundle", "schema_version": 1, "symbols": []}, on_conflict="replace")
        with self.assertRaises(AnalysisError):
            self.store.create_symbol(
                self.project_id,
                kind="label",
                name="x",
                evidence_records="not-a-list",
            )

    def test_bulk_updates_are_transactional(self) -> None:
        first = self.create_symbol(symbol_id="sym_a")
        second = self.create_symbol(kind="label", name="b", symbol_id="sym_b")
        updates = [
            {"id": "sym_a", "expected_revision": 1, "changes": {"name": "changed-first"}},
            {"id": "sym_b", "expected_revision": 99, "changes": {"name": "never-applied"}},
        ]
        with self.assertRaises(RevisionConflict):
            self.store.bulk_update_symbols(self.project_id, updates)
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_a")["name"], first["name"])
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_b")["name"], second["name"])
        valid = [
            {"id": "sym_a", "expected_revision": 1, "changes": {"name": "changed-first"}},
            {"id": "sym_b", "expected_revision": 1, "changes": {"name": "changed-second"}},
        ]
        result = self.store.update_symbols_bulk(self.project_id, valid, origin="user")
        self.assertEqual(result["updated"], 2)
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_a")["name"], "changed-first")
        self.assertEqual(self.store.get_symbol(self.project_id, "sym_b")["name"], "changed-second")
        with self.assertRaises(AnalysisError):
            self.store.bulk_update_symbols(self.project_id, [{"id": "sym_a"}])
        with self.assertRaises(AnalysisError):
            self.store.bulk_update_symbols(self.project_id, "not-a-list")
        with self.assertRaises(AnalysisError):
            self.store.bulk_update_symbols(self.project_id, valid, origin="robot")

    def test_explicit_manual_markers_and_boolean_values(self) -> None:
        symbol = self.store.create_symbol(
            self.project_id,
            kind="constant",
            name="flag",
            value=True,
            address=0x1234,
            manual_fields=["name"],
            origin="automated",
        )
        self.assertEqual(symbol["value"], True)
        self.assertEqual(symbol["manual_fields"], {"name": True})
        self.assertEqual(symbol["origin"], "automated")
        revised = self.store.update_symbol(
            self.project_id,
            symbol["id"],
            1,
            origin="automated",
            changes={"name": "auto", "comment": "auto"},
        )
        self.assertEqual(revised["name"], "flag")
        self.assertEqual(revised["comment"], "auto")


class ArtifactTests(StoreTestCase):
    def write(self, content: bytes = b"payload", kind: str = "capture") -> dict[str, Any]:
        return self.store.write_artifact(
            self.project_id, kind, content, media_type="application/octet-stream"
        )

    def test_write_read_and_ref_contract(self) -> None:
        ref = self.write(b"\x00\x01binary")
        self.assertEqual(ref["schema"], "ArtifactReference")
        self.assertEqual(ref["mediaType"], "application/octet-stream")
        self.assertEqual(ref["size"], 8)
        self.assertEqual(ref["sha256"], hashlib.sha256(b"\x00\x01binary").hexdigest())
        self.assertTrue(ref["relative_path"].endswith(".bin"))
        self.assertNotIn("..", ref["relative_path"].split("/"))
        self.assertEqual(self.store.read_artifact(self.project_id, ref["artifact_id"]), b"\x00\x01binary")
        self.assertEqual(self.store.get_artifact(self.project_id, ref["artifact_id"]), ref)
        self.assertEqual(self.store.list_artifacts(self.project_id)["total"], 1)
        self.assertTrue((self.root / "artifacts" / ref["relative_path"]).is_file())
        with self.assertRaises(AnalysisError):
            self.store.read_artifact(self.project_id, "art_unknown")
        other = self.store.create_project(ROM_B, console="snes")["id"]
        with self.assertRaises(AnalysisError):
            self.store.read_artifact(other, ref["artifact_id"])

    def test_kind_is_sanitised_into_managed_directory(self) -> None:
        ref = self.write(kind="../evil kind")
        self.assertNotIn("..", ref["relative_path"])
        self.assertEqual(self.store.read_artifact(self.project_id, ref["artifact_id"]), b"payload")
        self.assertTrue((self.root / "artifacts" / ref["relative_path"]).is_file())

    def test_rejects_symlink_and_traversal_in_stored_path(self) -> None:
        ref = self.write()
        outside = self.tmp / "outside"
        outside.mkdir()
        secret = outside / "secret.bin"
        secret.write_bytes(b"secret")
        symlink = self.root / "artifacts" / "escape"
        symlink.symlink_to(outside, target_is_directory=True)
        for path in ("escape/secret.bin", "../outside/secret.bin", str(secret), "artifacts/./secret.bin"):
            with self.subTest(path=path):
                with self.raw_write() as conn:
                    conn.execute(
                        "UPDATE artifacts SET relative_path = ? WHERE artifact_id = ?",
                        (path, ref["artifact_id"]),
                    )
                with self.assertRaises(AnalysisError) as raised:
                    self.store.read_artifact(self.project_id, ref["artifact_id"])
                self.assertEqual(raised.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError):
            self.store._artifact_path("a\\b")
        with self.assertRaises(AnalysisError):
            self.store._artifact_path("")

    def test_final_symlink_is_rejected_even_when_contained(self) -> None:
        ref = self.write()
        target = self.root / "artifacts" / ref["relative_path"]
        data = self.tmp / "swap.bin"
        data.write_bytes(b"swapped")
        target.unlink()
        target.symlink_to(data)
        with self.assertRaises(AnalysisError):
            self.store.read_artifact(self.project_id, ref["artifact_id"])

    def test_content_tampering_is_detected(self) -> None:
        ref = self.write()
        (self.root / "artifacts" / ref["relative_path"]).write_bytes(b"tampered")
        with self.assertRaises(AnalysisError) as raised:
            self.store.read_artifact(self.project_id, ref["artifact_id"])
        self.assertEqual(raised.exception.code, "backend_failure")

    def test_failed_database_insert_leaves_no_artifact_file(self) -> None:
        before = list((self.root / "artifacts").rglob("*.bin"))
        with patch.object(self.store, "_insert_artifact_row", side_effect=sqlite3.IntegrityError("forced")):
            with self.assertRaises(sqlite3.IntegrityError):
                self.write()
        self.assertEqual(list((self.root / "artifacts").rglob("*.bin")), before)

    def test_invalid_artifact_arguments(self) -> None:
        for call in (
            lambda: self.store.write_artifact(self.project_id, "x", "text", media_type="text/plain"),
            lambda: self.store.write_artifact(self.project_id, "", b"x", media_type="text/plain"),
            lambda: self.store.write_artifact(self.project_id, "x", b"x", media_type=""),
            lambda: self.store.write_artifact(self.project_id, "x", b"x", media_type="text/plain", metadata=[1]),
        ):
            with self.subTest(call=call):
                with self.assertRaises(AnalysisError) as raised:
                    call()
                self.assertEqual(raised.exception.code, "invalid_arguments")


class JobTests(StoreTestCase):
    def test_job_lifecycle_revisions_and_cancellation(self) -> None:
        job = self.store.create_job(self.project_id, kind="trace", payload={"frames": 10})
        self.assertEqual(job["schema"], "AnalysisJob")
        self.assertEqual(job["status"], "queued")
        self.assertFalse(job["cancel_requested"])
        running = self.store.update_job(self.project_id, job["id"], status="running", expected_revision=1)
        self.assertEqual(running["status"], "running")
        self.assertEqual(running["revision"], 2)
        cancelled = self.store.request_cancel(self.project_id, job["id"])
        self.assertTrue(cancelled["cancel_requested"])
        self.assertTrue(self.store.is_cancelled(self.project_id, job["id"]))
        with self.assertRaises(RevisionConflict):
            self.store.update_job(self.project_id, job["id"], status="succeeded", expected_revision=2)
        finished = self.store.update_job(
            self.project_id,
            job["id"],
            status="succeeded",
            result={"frames": 10},
            expected_revision=3,
        )
        self.assertEqual(finished["result"], {"frames": 10})
        self.assertEqual(self.store.get_job(self.project_id, job["id"]), finished)
        self.assertEqual(
            self.store.list_jobs(self.project_id, filters={"status": "succeeded"})["total"], 1
        )
        self.assertEqual(
            self.store.list_jobs(self.project_id, filters={"cancel_requested": True})["total"], 1
        )
        self.assertEqual(
            self.store.list_jobs(self.project_id, filters={"kind": "trace"})["total"], 1
        )
        failed = self.store.update_job(
            self.project_id, job["id"], status="failed", error={"code": "timeout"}
        )
        self.assertEqual(failed["error"], {"code": "timeout"})

    def test_job_validation(self) -> None:
        with self.assertRaises(AnalysisError):
            self.store.create_job(self.project_id, kind="trace", payload=object())
        job = self.store.create_job(self.project_id, kind="trace", job_id="job_static")
        for call in (
            lambda: self.store.update_job(self.project_id, job["id"], status="unknown"),
            lambda: self.store.update_job(self.project_id, job["id"], cancel_requested="yes"),
            lambda: self.store.update_job(self.project_id, job["id"], error=[]),
            lambda: self.store.list_jobs(self.project_id, filters={"nonsense": 1}),
            lambda: self.store.list_jobs(self.project_id, filters={"cancel_requested": 1}),
        ):
            with self.subTest(call=call):
                with self.assertRaises(AnalysisError) as raised:
                    call()
                self.assertEqual(raised.exception.code, "invalid_arguments")


class ConcurrencyTests(StoreTestCase):
    def test_parallel_writers_through_shared_and_separate_stores(self) -> None:
        other = ProjectStore(self.root)

        def create(index: int) -> str:
            store = self.store if index % 2 == 0 else other
            return store.create_project(ROM_B, console="snes", project_id=f"proj_{index}")["id"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(create, range(40)))
        self.assertEqual(len(set(ids)), 40)
        self.assertEqual(self.store.list_projects(limit=1000)["total"], 41)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(
                lambda index: self.store.create_symbol(
                    self.project_id, kind="label", name=f"label-{index}", symbol_id=f"sym_{index}"
                )["id"],
                range(40),
            ))
        self.assertEqual(len(set(results)), 40)
        self.assertEqual(self.store.list_symbols(self.project_id, limit=1000)["total"], 40)

    def test_only_one_concurrent_revision_update_wins(self) -> None:
        symbol = self.store.create_symbol(
            self.project_id, kind="function", name="handler", address=0x8000
        )
        barrier = threading.Barrier(2)

        def update(name: str) -> Any:
            barrier.wait(timeout=5)
            try:
                return self.store.update_symbol(
                    self.project_id, symbol["id"], 1, changes={"name": name}
                )["name"]
            except RevisionConflict:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(update, ("first", "second")))
        self.assertEqual(outcomes.count("conflict"), 1)
        winner = next(item for item in outcomes if item != "conflict")
        self.assertIn(winner, {"first", "second"})
        current = self.store.get_symbol(self.project_id, symbol["id"])
        self.assertEqual((current["name"], current["revision"]), (winner, 2))


class CorruptStateTests(StoreTestCase):
    def test_invalid_stored_json_is_reported_as_backend_failure(self) -> None:
        with self.raw_write() as conn:
            conn.execute(
                "INSERT INTO projects(id, rom_sha256, console, metadata_json, state_json, created_at, updated_at) "
                "VALUES('proj_bad', ?, 'snes', '{', '{}', 'now', 'now')",
                (ROM_A,),
            )
        with self.assertRaises(AnalysisError) as raised:
            self.store.get_project("proj_bad")
        self.assertEqual(raised.exception.code, "backend_failure")

    def test_transaction_rollback_restores_all_values(self) -> None:
        symbol = self.store.create_symbol(
            self.project_id, kind="label", name="original", symbol_id="sym_rollback"
        )
        self.assertEqual(symbol["revision"], 1)
        with self.assertRaises(RevisionConflict):
            self.store.bulk_update_symbols(
                self.project_id,
                [
                    {"id": "sym_rollback", "expected_revision": 1, "changes": {"name": "temp"}},
                    {"id": "sym_rollback", "expected_revision": 1, "changes": {"name": "again"}},
                ],
            )
        self.assertEqual(
            self.store.get_symbol(self.project_id, symbol["id"])["name"], "original"
        )


if __name__ == "__main__":
    unittest.main()
