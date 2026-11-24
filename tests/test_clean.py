"""Safety checks for the repository-scoped cleanup helper."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import clean


class CleanTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        self.outside = Path(outside.name)
        root_patch = patch.object(clean, "ROOT", self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)

    def test_removes_known_bytecode_and_coverage_but_preserves_unrelated_files(self):
        known = []
        for folder, names in clean.GENERATED.items():
            cache = self.root / folder / "__pycache__"
            cache.mkdir(parents=True)
            for name in names:
                artifact = cache / f"{name}.cpython-314.pyc"
                artifact.write_bytes(b"generated")
                known.append(artifact)
        unrelated = self.root / "src/__pycache__/user_module.cpython-314.pyc"
        unrelated.write_bytes(b"user work")
        coverage = self.root / ".coverage"
        coverage.write_bytes(b"generated coverage")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            clean.main()
        self.assertIn("PASS:", output.getvalue())
        self.assertTrue(all(not path.exists() for path in known))
        self.assertFalse(coverage.exists())
        self.assertEqual(unrelated.read_bytes(), b"user work")
        self.assertTrue(unrelated.parent.is_dir())
        self.assertFalse((self.root / "scripts/__pycache__").exists())
        self.assertFalse((self.root / "tests/__pycache__").exists())

    def test_symlinked_cache_is_rejected_before_deleting_any_artifact(self):
        cache = self.root / "src/__pycache__"
        cache.parent.mkdir()
        external = self.outside / "external-cache"
        external.mkdir()
        sentinel = external / "server.cpython-314.pyc"
        sentinel.write_bytes(b"external user file")
        cache.symlink_to(external, target_is_directory=True)
        coverage = self.root / ".coverage"
        coverage.write_bytes(b"existing coverage")
        with self.assertRaisesRegex(ValueError, "symlinked cleanup directory"):
            clean.main()
        self.assertEqual(sentinel.read_bytes(), b"external user file")
        self.assertEqual(coverage.read_bytes(), b"existing coverage")

    def test_symlinked_parent_directory_is_rejected_without_traversal(self):
        external = self.outside / "external-src"
        cache = external / "__pycache__"
        cache.mkdir(parents=True)
        sentinel = cache / "server.cpython-314.pyc"
        sentinel.write_bytes(b"external user file")
        (self.root / "src").symlink_to(external, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlinked cleanup directory"):
            clean.main()
        self.assertEqual(sentinel.read_bytes(), b"external user file")

    def test_symlinked_bytecode_is_rejected_before_deleting_any_artifact(self):
        cache = self.root / "src/__pycache__"
        cache.mkdir(parents=True)
        generated = cache / "test_server.cpython-314.pyc"
        generated.write_bytes(b"generated")
        external = self.outside / "outside.pyc"
        external.write_bytes(b"external user file")
        (cache / "server.cpython-314.pyc").symlink_to(external)
        with self.assertRaisesRegex(ValueError, "unexpected generated file"):
            clean.main()
        self.assertEqual(generated.read_bytes(), b"generated")
        self.assertEqual(external.read_bytes(), b"external user file")

    def test_symlinked_coverage_is_rejected_before_deleting_bytecode(self):
        cache = self.root / "src/__pycache__"
        cache.mkdir(parents=True)
        generated = cache / "server.cpython-314.pyc"
        generated.write_bytes(b"generated")
        external = self.outside / "outside-coverage"
        external.write_bytes(b"external user file")
        (self.root / ".coverage").symlink_to(external)
        with self.assertRaisesRegex(ValueError, "symlinked .coverage"):
            clean.main()
        self.assertEqual(generated.read_bytes(), b"generated")
        self.assertEqual(external.read_bytes(), b"external user file")

    def test_non_file_coverage_is_rejected_before_deleting_bytecode(self):
        cache = self.root / "src/__pycache__"
        cache.mkdir(parents=True)
        generated = cache / "server.cpython-314.pyc"
        generated.write_bytes(b"generated")
        (self.root / ".coverage").mkdir()
        with self.assertRaisesRegex(ValueError, "non-file .coverage"):
            clean.main()
        self.assertEqual(generated.read_bytes(), b"generated")

if __name__ == "__main__":
    unittest.main()
