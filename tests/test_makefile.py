"""Isolated integration checks for the public GNU Make contract.

All Make invocations use disposable copies. No repository lifecycle target,
installation, cleanup, or coverage artifact is touched by these tests.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MAKE = shutil.which("make")


@unittest.skipUnless(MAKE, "GNU Make is required")
class MakefileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copy2(ROOT / "Makefile", self.root / "Makefile")
        (self.root / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts/make_help.py", self.root / "scripts/make_help.py")
        shutil.copy2(ROOT / "scripts/clean.py", self.root / "scripts/clean.py")
        (self.root / "src").mkdir()
        for name in ("server.py", "test_server.py", "test_install_mesen.py"):
            (self.root / "src" / name).write_text("value = 1\n")
        (self.root / "scripts/install_mesen.py").write_text("value = 1\n")
        (self.root / "tests").mkdir()
        (self.root / "src/test_example.py").write_text(
            "import unittest\nclass Example(unittest.TestCase):\n"
            "    def test_ok(self): self.assertEqual(1 + 1, 2)\n"
        )
        (self.root / "tests/test_example.py").write_text(
            "import unittest\nclass Example(unittest.TestCase):\n"
            "    def test_ok(self): self.assertTrue(True)\n"
        )
        for name in ("test_makefile.py", "test_make_help.py", "test_clean.py"):
            (self.root / "tests" / name).write_text("value = 1\n")
        self.log = self.root / "commands.log"
        self.fake_uv = self.root / "uv-fixture"
        self.fake_uv.write_text(
            f"#!{sys.executable}\n"
            "import os, subprocess, sys\n"
            "from pathlib import Path\n"
            "Path(os.environ['MAKE_TEST_LOG']).open('a').write('uv ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "if os.environ.get('MAKE_TEST_FAIL_UV') == '1': sys.exit(7)\n"
            "args = sys.argv[1:]\n"
            "if args[:4] == ['run', '--locked', '--group', 'dev']:\n"
            "    command = args[4:]\n"
            "    if command[0] == 'python':\n"
            "        sys.exit(subprocess.call([sys.executable, *command[1:]]))\n"
            "    if command[0] == 'coverage':\n"
            "        # Coverage is stubbed here: verify recipe ordering and exit handling\n"
            "        # without changing the checkout's .coverage or requiring installed uv.\n"
            "        sys.exit(0)\n"
            "sys.exit(8)\n"
        )
        self.fake_uv.chmod(0o755)

    def run_make(self, *args, extra_env=None):
        env = os.environ.copy()
        env.update({
            "MAKE_TEST_LOG": str(self.log),
            "COVERAGE_FILE": str(self.root / "fixture.coverage"),
            "UV": str(self.fake_uv),
            "PYTHON": sys.executable,
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        env.update(extra_env or {})
        return subprocess.run(
            [MAKE, "--no-print-directory", *args],
            cwd=self.root, env=env, text=True, capture_output=True, timeout=45,
            check=False,
        )

    def test_help_is_default_colorless_and_shows_real_targets(self):
        result = self.run_make(extra_env={"NO_COLOR": "1", "COLUMNS": "120"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("unit-test", result.stdout)
        self.assertIn("coverage", result.stdout)
        self.assertIn("Static and security checks", result.stdout)
        self.assertNotIn("\x1b[", result.stdout)
        self.assertFalse(self.log.exists())

    def test_build_compiles_only_disposable_sources_and_propagates_failure(self):
        result = self.run_make("build")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS:", result.stdout)
        self.assertTrue((self.root / "src/__pycache__").exists())
        (self.root / "src/server.py").write_text("def broken(:\n")
        result = self.run_make("build")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SyntaxError", result.stderr)

    def test_clean_removes_only_known_artifacts_in_disposable_fixture(self):
        cache = self.root / "src/__pycache__"
        cache.mkdir()
        generated = cache / "server.cpython-314.pyc"
        unrelated = cache / "custom.cpython-314.pyc"
        generated.write_bytes(b"generated")
        unrelated.write_bytes(b"keep")
        coverage = self.root / ".coverage"
        coverage.write_bytes(b"coverage")
        result = self.run_make("clean")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS: removed known generated artifacts", result.stdout)
        self.assertFalse(generated.exists())
        self.assertFalse(coverage.exists())
        self.assertEqual(unrelated.read_bytes(), b"keep")

    def test_clean_recipe_refuses_symlinked_cache_without_touching_outside(self):
        with tempfile.TemporaryDirectory() as outside:
            sentinel = Path(outside) / "server.cpython-314.pyc"
            sentinel.write_bytes(b"outside")
            (self.root / "src/__pycache__").symlink_to(outside, target_is_directory=True)
            result = self.run_make("clean")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("BLOCKED: clean:", result.stderr)
            self.assertEqual(sentinel.read_bytes(), b"outside")

    def test_missing_uv_blocks_test_and_coverage_without_running_a_suite(self):
        for target in ("unit-test", "coverage"):
            with self.subTest(target=target):
                result = self.run_make(target, f"UV={self.root / 'missing-uv'}")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("BLOCKED: install uv", result.stderr)
                self.assertFalse(self.log.exists())

    def test_unit_test_discovers_src_and_tests_and_stops_on_failure(self):
        result = self.run_make("unit-test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().count("uv run --locked --group dev python -m unittest"), 2)
        self.assertIn("discover -s src", self.log.read_text())
        self.assertIn("discover -s tests", self.log.read_text())
        self.log.unlink()
        (self.root / "src/test_example.py").write_text(
            "import unittest\nclass Broken(unittest.TestCase):\n"
            "    def test_fail(self): self.fail('fixture failed')\n"
        )
        result = self.run_make("unit-test")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("fixture failed", result.stderr)
        self.assertNotIn("discover -s tests", self.log.read_text())

    def test_coverage_commands_are_isolated_and_fail_fast(self):
        result = self.run_make("coverage")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = self.log.read_text().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn("coverage erase", lines[0])
        self.assertIn("coverage run -m unittest discover -s src", lines[1])
        self.assertIn("coverage run -a -m unittest discover -s tests", lines[2])
        self.assertIn("coverage report", lines[3])
        self.log.unlink()
        result = self.run_make("coverage", extra_env={"MAKE_TEST_FAIL_UV": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(self.log.read_text().splitlines()), 1)

    def stub_stages(self):
        """Replace leaf implementations only; exercise the real composite recipes."""
        source = (self.root / "Makefile").read_text()
        for target in (
            "clean", "setup", "build", "unit-test", "ui-test", "coverage",
            "lint", "typecheck", "static", "sca", "sast",
        ):
            pattern = rf"(?m)^({re.escape(target)}:[^\n]*\n)(?:^\t[^\n]*\n)+"
            source, count = re.subn(pattern, lambda _match, t=target: (
                _match.group(1) + f"\t@printf '%s\\n' '{t}' >> '{self.log}'\n"
                + f"\t@test '$(FAIL_STAGE)' != '{t}'\n"
            ), source)
            self.assertEqual(count, 1, target)
        (self.root / "Makefile").write_text(source)

    def test_composites_order_even_with_parallel_make(self):
        self.stub_stages()
        expected = [
            "clean", "setup", "build", "unit-test", "ui-test", "coverage",
            "lint", "typecheck", "static", "sca", "sast",
        ]
        result = self.run_make("-j4", "all")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().splitlines(), expected)
        self.log.unlink()
        result = self.run_make("-j4", "test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().splitlines(),
                         ["unit-test", "ui-test", "coverage"])

    def test_composite_failure_stops_later_stages(self):
        self.stub_stages()
        for stage, expected in (
            ("build", ["clean", "setup", "build"]),
            ("coverage", ["clean", "setup", "build", "unit-test", "ui-test", "coverage"]),
            ("typecheck", ["clean", "setup", "build", "unit-test", "ui-test", "coverage",
                           "lint", "typecheck"]),
            ("sca", ["clean", "setup", "build", "unit-test", "ui-test", "coverage",
                     "lint", "typecheck", "static", "sca"]),
        ):
            with self.subTest(stage=stage):
                self.log.unlink(missing_ok=True)
                result = self.run_make("-j4", "all", f"FAIL_STAGE={stage}")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.log.read_text().splitlines(), expected)


if __name__ == "__main__":
    unittest.main()
