"""Regression tests for annotated Makefile help and generated target documentation."""

import os
import pty
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from scripts import make_help


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "make_help.py"
FIXTURE = """\
.DEFAULT_GOAL := help
##@ Developer workflow
help: ## Show available commands
unit-test: ## Run the tests and report a result
##@ Static and security checks
static: ## Inspect sources for bug-prone patterns
longest-target: ## A deliberately verbose description that needs truncation at narrow widths
##@ Documentation
doc: ## Regenerate the documentation
"""
ROW = re.compile(r"^  ([a-z][a-z0-9-]*)( +)(.*)$")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


class MakeHelpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.makefile = self.root / "Makefile"
        self.makefile.write_text(FIXTURE)

    def render(self, *options, columns=None, tty=False, env=None):
        environment = os.environ.copy()
        environment.pop("NO_COLOR", None)
        environment.pop("COLUMNS", None)
        environment["TERM"] = "xterm"
        if columns is not None:
            environment["COLUMNS"] = str(columns)
        if env:
            environment.update(env)
        command = [sys.executable, str(SCRIPT), str(self.makefile), *options]
        if not tty:
            return subprocess.run(command, capture_output=True, text=True, env=environment)
        master, slave = pty.openpty()
        try:
            result = subprocess.run(command, stdout=slave, stderr=subprocess.PIPE, env=environment)
            os.close(slave)
            slave = -1
            chunks = []
            while True:
                try:
                    chunk = os.read(master, 8192)
                except OSError:
                    break  # Linux ptys signal EOF with EIO.
                if not chunk:
                    break
                chunks.append(chunk)
            return result.returncode, b"".join(chunks).decode().replace("\r\n", "\n")
        finally:
            os.close(master)
            if slave != -1:
                os.close(slave)

    def test_widths_align_descriptions_and_truncate_at_terminal_edge(self):
        for width in (38, 100):
            with self.subTest(width=width):
                result = self.render(columns=width)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("\x1b[", result.stdout)
                rows = [ROW.fullmatch(line) for line in result.stdout.splitlines()]
                rows = [match for match in rows if match]
                self.assertEqual(len(rows), 5)
                starts = {match.start(3) for match in rows}
                self.assertEqual(len(starts), 1)
                longest = next(match for match in rows if match.group(1) == "longest-target")
                self.assertEqual(longest.group(2), "  ")
                self.assertTrue(all(len(line) <= width for line in result.stdout.splitlines()))
                verbose = longest.group(3)
                self.assertEqual(verbose.endswith(".."), width == 38)
                self.assertIn("Static and security checks:", result.stdout)

    def test_non_tty_disables_color_even_when_term_supports_it(self):
        result = self.render("--width", "100")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("\x1b[", result.stdout)

    def test_tty_colors_names_but_no_color_or_dumb_terminal_disables_it(self):
        code, output = self.render("--width", "100", tty=True)
        self.assertEqual(code, 0)
        self.assertIn("\x1b[36mlongest-target\x1b[0m  ", output)
        self.assertEqual(len({ROW.fullmatch(ANSI.sub("", line)).start(3)
                              for line in output.splitlines()
                              if ROW.fullmatch(ANSI.sub("", line))}), 1)
        for env in ({"NO_COLOR": "1"}, {"TERM": "dumb"}):
            with self.subTest(env=env):
                code, output = self.render("--width", "100", tty=True, env=env)
                self.assertEqual(code, 0)
                self.assertNotIn("\x1b[", output)

    def test_invalid_columns_fall_back_to_default(self):
        standard = self.render(columns=100)
        for invalid in ("not-a-number", "-5"):
            with self.subTest(columns=invalid):
                result = self.render(columns=invalid)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, standard.stdout)

    def test_tty_prefers_tput_columns_and_falls_back_to_columns(self):
        fake_tput = self.root / "tput"
        path = f"{self.root}:{os.environ['PATH']}"
        for printed, expected_width in (("60", 60), ("invalid", 38)):
            with self.subTest(tput=printed):
                fake_tput.write_text(f"#!/bin/sh\nprintf '%s\\n' '{printed}'\n")
                fake_tput.chmod(0o755)
                code, output = self.render(tty=True, columns=38, env={"PATH": path})
                self.assertEqual(code, 0)
                reference = self.render("--width", str(expected_width))
                self.assertEqual(ANSI.sub("", output), reference.stdout)
                self.assertTrue(
                    all(len(ANSI.sub("", line)) <= expected_width
                        for line in output.splitlines())
                )

    def test_markdown_at_explicit_width_is_deterministic(self):
        output = self.root / "targets.md"
        options = ("--markdown", "--width", "100", "--output", str(output))
        first = self.render(*options, columns=38)
        self.assertEqual(first.returncode, 0, first.stderr)
        text = output.read_text()
        self.assertIn("Generated at 100 columns", text)
        self.assertIn("longest-target  A deliberately verbose description", text)
        self.assertNotIn("\x1b[", text)
        before = output.stat().st_mtime_ns
        second = self.render(*options, columns=180)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(output.read_text(), text)
        self.assertEqual(output.stat().st_mtime_ns, before)

    def test_tty_output_file_does_not_contain_ansi(self):
        output = self.root / "help.txt"
        code, displayed = self.render("--width", "100", "--output", str(output), tty=True)
        self.assertEqual(code, 0)
        self.assertEqual(displayed, "")
        self.assertNotIn("\x1b[", output.read_text())

    def test_refuses_to_overwrite_human_authored_document(self):
        output = self.root / "targets.md"
        output.write_text("Human-written content\n")
        result = self.render("--markdown", "--width", "100", "--output", str(output))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to overwrite non-generated file", result.stderr)
        self.assertEqual(output.read_text(), "Human-written content\n")

    def test_in_process_render_exercises_help_script_under_coverage(self):
        output = StringIO()
        argv = [str(SCRIPT), str(self.makefile), "--width", "38"]
        with patch.object(sys, "argv", argv), redirect_stdout(output):
            make_help.main()
        self.assertIn("longest-target  A deliberately ver..", output.getvalue())

        document = self.root / "targets.md"
        argv += ["--markdown", "--output", str(document)]
        with patch.object(sys, "argv", argv), redirect_stdout(StringIO()):
            make_help.main()
        self.assertIn("Generated at 38 columns", document.read_text())

    def test_in_process_column_validation_and_tput_fallback(self):
        self.assertEqual(make_help.valid_columns("72"), 72)
        self.assertIsNone(make_help.valid_columns("nonsense"))
        self.assertIsNone(make_help.valid_columns("19"))
        self.assertEqual(make_help.columns(100), 100)
        self.assertEqual(make_help.columns(19), 100)
        with patch.dict(os.environ, {"COLUMNS": "38", "TERM": "dumb"}):
            self.assertEqual(make_help.columns(None), 38)
        with patch.dict(os.environ, {"COLUMNS": "not-a-number", "TERM": "dumb"}):
            self.assertEqual(make_help.columns(None), 100)
        tty = StringIO()
        tty.isatty = lambda: True
        with patch.object(sys, "stdout", tty), patch.dict(
            os.environ, {"COLUMNS": "38", "TERM": "xterm"}
        ):
            with patch.object(
                make_help.subprocess, "run",
                return_value=subprocess.CompletedProcess(["tput", "cols"], 0, "60"),
            ):
                self.assertEqual(make_help.columns(None), 60)
            with patch.object(make_help.subprocess, "run", side_effect=OSError):
                self.assertEqual(make_help.columns(None), 38)
            with (
                patch.dict(os.environ, {"COLUMNS": "bad"}),
                patch.object(make_help.subprocess, "run", side_effect=OSError),
                patch.object(
                    make_help.shutil, "get_terminal_size",
                    return_value=os.terminal_size((72, 24)),
                ),
            ):
                self.assertEqual(make_help.columns(None), 72)

    def test_in_process_refuses_to_overwrite_non_generated_document(self):
        document = self.root / "targets.md"
        document.write_text("Human content\n")
        argv = [str(SCRIPT), str(self.makefile), "--output", str(document)]
        with (
            patch.object(sys, "argv", argv),
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
            self.assertRaises(SystemExit),
        ):
            make_help.main()
        self.assertEqual(document.read_text(), "Human content\n")

    def test_unannotated_makefile_reports_actionable_error(self):
        self.makefile.write_text("help:\n\t@echo hello\n")
        result = self.render("--width", "100")
        self.assertEqual(result.returncode, 2)
        self.assertIn("no annotated targets found", result.stderr)

        errors = StringIO()
        with (
            patch.object(sys, "argv", [str(SCRIPT), str(self.makefile)]),
            redirect_stderr(errors),
            self.assertRaises(SystemExit) as caught,
        ):
            make_help.main()
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("no annotated targets found", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
