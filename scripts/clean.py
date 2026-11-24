#!/usr/bin/env python3
"""Remove only known, regenerable project artifacts."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GENERATED = {
    "src": ("server", "test_server", "test_install_mesen"),
    "scripts": ("install_mesen", "make_help", "clean"),
    "tests": ("__init__", "test_makefile", "test_make_help", "test_clean"),
}


def main() -> None:
    caches = []
    for folder, names in GENERATED.items():
        directory = ROOT / folder
        cache = directory / "__pycache__"
        if directory.is_symlink() or cache.is_symlink():
            raise ValueError(f"refusing symlinked cleanup directory: {cache}")
        if not cache.is_dir():
            continue
        files = [path for name in names for path in cache.glob(f"{name}.cpython-*.pyc")]
        if any(path.is_symlink() or not path.is_file() for path in files):
            raise ValueError(f"refusing unexpected generated file in {cache}")
        caches.append((cache, files))

    coverage = ROOT / ".coverage"
    if coverage.is_symlink():
        raise ValueError("refusing symlinked .coverage file")
    if coverage.exists() and not coverage.is_file():
        raise ValueError("refusing non-file .coverage path")

    for cache, files in caches:
        for path in files:
            path.unlink()
        if not any(cache.iterdir()):
            cache.rmdir()
    if coverage.is_file():
        coverage.unlink()
    print("PASS: removed known generated artifacts")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        print(f"BLOCKED: clean: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
