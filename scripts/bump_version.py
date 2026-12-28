#!/usr/bin/env python3
"""Bump the major, minor, or patch version in pyproject.toml."""

import re
import sys


def bump_version(operation: str) -> None:
    """Read pyproject.toml, bump the version, and write it back."""
    with open("pyproject.toml", "r", encoding="utf-8") as f:
        content = f.read()

    # Find the version line and extract current version
    version_line = None
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("version"):
            version_line = line
            break

    if version_line is None:
        print("ERROR: cannot find version line in pyproject.toml", file=sys.stderr)
        sys.exit(1)

    # Extract the version string between quotes
    match = re.search(r'version\s*=\s*["\']([^"\']+)["\']', version_line)
    if not match:
        print(f"ERROR: cannot parse version from line: {version_line}", file=sys.stderr)
        sys.exit(1)

    current_version = match.group(1)
    parts = current_version.split(".")
    if len(parts) != 3:
        print(f"ERROR: unexpected version format: {current_version}", file=sys.stderr)
        sys.exit(1)

    major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])

    if operation == "major":
        major += 1
        minor = 0
        patch = 0
    elif operation == "minor":
        minor += 1
        patch = 0
    elif operation == "patch":
        patch += 1
    else:
        print(f"ERROR: unknown operation '{operation}', use major/minor/patch", file=sys.stderr)
        sys.exit(1)

    new_version = f"{major}.{minor}.{patch}"
    print(f"Current version: {current_version}")
    print(f"New version: {new_version}")

    # Replace the version in the line
    new_line = re.sub(
        r'version\s*=\s*["\'][^"\']+["\']',
        f'version = "{new_version}"',
        version_line,
    )
    new_content = content.replace(version_line, new_line)
    with open("pyproject.toml", "w", encoding="utf-8") as f:
        f.write(new_content)

    print(f"Updated pyproject.toml version to {new_version}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: bump_version.py [major|minor|patch]", file=sys.stderr)
        sys.exit(1)
    bump_version(sys.argv[1])