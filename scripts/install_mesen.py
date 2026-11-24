#!/usr/bin/env python3
"""Install the latest platform-specific MesenCE binary, without replacing an installation."""

import hashlib
import io
import json
import os
import platform
import re
import stat
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "mesen"
API = "https://api.github.com/repos/nesdev-org/MesenCE/releases/latest"
MAX_ARCHIVE = 120 * 1024 * 1024
MAX_UNPACKED = 600 * 1024 * 1024


def platform_release():
    machine = platform.machine().lower()
    if sys.platform == "linux":
        arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "ARM64", "arm64": "ARM64"}.get(machine)
        if arch:
            return f"Linux_{arch}", Path("Mesen")
    elif sys.platform == "darwin":
        arch = {"x86_64": "x64_Intel", "arm64": "ARM64_AppleSilicon", "aarch64": "ARM64_AppleSilicon"}.get(machine)
        if arch:
            return f"macOS_{arch}", Path("Mesen.app/Contents/MacOS/Mesen")
    elif sys.platform == "win32" and machine in {"amd64", "x86_64", "arm64"}:
        return "Windows", Path("Mesen.exe")
    raise ValueError(f"no official MesenCE binary release for {sys.platform}/{machine}")


def unpack(bundle, contents):
    members = bundle.infolist()
    if sum(item.file_size for item in members) > MAX_UNPACKED:
        raise ValueError("release contents exceed size limit")
    for item in members:
        path = PurePosixPath(item.filename)
        mode = item.external_attr >> 16
        if (not item.filename or path.is_absolute() or ".." in path.parts
                or "\\" in item.filename or not path.parts[0]
                or stat.S_ISLNK(mode) or (mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)))):
            raise ValueError(f"unsafe archive member: {item.filename}")
        target = contents.joinpath(*path.parts)
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                raise ValueError(f"duplicate archive member: {item.filename}")
            with bundle.open(item) as source, target.open("wb") as out:
                while chunk := source.read(1024 * 1024):
                    out.write(chunk)


def request(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in {"api.github.com", "github.com"}:
        raise ValueError("release request must use the official GitHub HTTPS endpoint")
    # Restrict the original URL and the final redirect to GitHub HTTPS endpoints.
    response = urllib.request.urlopen(  # nosec B310
        urllib.request.Request(url, headers={"User-Agent": "mesen-mcp-setup", "Accept": "application/json"}),
        timeout=45,
    )
    final = urlsplit(response.geturl())
    if final.scheme != "https" or final.hostname not in {"api.github.com", "github.com", "release-assets.githubusercontent.com"}:
        response.close()
        raise ValueError("release request redirected outside GitHub HTTPS")
    return response


def install():
    override = os.environ.get("MESEN_BIN", "").strip()
    if override:
        binary = Path(override).expanduser().resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError(f"MESEN_BIN is not an executable file: {binary}")
        print(f"PASS: using MESEN_BIN override: {binary}")
        return
    suffix, executable = platform_release()
    if DEST.is_symlink():
        raise ValueError(f"refusing symlinked installation directory: {DEST}")
    if DEST.exists():
        binary = DEST / executable
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError(f"{DEST} exists but has no executable Mesen; inspect it manually")
        print(f"PASS: existing Mesen installation retained: {binary}")
        return
    with request(API) as response:
        release = json.load(response)
    if release.get("draft") or release.get("prerelease"):
        raise ValueError("latest release is not stable")
    tag = release.get("tag_name")
    if not isinstance(tag, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", tag):
        raise ValueError("release has no recognized version tag")
    assets = [a for a in release.get("assets", [])
              if a.get("name") == f"Mesen_{tag}_{suffix}.zip"]
    if len(assets) != 1:
        raise ValueError(f"expected exactly one {suffix} binary ZIP asset in release {tag}")
    asset = assets[0]
    url = asset.get("browser_download_url", "")
    digest = asset.get("digest", "")
    if (url != f"https://github.com/nesdev-org/MesenCE/releases/download/{tag}/{asset['name']}"
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
        raise ValueError("release asset URL or SHA-256 digest is missing or untrusted")
    with tempfile.TemporaryDirectory(prefix=".mesen-setup-", dir=ROOT) as temporary:
        stage = Path(temporary)
        archive = stage / "release.zip"
        checksum = hashlib.sha256()
        size = 0
        with request(url) as source, archive.open("wb") as out:
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_ARCHIVE:
                    raise ValueError("release archive exceeds size limit")
                checksum.update(chunk)
                out.write(chunk)
        if checksum.hexdigest() != digest.removeprefix("sha256:"):
            raise ValueError("release archive SHA-256 does not match GitHub metadata")
        contents = stage / "contents"
        contents.mkdir()
        with zipfile.ZipFile(archive) as bundle:
            if sys.platform == "darwin":
                members = bundle.infolist()
                if len(members) != 1 or members[0].filename != "Mesen.app.zip" or members[0].file_size > MAX_ARCHIVE:
                    raise ValueError("macOS release ZIP must contain only Mesen.app.zip")
                with zipfile.ZipFile(io.BytesIO(bundle.read(members[0]))) as app:
                    unpack(app, contents)
            else:
                unpack(bundle, contents)
        binary = contents / executable
        if not binary.is_file():
            raise ValueError(f"release ZIP does not contain {executable}")
        if sys.platform != "win32":
            binary.chmod(binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        if DEST.exists() or DEST.is_symlink():
            raise ValueError(f"{DEST} appeared during installation; refusing to replace it")
        contents.rename(DEST)  # Atomic when the destination does not exist.
    print(f"PASS: installed MesenCE {tag} at {DEST / executable}")


if __name__ == "__main__":
    try:
        install()
    except (OSError, ValueError, KeyError, json.JSONDecodeError, zipfile.BadZipFile) as exc:
        print(f"BLOCKED: Mesen setup: {exc}", file=sys.stderr)
        sys.exit(2)
