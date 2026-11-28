#!/usr/bin/env python3
"""Real-emulator CDL worst-path evidence for the Mesen MCP server.

Uses a synthetic 16 MiB LoROM fixture to exercise the maximum-length bridge
window, repeated exports, two concurrent exports, and metadata responsiveness.
JSON is written to stdout; all emulator state stays outside the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import statistics
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "mesen-emulator" / "scripts"))
from mesen_client import Mesen  # noqa: E402

CHUNK = 4 * 1024 * 1024
SESSION = "cdl_worst"


def rss_kb(pid: int) -> int | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def payload(result: Any) -> dict[str, Any]:
    if not isinstance(result, dict) or result.get("isError"):
        raise RuntimeError(f"CDL export failed: {result}")
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        raise RuntimeError(f"CDL export had no structuredContent: {result}")
    return structured


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "rom",
        nargs="?",
        default="/tmp/opencode/mcp-cdl-16m.sfc",
        help="absolute path to the synthetic 16 MiB SNES fixture",
    )
    parser.add_argument(
        "--state-dir",
        default="/tmp/opencode/cdl-worst-state",
        help="server state directory, outside the repository",
    )
    args = parser.parse_args()
    rom = Path(args.rom).resolve()
    if not rom.is_file():
        raise SystemExit(f"ROM not found: {rom}")
    state_dir = Path(args.state_dir).resolve()
    state_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env.update({
        "MESEN_ROM_ROOTS": str(rom.parent),
        "MESEN_STATE_DIR": str(state_dir),
        "MESEN_BIN": str(ROOT / "mesen" / "Mesen"),
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    report: dict[str, Any] = {
        "rom": str(rom),
        "rom_sha256": sha256(rom),
        "server": str(ROOT),
        "env_subset": {
            key: env[key]
            for key in ("MESEN_ROM_ROOTS", "MESEN_STATE_DIR", "MESEN_BIN", "PYTHONDONTWRITEBYTECODE")
        },
    }

    with Mesen(repo_root=ROOT, env=env, timeout=300.0) as client:
        started = client.tool("session_start", session=SESSION, rom_path=str(rom), hold=True)
        report["session_start"] = started
        server_pid = client.proc.pid
        emulator_pid = int(started["pid"])

        dumps: list[dict[str, Any]] = []
        for index in range(3):
            begin = time.perf_counter()
            big = client.tool(
                "cdl_get",
                session=SESSION,
                memory_type="snesPrgRom",
                offset=0,
                length=CHUNK,
            )
            dumps.append({
                "repetition": index + 1,
                "requested_length": CHUNK,
                "returned_length": big["length"],
                "entries_returned": len(big["entries"]),
                "entries_truncated": big["entries_truncated"],
                "summary_ranges": len(big["summary_ranges"]),
                "summary_ranges_truncated": big["summary_ranges_truncated"],
                "counts": big["counts"],
                "wall_s": round(time.perf_counter() - begin, 3),
            })
        dump_times = [float(item["wall_s"]) for item in dumps]
        report["max_bridge_dumps"] = {
            "repetitions": dumps,
            "median_s": round(statistics.median(dump_times), 3),
            "min_s": min(dump_times),
            "max_s": max(dump_times),
        }

        exports: list[dict[str, Any]] = []
        for index in range(2):
            begin = time.perf_counter()
            single = client.tool(
                "cdl_export",
                session=SESSION,
                memory_type="snesPrgRom",
                output_name=f"worst-16m-single-{index + 1}",
            )
            exports.append({
                "repetition": index + 1,
                "memory_size": single["memory_size"],
                "path": single["path"],
                "file_size": Path(single["path"]).stat().st_size,
                "reported_sha256": single["sha256"],
                "file_sha256": sha256(Path(single["path"])),
                "counts": single["counts"],
                "summary_ranges": single["summary_ranges"],
                "summary_ranges_truncated": single["summary_ranges_truncated"],
                "wall_s": round(time.perf_counter() - begin, 3),
            })
        export_times = [float(item["wall_s"]) for item in exports]
        report["single_exports"] = {
            "repetitions": exports,
            "median_s": round(statistics.median(export_times), 3),
            "min_s": min(export_times),
            "max_s": max(export_times),
        }

        total_begin = time.perf_counter()
        first = client.begin_request("tools/call", {"name": "cdl_export", "arguments": {
            "session": SESSION, "memory_type": "snesPrgRom",
            "output_name": "worst-16m-concurrent-a"}})
        second = client.begin_request("tools/call", {"name": "cdl_export", "arguments": {
            "session": SESSION, "memory_type": "snesPrgRom",
            "output_name": "worst-16m-concurrent-b"}})

        begin = time.perf_counter()
        ping = client.request("ping")
        ping_s = round(time.perf_counter() - begin, 3)
        begin = time.perf_counter()
        status = client.request("tools/call", {"name": "session_status", "arguments": {"session": SESSION}})
        status_s = round(time.perf_counter() - begin, 3)

        begin = time.perf_counter()
        first_result = client.finish_request(first, timeout=300)
        first_wall = round(time.perf_counter() - begin, 3)
        begin = time.perf_counter()
        second_result = client.finish_request(second, timeout=300)
        second_wall = round(time.perf_counter() - begin, 3)
        concurrent_wall = round(time.perf_counter() - total_begin, 3)

        first_payload = payload(first_result)
        second_payload = payload(second_result)
        report["concurrent_exports"] = {
            "total_wall_s": concurrent_wall,
            "first_reply_wait_s": first_wall,
            "second_reply_wait_s": second_wall,
            "ping_while_exporting": {"ok": ping == {}, "wall_s": ping_s},
            "session_status_while_exporting": {
                "state": (status.get("structuredContent") or {}).get("state"),
                "wall_s": status_s,
            },
            "exports": [{
                "path": item["path"],
                "memory_size": item["memory_size"],
                "file_size": Path(str(item["path"])).stat().st_size,
                "file_sha256": sha256(Path(str(item["path"]))),
                "reported_sha256": item["sha256"],
                "summary_ranges": item["summary_ranges"],
                "summary_ranges_truncated": item["summary_ranges_truncated"],
            } for item in (first_payload, second_payload)],
        }

        report["peak_rss_kib"] = {
            "mcp_server_vm_hwm": rss_kb(server_pid),
            "emulator_vm_hwm": rss_kb(emulator_pid),
        }
        report["shutdown"] = client.tool("session_shutdown", session=SESSION)

    report["peak_rss_kib"]["max_child_rusage"] = int(
        resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    )
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
