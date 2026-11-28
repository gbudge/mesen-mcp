#!/usr/bin/env python3
"""Real-emulator eight-session responsiveness and throughput evidence.

Runs one MCP server with eight named SNES sessions, issues frame-advance
batches concurrently, and measures inline ``ping``/``session_status`` latency
while those sessions are busy.  Uses only the stdio client helper in this
repository and a synthetic ROM supplied by the caller.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import statistics
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "mesen-emulator" / "scripts"))
from mesen_client import Mesen  # noqa: E402

SESSIONS = [f"load-{index}" for index in range(8)]
ROUNDS = 5
FRAMES_PER_ROUND = 300
PROBE_COUNT = 40


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rss_kb(pid: int) -> int | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1)]


def structured(result: dict[str, Any]) -> dict[str, Any]:
    if result.get("isError") or not isinstance(result.get("structuredContent"), dict):
        raise RuntimeError(f"tool call failed: {result}")
    return result["structuredContent"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rom", help="absolute path to an allowlisted synthetic SNES ROM")
    parser.add_argument("--state-dir", default="/tmp/opencode/eight-session-state")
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
        "rom": str(rom), "rom_sha256": sha256(rom), "state_dir": str(state_dir),
        "sessions": SESSIONS, "rounds": ROUNDS, "frames_per_round": FRAMES_PER_ROUND,
        "env_subset": {key: env[key] for key in ("MESEN_ROM_ROOTS", "MESEN_STATE_DIR", "MESEN_BIN", "PYTHONDONTWRITEBYTECODE")},
    }
    started: dict[str, Any] = {}
    with Mesen(repo_root=ROOT, env=env, timeout=300.0) as client:
        for name in SESSIONS:
            started[name] = client.tool("session_start", session=name, rom_path=str(rom), hold=True)
        server_pid = client.proc.pid
        report["started"] = {name: {"frame": item["frame"], "state": item["state"], "pid": item["pid"]} for name, item in started.items()}

        rounds: list[dict[str, Any]] = []
        for round_index in range(ROUNDS):
            pending = [
                client.begin_request("tools/call", {"name": "frame_advance", "arguments": {
                    "session": name, "frames": FRAMES_PER_ROUND}})
                for name in SESSIONS
            ]
            probes: list[dict[str, Any]] = []
            t0 = time.perf_counter()
            for probe_index in range(PROBE_COUNT):
                name = SESSIONS[probe_index % len(SESSIONS)]
                p0 = time.perf_counter()
                ping = client.request("ping")
                ping_s = time.perf_counter() - p0
                s0 = time.perf_counter()
                status = client.request("tools/call", {"name": "session_status", "arguments": {"session": name}})
                status_s = time.perf_counter() - s0
                probes.append({
                    "session": name,
                    "ping_ok": ping == {},
                    "ping_s": round(ping_s, 6),
                    "status": structured(status).get("state"),
                    "status_s": round(status_s, 6),
                })
            replies = [client.finish_request(request_id, timeout=300) for request_id in pending]
            total_s = time.perf_counter() - t0
            advanced = [structured(reply).get("frames_advanced") for reply in replies]
            rounds.append({
                "round": round_index + 1,
                "wall_s": round(total_s, 3),
                "frames_advanced": advanced,
                "total_frames": sum(int(value or 0) for value in advanced),
                "throughput_frames_per_s": round(sum(int(value or 0) for value in advanced) / total_s, 3),
                "probe_count": len(probes),
                "ping_max_s": round(max(item["ping_s"] for item in probes), 6),
                "status_max_s": round(max(item["status_s"] for item in probes), 6),
                "status_states": sorted({str(item["status"]) for item in probes}),
                "all_pings_ok": all(item["ping_ok"] for item in probes),
                "probes": probes,
            })

        throughput = [float(item["throughput_frames_per_s"]) for item in rounds]
        walls = [float(item["wall_s"]) for item in rounds]
        report["rounds_detail"] = rounds
        report["summary"] = {
            "all_rounds_advanced_all_sessions": all(
                item["frames_advanced"] == [FRAMES_PER_ROUND] * len(SESSIONS) for item in rounds
            ),
            "all_pings_ok": all(item["all_pings_ok"] for item in rounds),
            "observed_status_states": sorted({state for item in rounds for state in item["status_states"]}),
            "throughput_frames_per_s": {
                "median": round(statistics.median(throughput), 3),
                "min": min(throughput), "max": max(throughput),
                "p90": round(percentile(throughput, 0.9), 3),
            },
            "batch_wall_s": {
                "median": round(statistics.median(walls), 3),
                "min": min(walls), "max": max(walls),
                "p90": round(percentile(walls, 0.9), 3),
            },
            "max_ping_latency_s": max(float(item["ping_max_s"]) for item in rounds),
            "max_status_latency_s": max(float(item["status_max_s"]) for item in rounds),
        }
        report["peak_rss_kib"] = {
            "mcp_server_vm_hwm": rss_kb(server_pid),
            "emulator_vm_hwm": {
                name: rss_kb(int(item["pid"])) for name, item in started.items()
            },
        }
        report["shutdown"] = client.tool("session_shutdown", session="*")
        report["status_after_shutdown"] = client.tool("session_status", session="*")

    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
