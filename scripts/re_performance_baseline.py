#!/usr/bin/env python3
"""Repeatable in-process RE decoder/analysis performance baseline.

The script is stdlib-only and uses fixed, synthetic inputs.  It measures
median/min/max/p90 with one warm-up and at least five repetitions, as required
by ``docs/baseline/A11-baseline-report.md`` section 6.  Output is JSON on
stdout; no repository file is written.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mesen_re.analysis import disassembly as disassembly_module  # noqa: E402
from mesen_re.arch.base import DecodeContext  # noqa: E402
from mesen_re.arch.snes.decoder import SnesDecoder  # noqa: E402
from mesen_re.arch.spc.decoder import SpcDecoder  # noqa: E402
from server import MesenPlugin  # noqa: E402

REPETITIONS = 6
SNES_STATE = {"e": 0, "m": 0, "x": 0, "p": 0x00, "pb": 0, "db": 0}
SPC_STATE = {"p": 0, "dp": 0}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bench(name: str, work: Callable[[], Any], *, repetitions: int = REPETITIONS) -> dict[str, Any]:
    work()  # warm-up
    times: list[float] = []
    for _ in range(repetitions):
        start = time.perf_counter()
        work()
        times.append(time.perf_counter() - start)
    ordered = sorted(times)
    p90 = ordered[min(len(ordered) - 1, math.ceil(0.9 * len(ordered)) - 1)]
    return {
        "name": name,
        "repetitions": repetitions,
        "median_s": round(statistics.median(times), 6),
        "min_s": round(min(times), 6),
        "max_s": round(max(times), 6),
        "p90_s": round(p90, 6),
        "all_s": [round(value, 6) for value in times],
    }


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def memory_bytes() -> int | None:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except OSError:
        return None
    return None


def command_version(args: list[str]) -> str:
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        return f"unavailable: {exc}"


def main() -> None:
    snes_slice = b"\xEA" * 1024  # deterministic 65C816 NOP stream
    spc_slice = b"\x00" * 1024   # deterministic SPC700 NOP stream
    cdl_raw = bytes(0b0101 if index % 16 == 0 else 0 for index in range(1024 * 1024))

    snes = SnesDecoder()
    spc = SpcDecoder()

    def decode_snes() -> int:
        return sum(
            int(snes.decode(DecodeContext(
                address=0x8000 + (index % len(snes_slice)),
                data=snes_slice,
                state=SNES_STATE,
                physical_offset=index % len(snes_slice),
                region="snesPrgRom",
            ))["length"])
            for index in range(10_000)
        )

    def decode_spc() -> int:
        return sum(
            int(spc.decode(DecodeContext(
                address=0x0100 + (index % len(spc_slice)),
                data=spc_slice,
                state=SPC_STATE,
                physical_offset=index % len(spc_slice),
                region="spcRam",
            ))["length"])
            for index in range(10_000)
        )

    def disassemble_1kib() -> int:
        result = disassembly_module.disassemble(
            snes_slice, start=0, end=len(snes_slice) - 1,
            cpu="snes", state=SNES_STATE,
            bounded_linear_sweep=True, max_instructions=10_000,
        )
        return len(result["instructions"])

    def cdl_summary_1mib() -> int:
        _, ranges, counts, _ = MesenPlugin._cdl_summary(cdl_raw, "snesPrgRom", 0, 0)
        return len(ranges) + sum(counts.values())

    results = {
        "commit": command_version(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "python_version": sys.version.replace("\n", " "),
        "uv_version": command_version(["uv", "--version"]),
        "platform": platform.platform(),
        "cpu_model": cpu_model(),
        "nproc": os.cpu_count(),
        "memory_bytes": memory_bytes(),
        "env_subset": {
            key: os.environ.get(key, "")
            for key in ("PYTHONDONTWRITEBYTECODE", "COVERAGE_FILE", "RUFF_CACHE_DIR", "MYPY_CACHE_DIR", "PYTHONPYCACHEPREFIX")
        },
        "fixtures": {
            "snes_slice_sha256": sha256(snes_slice),
            "spc_slice_sha256": sha256(spc_slice),
            "cdl_raw_sha256": sha256(cdl_raw),
            "snes_slice_bytes": len(snes_slice),
            "spc_slice_bytes": len(spc_slice),
            "cdl_raw_bytes": len(cdl_raw),
        },
        "checks": {
            "snes_decode_10000_instructions": decode_snes(),
            "spc_decode_10000_instructions": decode_spc(),
            "hybrid_disassemble_1kib_instructions": disassemble_1kib(),
            "cdl_summary_1mib_units": cdl_summary_1mib(),
        },
        "benchmarks": [
            bench("snes_decode_10000", decode_snes),
            bench("spc_decode_10000", decode_spc),
            bench("hybrid_disassemble_1kib", disassemble_1kib),
            bench("cdl_summary_1mib", cdl_summary_1mib),
        ],
    }
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
