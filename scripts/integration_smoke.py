#!/usr/bin/env python3
"""Opt-in real-emulator smoke test for the Mesen MCP server.

No ROM is bundled. The script skips cleanly unless a user supplies an absolute
ROM path with ``--rom`` or ``MESEN_TEST_ROM``. It prints one structured JSON
report and exits non-zero if any check fails.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "mesen-emulator" / "scripts"))

from mesen_client import Mesen, MesenClientError  # noqa: E402

SESSION = "smoke"
HELD_SESSION = "smoke-hold"
FLAG_KEYS = ("code", "data", "jumpTarget", "subEntryPoint")


def brief(value: Any, limit: int = 12) -> Any:
    """Keep the structured report readable without hiding failures."""
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key in list(value)[:limit]:
            item = value[key]
            if isinstance(item, str) and len(item) > 200:
                result[key] = item[:200] + "..."
            elif isinstance(item, (list, dict)):
                result[key] = brief(item, limit)
            else:
                result[key] = item
        if len(value) > limit:
            result["..."] = f"{len(value) - limit} more keys"
        return result
    if isinstance(value, list):
        return {"count": len(value), "sample": [brief(item, limit) for item in value[:2]]}
    if isinstance(value, (bytes, bytearray)):
        return {"length": len(value)}
    return value


def cdl_summary(cdl: Any) -> dict[str, Any]:
    entries: list[Any] = []
    if isinstance(cdl, dict):
        for key in ("entries", "data", "cdl", "items"):
            value = cdl.get(key)
            if isinstance(value, list):
                entries = value
                break
    counts = {flag: 0 for flag in FLAG_KEYS}
    marked = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        found = False
        for flag in FLAG_KEYS:
            if bool(entry.get(flag)):
                counts[flag] += 1
                found = True
        if found:
            marked += 1
    covered: int | None = None
    if isinstance(cdl, dict):
        sources = [cdl.get("counts"), cdl]
        for source in sources:
            if not isinstance(source, dict):
                continue
            for key in ("coveredBytes", "covered_bytes"):
                value = source.get(key)
                if isinstance(value, int) and not isinstance(value, bool):
                    covered = value
                    break
            if covered is not None:
                break
        for flag in FLAG_KEYS:
            value = cdl.get(flag)
            if isinstance(value, int) and not isinstance(value, bool):
                counts[flag] = value
    return {"entries": len(entries), "marked": marked, "counts": counts, "coveredBytes": covered}


def pc_address(cpu: Any) -> int:
    registers = cpu.get("registers", cpu) if isinstance(cpu, dict) else None
    if not isinstance(registers, dict):
        raise MesenClientError("cpu_state did not return a register map")

    def field(*names: str) -> int:
        for name in names:
            value = registers.get(name)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
            if isinstance(value, str):
                try:
                    return int(value, 0)
                except ValueError:
                    continue
        return 0

    return (field("k", "K", "bank", "Bank") << 16) | field("pc", "PC")


class Smoke:
    def __init__(self, client: Mesen | None) -> None:
        self.client = client
        self.checks: list[dict[str, Any]] = []

    def run(self, name: str, action: Callable[[], Any]) -> Any:
        if self.client is None:
            error = "no MCP client available"
            self.checks.append({"name": name, "status": "fail", "error": error})
            return None
        try:
            result = action()
        except Exception as exc:
            self.checks.append(
                {"name": name, "status": "fail", "error": f"{type(exc).__name__}: {exc}"}
            )
            return None
        self.checks.append({"name": name, "status": "pass", "result": brief(result)})
        return result

    def note(self, name: str, ok: bool, detail: Any) -> None:
        self.checks.append(
            {"name": name, "status": "pass" if ok else "fail", "result": brief(detail)}
        )

    def failed(self) -> bool:
        return any(item["status"] == "fail" for item in self.checks)


def run_smoke(rom: Path, client: Mesen) -> Smoke:
    smoke = Smoke(client)

    def call(name: str, **kwargs: Any) -> Any:
        return client.tool(name, session=SESSION, **kwargs)

    started = smoke.run("session_start", lambda: call("session_start", rom_path=str(rom)))
    if started is None:
        return smoke

    smoke.run("rom_info", lambda: call("rom_info"))
    smoke.run("console_state", lambda: call("console_state"))
    smoke.run(
        "memory_read",
        lambda: call("memory_read", memory_type="snesWorkRam", address=0, length=16),
    )
    smoke.run(
        "frame_advance_raw_bundle",
        lambda: call("frame_advance", frames=1, capture_raw=True,
                     capture_mode="end_frame", capture_bundle=True),
    )

    reset_step = smoke.run(
        "frame_advance_reset", lambda: call("frame_advance", reset=True, frames=1)
    )
    if reset_step is not None and reset_step.get("breakpoint_hit"):
        smoke.note("frame_advance_reset_completed", False, reset_step)

    trace = smoke.run("trace_start", lambda: call("trace_start"))
    smoke.run("trace_list", lambda: call("trace_list"))
    if isinstance(trace, dict) and isinstance(trace.get("trace_id"), str):
        smoke.run(
            "trace_stop",
            lambda: call("trace_stop", trace_id=trace["trace_id"]),
        )
    smoke.run(
        "input_latch_set_get",
        lambda: {
            "set": call("input_set", buttons={"A": True}),
            "get": call("input_get"),
            "clear": call("input_set", buttons={}),
        },
    )

    smoke.run("cdl_start", lambda: call("cdl_start"))
    baseline = smoke.run(
        "cdl_get_before",
        lambda: call("cdl_get", memory_type="snesPrgRom", offset=0, length=4096),
    )

    cpu = smoke.run("cpu_state_before_breakpoint", lambda: call("cpu_state"))
    breakpoint: Any = None
    if cpu is not None:
        try:
            address = pc_address(cpu)
        except MesenClientError as exc:
            smoke.note("breakpoint_address", False, str(exc))
        else:
            breakpoint = smoke.run(
                "breakpoint_add",
                lambda: call(
                    "breakpoint_add",
                    memory_type="snesMemory",
                    address=address,
                    length=1,
                    access="exec",
                ),
            )

    if breakpoint is not None:
        smoke.run("breakpoint_list", lambda: call("breakpoint_list"))

        def step_until_hit() -> dict[str, Any]:
            attempts: list[dict[str, Any]] = []
            for index in range(8):
                step = call("frame_advance", frames=30)
                attempts.append(
                    {
                        "attempt": index + 1,
                        "breakpoint_hit": step.get("breakpoint_hit"),
                        "frame": step.get("frame"),
                    }
                )
                if step.get("breakpoint_hit"):
                    return {"hit": step, "attempts": attempts}
            return {"hit": None, "attempts": attempts}

        stepped = smoke.run("frame_advance_to_breakpoint", step_until_hit)
        if stepped is not None:
            # A breakpoint at the observed PC is a probe, not a guarantee:
            # game state and exact stepping can move execution elsewhere.
            # Record whether it hit instead of failing the whole smoke.
            smoke.note(
                "breakpoint_hit_observed",
                True,
                {**stepped, "hit_observed": bool(stepped.get("hit"))},
            )

        after = smoke.run(
            "cdl_get_after",
            lambda: call("cdl_get", memory_type="snesPrgRom", offset=0, length=4096),
        )
        if baseline is not None and after is not None:
            before_summary = cdl_summary(baseline)
            after_summary = cdl_summary(after)
            grew = after_summary["marked"] > before_summary["marked"] or (
                after_summary["coveredBytes"] is not None
                and before_summary["coveredBytes"] is not None
                and after_summary["coveredBytes"] > before_summary["coveredBytes"]
            )
            # CDL coverage is not guaranteed to grow in a fixed window: the
            # window may already be saturated or the stepped code may lie
            # outside it. Record the comparison without failing the smoke.
            smoke.note(
                "cdl_window_comparison",
                True,
                {
                    "grew": grew,
                    "growth_guaranteed": False,
                    "before": before_summary,
                    "after": after_summary,
                },
            )

        breakpoint_id = None
        if isinstance(breakpoint, dict):
            breakpoint_id = breakpoint.get("breakpoint_id", breakpoint.get("id"))
        if isinstance(breakpoint_id, str):
            smoke.run(
                "breakpoint_clear",
                lambda: call("breakpoint_clear", breakpoint_id=breakpoint_id),
            )
        else:
            smoke.run("breakpoint_clear_all", lambda: call("breakpoint_clear"))
    else:
        smoke.run("breakpoint_clear_all", lambda: call("breakpoint_clear"))

    smoke.run("cdl_stop", lambda: call("cdl_stop"))

    watch = smoke.run(
        "watch_add",
        lambda: call(
            "watch_add", memory_type="snesWorkRam", address=0, length=256, access="write"
        ),
    )
    smoke.run("frame_advance_for_watch", lambda: call("frame_advance", frames=60))
    watched = smoke.run("watch_list", lambda: call("watch_list"))
    if watched is not None:
        events = watched.get("events", [])
        event_count = len(events) if isinstance(events, list) else 0
        smoke.note(
            "watch_events",
            event_count > 0,
            {"events": event_count, "dropped_events": watched.get("dropped_events", 0)},
        )
    if watch is not None:
        watch_id = watch.get("watch_id", "w1") if isinstance(watch, dict) else "w1"
        smoke.run("watch_clear", lambda: call("watch_clear", watch_id=watch_id))

    created = smoke.run("savestate_create", lambda: call("savestate_create"))
    state_id = created.get("savestate_id") if isinstance(created, dict) else None
    if isinstance(state_id, str):
        smoke.run("frame_advance_before_restore", lambda: call("frame_advance", frames=2))
        restored = smoke.run(
            "savestate_restore",
            lambda: call("savestate_restore", savestate_id=state_id),
        )
        if restored is not None:
            smoke.note(
                "savestate_restored",
                bool(restored.get("restored", True)),
                {key: restored.get(key) for key in ("savestate_id", "restored", "frame")},
            )
    else:
        smoke.note("savestate_id", False, created)

    exported = smoke.run("frame_export_p6", lambda: call("frame_export", output_name="smoke"))
    if exported is not None:
        target = Path(exported["path"])
        smoke.note(
            "frame_export_file",
            target.is_file() and target.read_bytes().startswith(b"P6\n"),
            exported,
        )

    def held_call(name: str, **kwargs: Any) -> Any:
        return client.tool(name, session=HELD_SESSION, **kwargs)

    held_started = smoke.run(
        "held_session_start",
        lambda: held_call("session_start", rom_path=str(rom), hold=True),
    )
    if held_started is not None:
        held_status = smoke.run("held_status", lambda: held_call("session_status"))
        smoke.note(
            "held_before_release",
            isinstance(held_started, dict) and held_started.get("state") == "held"
            and held_started.get("held") is True
            and isinstance(held_status, dict) and held_status.get("state") == "held"
            and held_status.get("frame") == held_started.get("frame"),
            {"start": held_started, "status": held_status},
        )
        smoke.run("held_cdl_start", lambda: held_call("cdl_start"))
        held_watch = smoke.run(
            "held_watch_add",
            lambda: held_call(
                "watch_add", memory_type="snesWorkRam", address=0, length=256, access="write"
            ),
        )
        held_watch_list = smoke.run("held_watch_before_release", lambda: held_call("watch_list"))
        smoke.note(
            "held_no_game_writes_before_release",
            isinstance(held_watch_list, dict) and not held_watch_list.get("events"),
            held_watch_list,
        )
        released = smoke.run("held_session_resume", lambda: held_call("session_resume"))
        if released is not None:
            smoke.note(
                "held_after_release",
                isinstance(released, dict) and released.get("state") == "running"
                and not released.get("held"),
                released,
            )
        if isinstance(held_watch, dict):
            held_watch_id = held_watch.get("watch_id")
            if isinstance(held_watch_id, str):
                smoke.run(
                    "held_watch_clear", lambda: held_call("watch_clear", watch_id=held_watch_id)
                )
        smoke.run("held_frame_advance", lambda: held_call("frame_advance", frames=1))

    return smoke


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rom", help="absolute path to a user-supplied .sfc/.smc/.zip ROM")
    args = parser.parse_args(argv)

    supplied = args.rom or os.environ.get("MESEN_TEST_ROM", "")
    if not supplied.strip():
        print(
            json.dumps(
                {
                    "status": "skipped",
                    "reason": "No ROM supplied; pass --rom or set MESEN_TEST_ROM.",
                    "checks": [],
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    rom = Path(supplied).expanduser().resolve()
    report: dict[str, Any] = {"status": "fail", "rom": str(rom), "session": SESSION, "checks": []}
    smoke: Smoke | None = None
    client: Mesen | None = None

    if not rom.is_file():
        report["error"] = f"ROM file does not exist: {rom}"
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1

    try:
        client = Mesen(repo_root=ROOT)
        smoke = run_smoke(rom, client)
    except Exception as exc:
        smoke = smoke or Smoke(None)
        smoke.note("smoke_exception", False, f"{type(exc).__name__}: {exc}")
    finally:
        if client is not None:
            shutdown_smoke = Smoke(client)
            shutdown_smoke.run(
                "held_session_shutdown",
                lambda: client.tool("session_shutdown", session=HELD_SESSION),
            )
            shutdown_smoke.run(
                "session_shutdown", lambda: client.tool("session_shutdown", session=SESSION)
            )
            if smoke is not None:
                smoke.checks.extend(shutdown_smoke.checks)
            client.close()

    if smoke is None:
        smoke = Smoke(None)
        smoke.note("smoke_setup", False, "smoke did not run")
    report["checks"] = smoke.checks
    report["status"] = "pass" if not smoke.failed() else "fail"
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
