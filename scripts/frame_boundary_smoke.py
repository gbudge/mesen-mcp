#!/usr/bin/env python3
"""Opt-in real-Mesen regression for consecutive end-frame and input boundaries.

Generates the original WAI/NMI test ROM outside the repository. Run under
``xvfb-run -a`` on headless Linux with a working MesenCE installation.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from make_test_rom import build  # noqa: E402
from server import MesenPlugin, configured_mesen_binary  # noqa: E402


def main() -> None:
    temp_root = Path("/tmp/opencode")
    with tempfile.TemporaryDirectory(prefix="frame-boundary-", dir=temp_root) as temporary:
        root = Path(temporary)
        rom = root / "wai-nmi.sfc"
        rom.write_bytes(build())
        os.environ["MESEN_STATE_DIR"] = str(root / "state")
        plugin = MesenPlugin(configured_mesen_binary(), [root])
        session = "boundary"
        try:
            plugin.start({"session": session, "rom_path": str(rom), "hold": True})
            previous = 1

            def step(frames: int, raw: bool = False) -> None:
                nonlocal previous
                result = plugin.frame_advance({
                    "session": session, "frames": frames,
                    "capture_raw": raw, "capture_bundle": raw,
                })
                assert result["start_frame"] == previous, result
                previous += frames
                assert result["frame"] == previous, result
                assert plugin.status({"session": session})["state"] == "paused"

            step(45)
            step(1, True)
            step(1)

            def sequence(frames: int, name: str) -> None:
                nonlocal previous
                result = plugin.frame_sequence_capture({
                    "session": session, "frames": frames, "output_name": name,
                    "capture_raw": True, "capture_bundle": True,
                    "memory_reads": [{
                        "memory_type": "snesWorkRam", "address": 0, "length": 4,
                    }],
                })
                expected = list(range(previous + 1, previous + frames + 1))
                assert result["complete"] and result["frame_indexes"] == expected, result
                manifest = json.loads(Path(result["manifest_path"]).read_text())
                assert all(
                    "raw_argb_sha256" in item
                    and set(item["bundle"]) == {"workram", "vram", "cgram", "oam"}
                    and len(item["memory_reads"]) == 1
                    for item in manifest["frames"]
                ), result
                previous += frames
                assert plugin.status({"session": session})["state"] == "paused"

            sequence(60, "sixty")
            step(1, True)
            info = plugin.runtime_info({"session": session})
            screen = plugin.raw_screen({"session": session})
            plugin.memory_read({
                "session": session, "memory_type": "snesWorkRam",
                "address": 0, "length": 4,
            })
            plugin.watch_list({"session": session})
            marker = plugin.breakpoint_add({
                "session": session, "memory_type": "snesMemory",
                "address": 0x807FFF, "access": "exec",
            })
            plugin.breakpoint_clear({
                "session": session, "breakpoint_id": marker["breakpoint_id"],
            })
            assert info["frame"] == screen["frame"] == previous
            assert plugin.status({"session": session})["frame"] == previous
            step(1)
            trace = plugin.trace_frames({
                "session": session, "frames": 2,
                "x_address": 0, "y_address": 1, "sprite_slot": 0,
            })
            assert trace["start_frame"] == previous, trace
            previous += 2
            assert trace["frame"] == previous, trace
            plugin.input_set({"session": session, "buttons": {"Start": True}})
            result = plugin.input({"session": session, "buttons": ["A"], "duration_frames": 3})
            assert result["start_frame"] == previous, result
            previous += 3
            assert result["frame"] == previous, result
            sequence(1, "after-input")
            for index in range(55):
                sequence(1, f"single-{index}")
            for index in range(30):
                step(1, index % 2 == 0)
            reset = plugin.reset({"session": session})
            assert reset["reset"]
            previous = reset["frame"]
            step(1, True)
            reset_step = plugin.frame_advance({
                "session": session, "frames": 1, "reset": True,
                "capture_raw": True,
            })
            assert reset_step["reset"] and reset_step["frame"] == reset_step["start_frame"] + 1
            previous = reset_step["frame"]
            sequence(2, "after-reset")
            marker = plugin.breakpoint_add({
                "session": session, "memory_type": "snesMemory",
                "address": 0x8018, "access": "exec", "cpu_type": "snes",
            })
            stopped = plugin.frame_advance({
                "session": session, "frames": 20, "capture_raw": True,
            })
            assert stopped["breakpoint_stopped"] and stopped["breakpoint_hit"], stopped
            assert 0 <= stopped["frames_advanced"] < 20, stopped
            previous = stopped["frame"]
            plugin.breakpoint_clear({
                "session": session, "breakpoint_id": marker["breakpoint_id"],
            })
            sequence(2, "after-breakpoint")
            saved = plugin.savestate_create({"session": session})
            assert saved["frame"] == previous
            step(3)
            restored = plugin.savestate_restore({
                "session": session, "savestate_id": saved["savestate_id"],
            })
            previous = restored["frame"]
            assert plugin.status({"session": session})["state"] == "paused"
            sequence(2, "after-restore")
            print(json.dumps({"status": "pass", "final_frame": previous,
                              "single_frame_repeats": 85, "rom": "synthetic WAI/NMI"}))
        finally:
            plugin.shutdown({"session": "*"})


if __name__ == "__main__":
    main()
