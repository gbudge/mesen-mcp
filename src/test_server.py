import tempfile
import unittest
import zipfile
import base64
import socket
import hashlib
import json
import struct
import io
import threading
from unittest.mock import MagicMock, patch
from pathlib import Path

import server
from mesen_re import mcp as re_mcp
from server import (
    MAX_CDL_RANGES,
    Bridge,
    MesenError,
    MesenPlugin,
    configured_mesen_binary,
    configured_rom_roots,
)


class FakeProcess:
    def __init__(self, pid):
        self.pid = pid
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return self.returncode

    def terminate(self):
        self.returncode = -15

    def kill(self):
        self.returncode = -9


class FakeBridge:
    instances = []

    def __init__(self):
        self.port = 43210
        self.last_frame = 17
        self.console = "Snes"
        self.calls = []
        self.closed = False
        self.fail_frame_advance = False
        self.breakpoint_hits = []
        self.breakpoints = {}
        self.traces = {}
        self.next_trace_id = 1
        self.input_state = {}
        self.cdl_sizes = {}
        self.cdl_data = {}
        self.instances.append(self)

    def accept_ready(self, proc):
        pass

    def send_command(self, command):
        self.calls.append(("SEND", command))

    def call_after_frame_ack(self, command, payload=""):
        self.calls.append(("SEND", "FRAME_ACK"))
        return self.call(command, payload)

    def iter_frame_sequence(self, frames, bundle, reads):
        self.calls.append(("FRAME_SEQUENCE", f"{frames}\t{int(bundle)}"))
        for _ in range(frames):
            command = "FRAME_ADVANCE_END_FRAME_BUNDLE" if bundle else "FRAME_ADVANCE_END_FRAME"
            result = self.call(command, "1")
            self.calls.pop()  # Simulate the streamed response without another wire request.
            result["ppu_scalar_state"] = {
                "scalars": json.dumps({"ppu.frameCount": result["frame"] - 1}),
                "reads": ["00" * item["length"] for item in reads],
            }
            yield result
        yield {
            "sequence_complete": True, "frames_captured": frames,
            "frame": self.last_frame,
        }

    def call(self, command, payload=""):
        self.calls.append((command, payload))
        if command == "INPUT":
            fields = payload.split("\t")
            frames, _buttons = fields[:2]
            start_frame = self.last_frame
            self.last_frame += int(frames)
            return {
                "frames_held": int(frames),
                "start_frame": start_frame,
                "frame": self.last_frame,
                "released": True,
            }
        if command == "STATUS":
            return f"STATUS\t17\t{self.console}"
        if command == "RELEASE_HOLD":
            return {"released": True, "frame": self.last_frame}
        if command == "HOLD_STATUS":
            return {"hold_active": False, "frame": self.last_frame}
        if command == "SCREENSHOT":
            return "aW1hZ2U="
        if command == "RAW_SCREEN":
            return {"width": 1, "height": 1, "frame": self.last_frame,
                    "format": "ARGB8888", "data": "AAAAAA==", "sha256": "mock"}
        if command == "RUNTIME_INFO":
            return {"region": "Ntsc", "clock_rate": 21477270, "screen_size": {"width": 256, "height": 239}}
        if command == "RESET":
            self.last_frame = 0
            return {"reset": True, "frame": 0}
        if command == "CPU_STATE":
            return {"A": 1, "X": 2, "Y": 3, "PC": 32768, "K": 128}
        if command == "MEMORY_READ":
            memory_type, address, length = payload.split("\t")
            count = int(length)
            return {
                "memory_type": memory_type,
                "address": int(address),
                "length": count,
                "hex": " ".join(["00"] * count),
                "bytes": [0] * count,
            }
        if command == "WATCH_ADD":
            watch_id, memory_type, address, length, access = payload.split("\t")
            return {
                "watch_id": watch_id,
                "memory_type": memory_type,
                "address": int(address),
                "length": int(length),
                "access": access,
                "active": True,
            }
        if command == "WATCH_LIST":
            return {"watches": [], "events": [], "dropped_events": 0}
        if command == "WATCH_CLEAR":
            return {"removed": 1 if payload != "*" else 2, "active_watches": 0}
        if command == "MEMORY_DUMP":
            memory_type, address, length = payload.split("\t")
            data = bytes(int(length))
            return {"data": base64.b64encode(data).decode("ascii"), "length": len(data)}
        if command == "GRAPHICS_DUMP":
            data = bytes(65536 + 512 + 544)
            return {"data": base64.b64encode(data).decode("ascii"), "length": len(data)}
        if command == "SOUND_DUMP":
            data = bytearray(0x10200)
            data[:33] = b"SNES-SPC700 Sound File Data v0.30"
            return {"data": base64.b64encode(data).decode("ascii"), "length": len(data)}
        if command == "FRAME_ADVANCE":
            if self.fail_frame_advance:
                raise MesenError("bridge timed out")
            fields = payload.split("\t")
            frames = int(fields[0])
            if len(fields) > 1 and fields[1] == "1":
                self.last_frame = 0
            start_frame = self.last_frame
            self.last_frame += frames
            return {
                "frames_advanced": frames,
                "start_frame": start_frame,
                "frame": self.last_frame,
            }
        if command == "TRACE_FRAMES":
            frames = int(payload.split("\t")[0])
            start = self.last_frame
            self.last_frame += frames
            return {
                "frames_advanced": frames, "start_frame": start,
                "frame": self.last_frame,
                "samples": [{"frame": start + index + 1, "x": 40, "y": 208,
                             "sprite_x": 40, "sprite_y": 176}
                            for index in range(frames)],
            }
        if command in ("FRAME_ADVANCE_CAPTURE", "FRAME_ADVANCE_END_FRAME",
                       "FRAME_ADVANCE_END_FRAME_BUNDLE"):
            if self.fail_frame_advance:
                raise MesenError("no matching end-frame capture for completed step")
            fields = payload.split("\t")
            frames = int(fields[0])
            self.last_frame = 0 if len(fields) > 1 and fields[1] == "1" else self.last_frame
            self.last_frame += frames
            result = {
                "frames_advanced": frames, "start_frame": self.last_frame - frames,
                "frame": self.last_frame, "format": "ARGB8888",
                "width": 1, "height": 1, "data": "AAAAAA==", "sha256": "mock",
                "cpu_pc": 0x8000,
                "capture_source": (
                    "end_frame" if command != "FRAME_ADVANCE_CAPTURE" else "code_break"
                ),
            }
            if command == "FRAME_ADVANCE_END_FRAME_BUNDLE":
                result["end_frame_bundle"] = {
                    "workram": {"memory_type": "snesWorkRam", "start": 0, "base64": base64.b64encode(b"\x00" * 16).decode("ascii")},
                    "vram": {"memory_type": "snesVideoRam", "start": 0, "base64": base64.b64encode(b"\x01" * 8).decode("ascii")},
                }
            return result
        if command == "SAVESTATE_CREATE":
            return {"savestate_id": payload, "created": True}
        if command == "SAVESTATE_RESTORE":
            return {"savestate_id": payload, "restored": True}
        if command == "BREAKPOINT_ADD":
            breakpoint_id, memory_type, address, length, access, cpu_type = payload.split("\t")
            entry = {
                "breakpoint_id": breakpoint_id, "memory_type": memory_type,
                "address": int(address), "length": int(length),
                "access": access, "cpu_type": cpu_type, "active": True,
            }
            self.breakpoints[breakpoint_id] = entry
            return entry
        if command == "BREAKPOINT_LIST":
            return {"breakpoints": list(self.breakpoints.values()), "events": self.breakpoint_hits}
        if command == "BREAKPOINT_CLEAR":
            if payload == "*":
                removed = len(self.breakpoints)
                self.breakpoints.clear()
            else:
                removed = 1 if self.breakpoints.pop(payload, None) else 0
            return {"removed": removed, "active_breakpoints": len(self.breakpoints)}
        if command == "TRACE_START":
            trace_id = f"t{self.next_trace_id}"
            self.next_trace_id += 1
            trace = {
                "trace_id": trace_id, "cpu_type": payload or "snes",
                "start_frame": self.last_frame, "active": True,
            }
            self.traces[trace_id] = trace
            return trace
        if command == "TRACE_STOP":
            return {**self.traces.pop(payload, {"trace_id": payload}),
                    "active": False, "stopped": True}
        if command == "TRACE_LIST":
            return {"traces": list(self.traces.values())}
        if command == "CDL_START":
            return {"active": True}
        if command == "CDL_STOP":
            return {"active": False}
        if command == "CDL_SIZE":
            return {"memory_type": payload, "size": self.cdl_sizes.get(payload, 8)}
        if command == "CDL_DUMP":
            memory_type, offset, length = payload.split("\t")
            total = self.cdl_sizes.get(memory_type, 8)
            blob = self.cdl_data.get(memory_type, bytes(total))
            selected = blob[int(offset):int(offset) + int(length)]
            return {"data": base64.b64encode(selected).decode("ascii"), "length": len(selected)}
        if command == "MEMORY_WRITE":
            memory_type, address, values = payload.split("\t")
            data = [int(item) for item in values.split(",")]
            return {"memory_type": memory_type, "address": int(address),
                    "length": len(data), "written": True}
        if command == "CPU_STATE_SET":
            cpu_type, assignments = payload.split("\t", 1)
            return {"cpu_type": cpu_type or "snes", "updated": True,
                    "assignments": assignments}
        if command == "CONSOLE_STATE":
            return {"consoleType": "Snes", "region": "Ntsc", "ppu.scanline": 225}
        if command == "ROM_INFO":
            return {"name": "game.sfc", "size": 4096, "crc32": 123456}
        if command == "INPUT_SET":
            port, subport, buttons = payload.split("\t", 2)
            key = (int(port), int(subport))
            self.input_state[key] = {
                name: True for name in buttons.split(",") if name
            }
            return {"port": int(port), "subport": int(subport),
                    "buttons": buttons, "active": bool(buttons)}
        if command == "INPUT_GET":
            port, subport = map(int, payload.split("\t"))
            return {"port": port, "subport": subport,
                    "desired": self.input_state.get((port, subport), {}),
                    "polled": self.input_state.get((port, subport), {})}
        return "OK"

    def close(self):
        self.closed = True


class PluginTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.state_environment = patch.dict("os.environ", {"MESEN_STATE_DIR": str(self.root / "state")})
        self.state_environment.start()
        self.addCleanup(self.state_environment.stop)
        self.rom = self.root / "game.sfc"
        self.rom.write_bytes(b"test fixture, not a playable ROM")
        FakeBridge.instances.clear()
        self.launches = []

        def popen(command, **kwargs):
            proc = FakeProcess(900 + len(self.launches))
            self.launches.append((command, kwargs, proc))
            return proc

        self.plugin = MesenPlugin(Path("/fake/Mesen"), [self.root], bridge_factory=FakeBridge, popen=popen)

    def tearDown(self):
        self.plugin.shutdown()
        self.temp.cleanup()

    def test_default_rom_root_is_invocation_directory(self):
        roms = self.root / "roms"
        roms.mkdir()
        with patch.dict("os.environ", {}, clear=True), patch("server.Path.cwd", return_value=self.root):
            self.assertEqual(configured_rom_roots(), [roms])

    def test_missing_default_rom_root_fails_closed(self):
        with patch.dict("os.environ", {}, clear=True), patch("server.Path.cwd", return_value=self.root), \
                patch("server.sys.stderr"), self.assertRaisesRegex(SystemExit, "2"):
            configured_rom_roots()

    def test_explicit_rom_roots_override_default(self):
        with patch.dict("os.environ", {"MESEN_ROM_ROOTS": str(self.root)}), \
                patch("server.Path.cwd", return_value=self.root.parent):
            self.assertEqual(configured_rom_roots(), [self.root])

    def test_missing_explicit_rom_root_does_not_fall_back(self):
        roms = self.root / "roms"
        roms.mkdir()
        with patch.dict("os.environ", {"MESEN_ROM_ROOTS": str(self.root / "missing")}), \
                patch("server.Path.cwd", return_value=self.root), patch("server.sys.stderr"), \
                self.assertRaisesRegex(SystemExit, "2"):
            configured_rom_roots()

    def test_default_mesen_binary_is_relative_to_plugin_not_client(self):
        with patch.dict("os.environ", {}, clear=True), patch("server.Path.is_file", return_value=True), \
                patch("server.os.access", return_value=True):
            self.assertEqual(configured_mesen_binary(), Path(__file__).resolve().parent.parent / "mesen" / "Mesen")

    def test_mesen_binary_override_takes_precedence(self):
        executable = self.root / "Mesen"
        executable.write_bytes(b"fixture")
        executable.chmod(0o755)
        with patch.dict("os.environ", {"MESEN_BIN": str(executable)}):
            self.assertEqual(configured_mesen_binary(), executable)

    def test_mesen_binary_platform_paths(self):
        for system, relative in (
                ("linux", "Mesen"), ("darwin", "Mesen.app/Contents/MacOS/Mesen"), ("win32", "Mesen.exe")):
            with self.subTest(system=system), patch.dict("os.environ", {}, clear=True), \
                    patch("server.sys.platform", system), patch("server.Path.is_file", return_value=True), \
                    patch("server.os.access", return_value=True):
                self.assertEqual(configured_mesen_binary(), Path(__file__).resolve().parent.parent / "mesen" / relative)

    def test_missing_default_mesen_binary_fails_with_setup_hint(self):
        with patch.dict("os.environ", {}, clear=True), patch("server.Path.is_file", return_value=False), \
                patch("server.sys.stderr"), self.assertRaisesRegex(SystemExit, "2"):
            configured_mesen_binary()

    def test_rom_must_be_allowlisted_and_have_snes_extension(self):
        with self.assertRaisesRegex(MesenError, "absolute"):
            self.plugin.start({"rom_path": "game.sfc"})
        not_rom = self.root / "not-a-rom.txt"
        not_rom.write_text("fixture")
        with self.assertRaisesRegex(MesenError, "Only existing"):
            self.plugin.start({"rom_path": str(not_rom)})
        with tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir) / "outside.sfc"
            outside.write_bytes(b"fixture")
            with self.assertRaisesRegex(MesenError, "outside MESEN_ROM_ROOTS"):
                self.plugin.start({"rom_path": str(outside)})

    def test_same_rom_reuses_single_managed_session(self):
        first = self.plugin.start({"rom_path": str(self.rom)})
        again = self.plugin.start({"rom_path": str(self.rom)})
        self.assertEqual(first["pid"], again["pid"])
        self.assertEqual(len(self.launches), 1)
        self.assertEqual(first["state"], "running")
        self.assertEqual(first["console"], "Snes")

    def test_opt_in_start_hold_reports_held_and_sets_bridge_gate(self):
        status = self.plugin.start({"rom_path": str(self.rom), "hold": True})
        self.assertEqual(status["state"], "held")
        self.assertTrue(status["held"])
        self.assertEqual(self.launches[0][1]["env"]["MESEN_MCP_HOLD_START"], "1")

    def test_resume_releases_pre_first_frame_hold(self):
        self.plugin.start({"rom_path": str(self.rom), "hold": True})
        status = self.plugin.resume()
        self.assertEqual(status["state"], "running")
        self.assertFalse(status["held"])
        self.assertIn(("RELEASE_HOLD", ""), FakeBridge.instances[0].calls)

    def test_execution_request_releases_hold_without_extra_resume(self):
        self.plugin.start({"rom_path": str(self.rom), "hold": True})
        with patch("server._signal_owned"):
            result = self.plugin.frame_advance({"frames": 2})
        self.assertEqual(result["frames_advanced"], 2)
        status = self.plugin.status()
        self.assertFalse(status["held"])
        self.assertEqual(status["state"], "paused")
        self.assertIn(("FRAME_SEQUENCE", "2\t0"), FakeBridge.instances[0].calls)

    def test_private_profile_pins_unfiltered_video(self):
        state_dir = self.root / "state"
        with patch.dict("os.environ", {"MESEN_STATE_DIR": str(state_dir)}):
            self.plugin.start({"rom_path": str(self.rom)})
        settings = json.loads((state_dir / "xdg-config/MesenCE/settings.json").read_text())
        self.assertEqual(settings["Video"]["VideoFilter"], "None")
        self.assertFalse(settings["Video"]["UseBilinearInterpolation"])
        self.assertEqual(settings["Snes"]["RamPowerOnState"], "AllZeros")
        self.assertFalse(settings["Snes"]["EnableRandomPowerOnState"])
        self.assertTrue(settings["Snes"]["DisableFrameSkipping"])
        self.assertEqual(settings["Snes"]["Port1"]["Type"], "SnesController")

    def test_private_profile_discards_stale_save_ram(self):
        state_dir = self.root / "state"
        saves = state_dir / "xdg-config/MesenCE/Saves"
        saves.mkdir(parents=True)
        stale = saves / "game.srm"
        stale.write_bytes(b"stale save RAM")
        with patch.dict("os.environ", {"MESEN_STATE_DIR": str(state_dir)}):
            self.plugin.start({"rom_path": str(self.rom)})
        self.assertFalse(stale.exists())

    def test_different_rom_is_refused_while_session_is_active(self):
        self.plugin.start({"rom_path": str(self.rom)})
        other = self.root / "other.smc"
        other.write_bytes(b"fixture")
        with self.assertRaisesRegex(MesenError, "different managed"):
            self.plugin.start({"rom_path": str(other)})

    def test_input_uses_exact_frame_duration(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.input({"buttons": ["A", "Start"], "duration_frames": 16})
        self.assertEqual(result["frames"], 16)
        self.assertEqual(result["start_frame"], 17)
        self.assertTrue(result["released"])
        self.assertEqual(result["frame"], 33)
        self.assertEqual(FakeBridge.instances[0].calls[-1], ("INPUT", "16\ta,start"))
        with self.assertRaisesRegex(MesenError, "Supported Snes buttons"):
            self.plugin.input({"buttons": ["Turbo"], "duration_frames": 3})
        with self.assertRaisesRegex(MesenError, "duration_frames"):
            self.plugin.input({"buttons": ["B"], "duration_frames": 301})

    def test_exact_frame_advance(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.frame_advance({"frames": 3})
            self.assertEqual(
                result,
                {"frames_advanced": 3, "start_frame": 17, "frame": 20},
            )
            self.assertTrue(self.plugin.session.paused)
            self.assertTrue(self.plugin.session.frame_break_waiting)
            next_result = self.plugin.frame_advance({"frames": 2})
            self.assertEqual(
                next_result,
                {"frames_advanced": 2, "start_frame": 20, "frame": 22},
            )
            self.assertEqual(
                FakeBridge.instances[0].calls[-2:],
                [("FRAME_SEQUENCE", "3\t0"), ("FRAME_SEQUENCE", "2\t0")],
            )
        with self.assertRaisesRegex(MesenError, "frames"):
            self.plugin.frame_advance({"frames": 0})

    def test_replay_can_restore_after_state_inspection(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            saved = self.plugin.savestate_create({})
            self.plugin.frame_advance({"frames": 3})
            self.plugin.cpu_state()
            self.plugin.screenshot()
            restored = self.plugin.savestate_restore(
                {"savestate_id": saved["savestate_id"]}
            )
        self.assertTrue(restored["restored"])
        self.assertEqual(
            [call[0] for call in FakeBridge.instances[0].calls].count("FRAME_SEQUENCE"),
            1,
        )

    def test_frame_advance_timeout_discards_stalled_owned_session(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        bridge.fail_frame_advance = True
        with self.assertRaisesRegex(MesenError, "unresponsive managed session was stopped"):
            self.plugin.frame_advance({"frames": 1})
        self.assertIsNone(self.plugin.session)
        self.assertTrue(bridge.closed)
        self.assertIsNotNone(self.launches[0][2].returncode)

    def test_save_state_create_and_restore_are_session_scoped(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            created = self.plugin.savestate_create({})
            self.assertEqual(created["savestate_id"], "s1")
            restored = self.plugin.savestate_restore({"savestate_id": "s1"})
        self.assertTrue(restored["restored"])
        with self.assertRaisesRegex(MesenError, "Unknown save-state"):
            self.plugin.savestate_restore({"savestate_id": "s999"})

    def test_screenshot_is_returned_as_png_payload(self):
        self.plugin.start({"rom_path": str(self.rom)})
        self.assertEqual(self.plugin.screenshot(), {"image": "aW1hZ2U=", "mimeType": "image/png"})

    def test_raw_screen_is_returned_as_argb(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.raw_screen()
        self.assertEqual((result["width"], result["height"], result["format"]), (1, 1, "ARGB8888"))

    def test_frame_export_writes_state_scoped_p6_with_hash(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.frame_export({"output_name": "clip"})
        expected = b"P6\n1 1\n255\n\x00\x00\x00"
        target = Path(result["path"])
        self.assertEqual(target, self.root / "state" / "exports" / "clip.p6")
        self.assertEqual(target.read_bytes(), expected)
        self.assertEqual(result["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(result["argb_sha256"], "mock")
        self.assertEqual(result["frame"], 17)
        self.assertEqual(result["relative_path"], "exports/clip.p6")

    def test_frame_export_rejects_path_like_output_names(self):
        with self.assertRaisesRegex(MesenError, "safe filename"):
            self.plugin.frame_export({"output_name": "../escape"})

    def test_runtime_info_returns_region_and_dimensions(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.runtime_info()
        self.assertEqual(result["region"], "Ntsc")
        self.assertEqual(result["screen_size"]["height"], 239)

    def test_raw_transport_validates_dimensions_and_hashes_bytes(self):
        reader, writer = socket.socketpair()
        bridge = Bridge.__new__(Bridge)
        bridge.peer = reader
        bridge.read_buffer = bytearray()
        bridge.last_frame = None
        try:
            sample = bytes(4096)
            writer.sendall(b"RAW\t1\t1\t123\t4\t3\t120\t32768\t4096\n\xff\x11\x22\x33" + sample)
            result = bridge._read_response_unlocked()
            self.assertEqual(result["frame"], 123)
            self.assertEqual(result["cpu_pc"], 32768)
            self.assertEqual(result["capture_source"], "code_break")
            self.assertEqual(result["sha256"], hashlib.sha256(b"\xff\x11\x22\x33").hexdigest())
            self.assertEqual(result["sampled_state_sha256"], hashlib.sha256(
                struct.pack("<I", 32768) + sample).hexdigest())
            writer.sendall(b"RAW\t1\t1\t124\t4\t3\t120\t32768\t4096\tend_frame\n\xff\x11\x22\x33" + sample)
            ended = bridge._read_response_unlocked()
            self.assertEqual(ended["capture_source"], "end_frame")
            packed = bytes(131072 + 65536 + 512 + 544)
            writer.sendall(
                (f"RAW\t1\t1\t125\t4\t4\t121\t32768\t4096\tend_frame\t{len(packed)}\n").encode()
                + b"\xff\x11\x22\x33" + sample + packed
            )
            bundled = bridge._read_response_unlocked()
            self.assertEqual(bundled["end_frame_bundle"]["workram"]["sha256"],
                             hashlib.sha256(packed[:131072]).hexdigest())
            self.assertEqual(bundled["end_frame_bundle"]["oam"]["data_base64"],
                             base64.b64encode(bytes(544)).decode())
            ppu = b'{"ppu.scanline":225,"ppu.bgMode":3}'
            writer.sendall(
                (f"RAW\t1\t1\t126\t4\t5\t121\t32768\t4096\tend_frame\t0\t{len(ppu)}\n").encode()
                + b"\xff\x11\x22\x33" + sample + ppu
            )
            ppu_result = bridge._read_response_unlocked()
            self.assertEqual(ppu_result["ppu_scalar_state"]["ppu.bgMode"], 3)
            self.assertEqual(ppu_result["ppu_scalar_state_sha256"],
                             hashlib.sha256(ppu).hexdigest())
            writer.sendall(
                (f"RAW\t1\t1\t127\t4\t6\t121\t32768\t4096\tend_frame\t{len(packed)}\n").encode()
                + b"\xff\x11\x22\x33" + b"\x01" + sample[1:] + packed
            )
            with self.assertRaisesRegex(MesenError, "bundle and state sample disagree"):
                bridge._read_response_unlocked()
            writer.sendall(b"RAW\t1\t1\t123\t5\t3\t120\t32768\t4096\n")
            with self.assertRaisesRegex(MesenError, "dimensions"):
                bridge._read_response_unlocked()
        finally:
            reader.close()
            writer.close()

    def test_raw_transport_preserves_breakpoint_hits_and_dropped_count(self):
        reader, writer = socket.socketpair()
        bridge = Bridge.__new__(Bridge)
        bridge.peer = reader
        bridge.read_buffer = bytearray()
        bridge.last_frame = None
        try:
            sample = bytes(4096)
            payload = json.dumps({
                "breakpoint_hits": [{"breakpoint_id": "b1", "frame": 7}],
                "breakpoint_hits_dropped": 3,
            }).encode()
            writer.sendall(
                (f"RAW\t1\t1\t128\t4\t7\t121\t32768\t4096\tend_frame\t0\t0\t{len(payload)}\n").encode()
                + b"\xff\x11\x22\x33" + sample + payload
            )
            result = bridge._read_response_unlocked()
            self.assertEqual(result["breakpoint_hit"]["breakpoint_id"], "b1")
            self.assertEqual(result["breakpoint_hits_dropped"], 3)

            legacy = b'[{"breakpoint_id":"b2"}]'
            writer.sendall(
                (f"RAW\t1\t1\t129\t4\t7\t121\t32768\t4096\tcode_break\t0\t0\t{len(legacy)}\n").encode()
                + b"\xff\x11\x22\x33" + sample + legacy
            )
            older = bridge._read_response_unlocked()
            self.assertEqual(older["breakpoint_hit"]["breakpoint_id"], "b2")
            self.assertNotIn("breakpoint_hits_dropped", older)

            bad = b'{"breakpoint_hits":5}'
            writer.sendall(
                (f"RAW\t1\t1\t130\t4\t7\t121\t32768\t4096\tcode_break\t0\t0\t{len(bad)}\n").encode()
                + b"\xff\x11\x22\x33" + sample + bad
            )
            with self.assertRaisesRegex(MesenError, "invalid breakpoint hits"):
                bridge._read_response_unlocked()
        finally:
            reader.close()
            writer.close()

    def test_frame_advance_can_capture_at_end_frame_boundary(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.frame_advance({"frames": 3, "capture_raw": True})
        self.assertEqual(result["frame"], result["start_frame"] + 3)
        self.assertEqual(result["format"], "ARGB8888")
        self.assertEqual(result["cpu_pc"], 0x8000)
        self.assertEqual(result["ppu_scalar_state"]["ppu.frameCount"], result["frame"] - 1)
        self.assertEqual(
            result["ppu_scalar_state_sha256"],
            hashlib.sha256(json.dumps(result["ppu_scalar_state"]).encode()).hexdigest(),
        )
        self.assertEqual(
            FakeBridge.instances[0].calls[-1], ("FRAME_SEQUENCE", "3\t0")
        )

    def test_frame_advance_requests_atomic_end_frame_memory_bundle(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.frame_advance(
                {"frames": 3, "capture_raw": True, "capture_bundle": True}
            )
        self.assertIn("workram", result["end_frame_bundle"])
        self.assertEqual(FakeBridge.instances[0].calls[-1],
                         ("FRAME_SEQUENCE", "3\t1"))
        with self.assertRaisesRegex(MesenError, "requires an end-frame"):
            self.plugin.frame_advance({"frames": 3, "capture_bundle": True})

    def test_trace_frames_requires_complete_consecutive_end_frame_samples(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.trace_frames(
                {"frames": 3, "x_address": 5, "y_address": 2, "sprite_slot": 52}
            )
        self.assertEqual([row["frame"] for row in result["samples"]], [18, 19, 20])
        self.assertEqual(FakeBridge.instances[0].calls[-1],
                         ("TRACE_FRAMES", "3\t5\t2\t52"))
        with self.assertRaisesRegex(MesenError, "sprite_slot"):
            self.plugin.trace_frames(
                {"frames": 1, "x_address": 5, "y_address": 2, "sprite_slot": 128}
            )

    def test_end_frame_capture_fails_closed_if_missing(self):
        self.plugin.start({"rom_path": str(self.rom)})
        FakeBridge.instances[0].fail_frame_advance = True
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "unresponsive"):
            self.plugin.frame_advance({"frames": 1, "capture_raw": True})
        self.assertIsNone(self.plugin.session)

    def test_wrong_capture_boundary_is_rejected(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        original = bridge.call

        def wrong_boundary(command, payload=""):
            result = original(command, payload)
            if command == "FRAME_ADVANCE_END_FRAME":
                result["capture_source"] = "code_break"
            return result

        bridge.call = wrong_boundary
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "wrong capture boundary"):
            self.plugin.frame_advance({"frames": 3, "capture_raw": True})
        self.assertIsNone(self.plugin.session)

    def test_wrong_frame_index_is_rejected(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        original = bridge.call

        def wrong_frame(command, payload=""):
            result = original(command, payload)
            if command == "FRAME_ADVANCE_END_FRAME":
                result["frame"] += 1
            return result

        bridge.call = wrong_frame
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "requested frame index"):
            self.plugin.frame_advance({"frames": 3, "capture_raw": True})
        self.assertIsNone(self.plugin.session)

    def test_frame_advance_keeps_legacy_code_break_capture_mode(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            self.plugin.frame_advance(
                {"frames": 2, "capture_raw": True, "capture_mode": "code_break"}
            )
        self.assertEqual(
            FakeBridge.instances[0].calls[-1], ("FRAME_ADVANCE_CAPTURE", "2")
        )

    def test_frame_advance_rejects_invalid_capture_mode(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with self.assertRaisesRegex(MesenError, "capture_mode"):
            self.plugin.frame_advance({"frames": 1, "capture_mode": "end_frame"})
        with self.assertRaisesRegex(MesenError, "capture_mode"):
            self.plugin.frame_advance(
                {"frames": 1, "capture_raw": True, "capture_mode": "unknown"}
            )

    def test_reset_invalidates_in_memory_savestates(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            created = self.plugin.savestate_create({})
            result = self.plugin.reset()
        self.assertTrue(result["reset"])
        self.assertTrue(self.plugin.session.paused)
        self.assertTrue(self.plugin.session.frame_break_waiting)
        with self.assertRaisesRegex(MesenError, "Unknown save-state"):
            self.plugin.savestate_restore({"savestate_id": created["savestate_id"]})

    def test_cpu_state_returns_mesen_registers(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.cpu_state()
        self.assertEqual(result["cpu"], "snes")
        self.assertEqual(result["registers"]["PC"], 0x8000)

    def test_memory_read_is_bounded_and_non_mutating(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.memory_read(
            {"memory_type": "snesWorkRam", "address": 0x10, "length": 4}
        )
        self.assertEqual(result["bytes"], [0, 0, 0, 0])
        self.assertEqual(
            FakeBridge.instances[0].calls[-1],
            ("MEMORY_READ", "snesWorkRam\t16\t4"),
        )
        with self.assertRaisesRegex(MesenError, "memory_type"):
            self.plugin.memory_read({"memory_type": "arbitraryFile", "address": 0})
        with self.assertRaisesRegex(MesenError, "length"):
            self.plugin.memory_read(
                {"memory_type": "snesWorkRam", "address": 0, "length": 257}
            )

    def test_memory_dump_exports_bounded_raw_bytes(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.memory_dump(
            {"memory_type": "snesWorkRam", "address": 4, "length": 64}
        )
        self.assertEqual(result["length"], 64)
        self.assertEqual(len(base64.b64decode(result["data_base64"])), 64)
        with self.assertRaisesRegex(MesenError, "length"):
            self.plugin.memory_dump(
                {"memory_type": "snesWorkRam", "address": 0, "length": 1048577}
            )

    def test_graphics_extract_returns_png_and_raw_video_assets(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.graphics_extract({"bpp": 4, "columns": 16})
        png = base64.b64decode(result["png"])
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(result["tile_count"], 2048)
        self.assertEqual(len(base64.b64decode(result["vram_base64"])), 65536)
        self.assertEqual(len(base64.b64decode(result["cgram_base64"])), 512)
        self.assertEqual(len(base64.b64decode(result["oam_base64"])), 544)

    def test_sound_extract_returns_standard_spc_snapshot(self):
        self.plugin.start({"rom_path": str(self.rom)})
        result = self.plugin.sound_extract({})
        self.assertEqual(result["format"], "SPC v0.30")
        self.assertEqual(len(base64.b64decode(result["spc_base64"])), 0x10200)

    def test_sound_extract_skips_out_of_range_sample_directories(self):
        self.plugin.start({"rom_path": str(self.rom)})
        spc = bytearray(0x10200)
        spc[:33] = b"SNES-SPC700 Sound File Data v0.30"
        spc[0x1015D] = 0xFF  # DSP sample-directory base
        for voice in range(8):
            spc[0x10104 + voice * 0x10] = 0xFF  # each voice SRCN
        snapshot = {"data": base64.b64encode(spc).decode("ascii")}
        with patch.object(self.plugin, "_call_while_running", return_value=snapshot):
            result = self.plugin.sound_extract({})
        self.assertEqual(result["active_voice_samples"], [])
        self.assertEqual(result["brr_samples"], [])

    def test_watchpoints_are_validated_and_can_be_cleared(self):
        self.plugin.start({"rom_path": str(self.rom)})
        first = self.plugin.watch_add(
            {
                "memory_type": "snesWorkRam",
                "address": 0x20,
                "length": 8,
                "access": "write",
            }
        )
        self.assertEqual(first["watch_id"], "w1")
        listed = self.plugin.watch_list()
        self.assertEqual(listed["dropped_events"], 0)
        cleared = self.plugin.watch_clear({"watch_id": "w1"})
        self.assertEqual(cleared["removed"], 1)
        with self.assertRaisesRegex(MesenError, "access"):
            self.plugin.watch_add(
                {"memory_type": "snesWorkRam", "address": 0, "access": "execute"}
            )

    def test_watch_count_is_bounded(self):
        self.plugin.start({"rom_path": str(self.rom)})
        for address in range(8):
            self.plugin.watch_add(
                {"memory_type": "snesWorkRam", "address": address, "access": "read"}
            )
        with self.assertRaisesRegex(MesenError, "At most 8 watches"):
            self.plugin.watch_add(
                {"memory_type": "snesWorkRam", "address": 8, "access": "read"}
            )

    def test_zip_rom_is_extracted_to_plugin_temporary_state(self):
        archive_path = self.root / "game.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("../unsafe/name.sfc", b"fixture")
        extracted, temp_dir = self.plugin._game_file(archive_path, self.root)
        try:
            self.assertEqual(extracted.read_bytes(), b"fixture")
            self.assertEqual(extracted.parent, Path(temp_dir.name))
            self.assertEqual(archive_path.read_bytes()[:2], b"PK")
        finally:
            temp_dir.cleanup()

    def test_zip_rom_requires_exactly_one_snes_member(self):
        archive_path = self.root / "ambiguous.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.sfc", b"one")
            archive.writestr("two.smc", b"two")
        with self.assertRaisesRegex(MesenError, "exactly one"):
            self.plugin._game_file(archive_path, self.root)

    def test_zip_members_select_console_settings_and_firmware(self):
        firmware = self.root / "syscard3.pce"
        firmware.write_bytes(b"firmware fixture")
        for suffix, console in ((".nes", "Nes"), (".pce", "PcEngine"), (".gba", "Gba")):
            with self.subTest(suffix=suffix):
                archive_path = self.root / f"game{suffix}.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    archive.writestr(f"game{suffix}", b"fixture")

                def bridge_factory(value=console):
                    bridge = FakeBridge()
                    bridge.console = value
                    return bridge

                plugin = MesenPlugin(
                    Path("/fake/Mesen"), [self.root],
                    bridge_factory=bridge_factory,
                    popen=lambda command, **kwargs: FakeProcess(950),
                )
                session_id = f"zip-{console}"
                try:
                    with patch.dict("os.environ", {
                        "MESEN_STATE_DIR": str(self.root / "state"),
                        "MESEN_PCECD_FIRMWARE": str(firmware),
                    }):
                        result = plugin.start({
                            "rom_path": str(archive_path), "session": session_id,
                        })
                    self.assertEqual(result["console"], console)
                    state_root = self.root / "state/sessions" / session_id
                    settings = json.loads(
                        (state_root / "xdg-config/MesenCE/settings.json").read_text()
                    )
                    self.assertIn(console, settings)
                    firmware_target = (
                        state_root / "xdg-config/MesenCE/Firmware/syscard3.pce"
                    )
                    self.assertEqual(firmware_target.exists(), console == "PcEngine")
                    if console == "PcEngine":
                        self.assertEqual(firmware_target.read_bytes(), b"firmware fixture")
                finally:
                    plugin.shutdown()

    def test_session_pause_resume_and_stop_only_its_owned_process(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned") as owned:
            self.assertEqual(self.plugin.pause()["state"], "paused")
            self.assertEqual(self.plugin.pause()["state"], "paused")
            self.assertEqual(self.plugin.resume()["state"], "running")
            self.assertEqual(self.plugin.shutdown()["stopped"], True)
        self.assertEqual([call.args[1] for call in owned.call_args_list],
                         [server.signal.SIGSTOP, server.signal.SIGCONT])
        self.assertEqual(self.plugin.shutdown(), {"stopped": False, "pid": None})
        self.assertTrue(FakeBridge.instances[0].closed)

    def test_paused_frame_ack_is_sent_on_resume_or_stop(self):
        self.plugin.start({"rom_path": str(self.rom)})
        session = self.plugin.session
        session.paused = True
        session.frame_break_waiting = True
        with patch("server._signal_owned"):
            self.plugin.resume()
        self.assertIn(("SEND", "FRAME_ACK"), session.bridge.calls)
        session.paused = True
        session.frame_break_waiting = True
        with patch("server._signal_owned"):
            self.plugin.shutdown()
        self.assertEqual(session.bridge.calls.count(("SEND", "FRAME_ACK")), 2)

    def test_failed_startup_closes_owned_resources(self):
        with patch.object(FakeBridge, "accept_ready", side_effect=MesenError("startup lost")), \
                self.assertRaisesRegex(MesenError, "startup lost"):
            self.plugin.start({"rom_path": str(self.rom)})
        self.assertIsNone(self.plugin.session)
        self.assertTrue(FakeBridge.instances[-1].closed)
        self.assertIsNotNone(self.launches[-1][2].returncode)
        with patch.object(FakeBridge, "call", return_value="STATUS\t0\tNes"), \
                self.assertRaisesRegex(MesenError, "SNES session"):
            self.plugin.start({"rom_path": str(self.rom)})
        self.assertIsNone(self.plugin.session)

    def test_failed_process_launch_closes_bridge_and_zip_extraction(self):
        archive = self.root / "game.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("game.sfc", b"fixture")
        self.plugin.popen = MagicMock(side_effect=OSError("exec failed"))
        with self.assertRaisesRegex(MesenError, "Could not start Mesen"):
            self.plugin.start({"rom_path": str(archive)})
        self.assertTrue(FakeBridge.instances[-1].closed)
        self.assertEqual(list((self.root / "state").glob("mesen-rom-*")), [])

    def test_profile_repairs_invalid_sections_and_existing_session_cleanup(self):
        state = self.root / "state"
        settings = state / "xdg-config/MesenCE/settings.json"
        settings.parent.mkdir(parents=True)
        settings.write_text(json.dumps({"Debug": 3, "Video": None,
                                         "Snes": {"Port1": False}}))
        with patch.dict("os.environ", {"MESEN_STATE_DIR": str(state)}):
            self.plugin.start({"rom_path": str(self.rom)})
            self.launches[-1][2].returncode = 0
            self.plugin.start({"rom_path": str(self.rom)})
        result = json.loads(settings.read_text())
        self.assertTrue(result["Debug"]["ScriptWindow"]["AllowIoOsAccess"])
        self.assertEqual(result["Snes"]["Port1"]["Type"], "SnesController")
        self.assertEqual(result["Video"]["VideoFilter"], "None")
        self.assertEqual(len(self.launches), 2)

    def test_invalid_bridge_results_are_rejected(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[-1]
        original = bridge.call
        cases = (
            ("CPU_STATE", lambda: self.plugin.cpu_state(), "invalid CPU state"),
            ("MEMORY_READ", lambda: self.plugin.memory_read(
                {"memory_type": "snesWorkRam", "address": 0}), "invalid memory response"),
            ("MEMORY_DUMP", lambda: self.plugin.memory_dump(
                {"memory_type": "snesWorkRam", "length": 3}), "invalid memory dump"),
            ("GRAPHICS_DUMP", lambda: self.plugin.graphics_extract({}), "invalid graphics asset"),
            ("SOUND_DUMP", lambda: self.plugin.sound_extract({}), "invalid SPC sound"),
            ("WATCH_ADD", lambda: self.plugin.watch_add(
                {"memory_type": "snesWorkRam", "address": 0}), "invalid watch response"),
            ("WATCH_LIST", lambda: self.plugin.watch_list(), "invalid watch list"),
            ("WATCH_CLEAR", lambda: self.plugin.watch_clear({}), "invalid watch clear"),
            ("SAVESTATE_CREATE", lambda: self.plugin.savestate_create({}), "invalid save-state response"),
        )
        for command, invoke, expected in cases:
            with self.subTest(command=command):
                bridge.call = lambda cmd, payload="", target=command: (
                    "invalid" if cmd == target else original(cmd, payload)
                )
                with self.assertRaisesRegex(MesenError, expected):
                    invoke()
        self.assertIsNone(self.plugin.session)
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[-1]
        with patch("server._signal_owned"):
            self.plugin.savestate_create({})
        bridge.call = lambda cmd, payload="": "invalid"
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "invalid save-state restore"):
            self.plugin.savestate_restore({"savestate_id": "s1"})

    def test_frame_and_input_invalid_results_discard_or_reject(self):
        for result, expected in (
            ("invalid", "invalid frame-advance"),
            ({"frames_advanced": 2}, "wrong capture boundary"),
            ({"frames_advanced": 1, "capture_source": "end_frame",
              "start_frame": 0, "frame": 1}, "atomic end-frame"),
        ):
            with self.subTest(result=result):
                self.plugin.start({"rom_path": str(self.rom)})
                bridge = self.plugin.session.bridge
                def invalid_stream(_frames, _bundle, _reads, value=result):
                    yield value
                bridge.iter_frame_sequence = invalid_stream
                args = {"frames": 1}
                if isinstance(result, dict) and "capture_source" in result:
                    args.update({"capture_raw": True, "capture_bundle": True})
                with self.assertRaisesRegex(MesenError, expected):
                    self.plugin.frame_advance(args)
                self.assertIsNone(self.plugin.session)
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = self.plugin.session.bridge
        bridge.call = lambda _cmd, _payload="": {"released": False}
        with self.assertRaisesRegex(MesenError, "invalid controller-input"):
            self.plugin.input({"buttons": ["B"]})

    def test_trace_incomplete_result_discards_session(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = self.plugin.session.bridge
        bridge.call = lambda _cmd, _payload="": {
            "frames_advanced": 2, "start_frame": 4, "frame": 6,
            "samples": [{"frame": 5}, {"frame": 7}],
        }
        with self.assertRaisesRegex(MesenError, "incomplete or misindexed"):
            self.plugin.trace_frames({"frames": 2, "x_address": 0,
                                      "y_address": 1, "sprite_slot": 0})
        self.assertIsNone(self.plugin.session)

    def test_memory_dump_checks_decoded_length(self):
        self.plugin.start({"rom_path": str(self.rom)})
        self.plugin.session.bridge.call = lambda _cmd, _payload="": {
            "data": base64.b64encode(b"short").decode()
        }
        with self.assertRaisesRegex(MesenError, "length did not match"):
            self.plugin.memory_dump({"memory_type": "snesWorkRam", "length": 6})

    def test_zip_rejects_empty_oversized_and_invalid_archives(self):
        archive = self.root / "bad.zip"
        for data, error in ((b"", "between 1 byte"), (b"x" * (server.MAX_ZIP_MEMBER_BYTES + 1),
                                                     "between 1 byte")):
            with self.subTest(size=len(data)):
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as output:
                    output.writestr("game.sfc", data)
                with self.assertRaisesRegex(MesenError, error):
                    self.plugin._game_file(archive, self.root)
        archive.write_bytes(b"not a ZIP")
        with self.assertRaisesRegex(MesenError, "Could not safely read"):
            self.plugin._game_file(archive, self.root)

    def test_stop_escalates_only_the_owned_unresponsive_process(self):
        from server import Session
        process = MagicMock()
        process.pid = 808
        process.poll.return_value = None
        process.wait.side_effect = [server.subprocess.TimeoutExpired("mesen", 2),
                                    server.subprocess.TimeoutExpired("mesen", 3), 0]
        bridge = MagicMock()
        session = Session(self.rom, process, bridge)
        session.stop()
        bridge.call.assert_called_once_with("QUIT")
        process.terminate.assert_called_once()
        process.kill.assert_called_once()
        self.assertEqual(process.wait.call_count, 3)
        bridge.close.assert_called_once()

    def test_status_reports_exit_after_failed_bridge_call(self):
        self.plugin.start({"rom_path": str(self.rom)})
        session = self.plugin.session
        original = session.bridge.call

        def status_fails(command, payload=""):
            if command == "STATUS":
                session.proc.returncode = 1
                raise MesenError("gone")
            return original(command, payload)

        session.bridge.call = status_fails
        with self.assertRaisesRegex(MesenError, "Mesen exited"):
            self.plugin.status()

    def test_status_snapshot_is_non_blocking_and_never_calls_the_bridge(self):
        self.plugin.start({"rom_path": str(self.rom)})
        session = self.plugin.session
        original_call = session.bridge.call
        session.bridge.call = lambda *_args, **_kwargs: self.fail(
            "session_status snapshot must not perform bridge I/O"
        )
        entered = threading.Event()
        release = threading.Event()

        def hold_session_lock():
            with session.lock:
                entered.set()
                release.wait(4.0)

        holder = threading.Thread(target=hold_session_lock, daemon=True)
        holder.start()
        self.assertTrue(entered.wait(4.0))
        try:
            snapshot = self.plugin.status_snapshot()
        finally:
            session.bridge.call = original_call
            release.set()
        holder.join(timeout=4.0)
        self.assertFalse(holder.is_alive())
        self.assertEqual(snapshot["session"], session.id)
        self.assertTrue(snapshot["busy"])
        self.assertEqual(snapshot["state"], "busy")
        self.assertEqual(snapshot["pid"], session.proc.pid)

    def test_serve_answers_status_and_ping_while_a_real_session_lock_is_held(self):
        class ObservedStdout(io.StringIO):
            def __init__(self):
                super().__init__()
                self.condition = threading.Condition()
                self.lines = []

            def write(self, text):
                with self.condition:
                    result = super().write(text)
                    if text.endswith("\n"):
                        self.lines.append(json.loads(text))
                        self.condition.notify_all()
                    return result

        self.plugin.start({"rom_path": str(self.rom)})
        session = self.plugin.session
        entered = threading.Event()
        release = threading.Event()

        def hold_session_lock():
            with session.lock:
                entered.set()
                release.wait(4.0)

        holder = threading.Thread(target=hold_session_lock, daemon=True)
        holder.start()
        self.assertTrue(entered.wait(4.0))
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "session_status"}},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ]
        output = ObservedStdout()
        errors = io.StringIO()

        def run_serve():
            with patch("server.sys.stdin", io.StringIO(
                    "".join(json.dumps(item) + "\n" for item in requests)
            )), patch("server.sys.stdout", output), patch("server.sys.stderr", errors):
                server.serve(self.plugin)

        server_thread = threading.Thread(target=run_serve, daemon=True)
        server_thread.start()
        try:
            with output.condition:
                self.assertTrue(output.condition.wait_for(
                    lambda: {line.get("id") for line in output.lines} == {1, 2}, 3.0
                ), "status/ping were blocked by a held session lock")
                busy_status = next(line for line in output.lines if line.get("id") == 1)
                self.assertTrue(busy_status["result"]["structuredContent"]["busy"])
        finally:
            release.set()
        holder.join(timeout=4.0)
        server_thread.join(timeout=8.0)
        self.assertFalse(holder.is_alive())
        self.assertFalse(server_thread.is_alive())
        self.assertEqual(errors.getvalue(), "")


    def test_named_sessions_are_isolated_and_default_remains_implicit(self):
        default = self.plugin.start({"rom_path": str(self.rom)})
        other = self.root / "other.sfc"
        other.write_bytes(b"other fixture")
        named = self.plugin.start({"rom_path": str(other), "session": "alpha"})
        self.assertEqual(default["session"], "ses1")
        self.assertEqual(named["session"], "alpha")
        self.assertEqual(self.plugin.status()["pid"], default["pid"])
        self.assertEqual(self.plugin.status({"session": "alpha"})["pid"], named["pid"])
        listed = self.plugin.status({"session": "*"})["sessions"]
        self.assertEqual({item["session"] for item in listed}, {"ses1", "alpha"})
        self.assertTrue((self.root / "state/sessions/alpha/xdg-config/MesenCE/settings.json").is_file())
        with self.assertRaisesRegex(MesenError, "Unknown session id"):
            self.plugin.status({"session": "missing"})
        stopped = self.plugin.shutdown({"session": "alpha"})
        self.assertEqual(stopped["session"], "alpha")
        self.assertEqual(self.plugin.status()["pid"], default["pid"])
        self.assertEqual(len(self.launches), 2)

    def test_nes_profile_memory_buttons_and_console_gating(self):
        nes_rom = self.root / "game.nes"
        nes_rom.write_bytes(b"nes fixture")
        original = FakeBridge.call

        def nes_call(bridge, command, payload=""):
            if command == "STATUS":
                return "STATUS\t17\tNes"
            return original(bridge, command, payload)

        with patch.object(FakeBridge, "call", nes_call):
            started = self.plugin.start({"rom_path": str(nes_rom), "session": "nes"})
        self.assertEqual(started["console"], "Nes")
        settings = json.loads((self.root / "state/sessions/nes/xdg-config/MesenCE/settings.json").read_text())
        self.assertEqual(settings["Nes"]["RamPowerOnState"], 1)
        self.assertTrue(settings["Nes"]["EnableRandomPowerOnState"] is False)
        self.assertEqual(len(self.plugin.memory_read(
            {"memory_type": "nesInternalRam", "address": 0, "session": "nes"}
        )["bytes"]), 16)
        with self.assertRaisesRegex(MesenError, "memory_type must be one of"):
            self.plugin.memory_read({"memory_type": "snesWorkRam", "address": 0, "session": "nes"})
        with patch("server._signal_owned"):
            self.assertEqual(self.plugin.input(
                {"buttons": ["A"], "duration_frames": 2, "session": "nes"}
            )["duration_frames"], 2)
        with self.assertRaisesRegex(MesenError, "Supported Nes buttons"):
            self.plugin.input({"buttons": ["X"], "duration_frames": 2, "session": "nes"})
        gated = (
            ("savestate_create", {}),
            ("trace_frames", {"frames": 1, "x_address": 0, "y_address": 1, "sprite_slot": 0}),
            ("graphics_extract", {}),
            ("sound_extract", {}),
        )
        for name, extra in gated:
            with self.subTest(tool=name), self.assertRaisesRegex(MesenError, "supported only on Snes"):
                getattr(self.plugin, name)({**extra, "session": "nes"})

    def test_cue_tracks_and_pce_firmware_stay_inside_allowlists(self):
        cue = self.root / "game.cue"
        cue.write_text('FILE "../outside.bin" BINARY\n  TRACK 01 MODE1/2352\n')
        with self.assertRaisesRegex(MesenError, "outside its directory"):
            self.plugin.start({"rom_path": str(cue)})
        track = self.root / "track.bin"
        track.write_bytes(b"track fixture")
        cue.write_text('FILE "track.bin" BINARY\n  TRACK 01 MODE1/2352\n')
        firmware = self.root / "syscard3.pce"
        firmware.write_bytes(b"firmware fixture")
        original = FakeBridge.call

        def pce_call(bridge, command, payload=""):
            if command == "STATUS":
                return "STATUS\t17\tPcEngine"
            return original(bridge, command, payload)

        with patch.dict("os.environ", {"MESEN_PCECD_FIRMWARE": str(firmware)}), \
                patch.object(FakeBridge, "call", pce_call):
            started = self.plugin.start({"rom_path": str(cue), "session": "pce"})
        self.assertEqual(started["console"], "PcEngine")
        copied = self.root / "state/sessions/pce/xdg-config/MesenCE/Firmware/syscard3.pce"
        self.assertEqual(copied.read_bytes(), b"firmware fixture")
        settings = json.loads((self.root / "state/sessions/pce/xdg-config/MesenCE/settings.json").read_text())
        self.assertEqual(settings["PcEngine"]["Port1"]["Type"], "PceController")
        with self.assertRaisesRegex(MesenError, "Supported PcEngine buttons"):
            self.plugin.input({"buttons": ["X"], "duration_frames": 2, "session": "pce"})

    def test_state_writes_require_explicit_opt_in(self):
        with self.assertRaisesRegex(MesenError, "MESEN_ALLOW_WRITES=1"):
            self.plugin.memory_write({"memory_type": "snesWorkRam", "address": 0, "bytes": [1]})
        with self.assertRaisesRegex(MesenError, "MESEN_ALLOW_WRITES=1"):
            self.plugin.cpu_state_set({"state": {"A": 1}})
        with patch.dict("os.environ", {"MESEN_ALLOW_WRITES": "1"}):
            writable = MesenPlugin(
                Path("/fake/Mesen"), [self.root], bridge_factory=FakeBridge,
                popen=self.plugin.popen,
            )
        writable.start({"rom_path": str(self.rom)})
        try:
            written = writable.memory_write(
                {"memory_type": "snesWorkRam", "address": 4, "bytes": [1, 2, 3]}
            )
            self.assertTrue(written["mutated"])
            self.assertEqual(written["write_opt_in"], "MESEN_ALLOW_WRITES=1")
            updated = writable.cpu_state_set({"cpu_type": "spc", "state": {"A": 9}})
            self.assertTrue(updated["updated"])
            self.assertEqual(updated["cpu_type"], "spc")
        finally:
            writable.shutdown()

    def test_breakpoints_can_be_listed_cleared_and_stop_a_step(self):
        self.plugin.start({"rom_path": str(self.rom)})
        added = self.plugin.breakpoint_add({
            "memory_type": "snesPrgRom", "address": 0x8000,
            "length": 4, "access": "exec", "cpu_type": "snes",
        })
        self.assertEqual(added["breakpoint_id"], "b1")
        self.assertEqual(len(self.plugin.breakpoint_list()["breakpoints"]), 1)
        self.assertEqual(self.plugin.breakpoint_clear({"breakpoint_id": "b1"})["removed"], 1)
        self.plugin.breakpoint_add({"memory_type": "snesPrgRom", "address": 0x8000})
        bridge = self.plugin.session.bridge
        original = bridge.iter_frame_sequence
        hit = {"breakpoint_id": "b2", "address": 0x8000, "access": "exec"}

        def breakpoint_stream(frames, bundle, reads):
            first = next(original(frames, bundle, reads))
            yield first
            yield {
                "sequence_complete": False, "frames_captured": 1,
                "frame": first["frame"], "breakpoint_hit": hit,
                "breakpoint_hits": [hit],
            }

        bridge.iter_frame_sequence = breakpoint_stream
        with patch("server._signal_owned"):
            result = self.plugin.frame_advance({"frames": 3})
        self.assertTrue(result["breakpoint_stopped"])
        self.assertEqual(result["breakpoint_hit"], hit)
        self.assertIsNotNone(self.plugin.session)
        with patch("server._signal_owned"):
            self.assertEqual(self.plugin.breakpoint_clear({})["removed"], 1)

    def test_generic_traces_are_session_local(self):
        self.plugin.start({"rom_path": str(self.rom)})
        started = self.plugin.trace_start({"cpu_type": "spc"})
        self.assertEqual(started["trace_id"], "t1")
        self.assertEqual(self.plugin.trace_list()["traces"][0]["trace_id"], "t1")
        stopped = self.plugin.trace_stop({"trace_id": "t1"})
        self.assertTrue(stopped["stopped"])
        self.assertEqual(self.plugin.trace_list()["traces"], [])
        with self.assertRaisesRegex(MesenError, "Unknown trace id"):
            self.plugin.trace_stop({"trace_id": "t1"})

    def test_cdl_reads_zero_indexed_flags_and_exports_inside_state(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = self.plugin.session.bridge
        bridge.cdl_sizes["snesPrgRom"] = 4
        bridge.cdl_data["snesPrgRom"] = bytes([0, 1, 3, 8])
        result = self.plugin.cdl_get({
            "memory_type": "snesPrgRom", "offset": 0, "length": 4,
        })
        self.assertEqual([entry["address"] for entry in result["entries"]], [0, 1, 2, 3])
        self.assertTrue(result["entries"][1]["code"])
        self.assertTrue(result["entries"][2]["code"] and result["entries"][2]["data"])
        self.assertTrue(result["entries"][3]["subEntryPoint"])
        self.assertEqual(result["counts"]["coveredBytes"], 3)
        self.assertEqual(result["counts"]["codeBytes"], 2)
        self.assertIn("emulator-collected metadata", result["note"])
        exported = self.plugin.cdl_export({"output_name": "probe"})
        target = Path(exported["path"])
        self.assertEqual(target.parent, self.root / "state/cdl-exports")
        self.assertEqual(json.loads(target.read_text())["memorySize"], 4)
        self.assertEqual(exported["sha256"], hashlib.sha256(target.read_bytes()).hexdigest())
        with self.assertRaisesRegex(MesenError, "safe filename"):
            self.plugin.cdl_export({"output_name": "../outside"})

    def test_cdl_window_markers_are_session_local_and_non_controlling(self):
        self.plugin.start({"rom_path": str(self.rom), "session": "cdl-a"})
        self.plugin.start({"rom_path": str(self.rom), "session": "cdl-b"})
        started = self.plugin.cdl_start({"session": "cdl-a"})
        self.assertTrue(started["active"])
        self.assertIn("continuously", started["note"])
        self.assertFalse(self.plugin.sessions["cdl-b"].cdl_active)
        result = self.plugin.cdl_get({"session": "cdl-a", "length": 2})
        self.assertTrue(result["active"])
        self.assertEqual(
            FakeBridge.instances[0].calls[-1][0], "CDL_DUMP"
        )
        stopped = self.plugin.cdl_stop({"session": "cdl-a"})
        self.assertFalse(stopped["active"])
        self.assertFalse(self.plugin.cdl_get({"session": "cdl-a", "length": 2})["active"])

    def test_cdl_rejects_invalid_windows_and_transport(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with self.assertRaisesRegex(MesenError, "length must be an integer"):
            self.plugin.cdl_get({"length": 0})
        with self.assertRaisesRegex(MesenError, "memory_type must be one of"):
            self.plugin.cdl_get({"memory_type": "bogus"})
        with patch.object(self.plugin, "_call_while_running", return_value={"data": 7}), \
                self.assertRaisesRegex(MesenError, "invalid CDL response"):
            self.plugin.cdl_get({})
        short = base64.b64encode(b"\x00").decode("ascii")
        with patch.object(self.plugin, "_call_while_running", return_value={"data": short}), \
                self.assertRaisesRegex(MesenError, "response length did not match"):
            self.plugin.cdl_get({"length": 2})
        with self.assertRaisesRegex(MesenError, "memory_type must be one of"):
            self.plugin.cdl_export({"memory_type": "bogus"})
        with patch.object(self.plugin, "_call_while_running", return_value={"size": "bad"}), \
                self.assertRaisesRegex(MesenError, "invalid CDL region size"):
            self.plugin.cdl_export({})
        with patch.object(self.plugin, "_call_while_running",
                          return_value={"size": 16 * 1024 * 1024 + 1}), \
                self.assertRaisesRegex(MesenError, "exceeds the configured export limit"):
            self.plugin.cdl_export({})
        with patch.object(self.plugin, "_call_while_running",
                          side_effect=[{"size": 4}, {"data": 7}]), \
                self.assertRaisesRegex(MesenError, "invalid CDL export chunk"):
            self.plugin.cdl_export({})
        with patch.object(self.plugin, "_call_while_running",
                          side_effect=[{"size": 4}, {"data": short}]), \
                self.assertRaisesRegex(MesenError, "export chunk had the wrong length"):
            self.plugin.cdl_export({})

    def test_cdl_summary_bounds_pathological_ranges_without_losing_counts(self):
        raw = bytes(1 if index % 2 == 0 else 2 for index in range(MAX_CDL_RANGES + 8))
        entries, ranges, counts, truncated = self.plugin._cdl_summary(
            raw, "snesPrgRom", 0, retain_entries=0
        )
        self.assertEqual(entries, [])
        self.assertEqual(len(ranges), MAX_CDL_RANGES)
        self.assertEqual(truncated, 4)
        self.assertEqual(counts["coveredBytes"], len(raw))
        self.assertEqual(counts["codeBytes"], len(raw) // 2)

    def test_session_shutdown_all_stops_every_owned_session(self):
        self.plugin.start({"rom_path": str(self.rom), "session": "one"})
        self.plugin.start({"rom_path": str(self.rom), "session": "two"})
        result = self.plugin.shutdown({"session": "*"})
        self.assertTrue(result["stopped"])
        self.assertEqual(
            {item["session"] for item in result["sessions"]}, {"one", "two"}
        )
        self.assertEqual(self.plugin.sessions, {})
        self.assertIsNone(self.plugin.session)

    def test_nes_chr_cdl_bit_means_drawn_not_executed(self):
        entries, ranges, counts, _truncated = self.plugin._cdl_summary(
            bytes([1, 0, 3]), "nesChrRom", 0x2000
        )
        self.assertTrue(entries[0]["drawn"])
        self.assertNotIn("code", entries[0])
        self.assertEqual(entries[0]["address"], 0x2000)
        self.assertEqual(counts["drawnBytes"], 2)
        self.assertEqual(counts["codeBytes"], 0)
        self.assertEqual(ranges[0]["classification"], "drawn")

    def test_input_latches_and_port_specific_controller_input(self):
        self.plugin.start({"rom_path": str(self.rom)})
        latched = self.plugin.input_set({"buttons": {"A": True, "B": False}})
        self.assertTrue(latched["active"])
        self.assertEqual(self.plugin.input_get({})["desired"], {"a": True})
        with patch("server._signal_owned"):
            pressed = self.plugin.input({
                "buttons": ["A"], "duration_frames": 3, "port": 1, "subport": 2,
            })
        self.assertEqual(pressed["port"], 1)
        self.assertEqual(FakeBridge.instances[0].calls[-1], ("INPUT", "3\ta\t1\t2"))
        with self.assertRaisesRegex(MesenError, "button values must be booleans"):
            self.plugin.input_set({"buttons": {"A": "yes"}})

    def test_console_state_and_rom_info_report_session_metadata(self):
        self.plugin.start({"rom_path": str(self.rom)})
        state = self.plugin.console_state()
        self.assertEqual(state["session"], "ses1")
        self.assertEqual(state["state"]["consoleType"], "Snes")
        info = self.plugin.rom_info()
        self.assertEqual(info["configured_rom_path"], str(self.rom))
        self.assertEqual(info["rom_info"]["name"], "game.sfc")

    def test_frame_advance_reset_invalidates_states_and_steps_after_reset(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            self.plugin.savestate_create({})
            result = self.plugin.frame_advance({"frames": 2, "reset": True})
        self.assertTrue(result["reset"])
        self.assertEqual(
            FakeBridge.instances[0].calls[-2:],
            [("RESET", ""), ("FRAME_SEQUENCE", "2\t0")],
        )
        with self.assertRaisesRegex(MesenError, "Unknown save-state"):
            self.plugin.savestate_restore({"savestate_id": "s1"})


    def test_frame_sequence_capture_writes_manifest_and_consecutive_frames(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.frame_sequence_capture({
                "frames": 3,
                "capture_raw": True,
                "capture_bundle": True,
                "include_ppu_scalars": False,
                "memory_reads": [{"label": "wram", "memory_type": "snesWorkRam", "address": 0, "length": 4}],
                "output_name": "seq",
            })
        self.assertTrue(result["complete"])
        self.assertEqual(result["frames_captured"], 3)
        self.assertEqual(result["frame_indexes"], [18, 19, 20])
        manifest = json.loads(Path(result["manifest_path"]).read_text())
        self.assertEqual([f["index"] for f in manifest["frames"]], [0, 1, 2])
        starts = [f["start_frame"] for f in manifest["frames"]]
        frames = [f["frame"] for f in manifest["frames"]]
        self.assertEqual(frames, [s + 1 for s in starts])
        self.assertEqual(starts, [17, 18, 19])
        for rec in manifest["frames"]:
            self.assertIn("raw_argb_sha256", rec)
            self.assertIn("bundle", rec)
            self.assertTrue(Path(rec["raw_argb_path"]).is_file())
            self.assertTrue(Path(rec["bundle"]["workram"]["path"]).is_file())
            self.assertEqual(len(rec["memory_reads"]), 1)
            self.assertEqual(rec["memory_reads"][0]["label"], "wram")
        cmds = [c for c in FakeBridge.instances[0].calls if c[0].startswith("FRAME_ADVANCE")]
        self.assertEqual(cmds, [])
        self.assertIn(("FRAME_SEQUENCE", "3\t1"), FakeBridge.instances[0].calls)

    def test_frame_sequence_capture_fails_closed_on_frame_gap(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        original = bridge.call
        n = {"count": 0}
        def gappy(command, payload=""):
            if command.startswith("FRAME_ADVANCE"):
                n["count"] += 1
                result = original(command, payload)
                if n["count"] == 2:
                    result["frame"] = result["start_frame"] + 2
                    bridge.last_frame = result["frame"]
                return result
            return original(command, payload)
        bridge.call = gappy
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "Non-consecutive frame sequence"):
            self.plugin.frame_sequence_capture({"frames": 3, "capture_raw": True, "output_name": "gap"})
        self.assertIsNone(self.plugin.session)
        manifest = json.loads((self.plugin.state_dir / "frame-sequences" / "gap" / "manifest.json").read_text())
        self.assertIn("error", manifest)
        self.assertEqual(len(manifest["frames"]), 1)

    def test_frame_sequence_failure_on_first_frame_stops_owned_session(self):
        self.plugin.start({"rom_path": str(self.rom), "hold": True})
        bridge = FakeBridge.instances[0]
        original = bridge.call

        def shifted(command, payload=""):
            if command == "FRAME_ADVANCE_END_FRAME":
                bridge.last_frame += 1
            return original(command, payload)

        bridge.call = shifted
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "Non-consecutive"):
            self.plugin.frame_sequence_capture({"frames": 2, "capture_raw": True, "output_name": "first-gap"})
        self.assertIsNone(self.plugin.session)
        manifest = json.loads((self.plugin.state_dir / "frame-sequences" / "first-gap" / "manifest.json").read_text())
        self.assertEqual(manifest["frames"], [])
        self.assertIn("error", manifest)

    def test_plain_frame_advance_rejects_reported_two_frame_jump(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        original = bridge.call

        def shifted(command, payload=""):
            result = original(command, payload)
            if command == "FRAME_ADVANCE_END_FRAME":
                result["frame"] += 1
            return result

        bridge.call = shifted
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "requested frame index"):
            self.plugin.frame_advance({"frames": 1})
        self.assertIsNone(self.plugin.session)

    def test_input_set_at_held_boundary_does_not_acknowledge_frame(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            self.plugin.frame_advance({"frames": 1})
            self.plugin.input_set({"buttons": {"Start": True}})
        self.assertTrue(self.plugin.session.frame_break_waiting)
        self.assertEqual(FakeBridge.instances[0].calls[-1][0], "INPUT_SET")

    def test_mixed_45_plus_one_steps_and_setup_keep_exact_boundary(self):
        self.plugin.start({"rom_path": str(self.rom), "hold": True})
        with patch("server._signal_owned"):
            bulk = self.plugin.frame_advance({"frames": 45})
            one = self.plugin.frame_advance({
                "frames": 1, "capture_raw": True, "capture_bundle": True,
            })
            self.plugin.runtime_info()
            self.plugin.raw_screen()
            self.plugin.breakpoint_list()
            self.plugin.cdl_get({
                "memory_type": "snesPrgRom", "offset": 0, "length": 8,
            })
            trace = self.plugin.trace_frames({
                "frames": 2, "x_address": 0, "y_address": 1, "sprite_slot": 0,
            })
            after = self.plugin.frame_sequence_capture({
                "frames": 2, "capture_raw": True, "output_name": "mixed-boundary",
            })
        self.assertEqual(bulk["frame"], one["start_frame"])
        self.assertEqual(one["frame"], trace["start_frame"])
        self.assertEqual(trace["frame"] + 1, after["first_frame"])
        self.assertTrue(self.plugin.session.paused)
        self.assertNotIn(("SEND", "FRAME_ACK"), FakeBridge.instances[0].calls)

    def test_running_session_uses_first_observed_frame_not_stale_cache(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        original = bridge.iter_frame_sequence

        def advanced_while_running(frames, bundle, reads):
            bridge.last_frame += 5
            yield from original(frames, bundle, reads)

        bridge.iter_frame_sequence = advanced_while_running
        with patch("server._signal_owned"):
            first = self.plugin.frame_advance({"frames": 1})
        self.assertEqual((first["start_frame"], first["frame"]), (22, 23))
        self.assertTrue(self.plugin.session.paused)
        bridge.iter_frame_sequence = original
        with patch("server._signal_owned"):
            next_frame = self.plugin.frame_sequence_capture({
                "frames": 2, "capture_raw": True, "output_name": "running-to-held",
            })
        self.assertEqual(next_frame["frame_indexes"], [24, 25])

    def test_bounded_input_after_capture_starts_at_held_frame(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            first = self.plugin.frame_sequence_capture({
                "frames": 2, "capture_raw": True, "output_name": "before-input",
            })
            held = self.plugin.input({"buttons": ["Start"], "duration_frames": 3})
            second = self.plugin.frame_sequence_capture({
                "frames": 2, "capture_raw": True, "output_name": "after-input",
            })
        self.assertEqual(held["start_frame"], first["last_frame"])
        self.assertEqual(held["frame"], first["last_frame"] + 3)
        self.assertEqual(second["first_frame"], held["frame"] + 1)
        self.assertTrue(self.plugin.session.paused)

    def test_sequence_breakpoint_returns_partial_manifest_and_held_session(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        original = bridge.iter_frame_sequence
        hit = {"breakpoint_id": "b1", "frame": 18}

        def breakpoint_stream(frames, bundle, reads):
            first = next(original(frames, bundle, reads))
            yield first
            yield {
                "sequence_complete": False, "frames_captured": 1,
                "frame": first["frame"], "breakpoint_hit": hit,
                "breakpoint_hits": [hit],
            }

        bridge.iter_frame_sequence = breakpoint_stream
        with patch("server._signal_owned"):
            result = self.plugin.frame_sequence_capture({
                "frames": 3, "capture_raw": True, "output_name": "breakpoint-seq",
            })
        self.assertFalse(result["complete"])
        self.assertTrue(result["stopped_early"])
        self.assertEqual(result["frame_indexes"], [18])
        self.assertTrue(self.plugin.session.paused)
        manifest = json.loads(Path(result["manifest_path"]).read_text())
        self.assertEqual(manifest["stop_reason"], "breakpoint")
        self.assertEqual(manifest["breakpoint_hit"], hit)

    def test_frame_sequence_rejects_late_break_even_with_all_artifacts(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        original = bridge.iter_frame_sequence

        def late_break(frames, bundle, reads):
            yield from list(original(frames, bundle, reads))[:-1]
            yield {"sequence_complete": False, "frames_captured": frames,
                   "frame": bridge.last_frame + 1}

        bridge.iter_frame_sequence = late_break
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "did not complete"):
            self.plugin.frame_sequence_capture({
                "frames": 2, "capture_raw": True, "output_name": "late-break",
            })
        self.assertIsNone(self.plugin.session)
        manifest = json.loads((self.plugin.state_dir / "frame-sequences" / "late-break" / "manifest.json").read_text())
        self.assertEqual(len(manifest["frames"]), 2)
        self.assertIn("error", manifest)

    def test_watch_drain_exports_and_clears_buffer(self):
        self.plugin.start({"rom_path": str(self.rom)})
        bridge = FakeBridge.instances[0]
        def drain_call(command, payload=""):
            bridge.calls.append((command, payload))
            if command == "WATCH_DRAIN":
                return {"watches": [{"watch_id": "w1"}], "events": [{"watch_id": "w1", "address": 1}], "dropped_events": 2, "drained": 1, "capacity": 256}
            if command == "STATUS":
                return f"STATUS\t17\t{self.console}"
            return {"ok": True}
        bridge.call = drain_call
        result = self.plugin.watch_drain({"output_name": "evt"})
        self.assertEqual(result["drained"], 1)
        self.assertEqual(result["dropped_events"], 2)
        self.assertTrue(Path(result["path"]).is_file())
        payload = json.loads(Path(result["path"]).read_text())
        self.assertEqual(payload["events"][0]["watch_id"], "w1")
        self.assertEqual(payload["dropped_events"], 2)


class BridgeProtocolTests(unittest.TestCase):
    def setUp(self):
        self.reader, self.writer = socket.socketpair()
        self.bridge = Bridge.__new__(Bridge)
        self.bridge.peer = self.reader
        self.bridge.listener = MagicMock()
        self.bridge.read_buffer = bytearray()
        self.bridge.last_frame = None
        self.bridge.console = None
        self.bridge.call_lock = threading.Lock()

    def tearDown(self):
        self.bridge.close()
        self.writer.close()

    def test_bridge_uses_ephemeral_loopback_listener(self):
        bridge = Bridge()
        try:
            self.assertGreater(bridge.port, 0)
            self.assertEqual(bridge.listener.getsockname()[0], "127.0.0.1")
            self.assertIsNone(bridge.peer)
            with self.assertRaisesRegex(MesenError, "No Mesen session"):
                bridge._connection()
        finally:
            bridge.close()

    def test_startup_ready_and_failure_modes(self):
        for response in ("authenticated", "NOT_READY"):
            with self.subTest(response=response):
                bridge = Bridge()
                process = FakeProcess(1)
                try:
                    with socket.create_connection(("127.0.0.1", bridge.port)) as client:
                        payload = (
                            f"READY\t{bridge.token}\n" if response == "authenticated"
                            else f"{response}\n"
                        )
                        client.sendall(payload.encode("ascii"))
                        if response == "authenticated":
                            bridge.accept_ready(process)
                            self.assertIsNotNone(bridge.peer)
                            client.settimeout(2)
                            self.assertEqual(client.recv(128).strip(), b"AUTH_OK")
                        else:
                            with self.assertRaisesRegex(MesenError, "invalid startup"):
                                bridge.accept_ready(process)
                finally:
                    bridge.close()
        bridge = Bridge()
        try:
            process = FakeProcess(2)
            process.returncode = 23
            with self.assertRaisesRegex(MesenError, "exit 23"):
                bridge.accept_ready(process)
            process.returncode = None
            with patch("server.time.monotonic", side_effect=[0, 16]), \
                    self.assertRaisesRegex(MesenError, "Timed out waiting"):
                bridge.accept_ready(process)
        finally:
            bridge.close()

    def test_startup_authenticates_the_lua_bridge(self):
        for token, should_fail in (
            (None, False),
            ("wrong-token", True),
            ("", True),
        ):
            with self.subTest(token=token):
                bridge = Bridge()
                process = FakeProcess(3)
                failures = []

                def accept(bridge=bridge, process=process, failures=failures):
                    try:
                        bridge.accept_ready(process)
                    except MesenError as exc:
                        failures.append(exc)

                worker = threading.Thread(target=accept)
                try:
                    worker.start()
                    with socket.create_connection(("127.0.0.1", bridge.port)) as client:
                        supplied = bridge.token if token is None else token
                        client.sendall(f"READY\t{supplied}\n".encode("ascii"))
                        client.settimeout(2)
                        if should_fail:
                            self.assertEqual(client.recv(128), b"")
                        else:
                            self.assertEqual(client.recv(128).strip(), b"AUTH_OK")
                    worker.join(timeout=5)
                    self.assertFalse(worker.is_alive())
                    if should_fail:
                        self.assertEqual(len(failures), 1)
                        self.assertIn("invalid startup", str(failures[0]))
                        self.assertIsNone(bridge.peer)
                    else:
                        self.assertEqual(failures, [])
                        self.assertIsNotNone(bridge.peer)
                finally:
                    bridge.close()

    def test_readline_and_exact_length_preserve_buffered_bytes(self):
        self.writer.sendall(b"OK\nPNG\t8\n12345678JSON\t{\"frame\":9}\n")
        self.assertEqual(self.bridge._read_response_unlocked(), "OK")
        self.assertEqual(self.bridge._read_response_unlocked(), base64.b64encode(b"12345678").decode())
        self.assertEqual(self.bridge._read_response_unlocked(), {"frame": 9})
        self.assertEqual(self.bridge.last_frame, 9)
        self.bridge.read_buffer = bytearray(b"abcd")
        self.assertEqual(self.bridge._read_exact(2), b"ab")
        self.assertEqual(self.bridge.read_buffer, b"cd")

    def test_wire_commands_and_status(self):
        self.writer.sendall(b"STATUS\t41\tSnes\nOK\nJSON\t{\"frame\":42}\n")
        self.assertEqual(self.bridge.call("STATUS"), "STATUS\t41\tSnes")
        self.assertEqual(self.bridge.console, "Snes")
        self.assertEqual(self.bridge.last_frame, 41)
        self.bridge.send_command("RELEASE")
        self.assertEqual(self.bridge.call_after_frame_ack("FRAME_ADVANCE", "1"), "OK")
        self.assertEqual(self.bridge.call("CPU_STATE"), {"frame": 42})
        self.assertEqual(self.writer.recv(1024),
                         b"STATUS\nRELEASE\nFRAME_ACK\nFRAME_ADVANCE\t1\nCPU_STATE\n")

    def test_error_and_invalid_wire_responses(self):
        for raw, expected in (
            (b"ERR\tbad command\n", "bad command"),
            (b"JSON\t{\n", "malformed JSON"),
            (b"PNG\tnope\n", "invalid PNG length"),
            (b"PNG\t7\n", "size limit"),
            (f"PNG\t{server.MAX_FRAME_BYTES + 1}\n".encode(), "size limit"),
            (b"BIN\tnope\n", "invalid binary length"),
            (b"BIN\t-1\n", "size limit"),
            (f"BIN\t{server.MAX_DUMP_BYTES + 1}\n".encode(), "size limit"),
            (b"RAW\tgarbage\n", "raw framebuffer header"),
            (b"RAW\t1\t1\t1\t4\t-1\t0\t0\t0\tinvalid\n", "raw framebuffer header"),
            (b"WHAT\n", "unknown response"),
        ):
            with self.subTest(raw=raw):
                self.writer.sendall(raw)
                with self.assertRaisesRegex(MesenError, expected):
                    self.bridge._read_response_unlocked()

    def test_binary_and_raw_response_validation(self):
        self.writer.sendall(b"BIN\t3\nabcBIN\t0\n")
        self.assertEqual(self.bridge._read_response_unlocked(),
                         {"data": base64.b64encode(b"abc").decode(), "length": 3})
        self.assertEqual(self.bridge._read_response_unlocked(), {"data": "", "length": 0})
        for header, expected in (
            (b"RAW\t0\t1\t1\t0\t-1\t0\t0\t0\n", "dimensions"),
            (b"RAW\t1\t1\t1\t4\t0\t0\t0\t0\n", "dimensions"),
            (b"RAW\t1\t1\t1\t4\t-1\t0\t0\t4096\n", "dimensions"),
            (b"RAW\t1\t1\t1\t4\t-1\t0\t0\t0\tend_frame\t1\n", "dimensions"),
            (b"RAW\t1\t1\t1\t4\t-1\t0\t0\t0\tcode_break\t0\t1\n", "dimensions"),
        ):
            with self.subTest(header=header):
                self.writer.sendall(header)
                with self.assertRaisesRegex(MesenError, expected):
                    self.bridge._read_response_unlocked()
        for ppu in (b"invalid", b"[]"):
            header = f"RAW\t1\t1\t2\t4\t-1\t0\t0\t0\tend_frame\t0\t{len(ppu)}\n".encode()
            self.writer.sendall(header + b"1234" + ppu)
            with self.assertRaisesRegex(MesenError, "invalid PPU scalar"):
                self.bridge._read_response_unlocked()
        self.writer.sendall(b"RAW\t1\t1\t2\t4\t-1\t0\t0\t0\n1234")
        self.assertEqual(self.bridge._read_response_unlocked()["data"], base64.b64encode(b"1234").decode())

    def test_truncated_or_oversized_stream_fails_closed(self):
        self.bridge.read_buffer = bytearray(b"abcd\n")
        with self.assertRaisesRegex(MesenError, "size limit"):
            self.bridge._readline(3)
        self.bridge.read_buffer = bytearray(b"abcd")
        with self.assertRaisesRegex(MesenError, "size limit"):
            self.bridge._readline(3)
        self.bridge.read_buffer.clear()
        self.writer.close()
        with self.assertRaisesRegex(MesenError, "disconnected"):
            self.bridge._readline()
        with self.assertRaisesRegex(MesenError, "disconnected"):
            self.bridge._read_exact(1)

    def test_close_ignores_socket_close_errors(self):
        self.bridge.peer = MagicMock()
        self.bridge.peer.close.side_effect = OSError("already closed")
        self.bridge.listener.close.side_effect = OSError("already closed")
        self.bridge.close()
        self.reader.close()


class McpProtocolTests(unittest.TestCase):
    def test_main_registers_shutdown_handlers_and_ignores_keyboard_interrupt(self):
        plugin = MagicMock()
        with patch("server.configured_mesen_binary", return_value=Path("/mock/mesen")), \
                patch("server.configured_rom_roots", return_value=[Path("/mock/roms")]), \
                patch("server.MesenPlugin", return_value=plugin), \
                patch("server.signal.signal") as register, \
                patch("server.serve", side_effect=KeyboardInterrupt):
            server.main()
        self.assertEqual([call.args[0] for call in register.call_args_list],
                         [server.signal.SIGTERM, server.signal.SIGINT])
        with self.assertRaises(SystemExit) as stopped:
            register.call_args_list[0].args[1](server.signal.SIGTERM, None)
        self.assertEqual(stopped.exception.code, 0)
        plugin.shutdown.assert_called_once()

    def test_content_preserves_image_and_structured_data(self):
        image = server._content({"mimeType": "image/png", "image": "AQ=="})
        self.assertEqual(image["content"][0]["type"], "image")
        self.assertEqual(image["structuredContent"], {"mimeType": "image/png"})
        tiles = server._content({"png_mime_type": "image/png", "png": "Ag==", "tile_count": 3})
        self.assertEqual(tiles["content"][0]["data"], "Ag==")
        self.assertNotIn("png", tiles["structuredContent"])
        plain = server._content({"frame": 4})
        self.assertEqual(plain["structuredContent"], {"frame": 4})

    def test_every_declared_tool_dispatches_to_its_handler(self):
        plugin = MagicMock()
        sample_args = {
            "session_start": {"rom_path": "/allowed/game.sfc"},
            "controller_input": {"buttons": ["A"]},
            "frame_sequence_capture": {"frames": 1},
            "trace_frames": {"frames": 1, "x_address": 0, "y_address": 1, "sprite_slot": 0},
            "trace_stop": {"trace_id": "t1"},
            "savestate_restore": {"savestate_id": "s1"},
            "cpu_state_set": {"state": {"A": 1}},
            "memory_read": {"memory_type": "snesWorkRam", "address": 0},
            "memory_dump": {"memory_type": "snesWorkRam", "length": 1},
            "memory_write": {"memory_type": "snesWorkRam", "address": 0, "bytes": [1]},
            "watch_add": {"memory_type": "snesWorkRam", "address": 0},
            "watch_drain": {"output_name": "watch-events"},
            "breakpoint_add": {"memory_type": "snesPrgRom", "address": 0},
        }
        id_samples = {
            "analysis_id": "an_demo", "job_id": "job_demo", "trace_id": "it_demo",
            "function_id": "fn_demo", "symbol_id": "sym_demo", "address": "0x008000",
            "left_id": "left_demo", "right_id": "right_demo",
        }
        legacy_names = {tool["name"] for tool in re_mcp.LEGACY_TOOLS}
        # New legacy-style emulator tools added in server.py (not in the RE module's legacy copy).
        legacy_names.update({"frame_sequence_capture", "watch_drain"})

        def stub_service(name):
            return lambda **_kwargs: {"dispatched": name}

        plugin.re_services = {
            tool["name"]: stub_service(tool["name"])
            for tool in server.TOOLS if tool["name"] not in legacy_names
        }

        def arguments_for(spec):
            name = spec["name"]
            args = dict(sample_args.get(name, {}))
            schema = spec["inputSchema"]
            for key in schema.get("required", []):
                if key in args:
                    continue
                prop = schema["properties"][key]
                if "enum" in prop:
                    args[key] = prop["enum"][0]
                elif prop.get("type") == "integer":
                    args[key] = prop.get("minimum", 1)
                elif prop.get("type") == "array":
                    args[key] = []
                elif prop.get("type") == "object":
                    args[key] = {}
                else:
                    args[key] = id_samples.get(key, "demo")
            return args

        for tool in server.TOOLS:
            name = tool["name"]
            with self.subTest(tool=name):
                result = server._dispatch(plugin, name, arguments_for(tool))
                if name not in legacy_names:
                    self.assertEqual(result["data"], {"dispatched": name})
        self.assertEqual(plugin.start.call_count, 1)
        self.assertEqual(plugin.shutdown.call_count, 1)
        self.assertEqual(plugin.frame_advance.call_count, 1)
        with self.assertRaisesRegex(MesenError, "Unknown tool"):
            server._dispatch(plugin, "not_a_tool", {})

    def test_serve_handles_requests_errors_notifications_and_shutdown(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "session_status"}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "frame_advance", "arguments": {"frames": 1}}},
            {"jsonrpc": "2.0", "id": 6, "method": "unknown"},
            {"jsonrpc": "2.0", "method": "unknown"},
            {"jsonrpc": "2.0", "method": "ping"},
            {"jsonrpc": "2.0", "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "tools/call",
             "params": {"name": "session_status"}},
        ]
        plugin = MagicMock()
        plugin.status_snapshot.return_value = {"frame": 2}
        plugin.frame_advance.side_effect = MesenError("bad frames")
        output = io.StringIO()
        with patch("server.sys.stdin", io.StringIO("".join(json.dumps(item) + "\n" for item in requests))), \
                patch("server.sys.stdout", output):
            server.serve(plugin)
        messages = [json.loads(line) for line in output.getvalue().splitlines()]
        by_id = {item["id"]: item for item in messages}
        self.assertEqual(set(by_id), {1, 2, 3, 4, 5, 6})
        self.assertEqual(by_id[1]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(by_id[2]["result"], {})
        self.assertEqual(by_id[3]["result"]["tools"], server.TOOLS)
        self.assertEqual(by_id[4]["result"]["structuredContent"], {"frame": 2})
        self.assertTrue(by_id[5]["result"]["isError"])
        self.assertIn("bad frames", by_id[5]["result"]["content"][0]["text"])
        self.assertEqual(by_id[6]["error"]["code"], -32601)
        self.assertNotIn("result", by_id[6])
        plugin.shutdown.assert_called_once()

    def test_serve_uses_protocol_errors_and_fresh_ids(self):
        requests = (
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "ping"}) + "\n"
            + "not json\n"
            + "[]\n"
            + json.dumps({"id": 7, "method": "tools/call", "params": {"name": "session_status"}}) + "\n"
            + json.dumps({"id": 8, "method": "ping"}) + "\n"
        )
        plugin = MagicMock()
        plugin.status_snapshot.side_effect = RuntimeError("unexpected internal failure")
        output, errors = io.StringIO(), io.StringIO()
        with patch("server.sys.stdin", io.StringIO(requests)), \
                patch("server.sys.stdout", output), patch("server.sys.stderr", errors):
            server.serve(plugin)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        by_id = {reply["id"]: reply for reply in replies if reply["id"] is not None}
        protocol_errors = [reply for reply in replies if reply["id"] is None]
        self.assertEqual(set(by_id), {6, 7, 8})
        self.assertEqual(len(protocol_errors), 2)
        self.assertEqual(by_id[6]["result"], {})
        self.assertEqual(by_id[8]["result"], {})
        self.assertEqual(by_id[7]["error"]["code"], -32603)
        self.assertEqual([reply["error"]["code"] for reply in protocol_errors], [-32700, -32600])
        for reply in [by_id[7], *protocol_errors]:
            self.assertNotIn("result", reply)
        self.assertIn("parse failed", errors.getvalue())
        self.assertIn("request failed", errors.getvalue())
        plugin.shutdown.assert_called_once()

    def test_serve_keeps_metadata_responsive_with_busy_request_workers(self):
        class ObservedStdout(io.StringIO):
            def __init__(self):
                super().__init__()
                self.condition = threading.Condition()
                self.lines = []

            def write(self, text):
                with self.condition:
                    result = super().write(text)
                    if text.endswith("\n"):
                        self.lines.append(json.loads(text))
                        self.condition.notify_all()
                    return result

        worker_count = server.MAX_CONCURRENT_REQUESTS
        entered = [threading.Event() for _ in range(worker_count)]
        release = threading.Event()
        plugin = MagicMock()
        plugin.status_snapshot.return_value = {"sessions": []}

        def blocked(args):
            index = int(args["session"][3:])
            entered[index].set()
            release.wait(4.0)
            return {"index": index}

        plugin.frame_advance.side_effect = blocked
        requests = [
            {"jsonrpc": "2.0", "id": index + 1, "method": "tools/call",
             "params": {"name": "frame_advance",
                        "arguments": {"session": f"ses{index}", "frames": 1}}}
            for index in range(worker_count)
        ]
        requests.extend([
            {"jsonrpc": "2.0", "id": 101, "method": "ping"},
            {"jsonrpc": "2.0", "id": 102, "method": "tools/call",
             "params": {"name": "session_status"}},
        ])
        output = ObservedStdout()
        errors = io.StringIO()

        def run_serve():
            with patch("server.sys.stdin", io.StringIO(
                    "".join(json.dumps(item) + "\n" for item in requests)
            )), patch("server.sys.stdout", output), patch("server.sys.stderr", errors):
                server.serve(plugin)

        thread = threading.Thread(target=run_serve, daemon=True)
        thread.start()
        try:
            for event in entered:
                self.assertTrue(event.wait(4.0), "not all request workers were occupied")
            with output.condition:
                self.assertTrue(output.condition.wait_for(
                    lambda: {line.get("id") for line in output.lines} >= {101, 102}, 4.0
                ), "ping/session_status were blocked by busy tool workers")
        finally:
            release.set()
        thread.join(timeout=8.0)
        self.assertFalse(thread.is_alive(), "serve did not drain its request workers")

        responses = list(output.lines)
        by_id = {item["id"]: item for item in responses}
        busy_ids = set(range(1, worker_count + 1))
        self.assertEqual(set(by_id), busy_ids | {101, 102})
        busy_positions = [responses.index(by_id[item_id]) for item_id in sorted(busy_ids)]
        self.assertLess(responses.index(by_id[101]), min(busy_positions))
        self.assertLess(responses.index(by_id[102]), min(busy_positions))
        self.assertEqual(by_id[101]["result"], {})
        self.assertEqual(by_id[102]["result"]["structuredContent"], {"sessions": []})
        for item_id in sorted(busy_ids):
            self.assertEqual(
                by_id[item_id]["result"]["structuredContent"]["index"], item_id - 1
            )
        self.assertEqual(errors.getvalue(), "")
        plugin.shutdown.assert_called_once()

    def test_tools_declare_structured_output_annotations_and_session_support(self):
        names = {tool["name"] for tool in server.TOOLS}
        self.assertEqual(len(names), len(server.TOOLS))
        for tool in server.TOOLS:
            with self.subTest(tool=tool["name"]):
                self.assertEqual(tool["outputSchema"]["type"], "object")
                self.assertEqual(
                    set(tool["annotations"]),
                    {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"},
                )
                self.assertIn("session", tool["inputSchema"]["properties"])
                self.assertFalse(tool["annotations"]["openWorldHint"])
        self.assertIn("cdl_start", names)
        self.assertIn("cdl_stop", names)
        self.assertIn("cdl_get", names)
        self.assertIn("cdl_export", names)
        self.assertIn("breakpoint_add", names)
        self.assertIn("trace_start", names)

    def test_initialize_negotiates_protocol_version(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "id": 2, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26"}},
            {"jsonrpc": "2.0", "id": 3, "method": "initialize",
             "params": {"protocolVersion": "1999-01-01"}},
        ]
        output = io.StringIO()
        with patch("server.sys.stdin", io.StringIO("".join(json.dumps(item) + "\n" for item in requests))), \
                patch("server.sys.stdout", output):
            server.serve(MagicMock())
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([reply["result"]["protocolVersion"] for reply in replies],
                         ["2025-06-18", "2025-03-26", "2025-06-18"])

    def test_unknown_arguments_are_rejected_before_handler_runs(self):
        requests = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "session_status", "arguments": {"bogus": 1}}}]
        plugin = MagicMock()
        output = io.StringIO()
        with patch("server.sys.stdin", io.StringIO(json.dumps(requests[0]) + "\n")), \
                patch("server.sys.stdout", output):
            server.serve(plugin)
        reply = json.loads(output.getvalue())
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("unknown argument", reply["result"]["content"][0]["text"])
        plugin.status.assert_not_called()

    def test_signal_checks_only_owned_alive_process(self):
        process = FakeProcess(87)
        with patch("server.os.kill") as kill:
            server._signal_owned(process, server.signal.SIGSTOP)
            kill.assert_called_once_with(87, server.signal.SIGSTOP)
        process.returncode = -1
        with self.assertRaisesRegex(MesenError, "exited"):
            server._signal_owned(process, server.signal.SIGSTOP)
        process.returncode = None
        with patch("server.os.kill", side_effect=OSError("denied")), \
                self.assertRaisesRegex(MesenError, "Could not signal"):
            server._signal_owned(process, server.signal.SIGCONT)


    def test_named_session_ids_cannot_escape_the_state_root(self):
        plugin = MesenPlugin(Path("/mock/mesen"), [Path("/mock/roms")])
        for invalid in (".", "..", "a..b", "../escape"):
            with self.subTest(session=invalid):
                with self.assertRaisesRegex(MesenError, "session"):
                    plugin._allocate_session_id(invalid)

    def test_oversized_jsonrpc_line_is_rejected_without_dispatch(self):
        request = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "ping",
            "pad": "x" * server.MAX_JSONRPC_LINE_BYTES,
        }) + "\n"
        plugin = MagicMock()
        output, errors = io.StringIO(), io.StringIO()
        with patch("server.sys.stdin", io.StringIO(request)), \
                patch("server.sys.stdout", output), patch("server.sys.stderr", errors):
            server.serve(plugin)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["error"]["code"], -32600)
        plugin.ping.assert_not_called()

    def test_oversized_jsonrpc_response_is_replaced_by_a_bounded_error(self):
        plugin = MagicMock()
        plugin.status_snapshot.return_value = {"blob": "x" * 400}
        request = json.dumps({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "session_status"},
        }) + "\n"
        output = io.StringIO()
        with patch("server.MAX_JSONRPC_RESPONSE_BYTES", 256), \
                patch("server.sys.stdin", io.StringIO(request)), \
                patch("server.sys.stdout", output):
            server.serve(plugin)
        reply = json.loads(output.getvalue())
        self.assertEqual(reply["id"], 9)
        self.assertEqual(reply["error"]["code"], -32000)
        self.assertIn("MCP budget", reply["error"]["message"])
        self.assertLessEqual(len(output.getvalue().encode("utf-8")), 256)


if __name__ == "__main__":
    unittest.main()
