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
from server import Bridge, MesenError, MesenPlugin, configured_mesen_binary, configured_rom_roots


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
        self.instances.append(self)

    def accept_ready(self, proc):
        pass

    def send_command(self, command):
        self.calls.append(("SEND", command))

    def call_after_frame_ack(self, command, payload=""):
        self.calls.append(("SEND", "FRAME_ACK"))
        return self.call(command, payload)

    def call(self, command, payload=""):
        self.calls.append((command, payload))
        if command == "INPUT":
            frames, _buttons = payload.split("\t")
            start_frame = self.last_frame
            self.last_frame += int(frames)
            return {
                "frames_held": int(frames),
                "start_frame": start_frame,
                "frame": self.last_frame,
                "released": True,
            }
        if command == "STATUS":
            return "STATUS\t17\tSnes"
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
            frames = int(payload)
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
            frames = int(payload)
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
                result["end_frame_bundle"] = {"workram": {"sha256": "mock"}}
            return result
        if command == "SAVESTATE_CREATE":
            return {"savestate_id": payload, "created": True}
        if command == "SAVESTATE_RESTORE":
            return {"savestate_id": payload, "restored": True}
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
        with self.assertRaisesRegex(MesenError, "Supported buttons"):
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
                [("SEND", "FRAME_ACK"), ("FRAME_ADVANCE", "2")],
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
            [call[0] for call in FakeBridge.instances[0].calls].count("FRAME_ADVANCE"),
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

    def test_frame_advance_can_capture_at_end_frame_boundary(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.frame_advance({"frames": 3, "capture_raw": True})
        self.assertEqual(result["frame"], result["start_frame"] + 3)
        self.assertEqual(result["format"], "ARGB8888")
        self.assertEqual(result["cpu_pc"], 0x8000)
        self.assertEqual(
            FakeBridge.instances[0].calls[-1], ("FRAME_ADVANCE_END_FRAME", "3")
        )

    def test_frame_advance_requests_atomic_end_frame_memory_bundle(self):
        self.plugin.start({"rom_path": str(self.rom)})
        with patch("server._signal_owned"):
            result = self.plugin.frame_advance(
                {"frames": 3, "capture_raw": True, "capture_bundle": True}
            )
        self.assertIn("workram", result["end_frame_bundle"])
        self.assertEqual(FakeBridge.instances[0].calls[-1],
                         ("FRAME_ADVANCE_END_FRAME_BUNDLE", "3"))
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
        bridge.call = original
        with patch("server._signal_owned"):
            self.plugin.savestate_create({})
        bridge.call = lambda cmd, payload="": "invalid"
        with patch("server._signal_owned"), self.assertRaisesRegex(MesenError, "invalid save-state restore"):
            self.plugin.savestate_restore({"savestate_id": "s1"})

    def test_frame_and_input_invalid_results_discard_or_reject(self):
        for result, expected in (
            ("invalid", "invalid frame-advance"),
            ({"frames_advanced": 2}, "requested number"),
            ({"frames_advanced": 1, "capture_source": "end_frame",
              "start_frame": 0, "frame": 1}, "atomic end-frame"),
        ):
            with self.subTest(result=result):
                self.plugin.start({"rom_path": str(self.rom)})
                bridge = self.plugin.session.bridge
                original = bridge.call
                bridge.call = lambda cmd, payload="", value=result, fallback=original: (
                    value if cmd.startswith("FRAME_ADVANCE") else fallback(cmd, payload)
                )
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
        for response in (b"READY\n", b"NOT_READY\n"):
            with self.subTest(response=response):
                bridge = Bridge()
                process = FakeProcess(1)
                try:
                    with socket.create_connection(("127.0.0.1", bridge.port)) as client:
                        client.sendall(response)
                        if response == b"READY\n":
                            bridge.accept_ready(process)
                            self.assertIsNotNone(bridge.peer)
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
        for tool in server.TOOLS:
            name = tool["name"]
            with self.subTest(tool=name):
                server._dispatch(plugin, name, {})
        self.assertEqual(plugin.start.call_count, 1)
        self.assertEqual(plugin.shutdown.call_count, 1)
        self.assertEqual(plugin.frame_advance.call_count, 1)
        with self.assertRaisesRegex(MesenError, "Unknown tool"):
            server._dispatch(plugin, "not_a_tool", {})

    def test_serve_handles_requests_errors_notifications_and_shutdown(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "session_status"}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "frame_advance", "arguments": {"frames": 0}}},
            {"jsonrpc": "2.0", "id": 6, "method": "unknown"},
            {"jsonrpc": "2.0", "method": "unknown"},
        ]
        plugin = MagicMock()
        plugin.status.return_value = {"frame": 2}
        plugin.frame_advance.side_effect = MesenError("bad frames")
        output = io.StringIO()
        with patch("server.sys.stdin", io.StringIO("".join(json.dumps(item) + "\n" for item in requests))), \
                patch("server.sys.stdout", output):
            server.serve(plugin)
        messages = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([item["id"] for item in messages], [1, 2, 3, 4, 5, 6])
        self.assertEqual(messages[0]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(messages[1]["result"], {})
        self.assertEqual(messages[2]["result"]["tools"], server.TOOLS)
        self.assertEqual(messages[3]["result"]["structuredContent"], {"frame": 2})
        self.assertTrue(messages[4]["result"]["isError"])
        self.assertIn("bad frames", messages[4]["result"]["content"][0]["text"])
        self.assertEqual(messages[5]["result"]["error"]["code"], -32601)
        plugin.shutdown.assert_called_once()

    def test_serve_recovers_from_bad_json_and_unexpected_handler_failure(self):
        requests = (
            "not json\n"
            + json.dumps({"id": 7, "method": "tools/call", "params": {"name": "session_status"}}) + "\n"
            + json.dumps({"id": 8, "method": "ping"}) + "\n"
        )
        plugin = MagicMock()
        plugin.status.side_effect = RuntimeError("unexpected internal failure")
        output, errors = io.StringIO(), io.StringIO()
        with patch("server.sys.stdin", io.StringIO(requests)), \
                patch("server.sys.stdout", output), patch("server.sys.stderr", errors):
            server.serve(plugin)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([reply["id"] for reply in replies], [7, 8])
        self.assertEqual(replies[0]["result"]["error"]["code"], -32603)
        self.assertEqual(replies[1]["result"], {})
        self.assertIn("request failed", errors.getvalue())
        plugin.shutdown.assert_called_once()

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


if __name__ == "__main__":
    unittest.main()
