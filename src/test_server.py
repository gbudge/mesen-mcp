import tempfile
import unittest
import zipfile
import base64
import socket
import hashlib
import json
import struct
from unittest.mock import patch
from pathlib import Path

from server import Bridge, MesenError, MesenPlugin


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

    def test_rom_must_be_allowlisted_and_have_snes_extension(self):
        with self.assertRaisesRegex(MesenError, "absolute"):
            self.plugin.start({"rom_path": "game.sfc"})
        not_rom = self.root / "not-a-rom.txt"
        not_rom.write_text("fixture")
        with self.assertRaisesRegex(MesenError, "Only existing"):
            self.plugin.start({"rom_path": str(not_rom)})
        outside = self.root.parent / "outside.sfc"
        outside.write_bytes(b"fixture")
        try:
            with self.assertRaisesRegex(MesenError, "outside MESEN_ROM_ROOTS"):
                self.plugin.start({"rom_path": str(outside)})
        finally:
            outside.unlink()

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
        with patch("server._signal_owned"):
            with self.assertRaisesRegex(MesenError, "unresponsive"):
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
        with patch("server._signal_owned"):
            with self.assertRaisesRegex(MesenError, "wrong capture boundary"):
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
        with patch("server._signal_owned"):
            with self.assertRaisesRegex(MesenError, "requested frame index"):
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


if __name__ == "__main__":
    unittest.main()
