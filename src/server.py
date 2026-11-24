#!/usr/bin/env python3
"""Craft Anything stdio MCP plugin for a MesenCE 2.2.1 headless SNES session."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BRIDGE = HERE / "bridge.lua"
BUTTONS = {
    "A": "a",
    "B": "b",
    "X": "x",
    "Y": "y",
    "L": "l",
    "R": "r",
    "Up": "up",
    "Down": "down",
    "Left": "left",
    "Right": "right",
    "Start": "start",
    "Select": "select",
}
MAX_INPUT_FRAMES = 300
MAX_FRAME_BYTES = 8 * 1024 * 1024
MAX_ZIP_MEMBER_BYTES = 16 * 1024 * 1024
MAX_MEMORY_READ = 256
MAX_MEMORY_DUMP = 1024 * 1024
MAX_DUMP_BYTES = 8 * 1024 * 1024
MAX_WATCH_RANGE = 256
MAX_WATCHES = 8
MAX_BRIDGE_LINE_BYTES = 256 * 1024
SNES_MEMORY_TYPES = {
    "snesMemory",
    "snesWorkRam",
    "snesSaveRam",
    "snesPrgRom",
    "snesVideoRam",
    "snesSpriteRam",
    "snesCgRam",
    "snesRegister",
    "spcRam",
    "spcRom",
    "spcDspRegisters",
    "dspProgramRom",
    "dspDataRom",
    "dspDataRam",
}
RPC_TIMEOUT = 6.0


class MesenError(Exception):
    pass


def _encode_png_rgba(width: int, height: int, pixels: bytes | bytearray) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    if width < 1 or height < 1 or len(pixels) != width * height * 4:
        raise MesenError("Invalid RGBA image dimensions.")
    rows = b"".join(
        b"\x00" + pixels[row * width * 4:(row + 1) * width * 4]
        for row in range(height)
    )
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(rows, 6))
        + chunk(b"IEND", b"")
    )


class Bridge:
    """One local TCP bridge; Mesen's Lua callback is the only command endpoint."""

    def __init__(self) -> None:
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(0.25)
        self.port = self.listener.getsockname()[1]
        self.peer: socket.socket | None = None
        self.read_buffer = bytearray()
        self.last_frame: int | None = None
        self.console: str | None = None
        self.call_lock = threading.Lock()

    def accept_ready(self, proc: subprocess.Popen[bytes]) -> None:
        deadline = time.monotonic() + 15
        while True:
            if proc.poll() is not None:
                raise MesenError(f"Mesen exited during startup (exit {proc.returncode}).")
            if time.monotonic() >= deadline:
                raise MesenError(
                    "Timed out waiting for Mesen's Lua bridge. Check the Mesen version, ROM, "
                    "and Lua I/O/network settings."
                )
            try:
                self.peer, _ = self.listener.accept()
                self.peer.settimeout(RPC_TIMEOUT)
                line = self._readline()
                if line != b"READY":
                    raise MesenError("Mesen bridge returned an invalid startup response.")
                self.listener.close()
                return
            except socket.timeout:
                continue

    def _connection(self) -> socket.socket:
        if self.peer is None:
            raise MesenError("No Mesen session is connected.")
        return self.peer

    def _readline(self, limit: int = MAX_BRIDGE_LINE_BYTES) -> bytes:
        peer = self._connection()
        while True:
            newline = self.read_buffer.find(b"\n")
            if newline >= 0:
                if newline > limit:
                    raise MesenError("Mesen bridge response exceeded its size limit.")
                line = bytes(self.read_buffer[:newline])
                del self.read_buffer[: newline + 1]
                return line
            if len(self.read_buffer) > limit:
                raise MesenError("Mesen bridge response exceeded its size limit.")
            chunk = peer.recv(min(65536, limit + 1 - len(self.read_buffer)))
            if not chunk:
                raise MesenError("Mesen's Lua bridge disconnected.")
            self.read_buffer.extend(chunk)

    def _read_exact(self, length: int) -> bytes:
        peer = self._connection()
        result = bytearray()
        buffered = min(length, len(self.read_buffer))
        if buffered:
            result.extend(self.read_buffer[:buffered])
            del self.read_buffer[:buffered]
        while len(result) < length:
            part = peer.recv(min(65536, length - len(result)))
            if not part:
                raise MesenError("Mesen disconnected while sending its screenshot.")
            result.extend(part)
        return bytes(result)

    def call(self, command: str, payload: str = "") -> Any:
        with self.call_lock:
            return self._call_unlocked(command, payload)

    def send_command(self, command: str) -> None:
        with self.call_lock:
            self._connection().sendall((command + "\n").encode("ascii"))

    def call_after_frame_ack(self, command: str, payload: str = "") -> Any:
        """Queue the next RPC with the resume ack before Mesen runs again."""
        with self.call_lock:
            peer = self._connection()
            peer.settimeout(RPC_TIMEOUT)
            request = command + ("\t" + payload if payload else "") + "\n"
            peer.sendall(("FRAME_ACK\n" + request).encode("ascii"))
            return self._read_response_unlocked()

    def _call_unlocked(self, command: str, payload: str = "") -> Any:
        peer = self._connection()
        peer.settimeout(RPC_TIMEOUT)
        peer.sendall((command + ("\t" + payload if payload else "") + "\n").encode("ascii"))
        return self._read_response_unlocked()

    def _read_response_unlocked(self) -> Any:
        line = self._readline().decode("utf-8", "replace")
        if line.startswith("ERR\t"):
            raise MesenError(line[4:])
        if line == "OK":
            return line
        if line.startswith("JSON\t"):
            try:
                result = json.loads(line[5:])
                if isinstance(result, dict) and isinstance(result.get("frame"), int):
                    self.last_frame = result["frame"]
                return result
            except json.JSONDecodeError as exc:
                raise MesenError("Mesen returned malformed JSON from the Lua bridge.") from exc
        if line.startswith("STATUS\t"):
            _, status_frame, console = line.split("\t", 2)
            self.last_frame = int(status_frame)
            self.console = console
            return line
        if line.startswith("PNG\t"):
            try:
                length = int(line.split("\t", 1)[1])
            except ValueError as exc:
                raise MesenError("Mesen returned an invalid PNG length.") from exc
            if length < 8 or length > MAX_FRAME_BYTES:
                raise MesenError("Mesen screenshot exceeded the configured size limit.")
            return base64.b64encode(self._read_exact(length)).decode("ascii")
        if line.startswith("BIN\t"):
            try:
                length = int(line.split("\t", 1)[1])
            except ValueError as exc:
                raise MesenError("Mesen returned an invalid binary length.") from exc
            if length < 0 or length > MAX_DUMP_BYTES:
                raise MesenError("Mesen binary export exceeded the configured size limit.")
            return {
                "data": base64.b64encode(self._read_exact(length)).decode("ascii"),
                "length": length,
            }
        if line.startswith("RAW\t"):
            try:
                parts = line.split("\t")
                if len(parts) not in (9, 10, 11, 12):
                    raise ValueError("unexpected raw header fields")
                _, raw_width, raw_height, raw_frame, raw_length = parts[:5]
                width, height, frame, length = map(int, (raw_width, raw_height, raw_frame, raw_length))
                start_frame, frames_advanced, pc, sample_length = map(int, parts[5:9])
                capture_source = parts[9] if len(parts) >= 10 else "code_break"
                bundle_length = int(parts[10]) if len(parts) >= 11 else 0
                ppu_length = int(parts[11]) if len(parts) == 12 else 0
                if capture_source not in {"end_frame", "code_break"}:
                    raise ValueError("unexpected capture source")
            except ValueError as exc:
                raise MesenError("Invalid raw framebuffer header.") from exc
            if (width < 1 or height < 1 or width * height > 1024 * 1024
                    or length != width * height * 4
                    or sample_length not in (0, 4096)
                    or (start_frame < 0 and sample_length != 0)
                    or (start_frame >= 0 and (pc < 0 or sample_length != 4096))
                    or bundle_length not in (0, 131072 + 65536 + 512 + 544)
                    or (bundle_length and capture_source != "end_frame")
                    or not 0 <= ppu_length <= MAX_BRIDGE_LINE_BYTES
                    or (ppu_length and capture_source != "end_frame")):
                raise MesenError("Invalid raw framebuffer dimensions.")
            self.last_frame = frame
            raw = self._read_exact(length)
            sample = self._read_exact(sample_length) if sample_length else b""
            bundle = self._read_exact(bundle_length) if bundle_length else b""
            ppu = self._read_exact(ppu_length) if ppu_length else b""
            result = {
                "width": width, "height": height, "frame": frame,
                "format": "ARGB8888", "capture_source": capture_source,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "data": base64.b64encode(raw).decode("ascii"),
            }
            if start_frame >= 0:
                result.update({"start_frame": start_frame, "frames_advanced": frames_advanced,
                               "cpu_pc": pc if pc >= 0 else None,
                               "sampled_state": "SNES PC (little-endian uint32) + snesWorkRam[0:4096]",
                               "sampled_state_sha256": hashlib.sha256(
                                   struct.pack("<I", pc) + sample
                                ).hexdigest(),
                                "sampled_workram_sha256": hashlib.sha256(sample).hexdigest()})
            if bundle:
                if bundle[:4096] != sample:
                    raise MesenError("End-frame bundle and state sample disagree.")
                position = 0
                result["end_frame_bundle"] = {}
                for name, size in (("workram", 131072), ("vram", 65536),
                                   ("cgram", 512), ("oam", 544)):
                    data = bundle[position:position + size]
                    result["end_frame_bundle"][name] = {
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "data_base64": base64.b64encode(data).decode("ascii"),
                    }
                    position += size
            if ppu:
                try:
                    decoded = json.loads(ppu)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise MesenError("Mesen returned invalid PPU scalar state.") from exc
                if not isinstance(decoded, dict):
                    raise MesenError("Mesen returned invalid PPU scalar state.")
                result["ppu_scalar_state_sha256"] = hashlib.sha256(ppu).hexdigest()
                result["ppu_scalar_state"] = decoded
            return result
        raise MesenError("Mesen bridge returned an unknown response.")

    def close(self) -> None:
        for item in (self.peer, self.listener):
            if item is not None:
                try:
                    item.close()
                except OSError:
                    pass


class Session:
    def __init__(self, rom: Path, proc: subprocess.Popen[bytes], bridge: Bridge, temp_dir=None):
        self.rom = rom
        self.proc = proc
        self.bridge = bridge
        self.temp_dir = temp_dir
        self.paused = False
        self.started_at = time.time()
        self.next_watch_id = 1
        self.watches: dict[str, dict[str, Any]] = {}
        self.savestates: set[str] = set()
        self.next_savestate_id = 1
        self.frame_break_waiting = False
        self.user_paused = False

    def alive(self) -> bool:
        return self.proc.poll() is None

    def stop(self) -> None:
        if self.alive():
            if self.paused:
                try:
                    _signal_owned(self.proc, signal.SIGCONT)
                    self.paused = False
                except MesenError:
                    pass
            if self.frame_break_waiting:
                try:
                    self.bridge.send_command("FRAME_ACK")
                    self.frame_break_waiting = False
                except (MesenError, OSError):
                    pass
            try:
                self.bridge.call("QUIT")
            except (MesenError, OSError):
                pass
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=3)
        self.bridge.close()
        if self.temp_dir is not None:
            self.temp_dir.cleanup()


class MesenPlugin:
    def __init__(self, binary: Path, roots: list[Path], *, bridge_factory=Bridge, popen=subprocess.Popen):
        self.binary = binary
        self.roots = roots
        self.bridge_factory = bridge_factory
        self.popen = popen
        self.session: Session | None = None
        self.lock = threading.RLock()

    def _validate_rom(self, value: Any) -> Path:
        if not isinstance(value, str) or not value.strip():
            raise MesenError("rom_path must be a non-empty path.")
        raw = Path(value).expanduser()
        if not raw.is_absolute():
            raise MesenError("rom_path must be absolute.")
        try:
            rom = raw.resolve(strict=True)
        except OSError as exc:
            raise MesenError(f"ROM path cannot be opened: {exc}") from exc
        if not rom.is_file() or rom.suffix.lower() not in {".sfc", ".smc", ".zip"}:
            raise MesenError("Only existing .sfc, .smc, or .zip SNES ROM files are accepted.")
        if not any(rom.is_relative_to(root) for root in self.roots):
            raise MesenError("ROM is outside MESEN_ROM_ROOTS; add its directory to the allowlist.")
        return rom

    def _game_file(self, rom: Path, state_dir: Path):
        if rom.suffix.lower() != ".zip":
            return rom, None
        temp_dir = None
        try:
            with zipfile.ZipFile(rom) as archive:
                if len(archive.infolist()) > 4096:
                    raise MesenError("The ROM ZIP contains too many entries.")
                members = [item for item in archive.infolist() if not item.is_dir() and Path(item.filename).suffix.lower() in {".sfc", ".smc"}]
                if len(members) != 1:
                    raise MesenError("A ROM ZIP must contain exactly one .sfc or .smc file.")
                member = members[0]
                if member.file_size < 1 or member.file_size > MAX_ZIP_MEMBER_BYTES:
                    raise MesenError("The ROM inside the ZIP must be between 1 byte and 16 MiB.")
                if member.compress_size and member.file_size > member.compress_size * 200:
                    raise MesenError("The ROM ZIP member has an unsafe compression ratio.")
                temp_dir = tempfile.TemporaryDirectory(prefix="mesen-rom-", dir=state_dir)
                target = Path(temp_dir.name) / ("game" + Path(member.filename).suffix.lower())
                with archive.open(member) as source, target.open("xb") as output:
                    total = 0
                    while block := source.read(64 * 1024):
                        total += len(block)
                        if total > MAX_ZIP_MEMBER_BYTES:
                            raise MesenError("The ROM ZIP member exceeded the 16 MiB limit.")
                        output.write(block)
                return target, temp_dir
        except MesenError:
            if temp_dir is not None:
                temp_dir.cleanup()
            raise
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            if temp_dir is not None:
                temp_dir.cleanup()
            raise MesenError(f"Could not safely read SNES ROM ZIP: {exc}") from exc

    def start(self, args: dict[str, Any]) -> dict[str, Any]:
        rom = self._validate_rom(args.get("rom_path"))
        with self.lock:
            if self.session and self.session.alive():
                if self.session.rom == rom:
                    return self.status()
                raise MesenError("A different managed Mesen session is already active; stop it first.")
            if self.session:
                self.session.stop()
                self.session = None
            state_dir = Path(os.environ.get("MESEN_STATE_DIR", Path.home() / ".local/state/craft-anything-mesen")).expanduser().resolve()
            state_dir.mkdir(parents=True, exist_ok=True)
            xdg_config = state_dir / "xdg-config"
            mesen_home = xdg_config / "MesenCE"
            mesen_home.mkdir(parents=True, exist_ok=True)
            settings_file = mesen_home / "settings.json"
            try:
                settings = json.loads(settings_file.read_text(encoding="utf-8")) if settings_file.exists() else {}
            except (OSError, json.JSONDecodeError):
                settings = {}
            if not isinstance(settings, dict):
                settings = {}
            debug = settings.setdefault("Debug", {})
            if not isinstance(debug, dict):
                debug = {}
                settings["Debug"] = debug
            script_settings = debug.setdefault("ScriptWindow", {})
            if not isinstance(script_settings, dict):
                script_settings = {}
                debug["ScriptWindow"] = script_settings
            script_settings["AllowIoOsAccess"] = True
            script_settings["AllowNetworkAccess"] = True
            settings.setdefault("Version", "2.2.1")
            video = settings.setdefault("Video", {})
            if not isinstance(video, dict):
                video = {}
                settings["Video"] = video
            video["VideoFilter"] = "None"
            video["UseBilinearInterpolation"] = False
            snes = settings.setdefault("Snes", {})
            if not isinstance(snes, dict):
                snes = {}
                settings["Snes"] = snes
            snes["RamPowerOnState"] = "AllZeros"
            snes["EnableRandomPowerOnState"] = False
            # Mesen's PPU may skip rendering based on host elapsed time when
            # unthrottled. A skipped sprite frame can differ despite equal
            # emulated RAM and scalar PPU state. Keep every video frame rendered
            # for raw-frame parity (validate independently in gameplay probes).
            snes["DisableFrameSkipping"] = True
            # --testRunner uses a private profile without UI defaults. Without
            # an attached controller emu.setInput(0) has no device to drive.
            port1 = snes.setdefault("Port1", {})
            if not isinstance(port1, dict):
                port1 = {}
                snes["Port1"] = port1
            port1["Type"] = "SnesController"
            settings_file.write_text(json.dumps(settings) + "\n", encoding="utf-8")
            # The private profile is disposable. Stale save RAM from a previous
            # managed session otherwise becomes a hidden initial-state input.
            saves_dir = mesen_home / "Saves"
            if saves_dir.exists():
                for save_file in saves_dir.iterdir():
                    if save_file.is_file():
                        save_file.unlink()
            game_file, temp_dir = self._game_file(rom, state_dir)
            bridge = self.bridge_factory()
            env = os.environ.copy()
            env["MESEN_MCP_PORT"] = str(bridge.port)
            env["XDG_CONFIG_HOME"] = str(xdg_config)
            command = [
                str(self.binary),
                "--testRunner",
                "--timeout=86400",
                str(BRIDGE),
                str(game_file),
            ]
            try:
                proc = self.popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                )
            except OSError as exc:
                bridge.close()
                if temp_dir is not None:
                    temp_dir.cleanup()
                raise MesenError(f"Could not start Mesen: {exc}") from exc
            self.session = Session(rom, proc, bridge, temp_dir)
            try:
                bridge.accept_ready(proc)
                state = bridge.call("STATUS")
                if not state.endswith("\tSnes"):
                    self.session.stop()
                    self.session = None
                    raise MesenError("The loaded image did not start as an SNES session.")
            except Exception:
                if self.session:
                    self.session.stop()
                    self.session = None
                raise
            return self.status()

    def require_session(self) -> Session:
        if not self.session or not self.session.alive():
            raise MesenError("No managed Mesen session is running. Call session_start first.")
        return self.session

    def _discard_unresponsive_session(self, session: Session) -> None:
        if session.alive():
            session.proc.terminate()
            try:
                session.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                session.proc.kill()
                session.proc.wait(timeout=2)
        session.bridge.close()
        if session.temp_dir is not None:
            session.temp_dir.cleanup()
        if self.session is session:
            self.session = None

    def status(self) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            if not session.paused:
                try:
                    session.bridge.call("STATUS")
                except MesenError:
                    if not session.alive():
                        raise MesenError("Mesen exited; call session_start to launch another session.") from None
                    raise
            return {
                "state": "paused" if session.paused else "running",
                "rom_path": str(session.rom),
                "pid": session.proc.pid,
                "frame": session.bridge.last_frame,
                "console": session.bridge.console or "Snes",
            }

    def screenshot(self) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            was_paused = session.paused
            try:
                image = self._resume_and_call(session, "SCREENSHOT")
            finally:
                if was_paused:
                    self._pause_process(session)
            return {"image": image, "mimeType": "image/png"}

    def raw_screen(self) -> dict[str, Any]:
        """Read Mesen's native console output ARGB buffer, not PNG pixels."""
        with self.lock:
            session = self.require_session()
            return self._call_while_running(session, "RAW_SCREEN")

    def runtime_info(self) -> dict[str, Any]:
        """Read effective console/video timing and visible-area metadata."""
        with self.lock:
            session = self.require_session()
            return self._call_while_running(session, "RUNTIME_INFO")

    def reset(self) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            if session.user_paused:
                raise MesenError("Resume the session before resetting.")
            result = self._call_while_running(session, "RESET")
            session.savestates.clear()
            return result

    def _call_while_running(self, session: Session, command: str, payload: str = "") -> Any:
        was_paused = session.paused
        try:
            return self._resume_and_call(session, command, payload)
        finally:
            if was_paused:
                self._pause_process(session)

    def _resume_and_call(self, session: Session, command: str, payload: str = "") -> Any:
        if session.paused:
            _signal_owned(session.proc, signal.SIGCONT)
            session.paused = False
        if session.frame_break_waiting:
            result = session.bridge.call_after_frame_ack(command, payload)
            session.frame_break_waiting = False
            return result
        return session.bridge.call(command, payload)

    def cpu_state(self) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            state = self._call_while_running(session, "CPU_STATE")
            if not isinstance(state, dict):
                raise MesenError("Mesen returned an invalid CPU state.")
            return {"cpu": "snes", "registers": state}

    def memory_read(self, args: dict[str, Any]) -> dict[str, Any]:
        memory_type = args.get("memory_type")
        address = args.get("address")
        length = args.get("length", 16)
        if not isinstance(memory_type, str) or memory_type not in SNES_MEMORY_TYPES:
            raise MesenError(f"memory_type must be one of: {', '.join(sorted(SNES_MEMORY_TYPES))}.")
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFF:
            raise MesenError("address must be an integer from 0 to 0xFFFFFF.")
        if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_MEMORY_READ:
            raise MesenError(f"length must be an integer from 1 to {MAX_MEMORY_READ}.")
        with self.lock:
            session = self.require_session()
            result = self._call_while_running(
                session, "MEMORY_READ", f"{memory_type}\t{address}\t{length}"
            )
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid memory response.")
            return result

    def memory_dump(self, args: dict[str, Any]) -> dict[str, Any]:
        memory_type = args.get("memory_type")
        address = args.get("address", 0)
        length = args.get("length")
        if not isinstance(memory_type, str) or memory_type not in SNES_MEMORY_TYPES:
            raise MesenError(f"memory_type must be one of: {', '.join(sorted(SNES_MEMORY_TYPES))}.")
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFF:
            raise MesenError("address must be an integer from 0 to 0xFFFFFF.")
        if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_MEMORY_DUMP:
            raise MesenError(f"length must be an integer from 1 to {MAX_MEMORY_DUMP}.")
        with self.lock:
            session = self.require_session()
            result = self._call_while_running(
                session, "MEMORY_DUMP", f"{memory_type}\t{address}\t{length}"
            )
            if not isinstance(result, dict) or not isinstance(result.get("data"), str):
                raise MesenError("Mesen returned an invalid memory dump.")
            raw = base64.b64decode(result["data"], validate=True)
            if len(raw) != length:
                raise MesenError("Mesen memory dump length did not match the request.")
            return {
                "memory_type": memory_type,
                "address": address,
                "length": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "data_base64": result["data"],
                "encoding": "base64",
            }

    def graphics_extract(self, args: dict[str, Any]) -> dict[str, Any]:
        bpp = args.get("bpp", 4)
        palette_index = args.get("palette_index", 0)
        columns = args.get("columns", 16)
        if isinstance(bpp, bool) or bpp not in {2, 4, 8}:
            raise MesenError("bpp must be 2, 4, or 8.")
        if isinstance(palette_index, bool) or not isinstance(palette_index, int) or not 0 <= palette_index <= 15:
            raise MesenError("palette_index must be an integer from 0 to 15.")
        if isinstance(columns, bool) or not isinstance(columns, int) or not 1 <= columns <= 64:
            raise MesenError("columns must be an integer from 1 to 64.")
        with self.lock:
            session = self.require_session()
            result = self._call_while_running(session, "GRAPHICS_DUMP")
        if not isinstance(result, dict) or not isinstance(result.get("data"), str):
            raise MesenError("Mesen returned an invalid graphics asset package.")
        raw = base64.b64decode(result["data"], validate=True)
        if len(raw) != 65536 + 512 + 544:
            raise MesenError("Mesen graphics asset package has an invalid size.")
        vram, cgram, oam = raw[:65536], raw[65536:66048], raw[66048:]
        tile_bytes = bpp * 8
        tile_count = len(vram) // tile_bytes
        rows = (tile_count + columns - 1) // columns
        width, height = columns * 8, rows * 8
        pixels = bytearray(width * height * 4)
        palette_colors = []
        color_count = 1 << bpp
        palette_start = 0 if bpp == 8 else palette_index * color_count
        for index in range(color_count):
            offset = (palette_start + index) * 2
            value = cgram[offset] | (cgram[offset + 1] << 8)
            rgb = [((value >> shift) & 31) * 255 // 31 for shift in (0, 5, 10)]
            palette_colors.append(rgb)
        for tile in range(tile_count):
            tile_start = tile * tile_bytes
            tile_x = (tile % columns) * 8
            tile_y = (tile // columns) * 8
            for y in range(8):
                for x in range(8):
                    color_index = 0
                    for plane in range(bpp):
                        group = plane // 2
                        plane_in_group = plane % 2
                        byte_offset = tile_start + group * 16 + y * 2 + plane_in_group
                        color_index |= ((vram[byte_offset] >> (7 - x)) & 1) << plane
                    red, green, blue = palette_colors[color_index]
                    out = ((tile_y + y) * width + tile_x + x) * 4
                    pixels[out:out + 4] = bytes((red, green, blue, 0 if color_index == 0 else 255))
        png = _encode_png_rgba(width, height, pixels)
        return {
            "format": "SNES planar tiles",
            "bpp": bpp,
            "tile_count": tile_count,
            "tile_size": [8, 8],
            "columns": columns,
            "rows": rows,
            "palette_index": palette_index if bpp != 8 else None,
            "palette_rgb": palette_colors,
            "vram_sha256": hashlib.sha256(vram).hexdigest(),
            "cgram_sha256": hashlib.sha256(cgram).hexdigest(),
            "oam_sha256": hashlib.sha256(oam).hexdigest(),
            "png": base64.b64encode(png).decode("ascii"),
            "png_mime_type": "image/png",
            "vram_base64": base64.b64encode(vram).decode("ascii"),
            "cgram_base64": base64.b64encode(cgram).decode("ascii"),
            "oam_base64": base64.b64encode(oam).decode("ascii"),
        }

    def sound_extract(self, _args: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            result = self._call_while_running(session, "SOUND_DUMP")
        if not isinstance(result, dict) or not isinstance(result.get("data"), str):
            raise MesenError("Mesen returned an invalid SPC sound snapshot.")
        spc = base64.b64decode(result["data"], validate=True)
        if len(spc) != 0x10200 or not spc.startswith(b"SNES-SPC700 Sound File Data v0.30"):
            raise MesenError("Mesen returned an invalid SPC sound snapshot.")
        dsp = spc[0x10100:0x10180]
        ram = spc[0x100:0x10100]
        directory_base = dsp[0x5D] << 8
        voices = []
        unique_samples: dict[tuple[int, bytes], dict[str, Any]] = {}
        for voice in range(8):
            srcn = dsp[0x04 + voice * 0x10]
            entry = directory_base + srcn * 4
            start = ram[entry] | (ram[entry + 1] << 8)
            loop = ram[entry + 2] | (ram[entry + 3] << 8)
            if start >= len(ram):
                continue
            sample = bytearray()
            cursor = start
            for _ in range(0x10000 // 9):
                if cursor + 9 > len(ram):
                    break
                block = ram[cursor:cursor + 9]
                sample.extend(block)
                cursor += 9
                if block[0] & 1:
                    break
            if not sample:
                continue
            sample_key = (start, bytes(sample))
            sample_name = f"sample_{srcn:02x}_{start:04x}"
            unique_samples.setdefault(sample_key, {
                "name": sample_name,
                "srcn": srcn,
                "start_address": start,
                "loop_address": loop,
                "length": len(sample),
                "loop_flag": bool(sample[-9] & 2),
                "brr_base64": base64.b64encode(sample).decode("ascii"),
            })
            voices.append({
                "voice": voice,
                "srcn": srcn,
                "sample": sample_name,
                "start_address": start,
                "loop_address": loop,
            })
        return {
            "format": "SPC v0.30",
            "length": len(spc),
            "sha256": hashlib.sha256(spc).hexdigest(),
            "spc_base64": base64.b64encode(spc).decode("ascii"),
            "spc_mime_type": "audio/x-spc",
            "active_voice_samples": voices,
            "brr_samples": list(unique_samples.values()),
            "notes": [
                "The SPC file is a complete point-in-time SPC700/DSP state snapshot, not a WAV recording.",
                "BRR files are the samples referenced by the eight current DSP voice SRCN registers; inactive or unreferenced samples are not inferable from a generic running game state.",
            ],
        }

    def watch_add(self, args: dict[str, Any]) -> dict[str, Any]:
        memory_type = args.get("memory_type")
        address = args.get("address")
        length = args.get("length", 1)
        access = args.get("access", "write")
        if not isinstance(memory_type, str) or memory_type not in SNES_MEMORY_TYPES:
            raise MesenError(f"memory_type must be one of: {', '.join(sorted(SNES_MEMORY_TYPES))}.")
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFF:
            raise MesenError("address must be an integer from 0 to 0xFFFFFF.")
        if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_WATCH_RANGE:
            raise MesenError(f"length must be an integer from 1 to {MAX_WATCH_RANGE}.")
        if not isinstance(access, str) or access not in {"read", "write", "exec"}:
            raise MesenError("access must be read, write, or exec.")
        with self.lock:
            session = self.require_session()
            if len(session.watches) >= MAX_WATCHES:
                raise MesenError(f"At most {MAX_WATCHES} watches may be active.")
            watch_id = f"w{session.next_watch_id}"
            session.next_watch_id += 1
            result = self._call_while_running(
                session,
                "WATCH_ADD",
                f"{watch_id}\t{memory_type}\t{address}\t{length}\t{access}",
            )
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid watch response.")
            session.watches[watch_id] = {
                "memory_type": memory_type,
                "address": address,
                "length": length,
                "access": access,
            }
            return result

    def watch_list(self) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            result = self._call_while_running(session, "WATCH_LIST")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid watch list.")
            return result

    def watch_clear(self, args: dict[str, Any]) -> dict[str, Any]:
        watch_id = args.get("watch_id", "*")
        if not isinstance(watch_id, str) or (watch_id != "*" and not watch_id.startswith("w")):
            raise MesenError("watch_id must be a watch id returned by watch_add.")
        with self.lock:
            session = self.require_session()
            if watch_id != "*" and watch_id not in session.watches:
                raise MesenError(f"Unknown watch id: {watch_id}")
            result = self._call_while_running(session, "WATCH_CLEAR", watch_id)
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid watch clear response.")
            if watch_id == "*":
                session.watches.clear()
            else:
                session.watches.pop(watch_id, None)
            return result

    def input(self, args: dict[str, Any]) -> dict[str, Any]:
        buttons = args.get("buttons")
        frames = args.get("duration_frames", 15)
        if not isinstance(buttons, list) or not buttons or len(buttons) > len(BUTTONS):
            raise MesenError("buttons must be a non-empty list of SNES button names.")
        if any(not isinstance(button, str) or button not in BUTTONS for button in buttons):
            raise MesenError(f"Supported buttons: {', '.join(BUTTONS)}.")
        if len(set(buttons)) != len(buttons):
            raise MesenError("buttons must not contain duplicates.")
        if isinstance(frames, bool) or not isinstance(frames, int) or not 1 <= frames <= MAX_INPUT_FRAMES:
            raise MesenError(f"duration_frames must be an integer from 1 to {MAX_INPUT_FRAMES}.")
        with self.lock:
            session = self.require_session()
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before sending input.")
            try:
                result = self._resume_and_call(
                    session,
                    "INPUT",
                    f"{frames}\t{','.join(BUTTONS[b] for b in buttons)}",
                )
            except (MesenError, OSError) as exc:
                self._discard_unresponsive_session(session)
                raise MesenError(
                    "Mesen did not complete controller input; the unresponsive "
                    "managed session was stopped. Start a new session and retry."
                ) from exc
            if (
                not isinstance(result, dict)
                or result.get("released") is not True
                or result.get("frames_held") != frames
            ):
                raise MesenError("Mesen returned an invalid controller-input completion response.")
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
            return {
                "buttons": buttons,
                "duration_frames": frames,
                "frames": result["frames_held"],
                "start_frame": result.get("start_frame"),
                "frame": result.get("frame"),
                "released": True,
            }

    def frame_advance(self, args: dict[str, Any]) -> dict[str, Any]:
        frames = args.get("frames", 1)
        if isinstance(frames, bool) or not isinstance(frames, int) or not 1 <= frames <= MAX_INPUT_FRAMES:
            raise MesenError(f"frames must be an integer from 1 to {MAX_INPUT_FRAMES}.")
        capture_raw = args.get("capture_raw", False)
        if not isinstance(capture_raw, bool):
            raise MesenError("capture_raw must be a boolean.")
        capture_mode = args.get("capture_mode", "end_frame" if capture_raw else "code_break")
        if capture_mode not in {"end_frame", "code_break"}:
            raise MesenError("capture_mode must be 'end_frame' or 'code_break'.")
        if not capture_raw and capture_mode != "code_break":
            raise MesenError("capture_mode requires capture_raw=true.")
        capture_bundle = args.get("capture_bundle", False)
        if not isinstance(capture_bundle, bool) or (
            capture_bundle and (not capture_raw or capture_mode != "end_frame")
        ):
            raise MesenError("capture_bundle requires an end-frame raw capture.")
        with self.lock:
            session = self.require_session()
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before advancing frames.")
            try:
                if not capture_raw:
                    command = "FRAME_ADVANCE"
                elif capture_bundle:
                    command = "FRAME_ADVANCE_END_FRAME_BUNDLE"
                elif capture_mode == "end_frame":
                    command = "FRAME_ADVANCE_END_FRAME"
                else:
                    command = "FRAME_ADVANCE_CAPTURE"
                result = self._resume_and_call(session, command, str(frames))
            except (MesenError, OSError) as exc:
                # A missing codeBreak response can leave Mesen debugger-paused
                # with no Lua callback available to service another RPC.
                # Terminate only this plugin-owned child instead of retaining
                # a session that will make every later tool call time out.
                self._discard_unresponsive_session(session)
                raise MesenError(
                    "Mesen did not complete frame advancement; the unresponsive "
                    "managed session was stopped. Start a new session and retry."
                ) from exc
            if not isinstance(result, dict):
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen returned an invalid frame-advance response.")
            if result.get("frames_advanced") != frames:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen did not advance the requested number of frames.")
            if capture_raw and result.get("capture_source") != capture_mode:
                self._discard_unresponsive_session(session)
                raise MesenError(
                    "Mesen returned a raw frame from the wrong capture boundary; "
                    "reference frame must not be used for parity."
                )
            if capture_raw and capture_mode == "end_frame" and (
                result.get("frame") != result.get("start_frame", -1) + frames
            ):
                self._discard_unresponsive_session(session)
                raise MesenError(
                    "Mesen end-frame capture does not match the requested frame index."
                )
            if capture_bundle and not result.get("end_frame_bundle"):
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen omitted the requested atomic end-frame memory bundle.")
            # codeBreak pauses Mesen internally and the Lua callback waits for
            # this acknowledgement. Stop the owned process before returning so
            # callers observe a stable frame until the next control operation.
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
            return result

    def trace_frames(self, args: dict[str, Any]) -> dict[str, Any]:
        """Trace selected observed RAM/OAM bytes at consecutive endFrame events."""
        frames = args.get("frames")
        x_address = args.get("x_address")
        y_address = args.get("y_address")
        sprite_slot = args.get("sprite_slot")
        for label, value, maximum in (
            ("frames", frames, 300), ("x_address", x_address, 131071),
            ("y_address", y_address, 131071), ("sprite_slot", sprite_slot, 127),
        ):
            minimum = 1 if label == "frames" else 0
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise MesenError(f"{label} must be an integer between {minimum} and {maximum}.")
        with self.lock:
            session = self.require_session()
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before tracing frames.")
            try:
                result = self._resume_and_call(
                    session, "TRACE_FRAMES", f"{frames}\t{x_address}\t{y_address}\t{sprite_slot}"
                )
            except (MesenError, OSError) as exc:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen failed to finish the per-frame trace; session stopped.") from exc
            samples = result.get("samples") if isinstance(result, dict) else None
            if (result.get("frames_advanced") != frames or
                    result.get("frame") != result.get("start_frame", -1) + frames or
                    not isinstance(samples, list) or len(samples) != frames or
                    any(not isinstance(row, dict) or
                        row.get("frame") != result["start_frame"] + index + 1
                        for index, row in enumerate(samples))):
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen returned an incomplete or misindexed end-frame trace.")
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
            return result

    def savestate_create(self, _args: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before creating a save state.")
            state_id = f"s{session.next_savestate_id}"
            result = self._resume_and_call(session, "SAVESTATE_CREATE", state_id)
            if not isinstance(result, dict) or result.get("savestate_id") != state_id:
                raise MesenError("Mesen returned an invalid save-state response.")
            session.savestates.add(state_id)
            session.next_savestate_id += 1
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            return result

    def savestate_restore(self, args: dict[str, Any]) -> dict[str, Any]:
        state_id = args.get("savestate_id")
        if not isinstance(state_id, str):
            raise MesenError("savestate_id must be returned by savestate_create.")
        with self.lock:
            session = self.require_session()
            if state_id not in session.savestates:
                raise MesenError(f"Unknown save-state id: {state_id}")
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before restoring a save state.")
            result = self._resume_and_call(session, "SAVESTATE_RESTORE", state_id)
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid save-state restore response.")
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            return result

    def pause(self) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            session.user_paused = True
            if not session.paused:
                session.bridge.call("RELEASE")
                _signal_owned(session.proc, signal.SIGSTOP)
                session.paused = True
            return self.status()

    def _resume_process(self, session: Session) -> None:
        if session.paused:
            _signal_owned(session.proc, signal.SIGCONT)
            session.paused = False
        if session.frame_break_waiting:
            session.bridge.send_command("FRAME_ACK")
            session.frame_break_waiting = False

    def _pause_process(self, session: Session) -> None:
        if not session.paused:
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True

    def resume(self) -> dict[str, Any]:
        with self.lock:
            session = self.require_session()
            session.user_paused = False
            self._resume_process(session)
            return self.status()

    def shutdown(self) -> dict[str, Any]:
        with self.lock:
            if self.session:
                session = self.session
                session.stop()
                self.session = None
                return {"stopped": True, "pid": session.proc.pid}
            return {"stopped": False, "pid": None}


def _signal_owned(proc: subprocess.Popen[bytes], sig: int) -> None:
    if proc.poll() is not None:
        raise MesenError("The managed Mesen process has exited.")
    if not hasattr(signal, "SIGSTOP") or not hasattr(signal, "SIGCONT"):
        raise MesenError("Pause and frame stepping currently require Linux process signals.")
    try:
        os.kill(proc.pid, sig)
    except OSError as exc:
        raise MesenError(f"Could not signal the managed Mesen process: {exc}") from exc


TOOLS = [
    {
        "name": "session_start",
        "description": "Launch one managed, headless MesenCE SNES session for an allowlisted ROM, or return the already-running session for that same ROM.",
        "inputSchema": {
            "type": "object",
            "properties": {"rom_path": {"type": "string", "description": "Absolute path to an allowlisted .sfc or .smc ROM, or a ZIP containing exactly one SNES ROM."}},
            "required": ["rom_path"],
            "additionalProperties": False,
        },
    },
    {"name": "session_status", "description": "Report the managed Mesen session state, ROM path, PID, and last observed frame.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "screen_capture", "description": "Capture the current rendered SNES frame as a PNG image.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "raw_screen", "description": "Read the current console output buffer as raw ARGB8888 pixels with dimensions, frame index, and SHA-256 (not native PPU palette indices).", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "runtime_info", "description": "Read current Mesen console, region, clock rate, screen and visible/overscan sizes, and observed input state (reading while resumed may advance frames).", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "reset", "description": "Reset the current managed game using Mesen's reset API; invalidates in-memory save-state IDs.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {
        "name": "controller_input",
        "description": "Press SNES controller buttons for an exact bounded number of emulated frames, then release them.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "buttons": {"type": "array", "items": {"type": "string", "enum": list(BUTTONS)}, "minItems": 1, "uniqueItems": True},
                "duration_frames": {"type": "integer", "minimum": 1, "maximum": MAX_INPUT_FRAMES, "default": 15},
            },
            "required": ["buttons"],
            "additionalProperties": False,
        },
    },
    {
        "name": "frame_advance",
        "description": "Advance by exact SNES video frames. Set capture_raw to obtain ARGB console-output pixels at the completed end-of-frame boundary (default) or at the legacy code-break boundary, before any subsequent inspection call resumes the emulator.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "frames": {"type": "integer", "minimum": 1, "maximum": MAX_INPUT_FRAMES, "default": 1},
                "capture_raw": {"type": "boolean", "default": False},
                "capture_mode": {"type": "string", "enum": ["end_frame", "code_break"], "default": "end_frame"},
                "capture_bundle": {"type": "boolean", "default": False,
                                   "description": "Capture full WRAM, VRAM, CGRAM, and OAM in the end-frame callback alongside ARGB."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "trace_frames",
        "description": "Read two selected work-RAM bytes and one OAM sprite's X/Y on every end-frame of a bounded exact-frame step. The supplied byte offsets are hypotheses, not identified game fields.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "frames": {"type": "integer", "minimum": 1, "maximum": 300},
                "x_address": {"type": "integer", "minimum": 0, "maximum": 131071},
                "y_address": {"type": "integer", "minimum": 0, "maximum": 131071},
                "sprite_slot": {"type": "integer", "minimum": 0, "maximum": 127},
            },
            "required": ["frames", "x_address", "y_address", "sprite_slot"],
            "additionalProperties": False,
        },
    },
    {"name": "savestate_create", "description": "Create an in-memory save state for the current managed session. The returned ID is valid until shutdown.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {
        "name": "savestate_restore",
        "description": "Restore an in-memory save state created in this managed session.",
        "inputSchema": {"type": "object", "properties": {"savestate_id": {"type": "string"}}, "required": ["savestate_id"], "additionalProperties": False},
    },
    {"name": "cpu_state", "description": "Read the current SNES CPU registers and serialized scalar state.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {
        "name": "memory_read",
        "description": "Read up to 256 bytes from a named SNES memory region without modifying it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_type": {"type": "string", "enum": sorted(SNES_MEMORY_TYPES)},
                "address": {"type": "integer", "minimum": 0, "maximum": 16777215},
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_MEMORY_READ, "default": 16},
            },
            "required": ["memory_type", "address"],
            "additionalProperties": False,
        },
    },
    {
        "name": "memory_dump",
        "description": "Export a read-only raw memory region as base64 with SHA-256 metadata. Reads are limited to 1 MiB per call.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_type": {"type": "string", "enum": sorted(SNES_MEMORY_TYPES)},
                "address": {"type": "integer", "minimum": 0, "maximum": 16777215, "default": 0},
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_MEMORY_DUMP},
            },
            "required": ["memory_type", "length"],
            "additionalProperties": False,
        },
    },
    {
        "name": "graphics_extract",
        "description": "Export current SNES VRAM, CGRAM palette, and OAM bytes, plus a decoded PNG atlas of 8x8 planar VRAM tiles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bpp": {"type": "integer", "enum": [2, 4, 8], "default": 4},
                "palette_index": {"type": "integer", "minimum": 0, "maximum": 15, "default": 0},
                "columns": {"type": "integer", "minimum": 1, "maximum": 64, "default": 16},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sound_extract",
        "description": "Export a standard SPC v0.30 snapshot of the current SPC700/DSP state and raw BRR samples referenced by active DSP voices. This is not a WAV recording.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "watch_add",
        "description": "Watch a bounded SNES memory range for reads, writes, or instruction fetches; records up to 256 hits with frame, address, value, and CPU location.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_type": {"type": "string", "enum": sorted(SNES_MEMORY_TYPES)},
                "address": {"type": "integer", "minimum": 0, "maximum": 16777215},
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_WATCH_RANGE, "default": 1},
                "access": {"type": "string", "enum": ["read", "write", "exec"], "default": "write"},
            },
            "required": ["memory_type", "address"],
            "additionalProperties": False,
        },
    },
    {"name": "watch_list", "description": "List active SNES memory watches and their bounded event history.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {
        "name": "watch_clear",
        "description": "Remove one memory watch, or all watches and buffered events when watch_id is omitted.",
        "inputSchema": {
            "type": "object",
            "properties": {"watch_id": {"type": "string", "description": "Watch identifier returned by watch_add; omit to clear all."}},
            "additionalProperties": False,
        },
    },
    {"name": "session_pause", "description": "Release controller buttons and pause the managed Mesen process.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "session_resume", "description": "Resume the managed Mesen process.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "session_shutdown", "description": "Stop only the Mesen process launched and owned by this plugin.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
]


def _content(value: Any) -> dict[str, Any]:
    if isinstance(value, dict) and value.get("mimeType") == "image/png":
        return {
            "content": [
                {"type": "image", "data": value["image"], "mimeType": "image/png"},
                {"type": "text", "text": "Current Mesen frame captured as PNG."},
            ],
            "structuredContent": {"mimeType": "image/png"},
        }
    if isinstance(value, dict) and value.get("png_mime_type") == "image/png":
        summary = {key: item for key, item in value.items() if key != "png"}
        return {
            "content": [
                {"type": "image", "data": value["png"], "mimeType": "image/png"},
                {"type": "text", "text": json.dumps(summary)},
            ],
            "structuredContent": summary,
        }
    return {"content": [{"type": "text", "text": json.dumps(value)}], "structuredContent": value}


def _dispatch(plugin: MesenPlugin, name: str, args: dict[str, Any]) -> Any:
    methods = {
        "session_start": plugin.start,
        "session_status": lambda _: plugin.status(),
        "screen_capture": lambda _: plugin.screenshot(),
        "raw_screen": lambda _: plugin.raw_screen(),
        "runtime_info": lambda _: plugin.runtime_info(),
        "reset": lambda _: plugin.reset(),
        "controller_input": plugin.input,
        "frame_advance": plugin.frame_advance,
        "trace_frames": plugin.trace_frames,
        "savestate_create": plugin.savestate_create,
        "savestate_restore": plugin.savestate_restore,
        "session_pause": lambda _: plugin.pause(),
        "session_resume": lambda _: plugin.resume(),
        "cpu_state": lambda _: plugin.cpu_state(),
        "memory_read": plugin.memory_read,
        "memory_dump": plugin.memory_dump,
        "graphics_extract": plugin.graphics_extract,
        "sound_extract": plugin.sound_extract,
        "watch_add": plugin.watch_add,
        "watch_list": lambda _: plugin.watch_list(),
        "watch_clear": plugin.watch_clear,
        "session_shutdown": lambda _: plugin.shutdown(),
    }
    method = methods.get(name)
    if method is None:
        raise MesenError(f"Unknown tool: {name}")
    return method(args)


def _respond(message: dict[str, Any], result: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message.get("id"), "result": result}) + "\n")
    sys.stdout.flush()


def serve(plugin: MesenPlugin) -> None:
    for raw in sys.stdin:
        try:
            message = json.loads(raw)
            method = message.get("method")
            if method == "initialize":
                _respond(message, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "craft-anything-mesen", "version": "0.1.0"}})
            elif method == "notifications/initialized":
                continue
            elif method == "ping":
                _respond(message, {})
            elif method == "tools/list":
                _respond(message, {"tools": TOOLS})
            elif method == "tools/call":
                params = message.get("params", {})
                try:
                    result = _dispatch(plugin, params.get("name", ""), params.get("arguments", {}))
                    _respond(message, _content(result))
                except (MesenError, OSError, ValueError) as exc:
                    _respond(message, {"isError": True, "content": [{"type": "text", "text": str(exc)}]})
            elif "id" in message:
                _respond(message, {"error": {"code": -32601, "message": "Method not found"}})
        except Exception as exc:
            # Keep stdout protocol-pure; details go to stderr for plugin diagnostics.
            print(f"mesen MCP request failed: {exc}", file=sys.stderr, flush=True)
            if "id" in locals().get("message", {}):
                _respond(message, {"error": {"code": -32603, "message": "Internal plugin error"}})
    plugin.shutdown()


def configured_rom_roots() -> list[Path]:
    configured = os.environ.get("MESEN_ROM_ROOTS", "").strip()
    entries = configured.split(os.pathsep) if configured else [str(Path.cwd() / "roms")]
    roots = []
    for entry in entries:
        if entry.strip():
            root = Path(entry).expanduser().resolve()
            if root.is_dir():
                roots.append(root)
    if not roots:
        if configured:
            print("Set MESEN_ROM_ROOTS to one or more existing ROM directories.", file=sys.stderr)
        else:
            print(f"Default ROM directory does not exist: {Path.cwd() / 'roms'}. "
                  "Create it or set MESEN_ROM_ROOTS.", file=sys.stderr)
        raise SystemExit(2)
    return roots


def configured_mesen_binary() -> Path:
    binary_value = os.environ.get("MESEN_BIN", "").strip()
    if binary_value:
        binary = Path(binary_value).expanduser().resolve()
    else:
        local = {"darwin": "Mesen.app/Contents/MacOS/Mesen", "win32": "Mesen.exe"}.get(sys.platform, "Mesen")
        binary = HERE.parent / "mesen" / local
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"Mesen executable not found: {binary}. Run make setup or set MESEN_BIN.", file=sys.stderr)
        raise SystemExit(2)
    return binary


def main() -> None:
    plugin = MesenPlugin(configured_mesen_binary(), configured_rom_roots())

    def shutdown_signal(_signum, _frame):
        plugin.shutdown()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown_signal)
    signal.signal(signal.SIGINT, shutdown_signal)
    try:
        serve(plugin)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
