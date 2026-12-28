#!/usr/bin/env python3
"""Craft Anything stdio MCP plugin for a MesenCE 2.2.1 headless SNES session."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import queue
import re
import secrets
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
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from validation import validate_tool_args

from mesen_re import mcp as re_mcp
from mesen_re.errors import AnalysisError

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
MAX_BREAKPOINT_RANGE = 4096
MAX_BREAKPOINTS = 8
MAX_CDL_BYTES = 4 * 1024 * 1024
MAX_CDL_ENTRIES = 4096
MAX_CDL_RANGES = 4096
MAX_MEMORY_WRITE = 4096
MAX_SESSIONS = 8
MAX_GENERIC_TRACES = 8
MAX_SAVESTATES = 8
MAX_BRIDGE_LINE_BYTES = 256 * 1024
MAX_JSONRPC_LINE_BYTES = 1024 * 1024
MAX_JSONRPC_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_CONCURRENT_REQUESTS = 8
PENDING_REQUEST_WAIT_SECONDS = 10.0
METADATA_TOOLS = frozenset({"session_status"})
ROM_EXTENSIONS = {
    ".sfc": "Snes",
    ".smc": "Snes",
    ".nes": "Nes",
    ".fds": "Nes",
    ".pce": "PcEngine",
    ".sgx": "PcEngine",
    ".cue": "PcEngine",
    ".gba": "Gba",
}
ALLOWED_CONSOLES = set(ROM_EXTENSIONS.values())
CDL_MEMORY_TYPES = {
    "snesPrgRom", "nesPrgRom", "nesChrRom", "pcePrgRom", "gbaPrgRom",
}
CPU_TYPES = {"snes", "spc", "nes", "pce", "gba"}
BUTTONS_BY_CONSOLE = {
    "Snes": BUTTONS,
    "Nes": {
        "A": "a", "B": "b", "Start": "start", "Select": "select",
        "Up": "up", "Down": "down", "Left": "left", "Right": "right",
    },
    "PcEngine": {
        "I": "i", "II": "ii", "Start": "start", "Select": "select",
        "Up": "up", "Down": "down", "Left": "left", "Right": "right",
    },
    "Gba": {
        "A": "a", "B": "b", "L": "l", "R": "r", "Start": "start",
        "Select": "select", "Up": "up", "Down": "down", "Left": "left",
        "Right": "right",
    },
}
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
NES_MEMORY_TYPES = {
    "nesMemory", "nesPpuMemory", "nesPrgRom", "nesChrRom",
    "nesInternalRam", "nesNametableRam", "nesPaletteRam",
    "nesSpriteRam", "nesSecondarySpriteRam",
}
PCE_MEMORY_TYPES = {
    "pceMemory", "pcePrgRom", "pceWorkRam", "pceCdromRam",
    "pceCardRam", "pceAdpcmRam", "pceArcadeCardRam",
    "pceVideoRam", "pceSpriteRam", "pcePaletteRam",
}
GBA_MEMORY_TYPES = {
    "gbaMemory", "gbaPrgRom", "gbaIntWorkRam", "gbaExtWorkRam",
}
ALL_MEMORY_TYPES = SNES_MEMORY_TYPES | NES_MEMORY_TYPES | PCE_MEMORY_TYPES | GBA_MEMORY_TYPES
# Bounded operations can trigger thousands of Lua debugger callbacks (watches,
# breakpoints, CDL reads) on a busy host. Keep the fail-closed timeout, but give
# a heavily instrumented 60-frame step enough room to finish before stopping
# the owned session as unresponsive.
RPC_TIMEOUT = 15.0
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")


class MesenError(Exception):
    pass


class FrameBoundaryError(MesenError):
    """A completed bridge response violates an exact frame boundary."""


HELD_SETUP_COMMANDS = frozenset({
    "INPUT_SET", "INPUT_GET", "CONSOLE_STATE", "ROM_INFO", "STATUS",
    "HOLD_STATUS", "RUNTIME_INFO", "STATE_SUMMARY", "CPU_STATE",
    "MEMORY_READ", "MEMORY_DUMP", "RAW_SCREEN", "SCREENSHOT",
    "GRAPHICS_DUMP", "SOUND_DUMP", "WATCH_ADD", "WATCH_LIST",
    "WATCH_CLEAR", "WATCH_DRAIN", "BREAKPOINT_ADD", "BREAKPOINT_LIST",
    "BREAKPOINT_CLEAR", "CDL_START", "CDL_STOP", "CDL_SIZE", "CDL_DUMP",
    "TRACE_START", "TRACE_STOP", "TRACE_LIST",
    "RESET",
})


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
        # One-time secret for this listener.  The Lua bridge must present it
        # before it is allowed to service any command, including writes.
        self.token = secrets.token_hex(32)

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
            accepted: socket.socket | None = None
            try:
                accepted, _ = self.listener.accept()
                self.peer = accepted
                accepted.settimeout(RPC_TIMEOUT)
                line = self._readline()
                expected = b"READY\t" + self.token.encode("ascii")
                if line == b"READY":
                    raise MesenError("Mesen bridge did not authenticate its startup response.")
                if line != expected:
                    raise MesenError("Mesen bridge returned an invalid startup response.")
                # The token was only ever given to this child process through
                # its environment.  Verifying it in READY authenticates this
                # exact peer before any command is accepted; no secret is sent
                # to a potentially unrelated first connection.
                accepted.sendall(b"AUTH_OK\n")
                self.listener.close()
                return
            except socket.timeout:
                if accepted is not None:
                    accepted.close()
                    self.peer = None
                continue
            except MesenError:
                if accepted is not None:
                    accepted.close()
                    self.peer = None
                raise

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

    def iter_frame_sequence(self, frames: int, bundle: bool, reads: list[dict[str, Any]]):
        """Stream frame-aligned responses under one bridge request and lock."""
        specs = ";".join(
            f"{item['memory_type']},{item['address']},{item['length']}" for item in reads
        )
        with self.call_lock:
            peer = self._connection()
            peer.settimeout(RPC_TIMEOUT)
            request = f"FRAME_SEQUENCE\t{frames}\t{int(bundle)}\t{specs}\n"
            # A held codeBreak services FRAME_SEQUENCE directly. Acknowledging
            # first would resume past the next frame before it is captured.
            peer.sendall(request.encode("ascii"))
            for _ in range(frames + 1):
                result = self._read_response_unlocked()
                yield result
                if isinstance(result, dict) and "sequence_complete" in result:
                    return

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
                if len(parts) not in (9, 10, 11, 12, 13):
                    raise ValueError("unexpected raw header fields")
                _, raw_width, raw_height, raw_frame, raw_length = parts[:5]
                width, height, frame, length = map(int, (raw_width, raw_height, raw_frame, raw_length))
                start_frame, frames_advanced, pc, sample_length = map(int, parts[5:9])
                capture_source = parts[9] if len(parts) >= 10 else "code_break"
                bundle_length = int(parts[10]) if len(parts) >= 11 else 0
                ppu_length = int(parts[11]) if len(parts) >= 12 else 0
                breakpoint_length = int(parts[12]) if len(parts) >= 13 else 0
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
                    or not 0 <= breakpoint_length <= MAX_BRIDGE_LINE_BYTES
                    or (ppu_length and capture_source != "end_frame")
                    or (bundle_length and breakpoint_length > MAX_BRIDGE_LINE_BYTES)):
                raise MesenError("Invalid raw framebuffer dimensions.")
            self.last_frame = frame
            raw = self._read_exact(length)
            sample = self._read_exact(sample_length) if sample_length else b""
            bundle = self._read_exact(bundle_length) if bundle_length else b""
            ppu = self._read_exact(ppu_length) if ppu_length else b""
            breakpoint_json = self._read_exact(breakpoint_length) if breakpoint_length else b""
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
            if breakpoint_json:
                try:
                    decoded = json.loads(breakpoint_json)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise MesenError("Mesen returned invalid breakpoint hits.") from exc
                if isinstance(decoded, list):
                    hits, dropped = decoded, 0
                elif isinstance(decoded, dict):
                    hits = decoded.get("breakpoint_hits", [])
                    dropped = decoded.get("breakpoint_hits_dropped", 0)
                    if (not isinstance(hits, list) or type(dropped) is not int
                            or dropped < 0):
                        raise MesenError("Mesen returned invalid breakpoint hits.")
                else:
                    raise MesenError("Mesen returned invalid breakpoint hits.")
                result["breakpoint_hits"] = hits
                if hits:
                    result["breakpoint_hit"] = hits[0]
                if dropped:
                    result["breakpoint_hits_dropped"] = dropped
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
    def __init__(self, *args: Any, session_id: str | None = None,
                 rom: Any = None, proc: Any = None, bridge: Any = None,
                 state_dir: Path | None = None, console: str = "Snes",
                 temp_dir: Any = None, initial_hold: bool = False):
        # Backward-compatible form: Session(rom, proc, bridge[, temp_dir]).
        if args and len(args) <= 4 and isinstance(args[0], (str, Path)):
            rom, proc, bridge = args[0], args[1], args[2]
            if len(args) > 3 and temp_dir is None:
                temp_dir = args[3]
            session_id = session_id or "default"
            state_dir = state_dir or Path(os.environ.get(
                "MESEN_STATE_DIR", Path.home() / ".local/state/craft-anything-mesen"
            )).expanduser().resolve()
        elif args:
            session_id, rom, proc, bridge = args[:4]
            if len(args) > 4 and state_dir is None:
                state_dir = args[4]
            if len(args) > 5:
                console = args[5]
            if len(args) > 6 and temp_dir is None:
                temp_dir = args[6]
        elif session_id is None or rom is None or proc is None or bridge is None:
            raise TypeError("Session requires a session id, ROM, process, and bridge.")
        self.id = str(session_id)
        self.rom = Path(rom)
        self.proc = proc
        self.bridge = bridge
        self.state_dir = state_dir or self.rom.parent
        self.console = console
        self.temp_dir = temp_dir
        self.paused = False
        self.started_at = time.time()
        self.next_watch_id = 1
        self.watches: dict[str, dict[str, Any]] = {}
        self.next_breakpoint_id = 1
        self.breakpoints: dict[str, dict[str, Any]] = {}
        self.next_trace_id = 1
        self.traces: dict[str, dict[str, Any]] = {}
        self.input_latches: dict[tuple[int, int], dict[str, bool]] = {}
        self.cdl_active = False
        self.savestates: set[str] = set()
        self.next_savestate_id = 1
        self.frame_break_waiting = False
        self.user_paused = False
        self.hold_active = bool(initial_hold)
        self.lock = threading.RLock()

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
        self.state_dir = Path(
            os.environ.get("MESEN_STATE_DIR", Path.home() / ".local/state/craft-anything-mesen")
        ).expanduser().resolve()
        self.allow_writes = os.environ.get("MESEN_ALLOW_WRITES", "") == "1"
        self.firmware_roots = [
            Path(entry).expanduser().resolve()
            for entry in os.environ.get("MESEN_FIRMWARE_ROOTS", "").split(os.pathsep)
            if entry.strip()
        ] or list(roots)
        self.sessions: dict[str, Session] = {}
        self.default_session_id: str | None = None
        self.next_session_id = 1
        self._starting_ids: set[str] = set()
        self._default_starting = False
        # Short-lived registry lock only. Per-session bridge I/O uses
        # ``Session.lock`` so an RPC against one session cannot serialize
        # metadata requests or other sessions. Never take a session lock
        # while holding the registry lock; the reverse order is allowed.
        self._registry_lock = threading.RLock()
        self.shutdown_requested = False

    @property
    def session(self) -> Session | None:
        """Backward-compatible alias for the implicit default session."""
        if self.default_session_id is None:
            return None
        return self.sessions.get(self.default_session_id)

    def _session_for(self, args: dict[str, Any] | None = None) -> Session:
        requested = (args or {}).get("session")
        if requested is None or requested == "":
            session = self.session
            if session is None:
                alive = [item for item in self.sessions.values() if item.alive()]
                if len(alive) == 1:
                    self.default_session_id = alive[0].id
                    session = alive[0]
            if session is None:
                raise MesenError("No managed Mesen session is running. Call session_start first.")
        else:
            if not isinstance(requested, str):
                raise MesenError("session must be a string.")
            session = self.sessions.get(requested)
            if session is None:
                known = ", ".join(sorted(self.sessions)) or "none"
                raise MesenError(f"Unknown session id: {requested}. Known sessions: {known}")
        if not session.alive():
            self._forget_session(session)
            raise MesenError("Mesen exited; call session_start to launch another session.")
        return session

    def require_session(self, args: dict[str, Any] | None = None) -> Session:
        return self._session_for(args)

    @contextmanager
    def _locked_session(self, args: dict[str, Any] | None = None):
        """Resolve a session briefly, then hold only that session's lock."""
        with self._registry_lock:
            session = self.require_session(args)
        with session.lock:
            with self._registry_lock:
                if self.sessions.get(session.id) is not session:
                    raise MesenError("The selected session was stopped. Call session_start first.")
            yield session

    def _forget_session(self, session: Session) -> None:
        self.sessions.pop(session.id, None)
        if self.default_session_id == session.id:
            self.default_session_id = None
        # Drop RE trace caches only if this process actually built the facade.
        # Cleanup must never turn session shutdown into a protocol failure.
        services = self.__dict__.get("re_services")
        if isinstance(services, dict):
            release = services.get("release_session")
            if callable(release):
                try:
                    release(session.id)
                except Exception as exc:
                    print(
                        f"mesen MCP trace cleanup failed for {session.id}: {exc}",
                        file=sys.stderr, flush=True,
                    )

    def _allocate_session_id(self, requested: Any) -> tuple[str, bool]:
        if requested is None or requested == "":
            while (f"ses{self.next_session_id}" in self.sessions
                   or f"ses{self.next_session_id}" in self._starting_ids):
                self.next_session_id += 1
            return f"ses{self.next_session_id}", False
        if not isinstance(requested, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", requested):
            raise MesenError("session must be 1-64 characters from A-Z, a-z, 0-9, _, ., or -.")
        # Dot IDs resolve into the shared state root and would break session
        # isolation.  Reject them and any doubled-dot component outright.
        if requested in {".", ".."} or ".." in requested:
            raise MesenError("session id must not contain '.' or '..' path components.")
        if requested in self.sessions and self.sessions[requested].alive():
            raise MesenError(f"Session {requested} is already running.")
        if requested in self._starting_ids:
            raise MesenError(f"Session {requested} is already starting.")
        return requested, True

    def _require_writes(self) -> None:
        if not self.allow_writes:
            raise MesenError(
                "Emulator state writes are disabled. Start the server with MESEN_ALLOW_WRITES=1."
            )

    def _memory_types(self, session: Session) -> set[str]:
        console = session.console or session.bridge.console or "Snes"
        return {
            "Snes": SNES_MEMORY_TYPES,
            "Nes": NES_MEMORY_TYPES,
            "PcEngine": PCE_MEMORY_TYPES,
            "Gba": GBA_MEMORY_TYPES,
        }.get(console, SNES_MEMORY_TYPES)

    def _check_memory_type(self, args: dict[str, Any], session: Session) -> str:
        memory_type = args.get("memory_type")
        allowed = self._memory_types(session)
        if not isinstance(memory_type, str) or memory_type not in allowed:
            raise MesenError(f"memory_type must be one of: {', '.join(sorted(allowed))}.")
        return memory_type

    def _require_console(self, session: Session, tool: str, *allowed: str) -> None:
        console = session.console or session.bridge.console or "Snes"
        if console not in allowed:
            raise MesenError(
                f"{tool} is supported only on {', '.join(allowed)} sessions, not {console}."
            )

    @staticmethod
    def _section(settings: dict[str, Any], name: str) -> dict[str, Any]:
        value = settings.setdefault(name, {})
        if not isinstance(value, dict):
            value = {}
            settings[name] = value
        return value

    def _write_settings(self, mesen_home: Path, console: str, rom: Path) -> None:
        settings_file = mesen_home / "settings.json"
        try:
            settings = json.loads(settings_file.read_text(encoding="utf-8")) if settings_file.exists() else {}
        except (OSError, json.JSONDecodeError):
            settings = {}
        if not isinstance(settings, dict):
            settings = {}
        script_settings = self._section(self._section(settings, "Debug"), "ScriptWindow")
        script_settings["AllowIoOsAccess"] = True
        script_settings["AllowNetworkAccess"] = True
        script_settings["ScriptTimeout"] = 60
        settings.setdefault("Version", "2.2.1")
        video = self._section(settings, "Video")
        video["VideoFilter"] = "None"
        video["UseBilinearInterpolation"] = False
        if console == "Snes":
            snes = self._section(settings, "Snes")
            snes["RamPowerOnState"] = "AllZeros"
            snes["EnableRandomPowerOnState"] = False
            snes["DisableFrameSkipping"] = True
            self._section(snes, "Port1")["Type"] = "SnesController"
        elif console == "Nes":
            nes = self._section(settings, "Nes")
            nes["RamPowerOnState"] = 1
            nes["EnableRandomPowerOnState"] = False
            nes["RandomizeMapperPowerOnState"] = False
            nes["RandomizeCpuPpuAlignment"] = False
        elif console == "PcEngine":
            pce = self._section(settings, "PcEngine")
            pce["RamPowerOnState"] = 1
            pce["EnableRandomPowerOnState"] = False
            port1 = self._section(pce, "Port1")
            port1["Type"] = "PceTurboTap" if os.environ.get("MESEN_PCE_TURBOTAP") == "1" else "PceController"
            for key in ("Port1A", "Port1B"):
                self._section(pce, key)["Type"] = "PceController"
            for key in ("Port1C", "Port1D", "Port1E"):
                self._section(pce, key)["Type"] = "None"
        elif console == "Gba":
            gba = self._section(settings, "Gba")
            gba["RamPowerOnState"] = 1
        gameboy = self._section(settings, "Gameboy")
        gameboy["RamPowerOnState"] = 1
        settings_file.write_text(json.dumps(settings) + "\n", encoding="utf-8")

    def _install_pce_firmware(self, mesen_home: Path) -> None:
        configured = os.environ.get("MESEN_PCECD_FIRMWARE", "").strip()
        if not configured:
            return
        source = Path(configured).expanduser().resolve()
        if not source.is_file() or not any(source.is_relative_to(root) for root in self.firmware_roots):
            raise MesenError("MESEN_PCECD_FIRMWARE must be an existing file under MESEN_FIRMWARE_ROOTS.")
        if source.stat().st_size > MAX_ZIP_MEMBER_BYTES:
            raise MesenError("PCE CD firmware exceeds the configured size limit.")
        target_dir = mesen_home / "Firmware"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / "syscard3.pce"
        target.write_bytes(source.read_bytes())

    def _validate_rom(self, value: Any) -> tuple[Path, str | None]:
        if not isinstance(value, str) or not value.strip():
            raise MesenError("rom_path must be a non-empty path.")
        raw = Path(value).expanduser()
        if not raw.is_absolute():
            raise MesenError("rom_path must be absolute.")
        try:
            rom = raw.resolve(strict=True)
        except OSError as exc:
            raise MesenError(f"ROM path cannot be opened: {exc}") from exc
        suffix = rom.suffix.lower()
        if not rom.is_file() or (suffix not in ROM_EXTENSIONS and suffix != ".zip"):
            accepted = ", ".join(sorted(set(ROM_EXTENSIONS) | {".zip"}))
            raise MesenError(f"Only existing ROM files with extensions {accepted} are accepted.")
        if not any(rom.is_relative_to(root) for root in self.roots):
            raise MesenError("ROM is outside MESEN_ROM_ROOTS; add its directory to the allowlist.")
        if suffix == ".cue":
            self._validate_cue(rom)
        return rom, ROM_EXTENSIONS.get(suffix)

    @staticmethod
    def _validate_cue(rom: Path) -> None:
        try:
            text = rom.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            raise MesenError(f"Could not read CUE sheet: {exc}") from exc
        names = re.findall(r'^\s*FILE\s+"([^"]+)"', text, flags=re.IGNORECASE | re.MULTILINE)
        if not names:
            raise MesenError("CUE sheet has no FILE entries.")
        for name in names:
            track = (rom.parent / name).resolve()
            if not track.is_file() or not track.is_relative_to(rom.parent):
                raise MesenError(f"CUE track is missing or outside its directory: {name}")

    def _game_file(self, rom: Path, state_dir: Path):
        if rom.suffix.lower() != ".zip":
            return rom, None
        temp_dir = None
        try:
            with zipfile.ZipFile(rom) as archive:
                if len(archive.infolist()) > 4096:
                    raise MesenError("The ROM ZIP contains too many entries.")
                allowed_zip_suffixes = set(ROM_EXTENSIONS) - {".cue"}
                members = [
                    item for item in archive.infolist()
                    if not item.is_dir() and Path(item.filename).suffix.lower() in allowed_zip_suffixes
                ]
                if len(members) != 1:
                    accepted = ", ".join(sorted(allowed_zip_suffixes))
                    raise MesenError(f"A ROM ZIP must contain exactly one ROM file ({accepted}).")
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
        rom, expected_console = self._validate_rom(args.get("rom_path"))
        hold = args.get("hold", False)
        if not isinstance(hold, bool):
            raise MesenError("hold must be a boolean.")
        with self._registry_lock:
            if not args.get("session") and self._default_starting:
                raise MesenError("A default session is already starting.")
            session_id, named = self._allocate_session_id(args.get("session"))
            self._starting_ids.add(session_id)
            if not named:
                self._default_starting = True
        try:
            reuse: Session | None = None
            stale: list[Session] = []
            with self._registry_lock:
                previous = self.sessions.get(session_id)
                if previous is not None:
                    stale.append(previous)
                if not named:
                    existing = self.session
                    if existing is not None and existing not in stale:
                        stale.append(existing)
                    if existing is not None and existing.alive() and existing.rom == rom:
                        reuse = existing
                    elif existing is not None and existing.alive():
                        raise MesenError(
                            "A different managed Mesen session is already active; stop it first."
                        )
                    active = {
                        item.id for item in self.sessions.values() if item.alive()
                    }
                else:
                    active = {
                        item.id for item in self.sessions.values() if item.alive()
                    }
                active.update(self._starting_ids)
                active.discard(session_id)
                if named and len(active) >= MAX_SESSIONS:
                    raise MesenError(
                        f"At most {MAX_SESSIONS} managed Mesen sessions may run at once."
                    )
            if reuse is not None:
                return self._status_for(reuse)
            for owned in stale:
                with owned.lock:
                    owned.stop()
                with self._registry_lock:
                    if self.sessions.get(owned.id) is owned:
                        self._forget_session(owned)

            sessions_root = (self.state_dir / "sessions").resolve()
            state_root = (sessions_root / session_id).resolve() if named else self.state_dir
            if named and state_root.parent != sessions_root:
                raise MesenError("session id resolves outside the managed sessions directory.")
            if state_root.is_symlink():
                raise MesenError("session state directory must not be a symlink.")
            state_root.mkdir(parents=True, exist_ok=True)
            xdg_config = state_root / "xdg-config"
            mesen_home = xdg_config / "MesenCE"
            mesen_home.mkdir(parents=True, exist_ok=True)

            # Extract first: for ZIPs the real console is only known from the
            # single contained ROM, and settings/firmware must match it.
            game_file, temp_dir = self._game_file(rom, state_root)
            console = expected_console or ROM_EXTENSIONS.get(game_file.suffix.lower(), "Snes")
            bridge = None
            try:
                self._write_settings(mesen_home, console, rom)
                if console == "PcEngine":
                    self._install_pce_firmware(mesen_home)
                saves_dir = mesen_home / "Saves"
                if saves_dir.exists():
                    for save_file in saves_dir.iterdir():
                        if save_file.is_file():
                            save_file.unlink()
                bridge = self.bridge_factory()
                env = os.environ.copy()
                env["MESEN_MCP_PORT"] = str(bridge.port)
                env["MESEN_MCP_TOKEN"] = getattr(bridge, "token", "")
                env["MESEN_MCP_HOLD_START"] = "1" if hold else "0"
                env["XDG_CONFIG_HOME"] = str(xdg_config)
                command = [
                    str(self.binary),
                    "--testRunner",
                    "--timeout=86400",
                    str(BRIDGE),
                    str(game_file),
                ]
                proc = self.popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                )
            except OSError as exc:
                if bridge is not None:
                    bridge.close()
                if temp_dir is not None:
                    temp_dir.cleanup()
                raise MesenError(f"Could not start Mesen: {exc}") from exc
            except Exception:
                if bridge is not None:
                    bridge.close()
                if temp_dir is not None:
                    temp_dir.cleanup()
                raise

            session = Session(
                session_id=session_id, rom=rom, proc=proc, bridge=bridge,
                state_dir=state_root, console=console, temp_dir=temp_dir,
                initial_hold=hold,
            )
            with self._registry_lock:
                self.sessions[session_id] = session
                if not named or self.default_session_id is None:
                    self.default_session_id = session_id
            try:
                with session.lock:
                    bridge.accept_ready(proc)
                    state = bridge.call("STATUS")
                parts = state.split("\t") if isinstance(state, str) else []
                reported = parts[2] if len(parts) == 3 else "unknown"
                if reported != "unknown" and reported != console:
                    label = "SNES" if console == "Snes" else console
                    raise MesenError(f"The loaded image did not start as an {label} session.")
                session.console = console
            except Exception:
                with session.lock:
                    session.stop()
                with self._registry_lock:
                    if self.sessions.get(session_id) is session:
                        self._forget_session(session)
                raise
            return self._status_for(session)
        finally:
            with self._registry_lock:
                self._starting_ids.discard(session_id)
                if not named:
                    self._default_starting = False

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
        # Callers hold this session's lock; take only the short registry lock
        # here. No path takes a session lock while holding the registry lock.
        with self._registry_lock:
            self._forget_session(session)

    def _status_for(self, session: Session) -> dict[str, Any]:
        with session.lock:
            with self._registry_lock:
                if self.sessions.get(session.id) is not session:
                    raise MesenError("The selected session was stopped. Call session_start first.")
            if not session.paused:
                try:
                    session.bridge.call("STATUS")
                except MesenError:
                    if not session.alive():
                        raise MesenError("Mesen exited; call session_start to launch another session.") from None
                    raise
            state = "paused" if session.paused else "held" if session.hold_active else "running"
            return {
                "session": session.id,
                "state": state,
                "held": session.hold_active,
                "rom_path": str(session.rom),
                "pid": session.proc.pid,
                "frame": session.bridge.last_frame,
                "console": session.console or session.bridge.console or "Snes",
            }

    def status(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Bridge-backed status for Python callers; may perform a STATUS RPC."""
        requested = (args or {}).get("session")
        with self._registry_lock:
            if requested == "*":
                sessions = [item for item in self.sessions.values() if item.alive()]
            else:
                session = self.require_session(args)
        if requested == "*":
            return {"sessions": [self._status_for(item) for item in sessions]}
        return self._status_for(session)

    def status_snapshot(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Non-blocking, cached status used by the inline MCP metadata path.

        This method never performs bridge I/O.  If the owning session lock is
        held, it still returns the last cached fields with ``busy=True`` so a
        stalled bridge RPC cannot block the stdio read loop.
        """
        requested = (args or {}).get("session")
        with self._registry_lock:
            if requested == "*":
                sessions = [item for item in self.sessions.values() if item.alive()]
            else:
                session = self.require_session(args)
                sessions = [session]
        snapshots = [self._snapshot_for(item) for item in sessions]
        if requested == "*":
            return {"sessions": snapshots}
        return snapshots[0]

    @staticmethod
    def _snapshot_for(session: Session) -> dict[str, Any]:
        acquired = session.lock.acquire(blocking=False)
        try:
            state = (
                "paused" if session.paused else
                "held" if session.hold_active else
                "running"
            )
            if not acquired:
                state = "busy"
            return {
                "session": session.id,
                "state": state,
                "held": session.hold_active,
                "busy": not acquired,
                "rom_path": str(session.rom),
                "pid": session.proc.pid,
                "frame": session.bridge.last_frame,
                "console": session.console or session.bridge.console or "Snes",
            }
        finally:
            if acquired:
                session.lock.release()

    def screenshot(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._locked_session(args) as session:
            was_paused = session.paused
            try:
                image = self._resume_and_call(session, "SCREENSHOT")
            finally:
                if was_paused:
                    self._pause_process(session)
            return {"image": image, "mimeType": "image/png"}

    def raw_screen(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Read Mesen's native console output ARGB buffer, not PNG pixels."""
        with self._locked_session(args) as session:
            return self._call_while_running(session, "RAW_SCREEN")

    def frame_export(self, args: dict[str, Any]) -> dict[str, Any]:
        """Write the current console frame as P6 inside the session state dir."""
        output_name = args.get("output_name", "frame")
        if not isinstance(output_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", output_name):
            raise MesenError("output_name must be 1-64 safe filename characters.")
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "RAW_SCREEN")
        if not isinstance(result, dict) or not isinstance(result.get("data"), str):
            raise MesenError("Mesen returned an invalid raw framebuffer.")
        width, height = result.get("width"), result.get("height")
        if (isinstance(width, bool) or not isinstance(width, int)
                or isinstance(height, bool) or not isinstance(height, int)
                or width < 1 or height < 1 or width * height > 1024 * 1024):
            raise MesenError("Mesen returned invalid framebuffer dimensions.")
        try:
            argb = base64.b64decode(result["data"], validate=True)
        except (ValueError, binascii.Error) as exc:
            raise MesenError("Mesen returned an invalid raw framebuffer payload.") from exc
        if len(argb) != width * height * 4:
            raise MesenError("Mesen raw framebuffer length did not match its dimensions.")
        rgb = bytearray(width * height * 3)
        for index in range(width * height):
            source = index * 4
            target_offset = index * 3
            rgb[target_offset:target_offset + 3] = argb[source + 1:source + 4]
        payload = f"P6\n{width} {height}\n255\n".encode("ascii") + bytes(rgb)
        if len(payload) > MAX_FRAME_BYTES:
            raise MesenError("The exported frame exceeded the configured size limit.")
        export_dir = session.state_dir / "exports"
        export_dir.mkdir(parents=True, exist_ok=True)
        output_path = export_dir / (output_name + ".p6")
        output_path.write_bytes(payload)
        return {
            "session": session.id,
            "format": "P6",
            "output_name": output_name,
            "path": str(output_path),
            "relative_path": str(Path("exports") / (output_name + ".p6")),
            "state_dir": str(session.state_dir),
            "frame": result.get("frame"),
            "capture_source": result.get("capture_source", "current_console_output"),
            "width": width,
            "height": height,
            "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "argb_sha256": result.get("sha256"),
            "note": "P6 RGB is derived from Mesen's current console-output ARGB8888 buffer; alpha is discarded.",
        }

    def runtime_info(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Read effective console/video timing and visible-area metadata."""
        with self._locked_session(args) as session:
            return self._call_while_running(session, "RUNTIME_INFO")

    def reset(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._locked_session(args) as session:
            if session.user_paused:
                raise MesenError("Resume the session before resetting.")
            try:
                result = self._call_while_running(session, "RESET")
            except (MesenError, OSError) as exc:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen did not complete the reset; session stopped.") from exc
            finally:
                self._clear_hold(session)
            session.savestates.clear()
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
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
            if command in HELD_SETUP_COMMANDS:
                return session.bridge.call(command, payload)
            if command == "INPUT":
                result = session.bridge.call(command, payload)
                session.frame_break_waiting = False
                return result
            if command == "TRACE_FRAMES":
                result = session.bridge.call(command, payload)
                session.frame_break_waiting = False
                return result
            result = session.bridge.call_after_frame_ack(command, payload)
            session.frame_break_waiting = False
            return result
        return session.bridge.call(command, payload)

    def _stream_snes_frames(self, session: Session, frames: int,
                            capture_raw: bool, capture_bundle: bool,
                            expected_start: int | None) -> dict[str, Any]:
        """Complete a bounded step at the endFrame callback, not a late CPU break."""
        def raw_result(item: dict[str, Any]) -> dict[str, Any]:
            # FRAME_SEQUENCE wraps the original PPU scalar JSON alongside
            # per-frame read bytes. Keep frame_advance's existing flat scalar
            # response and hash contract.
            response = dict(item)
            state = response.get("ppu_scalar_state")
            if isinstance(state, dict) and isinstance(state.get("scalars"), str):
                original = state["scalars"].encode("utf-8")
                try:
                    decoded = json.loads(original)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise FrameBoundaryError("Mesen returned invalid PPU scalar state.") from exc
                if not isinstance(decoded, dict):
                    raise FrameBoundaryError("Mesen returned invalid PPU scalar state.")
                response["ppu_scalar_state"] = decoded
                response["ppu_scalar_state_sha256"] = hashlib.sha256(original).hexdigest()
            return response

        if session.paused:
            _signal_owned(session.proc, signal.SIGCONT)
            session.paused = False
        stream = session.bridge.iter_frame_sequence(frames, capture_bundle, [])
        try:
            last = None
            captured = 0
            observed_start = expected_start

            def stopped_at_breakpoint(summary: dict[str, Any]) -> dict[str, Any]:
                start = observed_start if observed_start is not None else summary.get("start_frame")
                frame = summary.get("frame")
                if (not (summary.get("breakpoint_hit") or summary.get("breakpoint_hits"))
                        or type(start) is not int or type(frame) is not int
                        or not start <= frame <= start + frames
                        or summary.get("frames_captured") != captured):
                    raise FrameBoundaryError("Mesen did not complete exact end-frame advancement.")
                response = {
                    "start_frame": start, "frame": frame,
                    "frames_advanced": frame - start,
                    "breakpoint_hit": summary.get("breakpoint_hit"),
                    "breakpoint_hits": summary.get("breakpoint_hits", []),
                }
                if last is not None and last["frame"] == frame and capture_raw:
                    response.update(raw_result(last))
                    response["start_frame"] = start
                    response["frames_advanced"] = frame - start
                return response

            for index in range(frames):
                item = next(stream)
                session.frame_break_waiting = False
                if isinstance(item, dict) and "sequence_complete" in item:
                    return stopped_at_breakpoint(item)
                if not isinstance(item, dict):
                    raise FrameBoundaryError("Mesen returned an invalid frame-advance response.")
                if item.get("capture_source") != "end_frame":
                    raise FrameBoundaryError("Mesen returned a raw frame from the wrong capture boundary.")
                if capture_bundle and not item.get("end_frame_bundle"):
                    raise FrameBoundaryError("Mesen omitted the requested atomic end-frame memory bundle.")
                if observed_start is None:
                    observed_start = item.get("start_frame")
                if (type(observed_start) is not int or
                        item.get("start_frame") != observed_start + index
                        or item.get("frame") != observed_start + index + 1):
                    raise FrameBoundaryError("Mesen end-frame capture does not match the requested frame index.")
                last = item
                captured += 1
            if last is None or observed_start is None:
                raise FrameBoundaryError("Mesen returned an invalid frame-advance response.")
            summary = next(stream)
            if isinstance(summary, dict) and (
                summary.get("breakpoint_hit") or summary.get("breakpoint_hits")
            ):
                return stopped_at_breakpoint(summary)
            if (not isinstance(summary, dict) or summary.get("sequence_complete") is not True
                    or summary.get("frames_captured") != frames
                    or summary.get("frame") != observed_start + frames
                    or summary.get("breakpoint_hit") or summary.get("breakpoint_hits")):
                raise FrameBoundaryError("Mesen did not complete exact end-frame advancement.")
            if capture_raw:
                return {**raw_result(last), "start_frame": observed_start, "frames_advanced": frames}
            return {"start_frame": observed_start, "frame": last["frame"], "frames_advanced": frames}
        finally:
            stream.close()

    @staticmethod
    def _clear_hold(session: Session) -> None:
        """Execution requests release the pre-first-frame hold in the bridge."""
        session.hold_active = False

    def cpu_state(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        cpu_type = args.get("cpu_type")
        if cpu_type is not None and (not isinstance(cpu_type, str) or cpu_type not in CPU_TYPES):
            raise MesenError(f"cpu_type must be one of: {', '.join(sorted(CPU_TYPES))}.")
        with self._locked_session(args) as session:
            state = self._call_while_running(session, "CPU_STATE", cpu_type or "")
            if not isinstance(state, dict):
                raise MesenError("Mesen returned an invalid CPU state.")
            return {
                "cpu": cpu_type or ("main" if session.console != "Snes" else "snes"),
                "console": session.console,
                "registers": state,
            }

    def memory_read(self, args: dict[str, Any]) -> dict[str, Any]:
        address = args.get("address")
        length = args.get("length", 16)
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFF:
            raise MesenError("address must be an integer from 0 to 0xFFFFFF.")
        if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_MEMORY_READ:
            raise MesenError(f"length must be an integer from 1 to {MAX_MEMORY_READ}.")
        with self._locked_session(args) as session:
            memory_type = self._check_memory_type(args, session)
            result = self._call_while_running(
                session, "MEMORY_READ", f"{memory_type}\t{address}\t{length}"
            )
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid memory response.")
            return result

    def memory_dump(self, args: dict[str, Any]) -> dict[str, Any]:
        address = args.get("address", 0)
        length = args.get("length")
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFF:
            raise MesenError("address must be an integer from 0 to 0xFFFFFF.")
        if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_MEMORY_DUMP:
            raise MesenError(f"length must be an integer from 1 to {MAX_MEMORY_DUMP}.")
        with self._locked_session(args) as session:
            memory_type = self._check_memory_type(args, session)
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
        with self._locked_session(args) as session:
            self._require_console(session, "graphics_extract", "Snes")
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

    def sound_extract(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            self._require_console(session, "sound_extract", "Snes")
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
            if entry + 3 >= len(ram):
                continue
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
        address = args.get("address")
        length = args.get("length", 1)
        access = args.get("access", "write")
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFF:
            raise MesenError("address must be an integer from 0 to 0xFFFFFF.")
        if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_WATCH_RANGE:
            raise MesenError(f"length must be an integer from 1 to {MAX_WATCH_RANGE}.")
        if not isinstance(access, str) or access not in {"read", "write", "exec"}:
            raise MesenError("access must be read, write, or exec.")
        with self._locked_session(args) as session:
            memory_type = self._check_memory_type(args, session)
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

    def watch_list(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "WATCH_LIST")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid watch list.")
            return result

    def watch_drain(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        output_name = args.get("output_name", "watch-events")
        if not isinstance(output_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", output_name):
            raise MesenError("output_name must be 1-64 safe filename characters.")
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "WATCH_DRAIN")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid watch drain response.")
            session_id = session.id
            state_dir = session.state_dir
        export_dir = state_dir / "watch-exports"
        export_dir.mkdir(parents=True, exist_ok=True)
        target = export_dir / (output_name + ".json")
        payload = {
            "session": session_id,
            "events": result.get("events", []),
            "dropped_events": result.get("dropped_events", 0),
            "drained": result.get("drained", len(result.get("events", []))),
            "watches": result.get("watches", []),
            "capacity": result.get("capacity"),
        }
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        temp = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            with open(temp, "xb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
        finally:
            if temp.exists():
                temp.unlink()
        return {
            "session": session_id,
            "path": str(target),
            "drained": payload["drained"],
            "dropped_events": payload["dropped_events"],
            "watches": payload["watches"],
            "capacity": payload["capacity"],
            "sha256": hashlib.sha256(encoded).hexdigest(),
            "note": "Drained watch events were written inside the server-owned session state directory.",
        }

    def watch_clear(self, args: dict[str, Any]) -> dict[str, Any]:
        watch_id = args.get("watch_id", "*")
        if not isinstance(watch_id, str) or (watch_id != "*" and not watch_id.startswith("w")):
            raise MesenError("watch_id must be a watch id returned by watch_add.")
        with self._locked_session(args) as session:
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
        port = args.get("port", 0)
        subport = args.get("subport", 0)
        if not isinstance(buttons, list) or not buttons:
            raise MesenError("buttons must be a non-empty list of controller button names.")
        if len(set(buttons)) != len(buttons):
            raise MesenError("buttons must not contain duplicates.")
        if isinstance(frames, bool) or not isinstance(frames, int) or not 1 <= frames <= MAX_INPUT_FRAMES:
            raise MesenError(f"duration_frames must be an integer from 1 to {MAX_INPUT_FRAMES}.")
        for label, value, maximum in (("port", port, 5), ("subport", subport, 7)):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
                raise MesenError(f"{label} must be an integer from 0 to {maximum}.")
        with self._locked_session(args) as session:
            allowed = BUTTONS_BY_CONSOLE.get(session.console, BUTTONS)
            if len(buttons) > len(allowed) or any(
                not isinstance(button, str) or button not in allowed for button in buttons
            ):
                raise MesenError(f"Supported {session.console} buttons: {', '.join(allowed)}.")
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before sending input.")
            expected_start = session.bridge.last_frame if session.paused or session.hold_active else None
            payload = f"{frames}\t{','.join(allowed[b] for b in buttons)}"
            if port or subport:
                payload += f"\t{port}\t{subport}"
            try:
                result = self._resume_and_call(session, "INPUT", payload)
                self._clear_hold(session)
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
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen returned an invalid controller-input completion response.")
            start_frame = result.get("start_frame")
            if (type(start_frame) is not int or
                    (expected_start is not None and start_frame != expected_start) or
                    result.get("frame") != start_frame + frames):
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen controller input did not advance exact consecutive frames; session stopped.")
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
            return {
                "buttons": buttons,
                "duration_frames": frames,
                "port": port,
                "subport": subport,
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
        reset = args.get("reset", False)
        if not isinstance(reset, bool):
            raise MesenError("reset must be a boolean.")
        with self._locked_session(args) as session:
            if capture_raw:
                self._require_console(session, "raw frame capture", "Snes")
            if capture_bundle:
                self._require_console(session, "capture_bundle", "Snes")
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before advancing frames.")
            expected_start = session.bridge.last_frame if session.paused or session.hold_active else None
            try:
                if not capture_raw:
                    command = "FRAME_ADVANCE"
                elif capture_bundle:
                    command = "FRAME_ADVANCE_END_FRAME_BUNDLE"
                elif capture_mode == "end_frame":
                    command = "FRAME_ADVANCE_END_FRAME"
                else:
                    command = "FRAME_ADVANCE_CAPTURE"
                if reset:
                    # Mesen's reset leaves the test runner running; issuing
                    # emu.reset() and emu.step() in one Lua request does not
                    # arm a reliable code-break. Perform the reset first,
                    # then start an ordinary exact frame step.
                    self._resume_and_call(session, "RESET")
                    session.savestates.clear()
                    expected_start = session.bridge.last_frame
                    session.frame_break_waiting = True
                if (session.console == "Snes" and
                        (not capture_raw or capture_mode == "end_frame")):
                    result = self._stream_snes_frames(
                        session, frames, capture_raw, capture_bundle, expected_start
                    )
                else:
                    result = self._resume_and_call(session, command, str(frames))
                self._clear_hold(session)
            except FrameBoundaryError:
                self._discard_unresponsive_session(session)
                raise
            except (MesenError, OSError, StopIteration) as exc:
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
            hit = bool(result.get("breakpoint_hit") or result.get("breakpoint_hits"))
            if result.get("frames_advanced") != frames and not hit:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen did not advance the requested number of frames.")
            if capture_raw and not hit and result.get("capture_source") != capture_mode:
                self._discard_unresponsive_session(session)
                raise MesenError(
                    "Mesen returned a raw frame from the wrong capture boundary; "
                    "reference frame must not be used for parity."
                )
            if capture_raw and capture_mode == "end_frame" and not hit and (
                result.get("frame") != result.get("start_frame", -1) + frames
            ):
                self._discard_unresponsive_session(session)
                raise MesenError(
                    "Mesen end-frame capture does not match the requested frame index."
                )
            if capture_bundle and not hit and not result.get("end_frame_bundle"):
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen omitted the requested atomic end-frame memory bundle.")
            if not hit and (
                (expected_start is not None and result.get("start_frame") != expected_start)
                or type(result.get("start_frame")) is not int
                or result.get("frame") != result["start_frame"] + frames
            ):
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen did not advance exact consecutive frames; session stopped.")
            # codeBreak pauses Mesen internally and the Lua callback waits for
            # this acknowledgement. Stop the owned process before returning so
            # callers observe a stable frame until the next control operation.
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
            if reset or hit:
                return {**result, "reset": reset, "breakpoint_stopped": hit}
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
        with self._locked_session(args) as session:
            self._require_console(session, "trace_frames", "Snes")
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before tracing frames.")
            expected_start = session.bridge.last_frame if session.paused or session.hold_active else None
            try:
                result = self._resume_and_call(
                    session, "TRACE_FRAMES", f"{frames}\t{x_address}\t{y_address}\t{sprite_slot}"
                )
                self._clear_hold(session)
            except (MesenError, OSError) as exc:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen failed to finish the per-frame trace; session stopped.") from exc
            samples = result.get("samples") if isinstance(result, dict) else None
            start_frame = result.get("start_frame") if isinstance(result, dict) else None
            if (type(start_frame) is not int or
                    result.get("frames_advanced") != frames or
                    (expected_start is not None and start_frame != expected_start) or
                    result.get("frame") != start_frame + frames or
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

    def savestate_create(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            self._require_console(session, "savestate_create", "Snes")
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before creating a save state.")
            if len(session.savestates) >= MAX_SAVESTATES:
                raise MesenError(f"At most {MAX_SAVESTATES} save states may be retained per session.")
            state_id = f"s{session.next_savestate_id}"
            try:
                result = self._resume_and_call(session, "SAVESTATE_CREATE", state_id)
            except (MesenError, OSError) as exc:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen did not complete save-state creation; session stopped.") from exc
            if not isinstance(result, dict) or result.get("savestate_id") != state_id:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen returned an invalid save-state response.")
            session.savestates.add(state_id)
            session.next_savestate_id += 1
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
            return result

    def savestate_restore(self, args: dict[str, Any]) -> dict[str, Any]:
        state_id = args.get("savestate_id")
        if not isinstance(state_id, str):
            raise MesenError("savestate_id must be returned by savestate_create.")
        with self._locked_session(args) as session:
            self._require_console(session, "savestate_restore", "Snes")
            if state_id not in session.savestates:
                raise MesenError(f"Unknown save-state id: {state_id}")
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before restoring a save state.")
            try:
                result = self._resume_and_call(session, "SAVESTATE_RESTORE", state_id)
            except (MesenError, OSError) as exc:
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen did not complete save-state restore; session stopped.") from exc
            if not isinstance(result, dict):
                self._discard_unresponsive_session(session)
                raise MesenError("Mesen returned an invalid save-state restore response.")
            _signal_owned(session.proc, signal.SIGSTOP)
            session.paused = True
            session.frame_break_waiting = True
            return result

    @staticmethod
    def _cdl_summary(
        raw: bytes,
        memory_type: str,
        offset: int,
        retain_entries: int | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int], int]:
        entries: list[dict[str, Any]] = []
        ranges: list[dict[str, Any]] = []
        ranges_truncated = 0
        counts = {
            "coveredBytes": 0, "codeBytes": 0, "dataBytes": 0,
            "jumpTargetBytes": 0, "subEntryPointBytes": 0, "drawnBytes": 0,
        }
        for index, value in enumerate(raw):
            address = offset + index
            chr_flag = memory_type == "nesChrRom"
            flags: dict[str, Any] = {"raw": value}
            if chr_flag:
                drawn = bool(value & 0x01)
                flags["drawn"] = drawn
                classification = "drawn" if drawn else "unknown"
                jump = sub = False
                counts["drawnBytes"] += int(drawn)
            else:
                code = bool(value & 0x01)
                data = bool(value & 0x02)
                jump = bool(value & 0x04)
                sub = bool(value & 0x08)
                flags.update({
                    "code": code, "data": data,
                    "jumpTarget": jump, "subEntryPoint": sub,
                })
                if code and data:
                    classification = "code+data"
                elif code:
                    classification = "code"
                elif data:
                    classification = "data"
                else:
                    classification = "unknown"
                counts["codeBytes"] += int(code)
                counts["dataBytes"] += int(data)
                counts["jumpTargetBytes"] += int(jump)
                counts["subEntryPointBytes"] += int(sub)
            counts["coveredBytes"] += int(value != 0)
            if retain_entries is None or len(entries) < retain_entries:
                entries.append({"address": address, **flags})
            key = (classification, jump, sub)
            if ranges and ranges[-1]["_key"] == key:
                ranges[-1]["end"] = address
            elif len(ranges) < MAX_CDL_RANGES:
                ranges.append({
                    "_key": key, "start": address, "end": address,
                    "classification": classification,
                    "jumpTarget": jump, "subEntryPoint": sub,
                })
            else:
                ranges_truncated += 1
        public_ranges = [
            {key: value for key, value in item.items() if key != "_key"}
            for item in ranges
        ]
        return entries, public_ranges, counts, ranges_truncated

    def _cdl_default_memory(self, session: Session) -> str:
        return {
            "Snes": "snesPrgRom", "Nes": "nesPrgRom",
            "PcEngine": "pcePrgRom", "Gba": "gbaPrgRom",
        }.get(session.console, "snesPrgRom")

    def cdl_start(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            self._call_while_running(session, "CDL_START")
            session.cdl_active = True
            return {
                "session": session.id, "active": True,
                "note": "Mesen records CDL data continuously; this marks the coverage window as active.",
            }

    def cdl_stop(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            self._call_while_running(session, "CDL_STOP")
            session.cdl_active = False
            return {"session": session.id, "active": False}

    def cdl_get(self, args: dict[str, Any]) -> dict[str, Any]:
        offset = args.get("offset", 0)
        length = args.get("length", 256)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0 or offset > 0xFFFFFF:
            raise MesenError("offset must be an integer from 0 to 0xFFFFFF.")
        if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_CDL_BYTES:
            raise MesenError(f"length must be an integer from 1 to {MAX_CDL_BYTES}.")
        with self._locked_session(args) as session:
            memory_type = args.get("memory_type") or self._cdl_default_memory(session)
            if not isinstance(memory_type, str) or memory_type not in CDL_MEMORY_TYPES:
                raise MesenError(f"memory_type must be one of: {', '.join(sorted(CDL_MEMORY_TYPES))}.")
            result = self._call_while_running(
                session, "CDL_DUMP", f"{memory_type}\t{offset}\t{length}"
            )
            if not isinstance(result, dict) or not isinstance(result.get("data"), str):
                raise MesenError("Mesen returned an invalid CDL response.")
            raw = base64.b64decode(result["data"], validate=True)
            if len(raw) != length:
                raise MesenError("Mesen CDL response length did not match the request.")
            entries, ranges, counts, ranges_truncated = self._cdl_summary(
                raw, memory_type, offset, MAX_CDL_ENTRIES
            )
            return {
                "session": session.id, "memory_type": memory_type,
                "offset": offset, "length": len(raw), "active": session.cdl_active,
                "entries": entries, "counts": counts,
                "entries_truncated": len(raw) - len(entries),
                "summary_ranges": ranges,
                "summary_ranges_truncated": ranges_truncated,
                "sample_ranges": [item for item in ranges if item["classification"] != "unknown"][:12],
                "note": "CDL flags are emulator-collected metadata, not proof of executed instructions.",
            }

    def cdl_export(self, args: dict[str, Any]) -> dict[str, Any]:
        output_name = args.get("output_name", "cdl")
        if not isinstance(output_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", output_name):
            raise MesenError("output_name must be 1-64 safe filename characters.")
        with self._locked_session(args) as session:
            memory_type = args.get("memory_type") or self._cdl_default_memory(session)
            if not isinstance(memory_type, str) or memory_type not in CDL_MEMORY_TYPES:
                raise MesenError(f"memory_type must be one of: {', '.join(sorted(CDL_MEMORY_TYPES))}.")
            info = self._call_while_running(session, "CDL_SIZE", memory_type)
            if not isinstance(info, dict) or not isinstance(info.get("size"), int):
                raise MesenError("Mesen returned an invalid CDL region size.")
            total = info["size"]
            if not 1 <= total <= 16 * 1024 * 1024:
                raise MesenError("The CDL region exceeds the configured export limit.")
            chunks: list[bytes] = []
            for start in range(0, total, MAX_CDL_BYTES):
                part = self._call_while_running(
                    session, "CDL_DUMP",
                    f"{memory_type}\t{start}\t{min(MAX_CDL_BYTES, total - start)}",
                )
                if not isinstance(part, dict) or not isinstance(part.get("data"), str):
                    raise MesenError("Mesen returned an invalid CDL export chunk.")
                block = base64.b64decode(part["data"], validate=True)
                if len(block) != min(MAX_CDL_BYTES, total - start):
                    raise MesenError("Mesen CDL export chunk had the wrong length.")
                chunks.append(block)
            session_id = session.id
            state_dir = session.state_dir
            active = session.cdl_active
        # Summarisation, encoding, and file I/O must not hold the session
        # lock: CDL regions can be many MiB and are not bridge state.
        raw = b"".join(chunks)
        _, ranges, counts, ranges_truncated = self._cdl_summary(raw, memory_type, 0, 0)
        export_dir = (state_dir / "cdl-exports")
        export_dir.mkdir(parents=True, exist_ok=True)
        target = export_dir / (output_name + ".json")
        payload = {
            "memoryType": memory_type, "memorySize": total,
            "flagsBase64": base64.b64encode(raw).decode("ascii"),
            "summary": ranges, "summaryRangesTruncated": ranges_truncated,
            "counts": counts,
        }
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        temp = target.with_name(
            f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            with open(temp, "xb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
        finally:
            if temp.exists():
                temp.unlink()
        return {
            "session": session_id, "memory_type": memory_type,
            "memory_size": total, "path": str(target), "active": active,
            "sha256": hashlib.sha256(encoded).hexdigest(),
            "counts": counts, "summary_ranges": len(ranges),
            "summary_ranges_truncated": ranges_truncated,
            "note": "This file is written only inside the server-owned Mesen state directory.",
        }

    def console_state(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "CONSOLE_STATE")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid console state.")
            return {"session": session.id, "console": session.console, "state": result}

    def frame_sequence_capture(self, args: dict[str, Any]) -> dict[str, Any]:
        frames = args.get("frames")
        if isinstance(frames, bool) or not isinstance(frames, int) or not 1 <= frames <= MAX_INPUT_FRAMES:
            raise MesenError(f"frames must be an integer from 1 to {MAX_INPUT_FRAMES}.")
        capture_raw = args.get("capture_raw", False)
        capture_bundle = args.get("capture_bundle", False)
        include_ppu_scalars = args.get("include_ppu_scalars", True)
        memory_reads = args.get("memory_reads", [])
        output_name = args.get("output_name", "frame-sequence")
        if not isinstance(capture_raw, bool):
            raise MesenError("capture_raw must be a boolean.")
        if not isinstance(capture_bundle, bool):
            raise MesenError("capture_bundle must be a boolean.")
        if capture_bundle and not capture_raw:
            raise MesenError("capture_bundle requires capture_raw=true.")
        if not isinstance(include_ppu_scalars, bool):
            raise MesenError("include_ppu_scalars must be a boolean.")
        if not isinstance(output_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", output_name):
            raise MesenError("output_name must be 1-64 safe filename characters.")
        if not isinstance(memory_reads, list) or len(memory_reads) > 16:
            raise MesenError("memory_reads must be a list of at most 16 read specs.")
        normalized_reads = []
        for item in memory_reads:
            if not isinstance(item, dict):
                raise MesenError("each memory_reads entry must be an object.")
            mt = item.get("memory_type")
            addr = item.get("address")
            length = item.get("length", 16)
            label = item.get("label")
            if not isinstance(mt, str):
                raise MesenError("memory_reads[].memory_type must be a string.")
            if isinstance(addr, bool) or not isinstance(addr, int) or not 0 <= addr <= 0xFFFFFF:
                raise MesenError("memory_reads[].address must be an integer from 0 to 0xFFFFFF.")
            if isinstance(length, bool) or not isinstance(length, int) or not 1 <= length <= MAX_MEMORY_READ:
                raise MesenError(f"memory_reads[].length must be an integer from 1 to {MAX_MEMORY_READ}.")
            if label is not None and (not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", label)):
                raise MesenError("memory_reads[].label must be 1-32 safe characters when provided.")
            normalized_reads.append({"memory_type": mt, "address": addr, "length": length, "label": label})

        with self._locked_session(args) as session:
            self._require_console(session, "frame sequence capture", "Snes")
            if capture_raw:
                self._require_console(session, "raw frame capture", "Snes")
            if capture_bundle:
                self._require_console(session, "capture_bundle", "Snes")
            for item in normalized_reads:
                self._check_memory_type({"memory_type": item["memory_type"]}, session)
            if session.paused and session.user_paused:
                raise MesenError("Resume the session before capturing a frame sequence.")

            session_id = session.id
            state_dir = session.state_dir
            console = session.console
            out_dir = state_dir / "frame-sequences" / output_name
            out_dir.mkdir(parents=True, exist_ok=True)
            manifest = {
                "session": session_id,
                "console": console,
                "output_name": output_name,
                "frames_requested": frames,
                "capture_raw": capture_raw,
                "capture_bundle": capture_bundle,
                "include_ppu_scalars": include_ppu_scalars,
                "memory_reads": normalized_reads,
                "frames": [],
            }
            expected_start = session.bridge.last_frame if session.paused or session.hold_active else None
            stream = None
            try:
                if session.paused:
                    _signal_owned(session.proc, signal.SIGCONT)
                    session.paused = False
                stream = session.bridge.iter_frame_sequence(
                    frames, capture_bundle, normalized_reads
                )
                summary = None
                for index in range(frames):
                    result = next(stream)
                    session.frame_break_waiting = False
                    self._clear_hold(session)
                    if not isinstance(result, dict):
                        raise MesenError("Mesen returned an invalid frame-advance response.")
                    if "sequence_complete" in result:
                        if not (result.get("breakpoint_hit") or result.get("breakpoint_hits")):
                            raise MesenError("Mesen ended the frame sequence before all captures arrived.")
                        summary = result
                        manifest["stopped_early"] = True
                        manifest["stop_reason"] = "breakpoint"
                        manifest["breakpoint_hit"] = result.get("breakpoint_hit")
                        break
                    hit = bool(result.get("breakpoint_hit") or result.get("breakpoint_hits"))
                    if result.get("frames_advanced") != 1 and not hit:
                        raise MesenError("Mesen did not advance the requested number of frames.")
                    if capture_raw and result.get("capture_source") != "end_frame":
                        raise MesenError("Mesen returned a raw frame from the wrong capture boundary.")
                    start_frame = result.get("start_frame")
                    end_frame = result.get("frame")
                    if start_frame is None or end_frame is None:
                        raise MesenError("Mesen returned missing frame metadata.")
                    if expected_start is not None and start_frame != expected_start:
                        raise MesenError(
                            f"Non-consecutive frame sequence at index {index}: expected start_frame {expected_start}, got {start_frame}"
                        )
                    if not hit and end_frame != start_frame + 1:
                        raise MesenError(
                            f"Non-consecutive frame sequence at index {index}: frame {end_frame} != start_frame+1"
                        )
                    record: dict[str, Any] = {
                        "index": index,
                        "start_frame": result.get("start_frame"),
                        "frame": result.get("frame"),
                        "frames_advanced": result.get("frames_advanced"),
                        "breakpoint_hit": result.get("breakpoint_hit"),
                        "breakpoint_stopped": hit,
                    }
                    # capture hashes/artifacts
                    if capture_raw:
                        raw = None
                        if isinstance(result.get("argb"), (bytes, bytearray)):
                            raw = bytes(result["argb"])
                        elif isinstance(result.get("data"), str):
                            # bridge may return base64 field named data; keep bounded handling
                            try:
                                raw = base64.b64decode(result["data"], validate=True)
                            except Exception:
                                raw = None
                        if raw is not None:
                            record["raw_argb_sha256"] = hashlib.sha256(raw).hexdigest()
                            record["raw_argb_bytes"] = len(raw)
                            raw_path = out_dir / f"frame_{index:04d}.argb"
                            raw_path.write_bytes(raw)
                            record["raw_argb_path"] = str(raw_path)
                        record["raw_format"] = result.get("format")
                        record["width"] = result.get("width")
                        record["height"] = result.get("height")
                        record["cpu_pc"] = result.get("cpu_pc")
                        if isinstance(result.get("sha256"), str):
                            record["raw_reported_sha256"] = result["sha256"]
                    if capture_bundle and isinstance(result.get("end_frame_bundle"), dict):
                        bundle_meta = {}
                        for key, value in result["end_frame_bundle"].items():
                            if not isinstance(value, dict):
                                continue
                            b64 = value.get("data_base64", value.get("base64"))
                            if isinstance(b64, str):
                                blob = base64.b64decode(b64, validate=True)
                                bpath = out_dir / f"frame_{index:04d}_{key}.bin"
                                bpath.write_bytes(blob)
                                bundle_meta[key] = {
                                    "path": str(bpath),
                                    "bytes": len(blob),
                                    "sha256": hashlib.sha256(blob).hexdigest(),
                                    "start": value.get("start"),
                                    "memory_type": value.get("memory_type"),
                                }
                            else:
                                # keep bounded metadata when bridge doesn't inline bytes
                                bundle_meta[key] = {k: v for k, v in value.items() if k in ("sha256", "bytes", "start", "memory_type")}
                        record["bundle"] = bundle_meta
                    # optional ppu scalars
                    if include_ppu_scalars and session.console == "Snes":
                        state = result.get("ppu_scalar_state", {})
                        scalars = json.loads(state.get("scalars", "{}"))
                        record["ppu_frameCount"] = scalars.get("ppu.frameCount")
                        record["ppu_scanline"] = scalars.get("ppu.scanline")
                        record["ppu_cycle"] = scalars.get("ppu.cycle")
                    # memory reads
                    if normalized_reads:
                        reads_out = []
                        hex_reads = result.get("ppu_scalar_state", {}).get("reads", [])
                        if not isinstance(hex_reads, list) or len(hex_reads) != len(normalized_reads):
                            raise MesenError("Mesen omitted frame-aligned memory reads.")
                        for spec, hex_value in zip(normalized_reads, hex_reads, strict=True):
                            data = bytes.fromhex(hex_value)
                            if len(data) != spec["length"]:
                                raise MesenError("Mesen returned an invalid frame-aligned memory read.")
                            entry = {
                                "label": spec.get("label"),
                                "memory_type": spec["memory_type"],
                                "address": spec["address"],
                                "length": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(),
                            }
                            if len(data) <= 64:
                                entry["base64"] = base64.b64encode(data).decode("ascii")
                            else:
                                mpath = out_dir / f"frame_{index:04d}_{spec.get('label') or spec['memory_type']}_{spec['address']}.bin"
                                mpath.write_bytes(data)
                                entry["path"] = str(mpath)
                            reads_out.append(entry)
                        record["memory_reads"] = reads_out

                    manifest["frames"].append(record)
                    expected_start = result.get("frame")
                    if hit:
                        manifest["stopped_early"] = True
                        manifest["stop_reason"] = "breakpoint"
                        break
                if summary is None:
                    summary = next(stream)
                if (not isinstance(summary, dict)
                        or summary.get("frames_captured") != len(manifest["frames"])
                        or (not manifest.get("stopped_early")
                            and (summary.get("sequence_complete") is not True
                                 or summary.get("frame") != expected_start))):
                    raise MesenError("Mesen did not complete a consecutive end-frame sequence.")
                _signal_owned(session.proc, signal.SIGSTOP)
                session.paused = True
                session.frame_break_waiting = True
            except (MesenError, OSError, StopIteration, ValueError, TypeError) as exc:
                manifest["error"] = str(exc)
                # persist manifest before re-raising
                manifest_path = out_dir / "manifest.json"
                manifest_path.write_text(json.dumps(manifest, indent=2))
                self._discard_unresponsive_session(session)
                raise
            finally:
                if stream is not None:
                    stream.close()

            manifest["complete"] = not manifest.get("stopped_early") and len(manifest["frames"]) == frames
            manifest_path = out_dir / "manifest.json"
            manifest_encoded = json.dumps(manifest, indent=2).encode("utf-8")
            manifest_path.write_bytes(manifest_encoded)
            # bounded response
            return {
                "session": session_id,
                "output_dir": str(out_dir),
                "manifest_path": str(manifest_path),
                "manifest_sha256": hashlib.sha256(manifest_encoded).hexdigest(),
                "frames_requested": frames,
                "frames_captured": len(manifest["frames"]),
                "complete": manifest["complete"],
                "stopped_early": manifest.get("stopped_early", False),
                "first_frame": manifest["frames"][0]["frame"] if manifest["frames"] else None,
                "last_frame": manifest["frames"][-1]["frame"] if manifest["frames"] else None,
                "frame_indexes": [f["frame"] for f in manifest["frames"]],
                "note": "Per-frame artifacts and full manifest were written inside the server-owned session state directory.",
            }


    def rom_info(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "ROM_INFO")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid ROM info response.")
            return {
                "session": session.id, "configured_rom_path": str(session.rom),
                "console": session.console, "rom_info": result,
            }

    def input_set(self, args: dict[str, Any]) -> dict[str, Any]:
        port = args.get("port", 0)
        subport = args.get("subport", 0)
        buttons = args.get("buttons", {})
        for label, value, maximum in (("port", port, 5), ("subport", subport, 7)):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
                raise MesenError(f"{label} must be an integer from 0 to {maximum}.")
        if not isinstance(buttons, dict):
            raise MesenError("buttons must be an object mapping button names to booleans.")
        with self._locked_session(args) as session:
            allowed = BUTTONS_BY_CONSOLE.get(session.console, BUTTONS)
            if any(not isinstance(key, str) or key not in allowed for key in buttons):
                raise MesenError(f"Supported {session.console} buttons: {', '.join(allowed)}.")
            if any(not isinstance(value, bool) for value in buttons.values()):
                raise MesenError("button values must be booleans.")
            active = ",".join(allowed[key] for key, value in buttons.items() if value)
            result = self._call_while_running(
                session, "INPUT_SET", f"{port}\t{subport}\t{active}"
            )
            session.input_latches[(port, subport)] = {
                key: value for key, value in buttons.items() if value
            }
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid input latch response.")
            return {"session": session.id, **result}

    def input_get(self, args: dict[str, Any]) -> dict[str, Any]:
        port = args.get("port", 0)
        subport = args.get("subport", 0)
        for label, value, maximum in (("port", port, 5), ("subport", subport, 7)):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
                raise MesenError(f"{label} must be an integer from 0 to {maximum}.")
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "INPUT_GET", f"{port}\t{subport}")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid input state response.")
            return {"session": session.id, **result}

    def breakpoint_add(self, args: dict[str, Any]) -> dict[str, Any]:
        address = args.get("address")
        length = args.get("length", 1)
        access = args.get("access", "exec")
        cpu_type = args.get("cpu_type", "")
        for label, value, maximum in (("address", address, 0xFFFFFF), ("length", length, MAX_BREAKPOINT_RANGE)):
            minimum = 1 if label == "length" else 0
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise MesenError(f"{label} must be an integer from {minimum} to {maximum}.")
        if not isinstance(access, str) or access not in {"read", "write", "exec"}:
            raise MesenError("access must be read, write, or exec.")
        if cpu_type and (not isinstance(cpu_type, str) or cpu_type not in CPU_TYPES):
            raise MesenError(f"cpu_type must be one of: {', '.join(sorted(CPU_TYPES))}.")
        with self._locked_session(args) as session:
            memory_type = self._check_memory_type(args, session)
            if len(session.breakpoints) >= MAX_BREAKPOINTS:
                raise MesenError(f"At most {MAX_BREAKPOINTS} breakpoints may be active.")
            breakpoint_id = f"b{session.next_breakpoint_id}"
            session.next_breakpoint_id += 1
            result = self._call_while_running(
                session, "BREAKPOINT_ADD",
                f"{breakpoint_id}\t{memory_type}\t{address}\t{length}\t{access}\t{cpu_type or ''}",
            )
            if not isinstance(result, dict) or result.get("breakpoint_id") != breakpoint_id:
                raise MesenError("Mesen returned an invalid breakpoint response.")
            session.breakpoints[breakpoint_id] = {
                "memory_type": memory_type, "address": address,
                "length": length, "access": access, "cpu_type": cpu_type,
            }
            return {"session": session.id, **result}

    def breakpoint_list(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "BREAKPOINT_LIST")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid breakpoint list.")
            return {"session": session.id, **result}

    def breakpoint_clear(self, args: dict[str, Any]) -> dict[str, Any]:
        breakpoint_id = args.get("breakpoint_id", "*")
        if not isinstance(breakpoint_id, str) or (
            breakpoint_id != "*" and not re.fullmatch(r"b\d+", breakpoint_id)
        ):
            raise MesenError("breakpoint_id must be a breakpoint id returned by breakpoint_add.")
        with self._locked_session(args) as session:
            if breakpoint_id != "*" and breakpoint_id not in session.breakpoints:
                raise MesenError(f"Unknown breakpoint id: {breakpoint_id}")
            result = self._call_while_running(session, "BREAKPOINT_CLEAR", breakpoint_id)
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid breakpoint clear response.")
            if breakpoint_id == "*":
                session.breakpoints.clear()
            else:
                session.breakpoints.pop(breakpoint_id, None)
            return {"session": session.id, **result}

    def trace_start(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        cpu_type = args.get("cpu_type", "")
        if cpu_type and (not isinstance(cpu_type, str) or cpu_type not in CPU_TYPES):
            raise MesenError(f"cpu_type must be one of: {', '.join(sorted(CPU_TYPES))}.")
        with self._locked_session(args) as session:
            if len(session.traces) >= MAX_GENERIC_TRACES:
                raise MesenError(f"At most {MAX_GENERIC_TRACES} generic traces may be active per session.")
            result = self._call_while_running(session, "TRACE_START", cpu_type or "")
            if not isinstance(result, dict) or not isinstance(result.get("trace_id"), str):
                raise MesenError("Mesen returned an invalid trace start response.")
            session.traces[result["trace_id"]] = dict(result)
            return {"session": session.id, **result}

    def trace_stop(self, args: dict[str, Any]) -> dict[str, Any]:
        trace_id = args.get("trace_id")
        if not isinstance(trace_id, str) or not re.fullmatch(r"t\d+", trace_id):
            raise MesenError("trace_id must be a trace id returned by trace_start.")
        with self._locked_session(args) as session:
            if trace_id not in session.traces:
                raise MesenError(f"Unknown trace id: {trace_id}")
            result = self._call_while_running(session, "TRACE_STOP", trace_id)
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid trace stop response.")
            session.traces.pop(trace_id, None)
            return {"session": session.id, **result}

    def trace_list(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = args or {}
        with self._locked_session(args) as session:
            result = self._call_while_running(session, "TRACE_LIST")
            if not isinstance(result, dict):
                raise MesenError("Mesen returned an invalid trace list.")
            return {"session": session.id, **result}

    def memory_write(self, args: dict[str, Any]) -> dict[str, Any]:
        self._require_writes()
        values = args.get("bytes")
        address = args.get("address")
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFFFF:
            raise MesenError("address must be an integer from 0 to 0xFFFFFF.")
        if (not isinstance(values, list) or not 1 <= len(values) <= MAX_MEMORY_WRITE or
                any(isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 255
                    for item in values)):
            raise MesenError(f"bytes must be 1-{MAX_MEMORY_WRITE} integers from 0 to 255.")
        with self._locked_session(args) as session:
            memory_type = self._check_memory_type(args, session)
            result = self._call_while_running(
                session, "MEMORY_WRITE",
                f"{memory_type}\t{address}\t{','.join(str(item) for item in values)}",
            )
            if not isinstance(result, dict) or result.get("written") is not True:
                raise MesenError("Mesen returned an invalid memory write response.")
            return {
                "session": session.id, **result,
                "mutated": True, "write_opt_in": "MESEN_ALLOW_WRITES=1",
            }

    def cpu_state_set(self, args: dict[str, Any]) -> dict[str, Any]:
        self._require_writes()
        cpu_type = args.get("cpu_type", "")
        state = args.get("state")
        if cpu_type and (not isinstance(cpu_type, str) or cpu_type not in CPU_TYPES):
            raise MesenError(f"cpu_type must be one of: {', '.join(sorted(CPU_TYPES))}.")
        if not isinstance(state, dict) or not state:
            raise MesenError("state must be a non-empty object of register values.")
        assignments = []
        for key, value in state.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", key):
                raise MesenError("register names must be alphanumeric identifiers.")
            if isinstance(value, bool):
                text = "true" if value else "false"
            elif isinstance(value, int) and not isinstance(value, bool):
                text = str(value)
            elif isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", value):
                text = value
            else:
                raise MesenError(f"register {key} must be a boolean, integer, or simple string.")
            assignments.append(f"{key}={text}")
        with self._locked_session(args) as session:
            result = self._call_while_running(
                session, "CPU_STATE_SET", f"{cpu_type or ''}\t{','.join(assignments)}"
            )
            if not isinstance(result, dict) or result.get("updated") is not True:
                raise MesenError("Mesen returned an invalid CPU state update response.")
            return {
                "session": session.id, **result,
                "mutated": True, "write_opt_in": "MESEN_ALLOW_WRITES=1",
            }

    def pause(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._locked_session(args) as session:
            session.user_paused = True
            if not session.paused:
                session.bridge.call("RELEASE")
                _signal_owned(session.proc, signal.SIGSTOP)
                session.paused = True
            return self.status(args)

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

    def resume(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._locked_session(args) as session:
            session.user_paused = False
            self._resume_process(session)
            if session.hold_active:
                session.bridge.call("RELEASE_HOLD")
                session.hold_active = False
            return self.status(args)

    def shutdown(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        requested = (args or {}).get("session")
        with self._registry_lock:
            if requested == "*":
                targets = list(self.sessions.values())
            else:
                if requested is None or requested == "":
                    target = self.session
                else:
                    target = self.sessions.get(requested)
                targets = [] if target is None else [target]
        stopped: list[dict[str, Any]] = []
        for owned in targets:
            with owned.lock:
                pid = owned.proc.pid
                owned.stop()
            with self._registry_lock:
                if self.sessions.get(owned.id) is owned:
                    self._forget_session(owned)
            stopped.append({"session": owned.id, "pid": pid})
        if requested == "*":
            return {"stopped": bool(stopped), "sessions": stopped}
        if not stopped:
            return {"stopped": False, "pid": None}
        return {"stopped": True, "session": stopped[0]["session"], "pid": stopped[0]["pid"]}


def _signal_owned(proc: subprocess.Popen[bytes], sig: int) -> None:
    if proc.poll() is not None:
        raise MesenError("The managed Mesen process has exited.")
    if not hasattr(signal, "SIGSTOP") or not hasattr(signal, "SIGCONT"):
        raise MesenError("Pause and frame stepping currently require Linux process signals.")
    try:
        os.kill(proc.pid, sig)
    except OSError as exc:
        raise MesenError(f"Could not signal the managed Mesen process: {exc}") from exc


def _session_property() -> dict[str, Any]:
    return {
        "type": "string",
        "minLength": 1,
        "maxLength": 64,
        "pattern": "^[A-Za-z0-9_.-]+$|^\\*$",
        "description": "Named session to address; omit for the default active session. Use '*' where noted to address all sessions.",
    }


def _tool(
    name: str,
    description: str,
    properties: dict[str, Any],
    required: list[str] | None = None,
) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {"session": _session_property(), **properties},
        "additionalProperties": False,
    }
    if required:
        schema["required"] = required
    mutating = {
        "session_start", "session_pause", "session_resume", "session_shutdown",
        "reset", "controller_input", "input_set", "frame_advance", "trace_frames",
        "frame_sequence_capture",
        "savestate_create", "savestate_restore", "memory_write", "cpu_state_set",
        "watch_add", "watch_clear", "watch_drain", "breakpoint_add", "breakpoint_clear",
        "trace_start", "trace_stop", "cdl_start", "cdl_stop", "cdl_export",
        "frame_export",
    }
    destructive = {"session_shutdown", "reset"}
    idempotent = {
        name for name in (
            "session_status", "screen_capture", "raw_screen", "runtime_info",
            "cpu_state", "console_state", "rom_info", "memory_read",
            "memory_dump", "watch_list", "breakpoint_list", "trace_list",
            "cdl_get", "input_get", "graphics_extract", "sound_extract",
        )
    }
    return {
        "name": name,
        "description": description,
        "inputSchema": schema,
        "outputSchema": {"type": "object"},
        "annotations": {
            "readOnlyHint": name not in mutating,
            "destructiveHint": name in destructive,
            "idempotentHint": name in idempotent,
            "openWorldHint": False,
        },
    }


ALL_BUTTONS = sorted(set().union(*BUTTONS_BY_CONSOLE.values()))
_ADDRESS = {"type": "integer", "minimum": 0, "maximum": 0xFFFFFF}
_PORT = {"type": "integer", "minimum": 0, "maximum": 5, "default": 0}
_SUBPORT = {"type": "integer", "minimum": 0, "maximum": 7, "default": 0}

TOOLS = [
    _tool(
        "session_start",
        "Launch a managed, headless MesenCE session for an allowlisted SNES, NES, PC Engine, or GBA ROM. Omit session to reuse the default session for the same ROM; pass a name to launch an isolated concurrent session.",
        {"rom_path": {
            "type": "string", "minLength": 1,
            "description": "Absolute path under MESEN_ROM_ROOTS (.sfc, .smc, .nes, .fds, .pce, .sgx, .cue, .gba, or a bounded ZIP with one ROM).",
        }, "hold": {
            "type": "boolean", "default": False,
            "description": "Hold before the first frame so watches, breakpoints, CDL markers, and input latches can be armed before game code runs.",
        }},
        ["rom_path"],
    ),
    _tool("session_status", "Report a non-blocking cached snapshot of session state, ROM path, PID, last observed frame, and console without bridge I/O. Pass session='*' to list all managed sessions; a session whose lock is busy is reported as state='busy'.", {}),
    _tool("screen_capture", "Capture the current rendered frame as an inline PNG image.", {}),
    _tool("raw_screen", "Read Mesen's console-output ARGB8888 buffer with dimensions, frame index, and SHA-256; this is not native PPU palette data.", {}),
    _tool(
        "frame_export",
        "Write the current console frame as a P6 RGB file inside the session's state directory and return its path, frame, and SHA-256. Never writes to an arbitrary caller-supplied path.",
        {"output_name": {"type": "string", "minLength": 1, "maxLength": 64,
                         "pattern": "^[A-Za-z0-9_.-]+$", "default": "frame"}},
    ),
    _tool("runtime_info", "Read console, region, clock rate, screen size, surface size, and observed input metadata. A separate read may advance frames.", {}),
    _tool("reset", "Reset the selected session using Mesen's reset API; invalidates in-memory save-state IDs.", {}),
    _tool("rom_info", "Read Mesen's ROM metadata for the selected session.", {}),
    _tool("console_state", "Read Mesen's full serialized scalar console state for the selected session.", {}),
    _tool(
        "controller_input",
        "Press named controller buttons for an exact bounded number of emulated frames, then release them.",
        {
            "buttons": {"type": "array", "items": {"type": "string", "enum": ALL_BUTTONS}, "minItems": 1, "uniqueItems": True},
            "duration_frames": {"type": "integer", "minimum": 1, "maximum": MAX_INPUT_FRAMES, "default": 15},
            "port": _PORT,
            "subport": _SUBPORT,
        },
        ["buttons"],
    ),
    _tool(
        "input_set",
        "Set a persistent emulated controller latch for a port/subport. Use false values or an empty object to clear. This changes controller state, not program memory.",
        {
            "port": _PORT, "subport": _SUBPORT,
            "buttons": {"type": "object", "additionalProperties": {"type": "boolean"}},
        },
    ),
    _tool("input_get", "Read desired and polled input state for a port/subport.", {"port": _PORT, "subport": _SUBPORT}),
    _tool(
        "frame_advance",
        "Advance exact video frames, optionally resetting first. End-frame raw capture is fail-closed on boundary/frame mismatch; a breakpoint may stop the step early and is reported in the result.",
        {
            "frames": {"type": "integer", "minimum": 1, "maximum": MAX_INPUT_FRAMES, "default": 1},
            "capture_raw": {"type": "boolean", "default": False},
            "capture_mode": {"type": "string", "enum": ["end_frame", "code_break"]},
            "capture_bundle": {"type": "boolean", "default": False,
                               "description": "SNES only: capture full WRAM, VRAM, CGRAM, and OAM in the end-frame callback."},
            "reset": {"type": "boolean", "default": False},
        },
    ),
    _tool(
        "trace_frames",
        "SNES only: read two selected work-RAM bytes and one OAM sprite's X/Y at consecutive end-frame events.",
        {
            "frames": {"type": "integer", "minimum": 1, "maximum": 300},
            "x_address": {"type": "integer", "minimum": 0, "maximum": 131071},
            "y_address": {"type": "integer", "minimum": 0, "maximum": 131071},
            "sprite_slot": {"type": "integer", "minimum": 0, "maximum": 127},
        },
        ["frames", "x_address", "y_address", "sprite_slot"],
    ),
    _tool(
        "frame_sequence_capture",
        "Capture a bounded consecutive frame sequence. Advances one frame at a time, fails closed on frame/boundary mismatch, and writes per-frame artifacts plus a manifest under the session state directory (never an arbitrary path).",
        {
            "frames": {"type": "integer", "minimum": 1, "maximum": MAX_INPUT_FRAMES},
            "capture_raw": {"type": "boolean", "default": False, "description": "SNES only: capture raw ARGB per frame at end_frame boundary."},
            "capture_bundle": {"type": "boolean", "default": False, "description": "SNES only: capture WRAM/VRAM/CGRAM/OAM bundle per frame (requires capture_raw)."},
            "include_ppu_scalars": {"type": "boolean", "default": True, "description": "Include selected PPU scalar counters in each record when available."},
            "memory_reads": {
                "type": "array", "maxItems": 16, "default": [],
                "items": {
                    "type": "object", "additionalProperties": False,
                    "properties": {
                        "label": {"type": "string", "minLength": 1, "maxLength": 32, "pattern": "^[A-Za-z0-9_.-]+$"},
                        "memory_type": {"type": "string", "enum": sorted(ALL_MEMORY_TYPES)},
                        "address": _ADDRESS,
                        "length": {"type": "integer", "minimum": 1, "maximum": MAX_MEMORY_READ, "default": 16},
                    },
                    "required": ["memory_type", "address"],
                },
            },
            "output_name": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[A-Za-z0-9_.-]+$", "default": "frame-sequence"},
        },
        ["frames"],
    ),
    _tool(
        "trace_start",
        "Start a generic trace window with frame, master-clock, and CPU-cycle start markers for a CPU.",
        {"cpu_type": {"type": "string", "enum": sorted(CPU_TYPES)}},
    ),
    _tool("trace_stop", "Stop a generic trace window and report elapsed frames, master clocks, and CPU cycles.",
          {"trace_id": {"type": "string", "pattern": "^t\\d+$"}}, ["trace_id"]),
    _tool("trace_list", "List active generic trace windows.", {}),
    _tool("savestate_create", "SNES only: create an in-memory save state valid until reset or shutdown.", {}),
    _tool("savestate_restore", "SNES only: restore an in-memory save state created in this session.",
          {"savestate_id": {"type": "string"}}, ["savestate_id"]),
    _tool("cpu_state", "Read serialized CPU registers for the selected CPU, defaulting to the console's main CPU.",
          {"cpu_type": {"type": "string", "enum": sorted(CPU_TYPES)}}),
    _tool(
        "cpu_state_set",
        "Opt-in state mutation: update CPU registers. Requires MESEN_ALLOW_WRITES=1.",
        {
            "cpu_type": {"type": "string", "enum": sorted(CPU_TYPES)},
            "state": {"type": "object", "minProperties": 1, "additionalProperties": {"type": ["boolean", "integer", "string"]}},
        },
        ["state"],
    ),
    _tool(
        "memory_read",
        "Read up to 256 bytes from a named memory region of the selected console without modifying it.",
        {"memory_type": {"type": "string", "enum": sorted(ALL_MEMORY_TYPES)}, "address": _ADDRESS,
         "length": {"type": "integer", "minimum": 1, "maximum": MAX_MEMORY_READ, "default": 16}},
        ["memory_type", "address"],
    ),
    _tool(
        "memory_dump",
        "Export a read-only memory region as base64 with SHA-256 metadata, limited to 1 MiB per call.",
        {"memory_type": {"type": "string", "enum": sorted(ALL_MEMORY_TYPES)}, "address": {**_ADDRESS, "default": 0},
         "length": {"type": "integer", "minimum": 1, "maximum": MAX_MEMORY_DUMP}},
        ["memory_type", "length"],
    ),
    _tool(
        "memory_write",
        "Opt-in state mutation: write bytes to a named memory region. Requires MESEN_ALLOW_WRITES=1.",
        {"memory_type": {"type": "string", "enum": sorted(ALL_MEMORY_TYPES)}, "address": _ADDRESS,
         "bytes": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255},
                   "minItems": 1, "maxItems": MAX_MEMORY_WRITE}},
        ["memory_type", "address", "bytes"],
    ),
    _tool(
        "graphics_extract",
        "SNES only: export VRAM, CGRAM, and OAM bytes plus a decoded PNG atlas of 8x8 planar tiles.",
        {"bpp": {"type": "integer", "enum": [2, 4, 8], "default": 4},
         "palette_index": {"type": "integer", "minimum": 0, "maximum": 15, "default": 0},
         "columns": {"type": "integer", "minimum": 1, "maximum": 64, "default": 16}},
    ),
    _tool("sound_extract", "SNES only: export a standard SPC v0.30 snapshot and BRR samples referenced by active DSP voices.", {}),
    _tool(
        "watch_add",
        "Watch a bounded memory range for reads, writes, or instruction fetches; records up to 256 hits.",
        {"memory_type": {"type": "string", "enum": sorted(ALL_MEMORY_TYPES)}, "address": _ADDRESS,
         "length": {"type": "integer", "minimum": 1, "maximum": MAX_WATCH_RANGE, "default": 1},
         "access": {"type": "string", "enum": ["read", "write", "exec"], "default": "write"}},
        ["memory_type", "address"],
    ),
    _tool("watch_list", "List active memory watches and their bounded event history.", {}),
    _tool("watch_clear", "Remove one memory watch, or all watches and events when watch_id is omitted.",
          {"watch_id": {"type": "string", "pattern": "^w\\d+$"}}),
    _tool("watch_drain", "Drain buffered watch events to a JSON file under the session state directory and clear the in-memory event buffer/cursor. Never writes to an arbitrary caller-supplied path.",
          {"output_name": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[A-Za-z0-9_.-]+$", "default": "watch-events"}}),
    _tool(
        "breakpoint_add",
        "Add a bounded memory breakpoint. A hit can make frame_advance stop early and return breakpoint_hit.",
        {"memory_type": {"type": "string", "enum": sorted(ALL_MEMORY_TYPES)}, "address": _ADDRESS,
         "length": {"type": "integer", "minimum": 1, "maximum": MAX_BREAKPOINT_RANGE, "default": 1},
         "access": {"type": "string", "enum": ["read", "write", "exec"], "default": "exec"},
         "cpu_type": {"type": "string", "enum": sorted(CPU_TYPES)}},
        ["memory_type", "address"],
    ),
    _tool("breakpoint_list", "List active breakpoints and their bounded event history.", {}),
    _tool("breakpoint_clear", "Remove one breakpoint, or all breakpoints and events when breakpoint_id is omitted.",
          {"breakpoint_id": {"type": "string", "pattern": "^b\\d+$"}}),
    _tool("cdl_start", "Mark the session's CDL coverage window as active. Mesen collects CDL continuously; this does not enable or disable its logger.", {}),
    _tool("cdl_stop", "Mark the session's CDL coverage window as inactive. Mesen keeps collecting internally.", {}),
    _tool(
        "cdl_get",
        "Read a zero-indexed window of Mesen's code/data logger table. Flags are emulator-collected metadata, not proof of execution; NES CHR bit 0 means drawn, not CPU code.",
        {"memory_type": {"type": "string", "enum": sorted(CDL_MEMORY_TYPES)},
         "offset": {"type": "integer", "minimum": 0, "maximum": 0xFFFFFF, "default": 0},
         "length": {"type": "integer", "minimum": 1, "maximum": MAX_CDL_BYTES, "default": 256}},
    ),
    _tool(
        "cdl_export",
        "Export the full CDL table for a PRG/CHR region as JSON inside the server-owned state directory. Never writes to an arbitrary caller-supplied path.",
        {"memory_type": {"type": "string", "enum": sorted(CDL_MEMORY_TYPES)},
         "output_name": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[A-Za-z0-9_.-]+$", "default": "cdl"}},
    ),
    _tool("session_pause", "Release controller buttons and pause the selected managed Mesen process.", {}),
    _tool("session_resume", "Resume the selected managed Mesen process.", {}),
    _tool("session_shutdown", "Stop only Mesen processes owned by this server. Pass session='*' to stop all sessions.", {}),
]

# Preserve the legacy definitions above as authoritative and append only the
# new reverse-engineering tools.  mesen_re.mcp.TOOLS is a complete registry and
# must never be concatenated onto this list (that would duplicate the legacy
# tool names).
TOOLS = re_mcp.merge_tools(TOOLS)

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


def _re_services_for(plugin: MesenPlugin) -> Any:
    """Return the injected reverse-engineering services for one plugin.

    Services are cached on the plugin instance so projects, traces and caches
    stay session-local.  The import is deliberately lazy: the legacy emulator
    surface must still start if an optional analysis backend is unavailable.
    """
    services = plugin.__dict__.get("re_services")
    if not isinstance(services, dict):
        from mesen_re.services import build_services
        services = build_services(plugin)
        plugin.__dict__["re_services"] = services
    return services


def _dispatch(plugin: MesenPlugin, name: str, arguments: object) -> Any:
    spec = next((tool for tool in TOOLS if tool["name"] == name), None)
    if spec is None:
        raise MesenError(f"Unknown tool: {name}")
    args = validate_tool_args(name, spec["inputSchema"], arguments)
    methods = {
        "session_start": plugin.start,
        "session_status": plugin.status_snapshot,
        "screen_capture": plugin.screenshot,
        "raw_screen": plugin.raw_screen,
        "frame_export": plugin.frame_export,
        "runtime_info": plugin.runtime_info,
        "reset": plugin.reset,
        "rom_info": plugin.rom_info,
        "console_state": plugin.console_state,
        "frame_sequence_capture": plugin.frame_sequence_capture,
        "controller_input": plugin.input,
        "input_set": plugin.input_set,
        "input_get": plugin.input_get,
        "frame_advance": plugin.frame_advance,
        "trace_frames": plugin.trace_frames,
        "trace_start": plugin.trace_start,
        "trace_stop": plugin.trace_stop,
        "trace_list": plugin.trace_list,
        "savestate_create": plugin.savestate_create,
        "savestate_restore": plugin.savestate_restore,
        "cpu_state": plugin.cpu_state,
        "cpu_state_set": plugin.cpu_state_set,
        "memory_read": plugin.memory_read,
        "memory_dump": plugin.memory_dump,
        "memory_write": plugin.memory_write,
        "graphics_extract": plugin.graphics_extract,
        "sound_extract": plugin.sound_extract,
        "watch_add": plugin.watch_add,
        "watch_list": plugin.watch_list,
        "watch_clear": plugin.watch_clear,
        "watch_drain": plugin.watch_drain,
        "breakpoint_add": plugin.breakpoint_add,
        "breakpoint_list": plugin.breakpoint_list,
        "breakpoint_clear": plugin.breakpoint_clear,
        "cdl_start": plugin.cdl_start,
        "cdl_stop": plugin.cdl_stop,
        "cdl_get": plugin.cdl_get,
        "cdl_export": plugin.cdl_export,
        "session_pause": plugin.pause,
        "session_resume": plugin.resume,
        "session_shutdown": plugin.shutdown,
    }
    if name in methods:
        return methods[name](args)
    try:
        return re_mcp.dispatch(name, args, _re_services_for(plugin))
    except AnalysisError as exc:
        raise MesenError(f"{exc.code}: {exc.message}") from exc


_MISSING = object()
_STDOUT_LOCK = threading.RLock()


def _respond(message: dict[str, Any], result: dict[str, Any]) -> None:
    line = json.dumps({"jsonrpc": "2.0", "id": message.get("id"), "result": result})
    if len(line.encode("utf-8")) > MAX_JSONRPC_RESPONSE_BYTES:
        _respond_error(
            message.get("id"), -32000,
            f"Response exceeded the {MAX_JSONRPC_RESPONSE_BYTES} byte MCP budget; use bounded retrieval or artifacts.",
        )
        return
    with _STDOUT_LOCK:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def _respond_error(request_id: Any, code: int, text: str) -> None:
    """Emit a JSON-RPC 2.0 error. Notifications use ``_MISSING`` for no reply."""
    if request_id is _MISSING:
        return
    with _STDOUT_LOCK:
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0", "id": request_id,
            "error": {"code": code, "message": text},
        }) + "\n")
        sys.stdout.flush()


def _tool_call(message: dict[str, Any], plugin: MesenPlugin) -> None:
    """Dispatch one tools/call request and emit exactly one response."""
    params = message.get("params", {})
    try:
        result = _dispatch(plugin, params.get("name", ""), params.get("arguments", {}))
        _respond(message, _content(result))
    except (MesenError, OSError, ValueError) as exc:
        _respond(message, {"isError": True, "content": [{"type": "text", "text": str(exc)}]})
    except Exception as exc:
        # Keep stdout protocol-pure; details go to stderr for plugin diagnostics.
        print(f"mesen MCP tool request failed: {exc}", file=sys.stderr, flush=True)
        _respond_error(message.get("id"), -32603, "Internal plugin error")


def serve(plugin: MesenPlugin) -> None:
    """Serve JSON-RPC lines with bounded concurrent tool execution.

    Protocol metadata and ``session_status`` are answered inline from the
    short-lived registry lock.  Other tool calls run in a bounded worker
    pool, so a blocked bridge RPC against one session cannot prevent the
    host from reading stdin or querying status.  Responses are serialized by
    ``_STDOUT_LOCK`` and may arrive out of request order, which JSON-RPC 2.0
    permits; clients match them by ``id``.
    """
    work: queue.Queue[dict[str, Any] | None] = queue.Queue()
    idle = threading.Condition()
    pending = 0

    def worker() -> None:
        nonlocal pending
        while True:
            request = work.get()
            if request is None:
                work.task_done()
                return
            try:
                _tool_call(request, plugin)
            finally:
                with idle:
                    pending -= 1
                    idle.notify_all()
                work.task_done()

    workers = [
        threading.Thread(target=worker, name=f"mcp-request-{index}", daemon=True)
        for index in range(MAX_CONCURRENT_REQUESTS)
    ]
    for thread in workers:
        thread.start()

    try:
        for raw in sys.stdin:
            if getattr(plugin, "shutdown_requested", False) is True:
                break
            if len(raw.encode("utf-8", errors="replace")) > MAX_JSONRPC_LINE_BYTES:
                _respond_error(None, -32600, "JSON-RPC request line exceeded the configured size limit.")
                continue
            message: Any = None
            try:
                message = json.loads(raw)
                if not isinstance(message, dict):
                    _respond_error(None, -32600, "Invalid Request")
                    continue
                # JSON-RPC notifications (no id) must never receive a response.
                if "id" not in message:
                    continue
                method = message.get("method")
                if method == "initialize":
                    params = message.get("params") or {}
                    requested_version = params.get("protocolVersion")
                    version = (
                        requested_version
                        if requested_version in SUPPORTED_PROTOCOL_VERSIONS
                        else SUPPORTED_PROTOCOL_VERSIONS[0]
                    )
                    _respond(message, {
                        "protocolVersion": version,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "craft-anything-mesen", "version": "0.2.0"},
                    })
                elif method == "ping":
                    _respond(message, {})
                elif method == "tools/list":
                    _respond(message, {"tools": TOOLS})
                elif method == "tools/call":
                    params = message.get("params", {})
                    if params.get("name") in METADATA_TOOLS:
                        _tool_call(message, plugin)
                    else:
                        with idle:
                            pending += 1
                        work.put(message)
                elif "id" in message:
                    _respond_error(message.get("id"), -32601, "Method not found")
            except json.JSONDecodeError as exc:
                print(f"mesen MCP parse failed: {exc}", file=sys.stderr, flush=True)
                _respond_error(None, -32700, "Parse error")
            except Exception as exc:
                # Keep stdout protocol-pure; details go to stderr for plugin diagnostics.
                print(f"mesen MCP request failed: {exc}", file=sys.stderr, flush=True)
                request_id = message.get("id", _MISSING) if isinstance(message, dict) else None
                _respond_error(request_id, -32603, "Internal plugin error")
    finally:
        deadline = time.monotonic() + PENDING_REQUEST_WAIT_SECONDS
        with idle:
            while pending and time.monotonic() < deadline:
                idle.wait(max(0.0, deadline - time.monotonic()))
        for _ in workers:
            work.put(None)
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
        # Set the flag for cooperative shutdown; the legacy immediate shutdown
        # is retained for MCP client compatibility. New long-running analysis
        # jobs use explicit cancellation instead of relying on this handler.
        plugin.shutdown_requested = True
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
