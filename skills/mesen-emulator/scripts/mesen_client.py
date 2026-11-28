#!/usr/bin/env python3
"""Dependency-free stdio MCP client for the local Mesen server.

The client launches ``python3 src/server.py`` from this repository root (or
from ``MESEN_MCP_REPO``), performs the MCP initialize handshake, and exposes
tool calls with JSON-RPC error handling. ``tool`` returns ``structuredContent``
when present; ``tool_raw`` returns the complete MCP result (useful for images).
``list_tools`` exposes the merged 82-tool registry (39 legacy + 43 RE tools);
use the ``capabilities_get`` tool for backend-advertised CPUs, mappings, and
features. The client has no third-party dependencies and only speaks stdio.
Replies are matched by ``id``, so concurrent tool responses may arrive out of
order; ``begin_request``/``finish_request`` allow pipelined calls.

Example:
    from mesen_client import Mesen

    with Mesen() as m:
        m.tool("session_start", session="run1",
               rom_path="/absolute/path/to/user_game.sfc")
        print(m.tool("session_status", session="run1"))
        print(m.tool("frame_advance", session="run1", frames=1))
        print([tool["name"] for tool in m.list_tools()])
        print(m.tool("capabilities_get", session="run1")["data"]["features"])
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

MAX_RESPONSE_LINE = 64 * 1024 * 1024
READ_CHUNK = 64 * 1024

__all__ = ["Mesen", "MesenClientError"]


class MesenClientError(RuntimeError):
    """Raised for transport, protocol, or MCP tool errors."""


def _error_text(result: dict[str, Any]) -> str:
    content = result.get("content")
    if isinstance(content, list):
        texts = [
            str(item.get("text", ""))
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        ]
        if texts:
            return "\n".join(texts)
    return json.dumps(result, ensure_ascii=False, sort_keys=True)


class Mesen:
    """Own one stdio MCP server subprocess and shut it down on close."""

    def __init__(
        self,
        repo_root: str | os.PathLike[str] | None = None,
        *,
        timeout: float = 60.0,
        env: dict[str, str] | None = None,
    ) -> None:
        root = self._resolve_repo(repo_root)
        server = root / "src" / "server.py"
        if not server.is_file():
            raise MesenClientError(f"MCP server not found: {server}")
        if timeout <= 0:
            raise ValueError("timeout must be positive")

        self.repo_root = root
        self.server = server
        self.timeout = float(timeout)
        self._next_id = 0
        self._buffer = bytearray()
        self._pending_replies: dict[Any, dict[str, Any]] = {}
        self._closed = False
        try:
            self.proc = subprocess.Popen(
                [sys.executable, str(server)],
                cwd=str(root),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                env=env,
            )
        except OSError as exc:
            raise MesenClientError(f"Could not start MCP server: {exc}") from exc

        try:
            self.request(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "mesen-client-helper", "version": "1.0"},
                },
            )
            self.notify("notifications/initialized")
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _resolve_repo(repo_root: str | os.PathLike[str] | None) -> Path:
        if repo_root is None:
            configured = os.environ.get("MESEN_MCP_REPO", "").strip()
            root = Path(configured).expanduser() if configured else Path(__file__).resolve().parents[3]
        else:
            root = Path(repo_root).expanduser()
        root = root.resolve()
        if not root.is_dir():
            raise MesenClientError(f"Repository root is not a directory: {root}")
        return root

    def begin_request(self, method: str, params: dict[str, Any] | None = None) -> int:
        """Send a request without waiting; use ``finish_request`` with its id."""
        self._next_id += 1
        request_id = self._next_id
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self._write(message)
        return request_id

    def finish_request(
        self, request_id: int, *, timeout: float | None = None
    ) -> dict[str, Any]:
        """Wait for one request id; out-of-order replies are buffered by id."""
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        reply = self._pending_replies.pop(request_id, None)
        if reply is None:
            while True:
                reply = self._read_json_line(deadline)
                if "id" not in reply:
                    continue
                if reply["id"] != request_id:
                    self._pending_replies[reply["id"]] = reply
                    continue
                break
        if "error" in reply:
            error = reply["error"]
            if isinstance(error, dict):
                raise MesenClientError(
                    f"MCP error {error.get('code', '?')}: {error.get('message', error)}"
                )
            raise MesenClientError(f"MCP error: {error}")
        result = reply.get("result")
        if not isinstance(result, dict):
            raise MesenClientError("MCP reply did not contain a result object")
        return result

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send one JSON-RPC request and return its result object."""
        return self.finish_request(self.begin_request(method, params))

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self._write(message)

    def list_tools(self) -> list[dict[str, Any]]:
        tools = self.request("tools/list").get("tools")
        if not isinstance(tools, list):
            raise MesenClientError("tools/list returned no tool list")
        return tools

    def tool_raw(self, name: str, **kwargs: Any) -> dict[str, Any]:
        """Call a tool and return the full MCP result, including image content."""
        return self.request("tools/call", {"name": name, "arguments": dict(kwargs)})

    def tool(self, name: str, **kwargs: Any) -> Any:
        """Call a tool, raise on tool errors, and return its structured result."""
        result = self.tool_raw(name, **kwargs)
        if result.get("isError"):
            raise MesenClientError(f"{name}: {_error_text(result)}")
        if "structuredContent" in result:
            return result["structuredContent"]
        content = result.get("content")
        if isinstance(content, list):
            texts = [
                str(item.get("text", ""))
                for item in content
                if isinstance(item, dict) and item.get("type") == "text"
            ]
            if len(texts) == 1:
                return texts[0]
            return texts
        return result

    def close(self) -> None:
        """Close stdin so the server exits, then stop the child if needed."""
        if self._closed:
            return
        self._closed = True
        stdin = self.proc.stdin
        if stdin is not None and not stdin.closed:
            try:
                stdin.close()
            except (BrokenPipeError, OSError):
                pass
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        stdout = self.proc.stdout
        if stdout is not None and not stdout.closed:
            stdout.close()

    def __enter__(self) -> Mesen:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _write(self, message: dict[str, Any]) -> None:
        if self._closed:
            raise MesenClientError("Mesen client is closed")
        stdin = self.proc.stdin
        if stdin is None or stdin.closed:
            raise MesenClientError("MCP server stdin is unavailable")
        payload = json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n"
        try:
            stdin.write(payload.encode("utf-8"))
            stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MesenClientError(f"Could not write to MCP server: {exc}") from exc

    def _read_json_line(self, deadline: float) -> dict[str, Any]:
        while True:
            while True:
                newline = self._buffer.find(b"\n")
                if newline >= 0:
                    raw = bytes(self._buffer[:newline])
                    del self._buffer[: newline + 1]
                    break

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out waiting for an MCP reply")
                if self.proc.poll() is not None:
                    raise MesenClientError(
                        f"MCP server exited before replying (code {self.proc.returncode})"
                    )
                try:
                    ready, _, _ = select.select([self.proc.stdout], [], [], remaining)
                except (OSError, ValueError) as exc:
                    raise MesenClientError(f"Cannot wait for MCP server output: {exc}") from exc
                if not ready:
                    raise TimeoutError("Timed out waiting for an MCP reply")
                chunk = os.read(self.proc.stdout.fileno(), READ_CHUNK)
                if not chunk:
                    raise MesenClientError("MCP server closed stdout")
                self._buffer.extend(chunk)
                if len(self._buffer) > MAX_RESPONSE_LINE:
                    raise MesenClientError("MCP reply exceeded the configured line limit")

            if not raw.strip():
                continue
            try:
                reply = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise MesenClientError(
                    f"MCP server returned an invalid JSON line ({len(raw)} bytes): {exc}"
                ) from exc
            if not isinstance(reply, dict):
                raise MesenClientError("MCP reply was not a JSON object")
            return reply
