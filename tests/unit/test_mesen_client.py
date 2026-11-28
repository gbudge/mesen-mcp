"""Protocol helper regressions for concurrent, id-matched stdio replies."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from unittest.mock import MagicMock

CLIENT_PATH = (
    Path(__file__).resolve().parents[2]
    / "skills" / "mesen-emulator" / "scripts" / "mesen_client.py"
)
_SPEC = importlib.util.spec_from_file_location("mesen_client_helper", CLIENT_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"Cannot load {CLIENT_PATH}")
mesen_client = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mesen_client)


class ClientReplyMatchingTests(unittest.TestCase):
    def _client(self, replies: list[dict[str, object]]) -> tuple[mesen_client.Mesen, list[dict[str, object]]]:
        client = mesen_client.Mesen.__new__(mesen_client.Mesen)
        client.timeout = 1.0
        client._next_id = 0
        client._buffer = bytearray()
        client._pending_replies = {}
        client._closed = False
        client.proc = MagicMock()
        written: list[dict[str, object]] = []
        stream = iter(replies)
        client._write = lambda message: written.append(message)
        client._read_json_line = lambda _deadline: next(stream)
        return client, written

    def test_pipelined_replies_are_matched_by_id_not_arrival_order(self) -> None:
        client, written = self._client([
            {"jsonrpc": "2.0", "id": 2, "result": {"structuredContent": {"which": "fast"}}},
            {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"which": "slow"}}},
        ])
        slow_id = client.begin_request("tools/call", {"name": "slow"})
        fast_id = client.begin_request("tools/call", {"name": "fast"})
        self.assertEqual((slow_id, fast_id), (1, 2))
        self.assertEqual([item["id"] for item in written], [1, 2])
        self.assertEqual(client.finish_request(slow_id)["structuredContent"], {"which": "slow"})
        self.assertEqual(client.finish_request(fast_id)["structuredContent"], {"which": "fast"})
        self.assertEqual(client._pending_replies, {})

    def test_notifications_and_early_errors_do_not_shift_request_ids(self) -> None:
        client, _ = self._client([
            {"jsonrpc": "2.0", "method": "notification"},
            {"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": "busy"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}},
        ])
        first = client.begin_request("ping")
        second = client.begin_request("ping")
        self.assertEqual(client.finish_request(first), {"ok": True})
        with self.assertRaisesRegex(mesen_client.MesenClientError, "busy"):
            client.finish_request(second)


if __name__ == "__main__":
    unittest.main()
