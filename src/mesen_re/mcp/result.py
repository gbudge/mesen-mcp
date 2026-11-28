"""Presentation helpers that keep every MCP output inside the shared contract."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from ..contracts import CONTRACT_VERSION, SCHEMA_VERSION, tool_result

DEFAULT_PROVENANCE_DETAIL = (
    "The service did not supply provenance; treat this data as presentation "
    "metadata until an analysis backend attributes it."
)


def _is_tool_result(value: Any) -> bool:
    return isinstance(value, dict) and value.get("schema") == "ToolResult"


def wrap_result(
    data: Any,
    *,
    provenance: Sequence[Mapping[str, Any]] | None = None,
    partial: bool = False,
    limitations: Sequence[str] | None = None,
    warnings: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Return ``data`` as a ``ToolResult`` with explicit status and provenance.

    Services may return a ``ToolResult`` produced by this helper themselves.  In
    that case its status, limitations, and warnings are preserved; a missing
    provenance list is filled with an explicit low-confidence record rather than
    being silently empty.
    """
    if _is_tool_result(data):
        result = dict(data)
        result.setdefault("schema_version", SCHEMA_VERSION)
        result.setdefault("contract_version", CONTRACT_VERSION)
        result.setdefault("status", "ok")
        result.setdefault("data", None)
        if not result.get("provenance"):
            result["provenance"] = [{
                "schema": "Evidence",
                "schema_version": 1,
                "kind": "unknown",
                "source": "mcp",
                "confidence": 0.0,
                "detail": DEFAULT_PROVENANCE_DETAIL,
            }]
        return result

    records = list(provenance or [])
    if not records:
        records = [{
            "schema": "Evidence",
            "schema_version": SCHEMA_VERSION,
            "kind": "unknown",
            "source": "mcp",
            "confidence": 0.0,
            "detail": DEFAULT_PROVENANCE_DETAIL,
        }]
    return tool_result(
        data,
        provenance=records,
        partial=partial,
        limitations=limitations,
        warnings=warnings,
    )


__all__ = ["wrap_result"]
