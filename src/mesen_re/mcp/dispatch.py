"""Minimal, schema-driven routing to injected reverse-engineering services."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from validation import ValidationError, validate_tool_args

from ..errors import AnalysisError
from .result import wrap_result
from .tools import TOOLS

_SPECS: dict[str, dict[str, Any]] = {
    tool["name"]: tool for tool in TOOLS
}


def dispatch(tool_name: str, arguments: object, services: Mapping[str, Any]) -> dict[str, Any]:
    """Validate ``arguments`` and call ``services[tool_name](**arguments)``.

    ``services`` is injected by the server; this module never imports the server
    or constructs a backend.  Validation and unknown-service failures become
    ``AnalysisError`` records using the shared contract's error codes.  Service
    results are normalised to ``ToolResult`` with provenance and status.
    """
    spec = _SPECS.get(tool_name)
    if spec is None:
        raise AnalysisError(
            "invalid_arguments",
            f"Unknown tool: {tool_name}",
            details={"tool": tool_name},
        )

    try:
        args = validate_tool_args(tool_name, spec["inputSchema"], arguments)
    except ValidationError as exc:
        raise AnalysisError(
            "invalid_arguments",
            str(exc),
            details={"tool": tool_name},
        ) from exc

    if not isinstance(services, Mapping):
        raise AnalysisError(
            "backend_failure",
            "services must be a mapping of tool names to callables",
            details={"tool": tool_name},
        )
    service = services.get(tool_name)
    if service is None or not callable(service):
        raise AnalysisError(
            "backend_failure",
            f"No callable service registered for {tool_name}",
            details={"tool": tool_name},
        )

    try:
        value = service(**args)
    except AnalysisError:
        raise
    except (TypeError, ValueError) as exc:
        raise AnalysisError(
            "internal_error",
            f"{tool_name} service rejected its arguments: {exc}",
            details={"tool": tool_name},
        ) from exc
    except Exception as exc:  # pragma: no cover - defensive boundary
        raise AnalysisError(
            "backend_failure",
            f"{tool_name} service failed: {exc}",
            details={"tool": tool_name},
        ) from exc
    return wrap_result(value)


__all__ = ["dispatch"]
