"""Structured error types shared by analysis backends and MCP tools."""

from __future__ import annotations

from typing import Any

from .contracts import ERROR_CODES, structured_error


class AnalysisError(Exception):
    """Failure with a machine-readable code from the shared contract."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        recoverable: bool = False,
    ) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"unknown error code: {code}")
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}
        self.recoverable = recoverable

    def as_dict(self) -> dict[str, Any]:
        return structured_error(
            self.code,
            self.message,
            details=self.details,
            recoverable=self.recoverable,
        )


def unsupported(capability: str, detail: str) -> AnalysisError:
    return AnalysisError(
        "unsupported_emulator_capability",
        f"{capability} is not supported: {detail}",
        details={"capability": capability},
    )
