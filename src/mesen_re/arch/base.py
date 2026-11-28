"""Narrow interfaces for deterministic CPU decoders.

CPU-specific semantics are not forced into one representation.  All decoders
return the shared `Instruction` contract and may expose additional CPU-specific
fields through `state_context` and `metadata`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..errors import AnalysisError


@dataclass(frozen=True)
class DecodeContext:
    """Context needed to resolve variable-width instructions.

    `state` uses CPU-specific keys (for example `m`, `x`, `e`, `pb`, `db` for the
    65C816 and `p`, `dp` for the SPC700).  Absent required state must produce an
    explicit ambiguity or error, never a silent default that changes length.
    """

    address: int
    data: bytes
    state: Mapping[str, Any] = field(default_factory=dict)
    physical_offset: int | None = None
    region: str | None = None
    source: str = "static"


class DecodeFailure(AnalysisError):
    """A byte sequence or context cannot produce an exact instruction."""

    def __init__(self, message: str, *, code: str = "ambiguous_processor_state", **kwargs: Any) -> None:
        super().__init__(code, message, **kwargs)


class CpuDecoder(ABC):
    """Deterministic decoder interface implemented by each CPU specialist."""

    cpu: str

    @abstractmethod
    def decode(self, context: DecodeContext) -> dict[str, Any]:
        """Decode exactly one instruction at `context.address`."""

    def decode_bytes(
        self,
        data: bytes,
        address: int,
        state: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self.decode(DecodeContext(address, bytes(data), state or {}, **kwargs))

    @abstractmethod
    def opcode_table(self) -> dict[int, dict[str, Any]]:
        """Return a stable description of all 256 opcodes for validation."""
