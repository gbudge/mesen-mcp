"""Deterministic WDC 65C816 (SNES CPU) decoder and semantics.

The decoder consumes only the bytes supplied in a :class:`DecodeContext`; it
never reads ROMs, emulator state or hidden caches.  All variable-width
instructions require explicit processor state (``e`` plus ``m``/``x`` or ``p``).
"""

from __future__ import annotations

from .decoder import SnesDecoder, decode_stream
from .disassembly import format_instruction
from .opcodes import OPCODES, opcode_table
from .semantics import semantic_effects
from .vectors import interrupt_vector, vector_table

__all__ = [
    "OPCODES",
    "SnesDecoder",
    "decode_stream",
    "format_instruction",
    "interrupt_vector",
    "opcode_table",
    "semantic_effects",
    "vector_table",
]
