"""65C816 interrupt vector helpers.

Vector addresses are taken from Bruce Clark, "65C816 Opcodes", section 6.3.1:
http://www.6502.org/tutorials/65c816opcodes.html (fetched 2026-11-28).  All
vectors are 16-bit pointers in bank 0.  Native mode has no RESET vector; a
reset always puts the processor into emulation mode.  Emulation-mode BRK and
IRQ share $00FFFE.  ABORT presence depends on the hardware variant (the WDC
W65C816S exposes ABORTB; SNES uses a modified core), so this helper reports
the architectural address with an explicit evidence note rather than claiming
that a particular console pin is wired.
"""

from __future__ import annotations

from typing import Any, Mapping

from ...contracts import EVIDENCE_KINDS, evidence, hex_addr
from ...errors import AnalysisError

_SOURCE = "http://www.6502.org/tutorials/65c816opcodes.html"


def _addr(value: int) -> str:
    """Canonical 24-bit address string for vector fields."""
    return hex_addr(value, width=6)

NATIVE_VECTORS: dict[str, int] = {
    "COP": 0x00FFE4,
    "BRK": 0x00FFE6,
    "ABORT": 0x00FFE8,
    "NMI": 0x00FFEA,
    "IRQ": 0x00FFEE,
}

EMULATION_VECTORS: dict[str, int] = {
    "COP": 0x00FFF4,
    "BRK": 0x00FFFE,
    "ABORT": 0x00FFF8,
    "NMI": 0x00FFFA,
    "RESET": 0x00FFFC,
    "IRQ": 0x00FFFE,
}

_VECTOR_NOTES = {
    ("COP", "native"): "Native COP vector; emulation COP has a separate vector.",
    ("COP", "emulation"): "Emulation COP vector.",
    ("BRK", "native"): "Native BRK vector; native IRQ has a separate vector.",
    ("BRK", "emulation"): "Emulation BRK shares the IRQ vector; use stacked B to distinguish.",
    ("IRQ", "native"): "Native IRQ vector.",
    ("IRQ", "emulation"): "Emulation IRQ shares the BRK vector at 0xFFFE.",
    ("ABORT", "native"): "Architectural ABORT vector; hardware pin implementation varies.",
    ("ABORT", "emulation"): "Architectural ABORT vector; hardware pin implementation varies.",
    ("NMI", "native"): "Non-maskable interrupt vector.",
    ("NMI", "emulation"): "Non-maskable interrupt vector.",
    ("RESET", "emulation"): "No native RESET vector: reset forces emulation mode.",
}


def _notes(name: str, mode: str) -> list[str]:
    return [_VECTOR_NOTES.get((name, mode), "Architectural vector.")]


def _mode(e: int | bool | None) -> str | None:
    if e is None:
        return None
    if isinstance(e, bool):
        return "emulation" if e else "native"
    if e not in (0, 1):
        raise AnalysisError("invalid_arguments", "e must be 0, 1, or None")
    return "emulation" if e else "native"


def _table_for(mode: str) -> dict[str, int]:
    return EMULATION_VECTORS if mode == "emulation" else NATIVE_VECTORS


def _evidence(name: str, mode: str, address: int, resolved: bool) -> dict[str, Any]:
    kind = "user_supplied" if resolved else "static_deduction"
    if kind not in EVIDENCE_KINDS:  # defensive; contract owns the constants
        raise AnalysisError("internal_error", "unknown evidence kind")
    return evidence(
        kind,
        _SOURCE if not resolved else "caller_supplied_vector_bytes",
        detail=(
            f"{mode} {name} vector at {_addr(address)}; "
            + ("16-bit pointer resolved from caller bytes" if resolved else "16-bit pointer in bank 0")
        ),
    )


def _read_pointer(
    address: int,
    memory: bytes | Mapping[int, int] | None,
) -> int | None:
    if memory is None:
        return None
    if isinstance(memory, bytes):
        if len(memory) < 32:
            raise AnalysisError(
                "invalid_arguments", "byte vector memory must cover 0xFFE0..0xFFFF"
            )
        low = memory[address - 0xFFE0]
        high = memory[address - 0xFFE0 + 1]
    elif isinstance(memory, Mapping):
        if address not in memory or address + 1 not in memory:
            return None
        low, high = memory[address], memory[address + 1]
    else:
        raise AnalysisError(
            "invalid_arguments", "memory must be bytes or an address-to-byte mapping"
        )
    return (high << 8) | low


def interrupt_vector(name: str, e: int | bool | None = None) -> dict[str, Any]:
    """Return one architectural vector with evidence metadata."""
    mode = _mode(e)
    if mode is None:
        raise AnalysisError("invalid_arguments", "interrupt_vector requires e=0 or e=1")
    key = name.upper()
    table = _table_for(mode)
    if key not in table:
        raise AnalysisError(
            "invalid_arguments", f"unknown {mode} vector: {name}"
        )
    address = table[key]
    return {
        "schema": "SnesVector",
        "cpu": "snes",
        "name": key,
        "mode": mode,
        "vector_address": _addr(address),
        "pointer_width_bits": 16,
        "bank": 0,
        "notes": _notes(key, mode),
        "evidence": [_evidence(key, mode, address, False)],
    }


def vector_table(
    e: int | bool | None = None,
    *,
    memory: bytes | Mapping[int, int] | None = None,
) -> dict[str, Any]:
    """Return the native and/or emulation vector table.

    ``memory`` may be 32 bytes covering ``0xFFE0..0xFFFF`` or a sparse mapping
    of bank-0 addresses to bytes.  When supplied, each 16-bit pointer target is
    resolved with explicit user-supplied evidence; otherwise ``handler_address``
    is ``None`` and the vector remains an address, not a guessed handler.
    """
    modes: tuple[str, ...]
    if e is None:
        modes = ("native", "emulation")
    else:
        selected = _mode(e)
        assert selected is not None
        modes = (selected,)
    result: dict[str, Any] = {
        "schema": "SnesVectorTable",
        "cpu": "snes",
        "mode": "both" if e is None else _mode(e),
        "tables": {},
    }
    for mode in modes:
        vectors: dict[str, Any] = {}
        for name, address in _table_for(mode).items():
            target = _read_pointer(address, memory)
            vectors[name] = {
                "name": name,
                "mode": mode,
                "vector_address": _addr(address),
                "pointer_width_bits": 16,
                "bank": 0,
                "handler_address": _addr(target) if target is not None else None,
                "notes": _notes(name, mode),
                "evidence": [_evidence(name, mode, address, target is not None)],
            }
        result["tables"][mode] = vectors
    return result
