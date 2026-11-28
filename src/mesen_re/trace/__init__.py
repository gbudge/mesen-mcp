"""Genuine instruction-level tracing built on Mesen's ``stepType.step``.

The generic frame/clock/cycle trace tools in ``server.py`` are untouched; this
package is an independent, bounded facility with its own artifacts and contracts.
"""

from .backend import BridgeCallable, LuaBridgeBackend, TraceBackend
from .manager import TraceManager

__all__ = ["BridgeCallable", "LuaBridgeBackend", "TraceBackend", "TraceManager"]
