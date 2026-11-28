"""Deterministic SNES reverse-engineering components for mesen-mcp.

All modules in this package are importable without a running emulator.  Emulator
transport and MCP presentation stay outside the deterministic analysis core.
"""

__all__ = ["contracts", "errors"]

CONTRACT_VERSION = "1.0.0"
