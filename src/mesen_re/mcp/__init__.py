"""MCP presentation layer for the deterministic reverse-engineering surface.

``TOOLS`` is the *complete* registry (preserved emulator tools plus the new
reverse-engineering tools).  A0 should either assign ``server.TOOLS = TOOLS`` or
call :func:`merge_tools` with the existing server list.  Do not concatenate
``TOOLS`` onto ``server.TOOLS``; that would advertise duplicate names.

Services are injected by A0 through :func:`dispatch`; this package never
imports ``server.py`` or constructs a backend itself.
"""

from __future__ import annotations

from .capabilities import CAPABILITIES_DESCRIPTION, build_capabilities
from .dispatch import dispatch
from .result import wrap_result
from .tools import ALL_TOOLS, LEGACY_TOOLS, RE_TOOLS, TOOLS, get_tool_names, merge_tools
from .usage import usage_examples

__all__ = [
    "ALL_TOOLS",
    "CAPABILITIES_DESCRIPTION",
    "LEGACY_TOOLS",
    "RE_TOOLS",
    "TOOLS",
    "build_capabilities",
    "dispatch",
    "get_tool_names",
    "merge_tools",
    "usage_examples",
    "wrap_result",
]
