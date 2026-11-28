"""Deterministic offline analysis primitives for reverse engineering.

The modules here consume contract records only; they never talk to an emulator
or the MCP transport.  Importing this package does not import A7's graph or
cross-reference modules, so agents can develop them independently.
"""

from __future__ import annotations

from .coverage import coverage_report
from .disassembly import (
    analysis_snapshot_inputs,
    classify_evidence,
    classify_regions,
    collect_evidence,
    disassemble,
    disassemble_aram,
    disassemble_function,
    mapping_segments,
    unwrap_result,
)
from .functions import discover_functions, function_summary

__all__ = [
    "analysis_snapshot_inputs",
    "classify_evidence",
    "classify_regions",
    "collect_evidence",
    "coverage_report",
    "disassemble",
    "disassemble_aram",
    "disassemble_function",
    "discover_functions",
    "function_summary",
    "mapping_segments",
    "unwrap_result",
]
