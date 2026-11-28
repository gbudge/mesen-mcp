"""Deterministic architecture-neutral IR and function-level decompilation.

Public API:

* ``generate_ir`` -- lift decoded instructions into ``IntermediateRepresentation``.
* ``optimize_ir`` -- conservative constant folding and dead-operation elimination.
* ``decompile_function`` -- C-like, TypeScript-oriented or structured IR output.
* ``export_decompilation`` -- deterministic json/c/typescript/ir strings.

CPU-specific ``semantic_effects`` providers are loaded lazily by
``mesen_re.ir.semantics``; missing providers do not silently invent semantics.
"""

from __future__ import annotations

from .decompile import decompile_function, export_decompilation
from .lift import generate_ir
from .optimize import optimize_ir
from .semantics import (
    SemanticEffectsUnavailable,
    load_semantic_effects,
    normalize_effects,
    translate_semantic_effects,
)

__all__ = [
    "generate_ir",
    "optimize_ir",
    "decompile_function",
    "export_decompilation",
    "load_semantic_effects",
    "normalize_effects",
    "translate_semantic_effects",
    "SemanticEffectsUnavailable",
]
