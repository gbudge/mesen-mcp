"""Deterministic cache-key derivation for analysis snapshots.

A key commits to the five inputs that can change an analysis result.  It never
stores the inputs themselves and never includes wall-clock time or session
identifiers, so the same inputs always produce the same key.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..contracts import hash_canonical
from ._sqlite import canonical_component, require_sha256, require_text

CACHE_KEY_VERSION = 1


def cache_key(
    *,
    rom_sha256: str,
    cpu_state: Any,
    memory_snapshot_hash: str | None,
    cartridge_mapping: Any,
    decoder_version: str | None,
    analysis_config: Any,
) -> str:
    """Return a stable SHA-256 key over the six versioned components.

    ``None``/missing components are encoded explicitly rather than omitted, so a
    key made from an incomplete snapshot cannot collide with a complete one that
    happens to use the string ``"unknown"``.
    """
    payload = {
        "cache_key_version": CACHE_KEY_VERSION,
        "rom_sha256": require_sha256(rom_sha256, "rom_sha256"),
        "cpu_state": canonical_component(cpu_state),
        "memory_snapshot_hash": (
            require_sha256(memory_snapshot_hash, "memory_snapshot_hash")
            if memory_snapshot_hash is not None
            else {"encoding": "missing"}
        ),
        "cartridge_mapping": canonical_component(cartridge_mapping),
        "decoder_version": (
            {"encoding": "raw", "value": require_text(decoder_version, "decoder_version")}
            if decoder_version is not None
            else {"encoding": "missing"}
        ),
        "analysis_config": canonical_component(analysis_config),
    }
    return hash_canonical(payload)


def cache_key_from_inputs(rom_sha256: str, inputs: Mapping[str, Any]) -> str:
    """Derive a key from a snapshot's ``inputs`` mapping.

    Absent keys are encoded as ``missing``; this is intentional so snapshots with
    partial evidence remain reproducible and distinct from complete evidence.
    """
    if not isinstance(inputs, Mapping):
        raise TypeError("inputs must be a mapping")
    return cache_key(
        rom_sha256=rom_sha256,
        cpu_state=inputs.get("cpu_state"),
        memory_snapshot_hash=inputs.get("memory_snapshot_hash"),
        cartridge_mapping=inputs.get("cartridge_mapping"),
        decoder_version=inputs.get("decoder_version"),
        analysis_config=inputs.get("analysis_config"),
    )
