"""SPC700 decoder, semantics, SPC file parser and audio-memory classifier."""

from .classify import KINDS, classify_region, classify_spc
from .decoder import SpcDecoder
from .opcodes import FLAG_NAMES, OPCODES, REGISTER_NAMES, OpcodeInfo, opcode_table
from .semantics import semantic_effects
from .spc_file import (
    SIGNATURE,
    SpcParseError,
    SpcSnapshot,
    decode_aram,
    parse_spc_file,
    snapshot_state,
)

__all__ = [
    "FLAG_NAMES",
    "KINDS",
    "OPCODES",
    "OpcodeInfo",
    "REGISTER_NAMES",
    "SIGNATURE",
    "SpcDecoder",
    "SpcParseError",
    "SpcSnapshot",
    "classify_region",
    "classify_spc",
    "decode_aram",
    "opcode_table",
    "parse_spc_file",
    "semantic_effects",
    "snapshot_state",
]
