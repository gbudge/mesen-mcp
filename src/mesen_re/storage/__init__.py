"""Managed, transactional persistence for analysis projects.

The public surface is intentionally narrow: callers supply a root directory and
JSON-compatible data, never filesystem paths for individual records.
"""

from __future__ import annotations

from ._sqlite import DB_SCHEMA_VERSION, RevisionConflict
from .cache import CACHE_KEY_VERSION, cache_key, cache_key_from_inputs
from .store import (
    CONFLICT_MODES,
    JOB_STATUSES,
    MANUAL_ANNOTATION_FIELDS,
    ORIGINS,
    SYMBOL_EDIT_FIELDS,
    SYMBOL_ENVELOPE_FIELDS,
    ProjectStore,
)

__all__ = [
    "CACHE_KEY_VERSION",
    "CONFLICT_MODES",
    "DB_SCHEMA_VERSION",
    "JOB_STATUSES",
    "MANUAL_ANNOTATION_FIELDS",
    "SYMBOL_ENVELOPE_FIELDS",
    "ORIGINS",
    "ProjectStore",
    "RevisionConflict",
    "SYMBOL_EDIT_FIELDS",
    "cache_key",
    "cache_key_from_inputs",
]
