"""Capability negotiation for the reverse-engineering MCP surface.

Capabilities are *advertised*, never inferred from the presence of a tool
schema.  A CPU, mapping, or feature is only reported as supported when an
injected backend explicitly declares it.  Everything else is listed under an
``unsupported_*`` key and in ``limitations`` so clients cannot mistake an
unimplemented feature for a silent no-op.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, cast

from ..contracts import CONTRACT_VERSION, SCHEMA_VERSION, evidence
from .result import wrap_result
from .schema import CARTRIDGE_MAPPINGS, CPUS, FEATURE_NAMES

CAPABILITIES_DESCRIPTION = (
    "Report advertised CPUs, cartridge mappings, trace and analysis features, "
    "backends, versions, and explicit limitations. Unsupported features are "
    "listed, never silently omitted."
)


def _as_mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (str, bytes)):
        return {str(value): {}}
    if isinstance(value, Iterable):
        result: dict[str, Any] = {}
        for item in value:
            if isinstance(item, Mapping):
                name = str(item.get("name") or item.get("id") or "backend")
                result[name] = dict(item)
            else:
                result[str(item)] = {}
        return result
    return {str(value): {}}


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [str(value)]
    if isinstance(value, Mapping):
        return [str(key) for key in value]
    if isinstance(value, Iterable):
        return [str(item) for item in value]
    return [str(value)]


def _spec_features(spec: Mapping[str, Any]) -> tuple[dict[str, bool], dict[str, Any]]:
    raw = spec.get("features", spec.get("capabilities", {}))
    details: dict[str, Any] = {}
    if isinstance(raw, Mapping):
        declared = raw
    elif isinstance(raw, Iterable) and not isinstance(raw, (str, bytes)):
        declared = {str(item): True for item in raw}
    else:
        declared = {}

    features: dict[str, bool] = {}
    for name in FEATURE_NAMES:
        value = declared.get(name, False)
        if isinstance(value, Mapping):
            features[name] = bool(value.get("supported", value.get("enabled", True)))
            details[name] = dict(value)
        else:
            features[name] = bool(value)
    return features, details


def _spec_trace(spec: Mapping[str, Any], features: Mapping[str, bool]) -> dict[str, Any]:
    raw = spec.get("trace", spec.get("trace_capabilities", {}))
    declared = dict(raw) if isinstance(raw, Mapping) else {}
    feature_spec = spec.get("features", spec.get("capabilities", {}))
    if isinstance(feature_spec, Mapping) and isinstance(
        feature_spec.get("instruction_trace"), Mapping
    ):
        for key, value in feature_spec["instruction_trace"].items():
            declared.setdefault(key, value)
    supported = features.get("instruction_trace", False) or bool(declared.get("supported", False))
    max_events = declared.get("max_events", declared.get("max_records"))
    if not isinstance(max_events, int) or isinstance(max_events, bool) or max_events < 1:
        max_events = None
    return {
        "native_instruction_trace": supported,
        "bounded_ring": bool(declared.get("bounded_ring", supported)),
        "before_after_state": bool(declared.get("before_after_state", supported)),
        "frame_clock_cycle_markers": bool(
            declared.get("frame_clock_cycle_markers", supported)
        ),
        "max_events": max_events,
        "drop_policy": str(declared.get("drop_policy", "fail_closed" if supported else "unavailable")),
        "declared": dict(declared),
    }


def build_capabilities(
    available_backends: Any = None,
    emulator_info: Any = None,
) -> dict[str, Any]:
    """Build a ``ToolResult`` describing advertised reverse-engineering support."""
    backends = _as_mapping(available_backends)
    info = _as_mapping(emulator_info)
    limitations: list[str] = []
    warnings: list[str] = []

    supported_cpus: set[str] = set()
    supported_mappings: set[str] = set()
    unknown_cpus: set[str] = set()
    unknown_mappings: set[str] = set()
    feature_flags: dict[str, bool] = {name: False for name in FEATURE_NAMES}
    feature_details: dict[str, Any] = {}
    backend_versions: dict[str, Any] = {}
    per_backend: dict[str, Any] = {}
    trace_by_backend: dict[str, Any] = {}

    for name, raw_spec in backends.items():
        spec = _as_mapping(raw_spec)
        cpus = _string_list(spec.get("cpus")) or _string_list(spec.get("cpu"))
        mappings = _string_list(spec.get("mappings")) or _string_list(
            spec.get("cartridge_mappings")
        )
        for cpu in cpus:
            if cpu in CPUS:
                supported_cpus.add(cpu)
            else:
                unknown_cpus.add(cpu)
        for mapping in mappings:
            if mapping in CARTRIDGE_MAPPINGS:
                supported_mappings.add(mapping)
            else:
                unknown_mappings.add(mapping)

        features, details = _spec_features(spec)
        for feature_name, enabled in features.items():
            feature_flags[feature_name] = feature_flags[feature_name] or enabled
        if details:
            feature_details[name] = details
        backend_versions[name] = spec.get("version") or spec.get("backend_version")
        trace_by_backend[name] = _spec_trace(spec, features)
        per_backend[name] = {
            "cpus": sorted(cpu for cpu in cpus if cpu in CPUS),
            "cartridge_mappings": sorted(
                mapping for mapping in mappings if mapping in CARTRIDGE_MAPPINGS
            ),
            "features": features,
            "version": backend_versions[name],
            "limitations": [str(item) for item in _string_list(spec.get("limitations"))],
        }
        limitations.extend(per_backend[name]["limitations"])

    if unknown_cpus:
        limitations.append(
            "Unknown CPU names were ignored: " + ", ".join(sorted(unknown_cpus))
        )
    if unknown_mappings:
        limitations.append(
            "Unknown cartridge mapping names were ignored: " + ", ".join(sorted(unknown_mappings))
        )
    if not backends:
        limitations.append(
            "No analysis backend was advertised; all CPU, mapping, and feature support is reported as unavailable."
        )

    any_trace = any(item["native_instruction_trace"] for item in trace_by_backend.values())
    trace_limits = [
        item["max_events"] for item in trace_by_backend.values()
        if isinstance(item["max_events"], int)
    ]
    trace_capabilities = {
        "native_instruction_trace": any_trace,
        "bounded_ring": any(item["bounded_ring"] for item in trace_by_backend.values()),
        "before_after_state": any(
            item["before_after_state"] for item in trace_by_backend.values()
        ),
        "frame_clock_cycle_markers": any(
            item["frame_clock_cycle_markers"] for item in trace_by_backend.values()
        ),
        "max_events": min(trace_limits) if trace_limits else None,
        "drop_policy": (
            "fail_closed" if any_trace and all(
                item["drop_policy"] == "fail_closed" for item in trace_by_backend.values()
            ) else "unavailable" if not any_trace else "per_backend"
        ),
        "per_backend": trace_by_backend,
    }

    unsupported_features = [name for name in FEATURE_NAMES if not feature_flags[name]]
    if unsupported_features:
        limitations.append(
            "Features without an advertising backend: " + ", ".join(unsupported_features)
        )

    detected_mapping = info.get("mapping") or info.get("cartridge_mapping")
    if detected_mapping is not None and detected_mapping not in supported_mappings:
        warnings.append(
            f"Detected mapping {detected_mapping!r} is not advertised as supported by any backend."
        )

    reported_fields = sorted(str(key) for key in info)
    expected_info = ("console", "version", "region", "frame")
    for field in expected_info:
        if field not in info:
            limitations.append(f"emulator_info did not report {field!r}.")

    versions = {
        "contract": CONTRACT_VERSION,
        "schema": SCHEMA_VERSION,
        "emulator": info.get("version") or info.get("emulator_version"),
        "server": info.get("server_version"),
        "backends": backend_versions,
    }
    advertised_limitations: list[str] = sorted(set(limitations))
    data = {
        "schema": "Capabilities",
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "cpus": {
            "supported": sorted(supported_cpus),
            "unsupported": [cpu for cpu in CPUS if cpu not in supported_cpus],
        },
        "cartridge_mappings": {
            "supported": sorted(supported_mappings),
            "unsupported": [
                mapping for mapping in CARTRIDGE_MAPPINGS if mapping not in supported_mappings
            ],
            "detected": detected_mapping,
        },
        "trace_capabilities": trace_capabilities,
        "features": feature_flags,
        "feature_details": feature_details,
        "unsupported_features": unsupported_features,
        "backends": per_backend,
        "versions": versions,
        "emulator": {
            "console": info.get("console"),
            "region": info.get("region"),
            "frame": info.get("frame"),
            "reported_fields": reported_fields,
        },
        "limitations": advertised_limitations,
    }
    evidence_kind = "emulator_metadata" if info else "unknown"
    provenance = [evidence(
        evidence_kind,
        "capabilities_get",
        detail="Advertised backend capabilities and optional emulator metadata.",
        session=info.get("session"),
        frame=info.get("frame") if isinstance(info.get("frame"), int) else None,
        backend_version=cast(str | None, versions["emulator"]),
    )]
    return wrap_result(
        data,
        provenance=provenance,
        limitations=advertised_limitations,
        warnings=warnings,
    )


__all__ = ["CAPABILITIES_DESCRIPTION", "build_capabilities"]
