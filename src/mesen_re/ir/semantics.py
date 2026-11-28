"""Lazy adapter for CPU-specific ``semantic_effects`` providers.

The SNES and SPC semantics modules are owned by other agents and may not exist
yet.  Importing them lazily keeps this package usable with hand-built decoded
instructions.  ``translate_semantic_effects`` never fabricates a provider: when
one is required and absent it raises an explicit structured ``AnalysisError``.

The normalizer accepts both the shared instruction ``effects`` mapping and the
CPU-specific ``semantic_effects`` result, and preserves unknown keys so a lift
can emit an opaque node instead of silently dropping information.
"""

from __future__ import annotations

import importlib
import inspect
from typing import Any, Mapping, Sequence

from ..errors import AnalysisError
from .model import is_hardware_space

SEMANTIC_MODULES = {
    "snes": "mesen_re.arch.snes.semantics",
    "spc": "mesen_re.arch.spc.semantics",
}

_OP_KEYS = ("op", "operation", "kind", "action", "effect")
_WIDTH_KEYS = ("width", "operand_width", "bits", "size")
_READ_KEYS = ("reads", "read", "sources")
_WRITE_KEYS = ("writes", "write", "destinations")
_FLAG_KEYS = ("flags_written", "flag_writes", "flags", "flags_out")
_FLAG_READ_KEYS = ("flags_read", "flag_inputs", "flags_in")
_STACK_KEYS = ("stack", "stack_op", "stack_operation")
_BCD_KEYS = ("bcd", "decimal", "decimal_mode")
_HW_KEYS = ("hardware", "mmio", "hardware_side_effect", "hardware_access")
_SPACE_KEYS = ("address_space", "space")
_TARGET_KEYS = ("targets", "target", "branch_target", "jump_target")
_SIDE_EFFECT_KEYS = ("side_effects", "side_effect", "external_effects")
_UNRESOLVED_KEYS = ("unresolved", "unresolved_operation")
_OPAQUE_KEYS = ("opaque", "unsupported", "not_modelled", "not_modeled")
_SIGNED_KEYS = ("signed", "signed_arithmetic")


class SemanticEffectsUnavailable(AnalysisError):
    """A required CPU semantic-effects provider is missing or unusable."""

    def __init__(self, cpu: str, detail: str, module: str) -> None:
        super().__init__(
            "unsupported_emulator_capability",
            f"semantic_effects for CPU {cpu!r} are unavailable: {detail}",
            details={"cpu": cpu, "module": module, "detail": detail},
            recoverable=True,
        )


def _normalize_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [item for item in value if item is not None]
    return [value]


def _normalize_operand(value: Any) -> Any:
    """Coerce common effect operands into the IR operand vocabulary."""
    if not isinstance(value, Mapping):
        return value
    result = dict(value)
    kind = result.get("kind")
    aliases = {
        "register": "reg", "memory": "addr", "immediate": "const",
        "memory_pointer": "expr", "relative_displacement": "expr",
    }
    if isinstance(kind, str) and kind in aliases:
        kind = aliases[kind]
        result["kind"] = kind
    if kind is None:
        if "register" in result or "reg" in result:
            kind = "reg"
        elif "flag" in result:
            kind = "flag"
        elif "address" in result or "offset" in result:
            kind = "addr"
        else:
            kind = "expr"
        result["kind"] = kind
    if kind == "reg" and "name" not in result:
        result["name"] = result.get("register", result.get("reg", "?"))
    if kind == "flag" and "name" not in result:
        result["name"] = result.get("flag", "?")
    if kind == "addr" and "value" not in result:
        result["value"] = result.get("address", result.get("offset", "?"))
    return result


def _first(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _empty_result() -> dict[str, Any]:
    return {
        "op": None,
        "width": None,
        "signed": None,
        "reads": [],
        "writes": [],
        "flags_written": [],
        "flags_read": [],
        "flags_set": [],
        "flags_clear": [],
        "flag_details": {},
        "stack": None,
        "stack_details": {},
        "control_kind": None,
        "control_targets": {},
        "control_details": {},
        "arithmetic": {},
        "memory_access": [],
        "bcd": None,
        "hardware": False,
        "address_space": None,
        "targets": [],
        "side_effects": [],
        "condition": None,
        "opaque_reasons": [],
        "unresolved": False,
        "opaque": False,
        "unknown_keys": [],
        "extra": {},
    }


_OPERATION_FAMILIES = {
    "add_with_carry": "add", "subtract_with_carry": "sub", "add": "add",
    "sub": "sub", "compare_binary": "cmp", "compare": "cmp",
    "bitwise_and": "and", "bitwise_or": "or", "bitwise_xor": "xor",
    "bitwise_test": "and", "test_and_set_bits": "or",
    "test_and_reset_bits": "and", "shift": "shift", "rotate": "rotate",
    "increment": "increment", "decrement": "decrement",
    "load": "load", "store": "store", "store_zero": "store",
    "push": "push", "pull": "pop", "call": "call", "long_call": "call",
    "return": "return", "long_return": "return",
    "software_interrupt": "interrupt", "interrupt_return": "return",
    "register_transfer": "transfer", "flag_set_clear": "flag_op",
    "clear_bits": "flag_op", "set_bits": "flag_op",
    "block_transfer": "block_transfer", "halt": "halt",
}


def _normalize_condition(value: Any) -> Any:
    if isinstance(value, Mapping) and "flag" in value and "equals" in value:
        name = str(value["flag"]).upper()
        expected = value["equals"]
        right = {"kind": "const", "value": int(bool(expected)), "width": 1, "signed": False}
        return {"kind": "cond", "op": "eq", "left": {"kind": "flag", "name": name}, "right": right}
    return _normalize_operand(value)


def normalize_effects(raw: Any) -> dict[str, Any]:
    """Normalize an effect mapping, list of mappings, or bare operation name.

    Both generic ``effects`` and CPU-specific ``semantic_effects`` schemas are
    understood.  Unknown fields are retained under ``unknown_keys``/``extra``
    rather than discarded; callers must emit an opaque node for them.
    """
    result = _empty_result()
    if raw is None:
        return result
    items: list[Any]
    if isinstance(raw, Mapping):
        items = [raw]
    elif isinstance(raw, (list, tuple)):
        items = [item for item in raw if isinstance(item, Mapping)]
        if len(items) != len(raw):
            result["unresolved"] = True
            result["extra"]["non_mapping_effects"] = [
                item for item in raw if not isinstance(item, Mapping)
            ]
    elif isinstance(raw, str):
        items = [{"op": raw}]
    else:
        result["unresolved"] = True
        result["extra"]["unrecognized_effects"] = raw
        return result

    known: set[str] = set()
    for item in items:
        op = _first(item, _OP_KEYS)
        if op is not None:
            result["op"] = str(op)
            known.update(_OP_KEYS)
        width = _first(item, _WIDTH_KEYS)
        if width is not None:
            if isinstance(width, bool) or not isinstance(width, int):
                result["unresolved"] = True
                result["extra"]["invalid_width"] = width
            else:
                result["width"] = width
            known.update(_WIDTH_KEYS)
        signed = _first(item, _SIGNED_KEYS)
        if signed is not None:
            if isinstance(signed, Mapping):
                result["signed"] = None
                result["arithmetic"]["signed_details"] = dict(signed)
            else:
                result["signed"] = bool(signed)
            known.update(_SIGNED_KEYS)
        for keys, out_key in ((_READ_KEYS, "reads"), (_WRITE_KEYS, "writes"),
                              (_TARGET_KEYS, "targets"),
                              (_SIDE_EFFECT_KEYS, "side_effects")):
            value = _first(item, keys)
            if value is not None:
                result[out_key] = [_normalize_operand(part) for part in _normalize_list(value)]
                known.update(keys)
        flag_value = _first(item, _FLAG_KEYS)
        if isinstance(flag_value, Mapping):
            result["flag_details"] = dict(flag_value)
            result["flags_written"] = [str(bit).upper() for bit in flag_value.get("modified", [])]
            result["flags_set"] = [str(bit).upper() for bit in flag_value.get("set", [])]
            result["flags_clear"] = [str(bit).upper() for bit in flag_value.get("clear", [])]
            result["flags_read"] = [str(bit).upper() for bit in
                                    list(flag_value.get("from_operand", []))
                                    + list(flag_value.get("from_stack", []))]
            known.update(_FLAG_KEYS)
        elif flag_value is not None:
            result["flags_written"] = [str(part).upper() for part in _normalize_list(flag_value)]
            known.update(_FLAG_KEYS)
        flag_read = _first(item, _FLAG_READ_KEYS)
        if flag_read is not None:
            result["flags_read"] = [str(part).upper() for part in _normalize_list(flag_read)]
            known.update(_FLAG_READ_KEYS)
        stack_value = _first(item, _STACK_KEYS)
        if isinstance(stack_value, Mapping):
            result["stack_details"] = dict(stack_value)
            pushes = list(stack_value.get("pushes") or [])
            pulls = list(stack_value.get("pulls") or [])
            result["stack"] = "push" if pushes and not pulls else "pop" if pulls and not pushes else (
                "push_pop" if pushes and pulls else None
            )
            known.update(_STACK_KEYS)
        elif stack_value is not None:
            result["stack"] = str(stack_value)
            known.update(_STACK_KEYS)
        bcd = _first(item, _BCD_KEYS)
        if isinstance(bcd, Mapping):
            result["bcd"] = bool(bcd.get("enabled")) if "enabled" in bcd else None
            result["arithmetic"]["bcd_details"] = dict(bcd)
            known.update(_BCD_KEYS)
        elif bcd is not None:
            result["bcd"] = bool(bcd) if isinstance(bcd, bool) else str(bcd).lower() in (
                "decimal", "bcd", "true", "1"
            )
            known.update(_BCD_KEYS)
        control = item.get("control")
        if isinstance(control, Mapping):
            result["control_kind"] = str(control.get("kind")) if control.get("kind") else None
            result["control_targets"] = dict(control.get("targets") or {})
            result["control_details"] = dict(control)
            if control.get("condition") is not None:
                result["condition"] = _normalize_condition(control["condition"])
            if control.get("fallthrough") is not None:
                result["control_details"]["fallthrough"] = control["fallthrough"]
            known.add("control")
        arithmetic = item.get("arithmetic")
        if isinstance(arithmetic, Mapping):
            result["arithmetic"].update(dict(arithmetic))
            operation = str(arithmetic.get("operation") or "")
            if operation:
                result["op"] = _OPERATION_FAMILIES.get(operation, operation)
            if arithmetic.get("width") is not None and result["width"] is None:
                result["width"] = int(arithmetic["width"])
            if isinstance(arithmetic.get("bcd"), Mapping) and result["bcd"] is None:
                result["bcd"] = bool(arithmetic["bcd"].get("enabled"))
            known.add("arithmetic")
        memory_access = item.get("memory_access")
        if memory_access is not None:
            result["memory_access"] = [dict(part) for part in _normalize_list(memory_access)
                                       if isinstance(part, Mapping)]
            known.add("memory_access")
            for access in result["memory_access"]:
                if access.get("space") and not result["address_space"]:
                    result["address_space"] = str(access["space"])
                    result["hardware"] = result["hardware"] or is_hardware_space(access["space"])
        for key in ("state_after", "schema", "schema_version", "cpu", "opcode",
                    "semantic_id", "mnemonic", "address_mode", "halt"):
            if key in item:
                result["extra"][key] = item[key]
                known.add(key)
        hardware = _first(item, _HW_KEYS)
        if hardware is not None:
            result["hardware"] = bool(hardware)
            known.update(_HW_KEYS)
        space = _first(item, _SPACE_KEYS)
        if space is not None:
            result["address_space"] = str(space)
            result["hardware"] = result["hardware"] or is_hardware_space(space)
            known.update(_SPACE_KEYS)
        condition = item.get("condition")
        if condition is not None:
            result["condition"] = _normalize_condition(condition)
            known.add("condition")
        opaque_value = _first(item, _OPAQUE_KEYS)
        if opaque_value is not None:
            result["opaque"] = result["opaque"] or bool(opaque_value)
            known.update(_OPAQUE_KEYS)
        if "opaque" in item and isinstance(item["opaque"], (list, tuple)):
            result["opaque_reasons"] = [str(reason) for reason in item["opaque"]]
            result["opaque"] = result["opaque"] or bool(result["opaque_reasons"])
            known.add("opaque")
        unresolved = _first(item, _UNRESOLVED_KEYS)
        if unresolved is not None:
            result["unresolved"] = result["unresolved"] or bool(unresolved)
            known.update(_UNRESOLVED_KEYS)
        for key, value in item.items():
            if key not in known:
                if key not in result["extra"]:
                    result["extra"][key] = value
                    result["unknown_keys"].append(str(key))
    result["unknown_keys"] = sorted(set(result["unknown_keys"]))
    return result


def merge_effects(base: Mapping[str, Any], extra: Mapping[str, Any]) -> dict[str, Any]:
    """Merge normalized effects; ``extra`` (from semantics) wins when present."""
    result = dict(base)
    list_keys = (
        "reads", "writes", "flags_written", "flags_read", "flags_set",
        "flags_clear", "targets", "side_effects", "opaque_reasons", "unknown_keys",
    )
    for key, value in extra.items():
        if value is None or value == [] or value is False:
            continue
        if key in list_keys and key in result and result[key]:
            merged = list(result[key])
            for item in value:
                if item not in merged:
                    merged.append(item)
            result[key] = merged
        elif key == "extra" and isinstance(value, Mapping):
            nested = dict(result.get("extra") or {})
            nested.update(value)
            result[key] = nested
        else:
            result[key] = value
    return result


def load_semantic_effects(cpu: str):
    """Import ``semantic_effects`` lazily; raise a structured error if absent."""
    key = str(cpu).strip().lower()
    module_name = SEMANTIC_MODULES.get(key)
    if module_name is None:
        raise AnalysisError(
            "unsupported_cpu",
            f"no semantic-effects adapter is defined for CPU {cpu!r}",
            details={"cpu": cpu, "supported": sorted(SEMANTIC_MODULES)},
        )
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise SemanticEffectsUnavailable(
            key, f"module {module_name} cannot be imported ({exc})", module_name
        ) from exc
    provider = getattr(module, "semantic_effects", None)
    if not callable(provider):
        raise SemanticEffectsUnavailable(
            key, f"module {module_name} has no callable semantic_effects", module_name
        )
    return provider


def _call_provider(provider, instruction: Mapping[str, Any]) -> Any:
    try:
        parameters = list(inspect.signature(provider).parameters.values())
    except (TypeError, ValueError):
        parameters = []
    required = [param for param in parameters
                if param.default is inspect.Parameter.empty
                and param.kind in (inspect.Parameter.POSITIONAL_ONLY,
                                   inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    if len(required) >= 2:
        state = instruction.get("state_context") or {}
        return provider(instruction, dict(state))
    try:
        return provider(instruction)
    except TypeError:
        if not parameters:
            raise
        name = parameters[0].name
        return provider(**{name: instruction})


def translate_semantic_effects(
    cpu: str, instruction: Mapping[str, Any], *, strict: bool = True
) -> dict[str, Any] | None:
    """Translate the CPU provider's result to normalized effects.

    With ``strict=True`` a missing provider is an explicit error.  With
    ``strict=False`` the function returns ``None`` so a generic, provenance
    preserving lift can proceed without pretending to know CPU semantics.
    """
    try:
        provider = load_semantic_effects(cpu)
        raw = _call_provider(provider, instruction)
    except AnalysisError:
        if strict:
            raise
        return None
    return normalize_effects(raw)


def effects_source(cpu: str, instruction: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    """Return normalized effects and a truthful source label for a lift.

    Decoded ``effects`` are the baseline.  A provider, when present, adds or
    overrides fields; unknown provider fields stay visible as opaque data.
    """
    decoded = normalize_effects(instruction.get("effects"))
    provider = translate_semantic_effects(cpu, instruction, strict=False)
    if provider is None:
        return decoded, "decoded.effects" if instruction.get("effects") else "mnemonic_defaults"
    merged = merge_effects(decoded, provider)
    return merged, "decoded.effects+semantic_effects"
