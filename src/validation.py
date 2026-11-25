"""Schema-driven argument validation for the MCP tools declared in server.TOOLS.

The validator deliberately implements only the JSON Schema keywords used by
this project's tool schemas. Types are checked with exact Python types so that
``bool`` is never accepted where an ``integer`` or ``number`` is required,
matching the explicit checks already present in the server.
"""

from __future__ import annotations

import copy
import difflib
import re
from typing import Any


class ValidationError(ValueError):
    """Raised when tool arguments do not satisfy an inputSchema."""


_TYPE_CHECKS: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "array": (list,),
    "object": (dict,),
}

_TYPE_NAMES = {
    "str": "string",
    "int": "integer",
    "float": "number",
    "bool": "boolean",
    "list": "array",
    "dict": "object",
    "NoneType": "null",
}


def _type_name(value: object) -> str:
    return _TYPE_NAMES.get(type(value).__name__, type(value).__name__)


def _same_value(left: object, right: object) -> bool:
    """Compare JSON values without treating ``true`` and ``1`` as equal."""
    if type(left) is bool or type(right) is bool:
        return type(left) is type(right) and left == right
    return left == right


def _enum_contains(enum: object, value: object) -> bool:
    if not isinstance(enum, (list, tuple, set, frozenset)):
        return False
    return any(_same_value(value, option) for option in enum)


def _format_enum(enum: object) -> str:
    return ", ".join(repr(option) for option in enum)  # type: ignore[union-attr]


def _validate_value(tool_name: str, path: str, value: object, spec: dict[str, Any]) -> None:
    """Validate one value against a property or items schema."""
    declared = spec.get("type")
    if declared is not None:
        declared_types = declared if isinstance(declared, list) else [declared]
        allowed: tuple[type, ...] = ()
        for candidate in declared_types:
            candidate_types = _TYPE_CHECKS.get(candidate)
            if candidate_types is None:
                raise ValidationError(f"{tool_name}: {path} uses unsupported schema type {candidate!r}")
            allowed += candidate_types
        if type(value) not in allowed:
            expected = " or ".join(str(item) for item in declared_types)
            raise ValidationError(
                f"{tool_name}: {path} must be {expected}, got {_type_name(value)}"
            )

    if "enum" in spec and not _enum_contains(spec["enum"], value):
        raise ValidationError(f"{tool_name}: {path} must be one of: {_format_enum(spec['enum'])}")

    if type(value) is str:
        min_length = spec.get("minLength")
        if min_length is not None and len(value) < min_length:
            raise ValidationError(f"{tool_name}: {path} must be at least {min_length} characters")
        max_length = spec.get("maxLength")
        if max_length is not None and len(value) > max_length:
            raise ValidationError(f"{tool_name}: {path} must be at most {max_length} characters")
        if "pattern" in spec and re.search(str(spec["pattern"]), value) is None:
            raise ValidationError(f"{tool_name}: {path} does not match the required pattern")

    if type(value) in (int, float):
        if "minimum" in spec and value < spec["minimum"]:
            raise ValidationError(f"{tool_name}: {path} must be at least {spec['minimum']}")
        if "maximum" in spec and value > spec["maximum"]:
            raise ValidationError(f"{tool_name}: {path} must be at most {spec['maximum']}")

    if type(value) is dict:
        min_properties = spec.get("minProperties")
        if min_properties is not None and len(value) < min_properties:
            raise ValidationError(f"{tool_name}: {path} must contain at least {min_properties} properties")
        item_spec = spec.get("additionalProperties")
        if isinstance(item_spec, dict):
            for key, item in value.items():
                _validate_value(tool_name, f"{path}.{key}", item, item_spec)

    if type(value) is list:
        max_items = spec.get("maxItems")
        if max_items is not None and len(value) > max_items:
            raise ValidationError(f"{tool_name}: {path} must contain at most {max_items} items")
        min_items = spec.get("minItems")
        if min_items is not None and len(value) < min_items:
            raise ValidationError(f"{tool_name}: {path} must contain at least {min_items} items")
        if spec.get("uniqueItems") is True:
            seen: list[object] = []
            for item in value:
                if any(_same_value(item, previous) for previous in seen):
                    raise ValidationError(f"{tool_name}: {path} items must be unique")
                seen.append(item)
        items_spec = spec.get("items")
        if isinstance(items_spec, dict):
            for index, item in enumerate(value):
                _validate_value(tool_name, f"{path}[{index}]", item, items_spec)


def validate_tool_args(tool_name: str, schema: dict, arguments: object | None) -> dict:
    """Return a cleaned copy of ``arguments`` validated against ``schema``.

    ``None`` is treated as an empty argument object, which lets tools without
    required arguments be called with no arguments at all. Unknown keys are
    always rejected, regardless of ``additionalProperties``.
    """
    if arguments is None:
        arguments = {}
    if type(arguments) is not dict:
        raise ValidationError(
            f"{tool_name}: arguments must be an object, got {_type_name(arguments)}"
        )

    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        raise ValidationError(f"{tool_name}: schema properties must be an object")

    unknown = sorted((key for key in arguments if key not in properties), key=repr)
    if unknown:
        accepted = ", ".join(str(name) for name in sorted(properties, key=str))
        suggestion = difflib.get_close_matches(
            str(unknown[0]), [str(name) for name in properties], n=1
        )
        message = f"unknown argument {unknown[0]!r}"
        if suggestion:
            message += f"; did you mean {suggestion[0]!r}? accepted arguments: {accepted}"
        else:
            message += f"; accepted arguments: {accepted}"
        raise ValidationError(message)

    missing = [name for name in (schema.get("required") or ()) if name not in arguments]
    if missing:
        names = ", ".join(repr(name) for name in missing)
        raise ValidationError(f"{tool_name}: missing required argument(s): {names}")

    cleaned: dict[str, Any] = {}
    for name, spec in properties.items():
        if name in arguments:
            value = copy.deepcopy(arguments[name])
        elif "default" in spec:
            value = copy.deepcopy(spec["default"])
        else:
            continue
        _validate_value(tool_name, str(name), value, spec)
        cleaned[name] = value
    return cleaned
