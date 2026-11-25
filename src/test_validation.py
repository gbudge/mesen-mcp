import copy
import unittest
from typing import Any

import server
from validation import ValidationError, validate_tool_args


def make_schema(
    properties: dict[str, dict[str, Any]],
    required: tuple[str, ...] = (),
    additional_properties: bool = False,
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": additional_properties,
    }


class ValidationErrorContractTests(unittest.TestCase):
    def test_validation_error_is_a_value_error(self) -> None:
        self.assertTrue(issubclass(ValidationError, ValueError))
        with self.assertRaises(ValueError):
            raise ValidationError("bad arguments")


class ArgumentShapeTests(unittest.TestCase):
    def test_rejects_non_object_arguments(self) -> None:
        schema = make_schema({})
        for value in ("x", 3, True, [1, 2], (1,), 1.5):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValidationError, "arguments must be an object"):
                    validate_tool_args("some_tool", schema, value)

    def test_none_is_treated_as_no_arguments(self) -> None:
        self.assertEqual(validate_tool_args("some_tool", make_schema({}), None), {})

    def test_none_still_has_to_satisfy_required_keys(self) -> None:
        schema = make_schema({"rom_path": {"type": "string"}}, ("rom_path",))
        with self.assertRaisesRegex(ValidationError, "missing required argument"):
            validate_tool_args("session_start", schema, None)

    def test_required_keys_are_checked(self) -> None:
        schema = make_schema(
            {"first": {"type": "string"}, "second": {"type": "integer"}},
            ("first", "second"),
        )
        with self.assertRaisesRegex(ValidationError, "'first', 'second'"):
            validate_tool_args("some_tool", schema, {})
        with self.assertRaisesRegex(ValidationError, "'second'"):
            validate_tool_args("some_tool", schema, {"first": "ok"})
        self.assertEqual(
            validate_tool_args("some_tool", schema, {"first": "ok", "second": 2}),
            {"first": "ok", "second": 2},
        )


class UnknownArgumentTests(unittest.TestCase):
    def test_typo_suggestion_and_sorted_accepted_arguments(self) -> None:
        schema = make_schema(
            {"frames": {"type": "integer"}, "session": {"type": "string"}}
        )
        with self.assertRaises(ValidationError) as raised:
            validate_tool_args("frame_advance", schema, {"frame": 1})
        self.assertEqual(
            str(raised.exception),
            "unknown argument 'frame'; did you mean 'frames'? "
            "accepted arguments: frames, session",
        )

    def test_unknown_key_without_a_close_match(self) -> None:
        schema = make_schema({"zeta": {"type": "integer"}, "alpha": {"type": "integer"}})
        with self.assertRaises(ValidationError) as raised:
            validate_tool_args("some_tool", schema, {"nonsense": 1})
        message = str(raised.exception)
        self.assertIn("unknown argument 'nonsense'", message)
        self.assertIn("accepted arguments: alpha, zeta", message)
        self.assertNotIn("did you mean", message)

    def test_extra_keys_are_rejected_even_if_additional_properties_allows_them(self) -> None:
        schema = make_schema({"known": {"type": "integer"}}, additional_properties=True)
        with self.assertRaisesRegex(ValidationError, "unknown argument 'extra'"):
            validate_tool_args("some_tool", schema, {"known": 1, "extra": 2})

    def test_extra_keys_are_rejected_when_no_properties_are_declared(self) -> None:
        with self.assertRaisesRegex(ValidationError, "unknown argument 'anything'"):
            validate_tool_args("some_tool", make_schema({}), {"anything": 1})


class TypeTests(unittest.TestCase):
    def test_all_supported_types_are_accepted(self) -> None:
        schema = make_schema(
            {
                "text": {"type": "string"},
                "count": {"type": "integer"},
                "ratio": {"type": "number"},
                "flag": {"type": "boolean"},
                "items": {"type": "array"},
                "mapping": {"type": "object"},
            }
        )
        arguments = {
            "text": "hello",
            "count": 3,
            "ratio": 1.5,
            "flag": True,
            "items": [1, "two", False],
            "mapping": {"key": "value"},
        }
        self.assertEqual(validate_tool_args("some_tool", schema, arguments), arguments)

    def test_number_accepts_integers_and_floats(self) -> None:
        schema = make_schema({"value": {"type": "number"}})
        self.assertEqual(validate_tool_args("some_tool", schema, {"value": 2}), {"value": 2})
        self.assertEqual(validate_tool_args("some_tool", schema, {"value": 2.5}), {"value": 2.5})

    def test_bool_is_not_an_integer_or_a_number(self) -> None:
        schema = make_schema(
            {
                "count": {"type": "integer"},
                "ratio": {"type": "number"},
            }
        )
        with self.assertRaisesRegex(ValidationError, "count must be integer, got boolean"):
            validate_tool_args("some_tool", schema, {"count": True})
        with self.assertRaisesRegex(ValidationError, "ratio must be number, got boolean"):
            validate_tool_args("some_tool", schema, {"ratio": False})

    def test_integers_are_not_booleans_arrays_or_objects(self) -> None:
        schema = make_schema({"count": {"type": "integer"}})
        for value in (1.0, "1", [1], {"count": 1}, None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValidationError, "count must be integer"):
                    validate_tool_args("some_tool", schema, {"count": value})

    def test_other_type_mismatches_are_rejected(self) -> None:
        schema = make_schema(
            {
                "text": {"type": "string"},
                "flag": {"type": "boolean"},
                "items": {"type": "array"},
                "mapping": {"type": "object"},
            }
        )
        cases = (
            ("text", 1, "text must be string, got integer"),
            ("flag", 1, "flag must be boolean, got integer"),
            ("items", "abc", "items must be array, got string"),
            ("mapping", [], "mapping must be object, got array"),
        )
        for name, value, expected_message in cases:
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValidationError, expected_message):
                    validate_tool_args("some_tool", schema, {name: value})


class ConstraintTests(unittest.TestCase):
    def test_enum_membership(self) -> None:
        schema = make_schema({"mode": {"type": "string", "enum": ["read", "write"]}})
        self.assertEqual(
            validate_tool_args("some_tool", schema, {"mode": "read"}), {"mode": "read"}
        )
        with self.assertRaisesRegex(ValidationError, "mode must be one of: 'read', 'write'"):
            validate_tool_args("some_tool", schema, {"mode": "execute"})

    def test_enum_does_not_confuse_true_with_one(self) -> None:
        schema = make_schema({"value": {"enum": [1, 2]}})
        with self.assertRaises(ValidationError):
            validate_tool_args("some_tool", schema, {"value": True})
        self.assertEqual(validate_tool_args("some_tool", schema, {"value": 1}), {"value": 1})

    def test_min_length_and_max_length_are_inclusive(self) -> None:
        schema = make_schema({"name": {"type": "string", "minLength": 1, "maxLength": 3}})
        for value in ("a", "ab", "abc"):
            with self.subTest(value=value):
                self.assertEqual(
                    validate_tool_args("some_tool", schema, {"name": value}), {"name": value}
                )
        with self.assertRaisesRegex(ValidationError, "name must be at least 1 characters"):
            validate_tool_args("some_tool", schema, {"name": ""})
        with self.assertRaisesRegex(ValidationError, "name must be at most 3 characters"):
            validate_tool_args("some_tool", schema, {"name": "abcd"})

    def test_minimum_and_maximum_are_inclusive(self) -> None:
        schema = make_schema({"frames": {"type": "integer", "minimum": 1, "maximum": 3}})
        for value in (1, 2, 3):
            with self.subTest(value=value):
                self.assertEqual(
                    validate_tool_args("some_tool", schema, {"frames": value}),
                    {"frames": value},
                )
        for value in (0, 4):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValidationError, "frames must be"):
                    validate_tool_args("some_tool", schema, {"frames": value})

    def test_minimum_of_zero_accepts_zero(self) -> None:
        schema = make_schema({"address": {"type": "integer", "minimum": 0, "maximum": 10}})
        self.assertEqual(
            validate_tool_args("some_tool", schema, {"address": 0}), {"address": 0}
        )

    def test_min_items(self) -> None:
        schema = make_schema({"buttons": {"type": "array", "minItems": 1}})
        with self.assertRaisesRegex(ValidationError, "buttons must contain at least 1 items"):
            validate_tool_args("some_tool", schema, {"buttons": []})
        self.assertEqual(
            validate_tool_args("some_tool", schema, {"buttons": ["A"]}),
            {"buttons": ["A"]},
        )

    def test_unique_items(self) -> None:
        schema = make_schema({"buttons": {"type": "array", "uniqueItems": True}})
        self.assertEqual(
            validate_tool_args("some_tool", schema, {"buttons": ["A", "B"]}),
            {"buttons": ["A", "B"]},
        )
        with self.assertRaisesRegex(ValidationError, "buttons items must be unique"):
            validate_tool_args("some_tool", schema, {"buttons": ["A", "B", "A"]})
        # Exact typing keeps True and 1 distinct, but repeated booleans are not.
        self.assertEqual(
            validate_tool_args("some_tool", schema, {"buttons": [True, 1]}),
            {"buttons": [True, 1]},
        )
        with self.assertRaises(ValidationError):
            validate_tool_args("some_tool", schema, {"buttons": [True, True]})

    def test_unique_items_supports_unhashable_values(self) -> None:
        schema = make_schema({"rows": {"type": "array", "uniqueItems": True}})
        unique = [{"x": 1}, {"x": 2}]
        self.assertEqual(validate_tool_args("some_tool", schema, {"rows": unique}), {"rows": unique})
        with self.assertRaisesRegex(ValidationError, "rows items must be unique"):
            validate_tool_args("some_tool", schema, {"rows": [{"x": 1}, {"x": 1}]})

    def test_items_enum_and_items_type(self) -> None:
        schema = make_schema(
            {
                "buttons": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["A", "B"]},
                }
            }
        )
        self.assertEqual(
            validate_tool_args("some_tool", schema, {"buttons": ["A", "B"]}),
            {"buttons": ["A", "B"]},
        )
        with self.assertRaisesRegex(ValidationError, "buttons\\[1\\] must be one of: 'A', 'B'"):
            validate_tool_args("some_tool", schema, {"buttons": ["A", "X"]})
        with self.assertRaisesRegex(ValidationError, "buttons\\[0\\] must be string, got integer"):
            validate_tool_args("some_tool", schema, {"buttons": [7]})


class DefaultTests(unittest.TestCase):
    def test_falsy_and_empty_defaults_are_applied(self) -> None:
        schema = make_schema(
            {
                "flag": {"type": "boolean", "default": False},
                "count": {"type": "integer", "default": 0},
                "label": {"type": "string", "default": ""},
                "items": {"type": "array", "default": []},
                "mapping": {"type": "object", "default": {}},
                "nothing": {"default": None},
            }
        )
        self.assertEqual(
            validate_tool_args("some_tool", schema, {}),
            {
                "flag": False,
                "count": 0,
                "label": "",
                "items": [],
                "mapping": {},
                "nothing": None,
            },
        )

    def test_explicit_falsy_values_are_kept(self) -> None:
        schema = make_schema(
            {
                "flag": {"type": "boolean", "default": True},
                "count": {"type": "integer", "default": 15},
                "label": {"type": "string", "default": "default"},
            }
        )
        arguments = {"flag": False, "count": 0, "label": ""}
        self.assertEqual(validate_tool_args("some_tool", schema, arguments), arguments)

    def test_defaults_are_validated_too(self) -> None:
        schema = make_schema({"mode": {"type": "string", "enum": ["read"], "default": "write"}})
        with self.assertRaisesRegex(ValidationError, "mode must be one of: 'read'"):
            validate_tool_args("some_tool", schema, {})

    def test_mutable_defaults_are_independent_copies(self) -> None:
        schema = make_schema({"items": {"type": "array", "default": []}})
        first = validate_tool_args("some_tool", schema, {})
        first["items"].append("changed")
        self.assertEqual(validate_tool_args("some_tool", schema, {}), {"items": []})
        self.assertEqual(schema["properties"]["items"]["default"], [])


class PurityTests(unittest.TestCase):
    def test_input_and_schema_are_not_mutated(self) -> None:
        schema = make_schema(
            {
                "added": {"type": "integer", "default": 7},
                "nested": {"type": "object"},
            }
        )
        arguments: dict[str, Any] = {"nested": {"values": [1, 2]}}
        schema_before = copy.deepcopy(schema)
        arguments_before = copy.deepcopy(arguments)

        cleaned = validate_tool_args("some_tool", schema, arguments)

        self.assertIsNot(cleaned, arguments)
        self.assertEqual(schema, schema_before)
        self.assertEqual(arguments, arguments_before)
        cleaned["nested"]["values"].append(3)
        self.assertEqual(arguments["nested"]["values"], [1, 2])
        self.assertNotIn("added", arguments)


class RealToolSchemaTests(unittest.TestCase):
    @staticmethod
    def tool_schema(name: str) -> dict[str, Any]:
        return next(tool["inputSchema"] for tool in server.TOOLS if tool["name"] == name)

    def test_frame_advance_schema_defaults(self) -> None:
        self.assertEqual(
            validate_tool_args("frame_advance", self.tool_schema("frame_advance"), {}),
            {
                "frames": 1,
                "capture_raw": False,
                "capture_bundle": False,
                "reset": False,
            },
        )

    def test_controller_input_schema_constraints(self) -> None:
        schema = self.tool_schema("controller_input")
        self.assertEqual(
            validate_tool_args("controller_input", schema, {"buttons": ["A", "B"]}),
            {"buttons": ["A", "B"], "duration_frames": 15, "port": 0, "subport": 0},
        )
        with self.assertRaisesRegex(ValidationError, "buttons items must be unique"):
            validate_tool_args("controller_input", schema, {"buttons": ["A", "A"]})
        with self.assertRaisesRegex(ValidationError, "buttons\\[0\\] must be one of"):
            validate_tool_args("controller_input", schema, {"buttons": ["Turbo"]})
        with self.assertRaisesRegex(ValidationError, "duration_frames must be integer, got boolean"):
            validate_tool_args(
                "controller_input", schema, {"buttons": ["A"], "duration_frames": True}
            )

    def test_session_property_rejects_empty_string(self) -> None:
        with self.assertRaisesRegex(ValidationError, "session must be at least 1 characters"):
            validate_tool_args(
                "session_status", self.tool_schema("session_status"), {"session": ""}
            )


if __name__ == "__main__":
    unittest.main()
