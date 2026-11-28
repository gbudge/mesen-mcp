"""Unit tests for the A10 MCP registry, capability negotiation, and dispatch."""

from __future__ import annotations

import unittest
from typing import Any

from mesen_re.errors import AnalysisError
from mesen_re.mcp import (
    LEGACY_TOOLS,
    RE_TOOLS,
    TOOLS,
    build_capabilities,
    dispatch,
    merge_tools,
    usage_examples,
    wrap_result,
)
from validation import ValidationError, validate_tool_args

REQUIRED_NEW_TOOLS = {
    "capabilities_get", "analysis_create", "analysis_status", "analysis_list",
    "analysis_snapshot", "analysis_compare", "analysis_export", "analysis_delete",
    "analysis_job_status", "analysis_job_cancel", "address_translate", "memory_map",
    "disassemble", "disassemble_rom", "disassemble_spc", "disassembly_export",
    "instruction_trace_start", "instruction_trace_stop", "instruction_trace_list",
    "instruction_trace_get", "instruction_trace_export", "instruction_trace_delete",
    "function_discover", "function_list", "function_get", "function_disassemble",
    "function_analyse", "control_flow_graph", "call_graph", "cross_references",
    "symbol_create", "symbol_get", "symbol_update", "symbol_delete", "symbol_list",
    "symbol_import", "symbol_export", "ir_generate", "ir_export",
    "decompile_function", "decompile_export", "coverage_get", "coverage_merge",
}


def _spec(name: str) -> dict[str, Any]:
    return next(tool for tool in TOOLS if tool["name"] == name)


def _sample_value(property_name: str, spec: dict[str, Any]) -> Any:
    """Return one schema-valid value for a required property."""
    if "default" in spec:
        return spec["default"]
    if "enum" in spec:
        return spec["enum"][0]
    declared_types = spec.get("type", ["string"])
    if isinstance(declared_types, str):
        declared_types = [declared_types]
    if "integer" in declared_types:
        return 1 if spec.get("minimum", 0) < 1 else int(spec["minimum"])
    if "boolean" in declared_types:
        return True
    if "array" in declared_types:
        if property_name == "buttons":
            return ["A"]
        if property_name == "bytes":
            return [0]
        return []
    if "object" in declared_types:
        return {"pc": 0} if property_name == "state" else {}
    if "string" in declared_types:
        prefixes = {
            "an": "an_demo", "job": "job_demo", "it": "it_demo",
            "fn": "fn_demo", "sym": "sym_demo", "snap": "snap_demo",
        }
        pattern = str(spec.get("pattern", ""))
        for prefix, value in prefixes.items():
            if pattern.startswith(f"^{prefix}_"):
                return value
        if "0x" in pattern:
            return "0x008000"
        if property_name.startswith("w"):
            return "w1"
        if property_name.startswith("b"):
            return "b1"
        if property_name == "savestate_id":
            return "s1"
        if property_name in {"left_id", "right_id"}:
            return "left" if property_name == "left_id" else "right"
        return "sample"
    return "sample"


class RegistryTests(unittest.TestCase):
    def test_every_required_new_tool_is_present(self) -> None:
        names = {tool["name"] for tool in TOOLS}
        self.assertTrue(REQUIRED_NEW_TOOLS <= names, sorted(REQUIRED_NEW_TOOLS - names))
        self.assertEqual(len(names), len(TOOLS), "duplicate tool names")
        self.assertEqual({tool["name"] for tool in RE_TOOLS}, REQUIRED_NEW_TOOLS)
        self.assertEqual(TOOLS, [*LEGACY_TOOLS, *RE_TOOLS])

    def test_every_tool_has_a_valid_explicit_schema(self) -> None:
        for tool in TOOLS:
            with self.subTest(tool=tool["name"]):
                self.assertTrue(tool["description"])
                schema = tool["inputSchema"]
                self.assertEqual(schema["type"], "object")
                self.assertIs(schema["additionalProperties"], False)
                self.assertIsInstance(schema["properties"], dict)
                self.assertIn("session", schema["properties"])
                self.assertEqual(tool["outputSchema"], {"type": "object"})
                annotations = tool["annotations"]
                self.assertEqual(
                    set(annotations),
                    {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"},
                )
                self.assertIs(annotations["openWorldHint"], False)
                self.assertIsInstance(annotations["readOnlyHint"], bool)
                self.assertIsInstance(annotations["destructiveHint"], bool)
                self.assertIsInstance(annotations["idempotentHint"], bool)
                self.assertFalse(annotations["readOnlyHint"] and annotations["destructiveHint"])
                for name, spec in schema["properties"].items():
                    self.assertTrue(spec.get("description"), f"{tool['name']}.{name}")
                    self.assertEqual(
                        len(spec.get("enum", [])) == 0 or bool(spec.get("enum")), True
                    )

    def test_required_properties_are_declared_and_defaults_validate(self) -> None:
        for tool in TOOLS:
            schema = tool["inputSchema"]
            required = schema.get("required", [])
            for name in required:
                self.assertIn(name, schema["properties"], tool["name"])
            base = {
                name: _sample_value(name, schema["properties"][name])
                for name in required
            }
            for name, spec in schema["properties"].items():
                if "default" not in spec:
                    continue
                with self.subTest(tool=tool["name"], property=name):
                    validate_tool_args(tool["name"], schema, {**base, name: spec["default"]})

    def test_export_tools_use_safe_output_names(self) -> None:
        export_tools = [
            "frame_export", "analysis_export", "disassembly_export",
            "instruction_trace_export", "symbol_export", "ir_export", "decompile_export",
        ]
        for name in export_tools:
            spec = _spec(name)["inputSchema"]["properties"]["output_name"]
            self.assertEqual(spec["pattern"], r"^[A-Za-z0-9_.-]+$")
            self.assertLessEqual(spec["maxLength"], 64)

    def test_destructive_tools_are_marked_and_confirmed(self) -> None:
        for name in ("analysis_delete", "instruction_trace_delete", "symbol_delete"):
            self.assertTrue(_spec(name)["annotations"]["destructiveHint"])
            self.assertIn("confirm", _spec(name)["inputSchema"]["properties"])
        self.assertTrue(_spec("capabilities_get")["annotations"]["readOnlyHint"])

    def test_merge_tools_preserves_existing_order_and_deduplicates(self) -> None:
        self.assertEqual(merge_tools(LEGACY_TOOLS), TOOLS)
        merged = merge_tools([{"name": "session_status"}, {"name": "custom_tool"}])
        self.assertEqual([tool["name"] for tool in merged[:2]], ["session_status", "custom_tool"])
        self.assertEqual(len(merged), 2 + len(RE_TOOLS))
        with self.assertRaisesRegex(ValueError, "duplicate existing tool name"):
            merge_tools([{"name": "dup"}, {"name": "dup"}])


class ValidationTests(unittest.TestCase):
    def test_representative_inputs_are_accepted(self) -> None:
        cases = (
            ("analysis_create", {"name": "project"}),
            ("capabilities_get", {"include_unsupported": False}),
            ("address_translate", {"address": "0x008000"}),
            ("coverage_merge", {"analysis_id": "an_demo", "sources": ["cdl"]}),
            ("symbol_create", {"analysis_id": "an_demo", "kind": "function", "name": "Main", "value": True}),
        )
        for name, arguments in cases:
            with self.subTest(tool=name):
                validate_tool_args(name, _spec(name)["inputSchema"], arguments)

    def test_unknown_arguments_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_tool_args("capabilities_get", _spec("capabilities_get")["inputSchema"], {"verbose": True})

    def test_bounds_enums_and_types_are_rejected(self) -> None:
        failures = (
            ("capabilities_get", {"refresh": "yes"}),
            ("address_translate", {"address": True}),
            ("address_translate", {"address": "not-an-address"}),
            ("instruction_trace_start", {"max_events": 1025}),
            ("symbol_export", {"output_name": "../escape"}),
            ("coverage_merge", {"analysis_id": "an_demo", "sources": ["cdl", "cdl"]}),
            ("symbol_create", {"analysis_id": "an_demo", "kind": "not_a_kind", "name": "Main"}),
        )
        for name, arguments in failures:
            with self.subTest(tool=name, arguments=arguments):
                with self.assertRaises(ValidationError):
                    validate_tool_args(name, _spec(name)["inputSchema"], arguments)

    def test_defaults_are_applied_without_mutating_arguments(self) -> None:
        arguments = {"refresh": True}
        cleaned = validate_tool_args(
            "capabilities_get", _spec("capabilities_get")["inputSchema"], arguments
        )
        self.assertEqual(cleaned, {"include_unsupported": True, "refresh": True})
        self.assertEqual(arguments, {"refresh": True})


class CapabilityTests(unittest.TestCase):
    def test_advertised_capabilities_are_reported_with_explicit_gaps(self) -> None:
        result = build_capabilities(
            {
                "snes_decoder": {
                    "cpu": "snes",
                    "mappings": ["lorom", "hirom"],
                    "version": "1.2.3",
                    "features": {
                        "disassemble": True,
                        "instruction_trace": {"supported": True, "max_events": 5000},
                    },
                    "limitations": ["SA-1 mapping not decoded"],
                    "trace": {"bounded_ring": True},
                }
            },
            {"console": "Snes", "version": "2.2.1", "region": "NTSC", "frame": 12, "mapping": "lorom"},
        )
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["provenance"])
        data = result["data"]
        self.assertEqual(data["cpus"]["supported"], ["snes"])
        self.assertIn("spc", data["cpus"]["unsupported"])
        self.assertEqual(data["cartridge_mappings"]["supported"], ["hirom", "lorom"])
        self.assertEqual(data["cartridge_mappings"]["detected"], "lorom")
        self.assertTrue(data["features"]["disassemble"])
        self.assertTrue(data["features"]["instruction_trace"])
        self.assertTrue(data["trace_capabilities"]["native_instruction_trace"])
        self.assertEqual(data["trace_capabilities"]["max_events"], 5000)
        self.assertIn("decompile", data["unsupported_features"])
        self.assertIn("SA-1 mapping not decoded", data["limitations"])
        self.assertEqual(data["versions"]["backends"]["snes_decoder"], "1.2.3")
        self.assertEqual(data["emulator"]["frame"], 12)

    def test_missing_backends_are_not_silently_supported(self) -> None:
        result = build_capabilities(None, None)
        data = result["data"]
        self.assertEqual(data["cpus"]["supported"], [])
        self.assertEqual(data["cartridge_mappings"]["supported"], [])
        self.assertEqual(
            data["unsupported_features"],
            ["disassemble", "instruction_trace", "function_discovery", "ir_generate",
             "decompile", "coverage_merge", "symbol_import"],
        )
        self.assertFalse(data["trace_capabilities"]["native_instruction_trace"])
        self.assertIsNone(data["trace_capabilities"]["max_events"])
        self.assertEqual(result["provenance"][0]["kind"], "unknown")
        self.assertTrue(result["limitations"])

    def test_undeclared_detected_mapping_is_a_warning(self) -> None:
        result = build_capabilities(
            {"snes": {"mappings": ["lorom"], "features": ["disassemble"]}},
            {"console": "Snes", "mapping": "exhirom"},
        )
        self.assertTrue(any("exhirom" in item for item in result.get("warnings", [])))
        self.assertTrue(result["data"]["features"]["disassemble"])
        self.assertFalse(result["data"]["features"]["decompile"])

    def test_backend_list_and_unknown_names_are_explicit(self) -> None:
        result = build_capabilities(["decoder_a", {"name": "decoder_b", "cpu": "weird"}], {})
        self.assertEqual(set(result["data"]["backends"]), {"decoder_a", "decoder_b"})
        self.assertTrue(any("weird" in item for item in result["limitations"]))


class ResultTests(unittest.TestCase):
    def test_wrap_result_adds_status_and_provenance(self) -> None:
        wrapped = wrap_result({"answer": 42})
        self.assertEqual(wrapped["schema"], "ToolResult")
        self.assertEqual(wrapped["status"], "ok")
        self.assertEqual(wrapped["data"], {"answer": 42})
        self.assertTrue(wrapped["provenance"])

    def test_wrap_result_preserves_existing_tool_result(self) -> None:
        original = wrap_result({"x": 1}, partial=True, limitations=["limited"])
        again = wrap_result(original)
        self.assertEqual(again["status"], "partial")
        self.assertEqual(again["limitations"], ["limited"])
        self.assertTrue(again["provenance"])


class DispatchTests(unittest.TestCase):
    def test_dispatch_validates_defaults_and_routes_to_injected_service(self) -> None:
        calls: list[dict[str, Any]] = []

        def service(**arguments: Any) -> dict[str, Any]:
            calls.append(arguments)
            return {"served": True}

        result = dispatch("capabilities_get", {"refresh": True}, {"capabilities_get": service})
        self.assertEqual(calls, [{"include_unsupported": True, "refresh": True}])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["data"], {"served": True})

    def test_dispatch_rejects_unknown_tool_and_arguments(self) -> None:
        with self.assertRaises(AnalysisError) as unknown:
            dispatch("no_such_tool", {}, {})
        self.assertEqual(unknown.exception.code, "invalid_arguments")
        with self.assertRaises(AnalysisError) as invalid:
            dispatch("capabilities_get", {"refresh": "yes"}, {})
        self.assertEqual(invalid.exception.code, "invalid_arguments")

    def test_dispatch_requires_a_callable_service(self) -> None:
        with self.assertRaises(AnalysisError) as raised:
            dispatch("capabilities_get", {}, {})
        self.assertEqual(raised.exception.code, "backend_failure")
        with self.assertRaises(AnalysisError) as raised:
            dispatch("capabilities_get", {}, "not-a-mapping")
        self.assertEqual(raised.exception.code, "backend_failure")

    def test_dispatch_preserves_analysis_errors_and_wraps_type_errors(self) -> None:
        def fails(**_arguments: Any) -> None:
            raise AnalysisError("unsupported_cpu", "no backend", recoverable=True)

        with self.assertRaises(AnalysisError) as raised:
            dispatch("capabilities_get", {}, {"capabilities_get": fails})
        self.assertEqual(raised.exception.code, "unsupported_cpu")
        self.assertTrue(raised.exception.recoverable)

        def wrong_signature(value: int) -> int:  # pragma: no cover - called by test
            return value

        with self.assertRaises(AnalysisError) as raised:
            dispatch("capabilities_get", {}, {"capabilities_get": wrong_signature})
        self.assertEqual(raised.exception.code, "internal_error")

    def test_dispatch_passes_through_tool_results(self) -> None:
        tool_result = wrap_result({"ok": 1}, partial=True)

        def service(**_arguments: Any) -> dict[str, Any]:
            return tool_result

        result = dispatch("capabilities_get", {}, {"capabilities_get": service})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["data"], {"ok": 1})


class UsageExamplesTests(unittest.TestCase):
    def test_every_tools_call_example_validates(self) -> None:
        examples = usage_examples()
        self.assertGreaterEqual(len(examples), 20)
        for example in examples:
            request = example["request"]
            with self.subTest(purpose=example["purpose"]):
                self.assertEqual(request["jsonrpc"], "2.0")
                if request["method"] != "tools/call":
                    continue
                name = request["params"]["name"]
                validate_tool_args(name, _spec(name)["inputSchema"], request["params"]["arguments"])

    def test_usage_examples_are_fresh_copies(self) -> None:
        first = usage_examples()
        first[1]["request"]["params"]["arguments"]["refresh"] = True
        second = usage_examples()
        self.assertNotIn("refresh", second[1]["request"]["params"]["arguments"])


if __name__ == "__main__":
    unittest.main()
