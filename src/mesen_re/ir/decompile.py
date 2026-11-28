"""Deterministic function-level decompilation from the neutral IR.

The output is explicit pseudocode, never a source-recovery claim.  Variable
names are either architectural register/flag names from the IR, IR node ids
(marked inferred), or user-supplied symbols (marked as such).  Control flow
that cannot be structured conservatively is emitted as labels and ``goto``.
"""

from __future__ import annotations

import copy
from typing import Any, Mapping, Sequence, cast

from .. import contracts
from ..errors import AnalysisError
from . import model

LANGUAGES = frozenset({"c", "typescript", "ir"})
FORMATS = frozenset({"json", "c", "typescript", "ir"})

BINARY_OPS = {
    "add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^",
    "shl": "<<", "shr": ">>", "rol": "rol", "ror": "ror",
}


def _address_of(value: Any) -> str | None:
    if isinstance(value, Mapping):
        if value.get("kind") == "addr":
            return model.canonical_address(value.get("value"))
        if value.get("kind") == "cond":
            return None
        for key in ("address", "value"):
            if key in value:
                return model.canonical_address(value[key])
    return model.canonical_address(value)


def _validate_ir(ir: Any) -> dict:
    if not isinstance(ir, Mapping) or ir.get("schema") != "IntermediateRepresentation":
        raise AnalysisError("invalid_arguments", "ir must be an IntermediateRepresentation contract record")
    nodes = ir.get("nodes")
    if not isinstance(nodes, list) or not all(isinstance(node, Mapping) for node in nodes):
        raise AnalysisError("invalid_arguments", "ir.nodes must be a list of IRNode records")
    return dict(ir)


class _Context:
    """Rendering state shared by statement generation and export."""

    def __init__(self, ir: Mapping[str, Any], language: str, symbols: Sequence[Mapping[str, Any]]) -> None:
        self.ir = ir
        self.language = language
        self.nodes: list[dict[str, Any]] = [dict(node) for node in ir.get("nodes") or []]
        self.by_id = {str(node["id"]): node for node in self.nodes}
        self.symbol_by_address: dict[str, dict[str, Any]] = {}
        self.symbol_by_value: dict[str, dict[str, Any]] = {}
        for item in symbols:
            if not isinstance(item, Mapping):
                continue
            address = model.canonical_address(item.get("address"))
            if address:
                self.symbol_by_address[address] = dict(item)
            if item.get("value") is not None:
                self.symbol_by_value[str(item["value"])] = dict(item)
        self.symbol_by_id = {
            str(item["id"]): dict(item) for item in symbols
            if isinstance(item, Mapping) and item.get("id") is not None
        }
        self.applied: list[dict[str, Any]] = []
        self.inferred: list[dict[str, Any]] = []
        self.labels: dict[str, str] = {}
        self.helpers: set[str] = set()
        self.ts = language == "typescript"

    def comment(self, text: str) -> str:
        return f"// {text}" if self.ts else f"/* {text} */"

    def note_inferred(self, name: str, reason: str) -> None:
        if any(entry["name"] == name for entry in self.inferred):
            return
        self.inferred.append({"name": name, "reason": reason, "kind": "inferred"})

    def note_helper(self, name: str) -> None:
        if name in self.helpers:
            return
        self.helpers.add(name)
        self.note_inferred(name, "pseudocode primitive; not a source-level function")

    def symbol_name(self, address: str | None) -> str | None:
        if address is None:
            return None
        symbol = self.symbol_by_address.get(address)
        if symbol is None or not isinstance(symbol.get("name"), str):
            return None
        record = {
            "address": address,
            "name": symbol["name"],
            "symbol_id": symbol.get("id"),
            "kind": "user_supplied",
        }
        if record not in self.applied:
            self.applied.append(record)
        return str(symbol["name"])

    def value_symbol(self, value: int) -> str | None:
        symbol = self.symbol_by_value.get(str(value)) or self.symbol_by_value.get(hex(value))
        if symbol is None or not isinstance(symbol.get("name"), str):
            return None
        record = {
            "value": value,
            "name": symbol["name"],
            "symbol_id": symbol.get("id"),
            "kind": "user_supplied",
        }
        if record not in self.applied:
            self.applied.append(record)
        return str(symbol["name"])

    def label_name(self, address: str | None) -> str:
        if address is None:
            return "L_unresolved"
        if address not in self.labels:
            symbol = self.symbol_name(address)
            self.labels[address] = f"L_{symbol}" if symbol else f"L_{address[2:]}"
        return self.labels[address]

    def expr(self, value: Any, stack: frozenset[str] = frozenset()) -> str:
        if isinstance(value, bool):
            if self.ts:
                return "true" if value else "false"
            return "1" if value else "0"
        if isinstance(value, int):
            symbol = self.value_symbol(value)
            return symbol or f"0x{value:X}"
        if isinstance(value, str):
            return value
        if not isinstance(value, Mapping):
            return str(value)
        kind = value.get("kind")
        if kind == "const":
            number = int(value.get("value", 0))
            symbol = self.value_symbol(number)
            if symbol:
                return symbol
            width = value.get("width")
            if isinstance(width, int) and width > 0:
                return f"0x{number & ((1 << width) - 1):0{max(1, (width + 3) // 4)}X}"
            return f"0x{number:X}"
        if kind == "ref":
            return self.reference(str(value.get("id")), stack)
        if kind == "reg":
            return str(value.get("name", "?"))
        if kind == "flag":
            return str(value.get("name", "?"))
        if kind == "addr":
            address = _address_of(value)
            symbol = self.symbol_name(address)
            if symbol:
                return symbol
            return address or str(value.get("value", "?"))
        if kind == "cond":
            op = str(value.get("op", "unknown"))
            left = self.expr(value.get("left"), stack)
            right = self.expr(value.get("right"), stack)
            rendered = {
                "eq": f"({left} == {right})",
                "ne": f"({left} != {right})",
                "not_eq": f"({left} != {right})",
                "lt": f"({left} < {right})",
                "le": f"({left} <= {right})",
                "gt": f"({left} > {right})",
                "ge": f"({left} >= {right})",
                "bit_clear": f"(({left} & {right}) == 0)",
            }.get(op)
            if rendered is None:
                self.note_inferred(f"condition:{op}", "unmodelled IR condition operator")
                return f"CONDITION_{op}({left}, {right})"
            return rendered
        if kind == "expr":
            return str(value.get("text", "unknown_expression"))
        return str(value.get("value", value.get("name", "?")))

    def reference(self, node_id: str, stack: frozenset[str]) -> str:
        node = self.by_id.get(node_id)
        if node is None or node_id in stack:
            return node_id
        op = str(node.get("op"))
        if op == "const" and node.get("operands"):
            return self.expr(node["operands"][0], stack | {node_id})
        if op == "reg_read" and node.get("operands"):
            return self.expr(node["operands"][0], stack | {node_id})
        if op == "flag_read" and node.get("operands"):
            return self.expr(node["operands"][0], stack | {node_id})
        self.note_inferred(node_id, "IR temporary; no source-level name was supplied")
        return node_id

    def line(self, text: str, indent: int, node: Mapping[str, Any] | None = None,
             *, kind: str = "stmt", **extra: Any) -> dict[str, Any]:
        result: dict[str, Any] = {
            "text": text,
            "indent": max(0, int(indent)),
            "kind": kind,
            "node": str(node["id"]) if node else None,
            "provenance": list(node.get("provenance") or []) if node else [],
        }
        result.update(extra)
        return result

    def render_node(self, node: Mapping[str, Any], indent: int) -> list[dict[str, Any]]:
        op = str(node.get("op"))
        operands = list(node.get("operands") or [])
        width = node.get("width")
        metadata = dict(node.get("metadata") or {})
        stack = frozenset({str(node["id"])})

        def emit(text: str, kind: str = "stmt", **extra: Any) -> list[dict[str, Any]]:
            return [self.line(text, indent, node, kind=kind, **extra)]

        def width_suffix() -> str:
            return str(width) if isinstance(width, int) and width > 0 else ""

        def temp(text: str, kind: str = "stmt", comment: str | None = None,
                 **extra: Any) -> list[dict[str, Any]]:
            name = str(node["id"])
            self.note_inferred(name, "IR temporary; no source-level name was supplied")
            statement = f"const {name} = {text};" if self.ts else f"{name} = {text};"
            if comment:
                statement += f" {self.comment(comment)}"
            return emit(statement, kind, **extra)

        if op == "label":
            address = _address_of(operands[0]) if operands else metadata.get("address")
            name = self.label_name(address)
            line = self.line(f"{name}:", max(0, int(indent) - 1), node, kind="label", address=address)
            return [line]

        if op == "const":
            text = self.expr(operands[0], stack) if operands else "0x0"
            return temp(text, comment=f"width={width}" if width is not None else None)

        if op in ("reg_read", "flag_read"):
            return temp(self.expr(operands[0], stack) if operands else "?")

        if op == "mem_read":
            address = self.expr(operands[0], stack) if operands else "?"
            space = metadata.get("space") or node.get("address_space") or "data"
            helper = f"read{width_suffix()}" if width_suffix() else "read"
            self.note_helper(helper)
            text = f"{helper}({space}, {address})"
            return temp(text, comment="hardware-mapped read; do not eliminate"
                        if metadata.get("hardware") else None)

        if op in BINARY_OPS:
            symbol = BINARY_OPS[op]
            left = self.expr(operands[0], stack) if operands else "?"
            right = self.expr(operands[1], stack) if len(operands) > 1 else "?"
            if op in ("rol", "ror"):
                self.note_helper(symbol)
            return temp(
                f"({left} {symbol} {right})",
                comment="carry/overflow input retained in operands" if len(operands) > 2 else None,
            )

        if op == "cmp":
            left = self.expr(operands[0], stack) if operands else "?"
            right = self.expr(operands[1], stack) if len(operands) > 1 else "?"
            self.note_helper("cmp")
            return temp(f"cmp({left}, {right})",
                        comment="result feeds flags; no value store inferred")

        if op == "bcd_adjust":
            value = self.expr(operands[0], stack) if operands else "?"
            self.note_helper("bcd_adjust")
            return temp(f"bcd_adjust({value}, D)", comment="BCD correction not expanded")

        if op in ("not", "truncate", "sign_extend", "zero_extend"):
            value = self.expr(operands[0], stack) if operands else "?"
            helper = {"not": "not", "truncate": "trunc", "sign_extend": "sx",
                      "zero_extend": "zx"}[op]
            self.note_helper(helper)
            return temp(f"{helper}{width_suffix()}({value})")

        if op == "call_result":
            self.note_helper("call_result")
            return temp("call_result()")

        if op == "reg_write":
            target = self.expr(operands[0], stack) if operands else "?"
            value = self.expr(operands[1], stack) if len(operands) > 1 else "?"
            return emit(f"{target} = {value};")

        if op == "flag_write":
            name = self.expr(operands[0], stack) if operands else "?"
            value = self.expr(operands[1], stack) if len(operands) > 1 else "?"
            rule = str(metadata.get("rule") or "unspecified")
            self.note_helper("FLAG")
            return emit(f"{name} = FLAG({name}, {value}); {self.comment(f'rule={rule}; inferred flag derivation')}")

        if op == "mem_write":
            address = self.expr(operands[0], stack) if operands else "?"
            value = self.expr(operands[1], stack) if len(operands) > 1 else "?"
            space = metadata.get("space") or node.get("address_space") or "data"
            helper = f"write{width_suffix()}" if width_suffix() else "write"
            self.note_helper(helper)
            text = f"{helper}({space}, {address}, {value});"
            if metadata.get("hardware"):
                text += f" {self.comment('hardware-mapped write')}"
            return emit(text)

        if op == "stack_push":
            value = self.expr(operands[0], stack) if operands else "?"
            self.note_helper("push")
            return emit(f"push({value});")

        if op == "stack_pop":
            destination = self.expr(operands[0], stack) if operands else "?"
            self.note_helper("pop")
            return temp(f"pop({destination})")

        if op == "branch_cond":
            condition = self.expr(operands[0], stack) if operands else "unknown_condition"
            branch_target = _address_of(operands[1]) if len(operands) > 1 else None
            label = self.label_name(branch_target)
            return emit(
                f"if ({condition}) goto {label};",
                kind="branch",
                target=branch_target,
                condition=condition,
                fallthrough_address=_address_of(operands[2]) if len(operands) > 2 else None,
            )

        if op == "jump":
            jump_target = _address_of(operands[0]) if operands else None
            return emit(f"goto {self.label_name(jump_target)};", kind="jump", target=jump_target)

        if op == "call":
            call_target = _address_of(operands[0]) if operands else None
            call_symbol = self.symbol_name(call_target)
            destination = call_symbol or self.label_name(call_target)
            self.note_helper("call")
            comment = "user_supplied symbol" if call_symbol else None
            text = f"call {destination};" + (f" {self.comment(comment)}" if comment else "")
            return emit(text, kind="call", target=call_target, symbol=call_symbol)

        if op == "return":
            return emit("return;", kind="return")

        if op == "interrupt":
            vector = self.expr(operands[0], stack) if operands else "?"
            self.note_helper("interrupt")
            return emit(f"interrupt({vector});", kind="interrupt")

        if op == "halt":
            self.note_helper("HALT")
            return emit("HALT();", kind="halt")

        if op == "side_effect":
            description = self.expr(operands[0], stack) if operands else "unknown"
            self.note_helper("SIDE_EFFECT")
            return emit(f"SIDE_EFFECT(\"{description}\"); {self.comment('hardware side effect')}",
                        kind="side_effect", opaque=True)

        if op == "opaque":
            description = self.expr(operands[0], stack) if operands else "unknown"
            self.note_helper("OPAQUE")
            return emit(f"OPAQUE(\"{description}\"); {self.comment('semantics not translated')}",
                        kind="opaque", opaque=True)

        if op == "unresolved":
            description = self.expr(operands[0], stack) if operands else "unknown"
            self.note_helper("UNRESOLVED")
            return emit(f"UNRESOLVED(\"{description}\"); {self.comment('operation unresolved')}",
                        kind="unresolved", unresolved=True)

        if op == "nop":
            return [self.line(self.comment("nop"), indent, node, kind="comment")]

        self.note_helper(f"UNKNOWN_OP_{op}")
        return emit(f"UNKNOWN_OP_{op}(...);", kind="unresolved", unresolved=True)


def _collect_targets(nodes: Sequence[Mapping[str, Any]]) -> set[str]:
    found: set[str] = set()
    for node in nodes:
        op = str(node.get("op"))
        if op not in ("branch_cond", "jump", "call", "interrupt"):
            continue
        operands = list(node.get("operands") or [])
        if operands:
            address = _address_of(operands[0])
            if address:
                found.add(address)
        if op == "branch_cond" and len(operands) > 1:
            address = _address_of(operands[1])
            if address:
                found.add(address)
    return found


def _build_sequence(ctx: _Context) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Build a node sequence with virtual labels at referenced addresses."""
    targets = _collect_targets(ctx.nodes)
    address_positions: dict[str, int] = {}
    explicit_labels: set[str] = set()
    for position, node in enumerate(ctx.nodes):
        address = model.canonical_address((node.get("metadata") or {}).get("source_address"))
        if address and address not in address_positions:
            address_positions[address] = position
        if str(node.get("op")) == "label" and node.get("operands"):
            label_address = _address_of(node["operands"][0])
            if label_address:
                explicit_labels.add(label_address)
                address_positions.setdefault(label_address, position)
    virtual = {
        address: position for address, position in address_positions.items()
        if address in targets and address not in explicit_labels
    }
    sequence: list[dict[str, Any]] = []
    for position, node in enumerate(ctx.nodes):
        if position in virtual.values():
            address = next(item for item, pos in virtual.items() if pos == position)
            providers = [
                other for other in ctx.nodes
                if str(other.get("op")) in ("branch_cond", "jump")
                and any(_address_of(operand) == address for operand in (other.get("operands") or []))
            ]
            provenance = list(providers[0].get("provenance") or []) if providers else []
            virtual_node = {
                "id": f"label_{address[2:]}",
                "op": "label",
                "operands": [model.addr(address)],
                "provenance": provenance,
                "metadata": {"synthesized": True, "address": address},
            }
            sequence.append({"node": virtual_node, "position": position, "virtual": True})
        sequence.append({"node": node, "position": position, "virtual": False})
    label_positions: dict[str, int] = {}
    for index, item in enumerate(sequence):
        if not item["virtual"]:
            continue
        label_address = _address_of(item["node"]["operands"][0])
        if label_address in virtual:
            label_positions[label_address] = index
    return sequence, label_positions


def _structure(ctx: _Context, sequence: list[dict[str, Any]],
               label_positions: dict[str, int]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Apply conservative loop/if structuring; otherwise keep labels and goto."""
    skip: set[int] = set()
    before: dict[int, list[dict[str, Any]]] = {}
    after: dict[int, list[dict[str, Any]]] = {}
    loops: list[dict[str, Any]] = []
    conditionals: list[dict[str, Any]] = []
    unstructured: list[dict[str, Any]] = []

    for index, item in enumerate(sequence):
        node = item["node"]
        op = str(node.get("op"))
        if op not in ("branch_cond", "jump"):
            continue
        operands = list(node.get("operands") or [])
        target = _address_of(operands[0]) if op == "jump" else (
            _address_of(operands[1]) if len(operands) > 1 else None
        )
        if target is None or target not in label_positions:
            continue
        target_index = label_positions[target]
        if target_index <= index:
            loops.append({
                "node": str(node["id"]),
                "header_index": target_index,
                "latch_index": index,
                "kind": "do_while" if op == "branch_cond" else "while_true",
                "condition": ctx.expr(operands[0]) if op == "branch_cond" else None,
                "header": ctx.label_name(target),
                "provenance": list(node.get("provenance") or []),
            })

    # Only properly nested/disjoint loops are structured; crossing edges stay
    # explicit to avoid claiming structure that is not present.
    def crosses(first: dict[str, Any], second: dict[str, Any]) -> bool:
        a_start, a_end = first["header_index"], first["latch_index"]
        b_start, b_end = second["header_index"], second["latch_index"]
        return (a_start < b_start < a_end < b_end) or (b_start < a_start < b_end < a_end)

    accepted_loops: list[dict[str, Any]] = []
    for loop in sorted(loops, key=lambda item: (item["header_index"], -item["latch_index"])):
        if any(crosses(loop, other) for other in accepted_loops):
            unstructured.append({
                "node": loop["node"], "kind": "crossing_loop_backedge",
                "target": loop["header"], "provenance": loop["provenance"],
            })
            continue
        accepted_loops.append(loop)

    def active(index: int) -> int:
        return sum(1 for loop in accepted_loops
                   if loop["header_index"] < index <= loop["latch_index"])

    def indent_at(index: int) -> int:
        return active(index)

    for loop in accepted_loops:
        header = loop["header_index"]
        indent = indent_at(header) + 1
        text = "do {" if loop["kind"] == "do_while" else "while (true) {"
        after.setdefault(header, []).append(
            ctx.line(text, indent - 1, None, kind="loop_open", provenance=loop["provenance"])
        )
        latch = loop["latch_index"]
        skip.add(latch)
        close = f"}} while ({loop['condition']});" if loop["kind"] == "do_while" else "}"
        after.setdefault(latch, []).append(
            ctx.line(close, indent_at(latch) - 1, None, kind="loop_close",
                     provenance=loop["provenance"])
        )

    used_by_loop = {loop["latch_index"] for loop in accepted_loops}
    for index, item in enumerate(sequence):
        node = item["node"]
        if str(node.get("op")) != "branch_cond" or index in skip:
            continue
        operands = list(node.get("operands") or [])
        target = _address_of(operands[1]) if len(operands) > 1 else None
        fallthrough = _address_of(operands[2]) if len(operands) > 2 else None
        if target is None or target not in label_positions or label_positions[target] <= index:
            continue
        target_index = label_positions[target]
        join_index = label_positions.get(fallthrough) if fallthrough is not None else None
        if join_index is None or join_index <= target_index:
            continue
        target_nodes = sequence[target_index:join_index]
        has_terminal_jump = False
        if target_nodes:
            last = target_nodes[-1]["node"]
            if (str(last.get("op")) == "jump" and _address_of((last.get("operands") or [None])[0]) == fallthrough):
                has_terminal_jump = True
                skip.add(target_index + len(target_nodes) - 1)
        target_end = join_index - 1 if has_terminal_jump else join_index
        complex_edge = any(
            str(entry["node"].get("op")) in ("branch_cond", "jump", "call", "return")
            and target_index + offset not in skip
            for offset, entry in enumerate(target_nodes)
        )
        # A non-None join_index came from this same label lookup.
        fallthrough_label_index = join_index
        if fallthrough_label_index < target_index:
            fallthrough_nodes = sequence[fallthrough_label_index:target_index]
        else:
            fallthrough_nodes = sequence[index + 1:target_index]
        if complex_edge or any(str(entry["node"].get("op")) in ("branch_cond", "jump")
                               for entry in fallthrough_nodes):
            continue
        if any(loop["header_index"] <= seq_index <= loop["latch_index"]
               for loop in accepted_loops for seq_index in range(target_index, join_index)):
            continue
        skip.add(index)
        skip.update(range(index + 1, join_index))
        skip.update(range(target_index, join_index))
        condition = ctx.expr(operands[0])
        indent = indent_at(index)
        block: list[dict[str, Any]] = [ctx.line(f"if ({condition}) {{", indent, node,
                                                 kind="if_open", condition=condition,
                                                 provenance=list(node.get("provenance") or []))]
        for seq_index in range(target_index, target_end):
            entry = sequence[seq_index]
            if entry["virtual"]:
                continue
            block.extend(ctx.render_node(entry["node"], indent + 1))
        block.append(ctx.line("} else {", indent, None, kind="else"))
        for entry in fallthrough_nodes:
            block.extend(ctx.render_node(entry["node"], indent + 1))
        block.append(ctx.line("}", indent, None, kind="if_close"))
        before[index] = block
        conditionals.append({
            "node": str(node["id"]),
            "condition": condition,
            "true_target": ctx.label_name(target),
            "join": ctx.label_name(fallthrough),
            "provenance": list(node.get("provenance") or []),
        })

    for index, item in enumerate(sequence):
        node = item["node"]
        op = str(node.get("op"))
        if op in ("branch_cond", "jump") and index not in skip and index not in used_by_loop:
            operands = list(node.get("operands") or [])
            target = _address_of(operands[1]) if op == "branch_cond" and len(operands) > 1 else (
                _address_of(operands[0]) if operands else None
            )
            unstructured.append({
                "node": str(node["id"]),
                "kind": op,
                "target": ctx.label_name(target),
                "provenance": list(node.get("provenance") or []),
            })

    lines: list[dict[str, Any]] = []
    for index, item in enumerate(sequence):
        indent = indent_at(index)
        lines.extend(before.get(index, []))
        if index not in skip:
            lines.extend(ctx.render_node(item["node"], indent))
        lines.extend(after.get(index, []))
    return lines, {
        "loops": accepted_loops,
        "conditionals": conditionals,
        "unstructured_edges": unstructured,
    }


def decompile_function(
    ir: dict, *, language: str = "c", symbols: list[dict] | None = None
) -> dict:
    """Produce deterministic pseudocode plus a structured statement export."""
    normalized_ir = _validate_ir(ir)
    if language not in LANGUAGES:
        raise AnalysisError(
            "invalid_arguments",
            f"unsupported decompiler language {language!r}; expected one of {sorted(LANGUAGES)}",
            details={"language": language},
        )
    if symbols is None:
        supplied: list[dict[str, Any]] = []
    elif not isinstance(symbols, list) or not all(isinstance(item, Mapping) for item in symbols):
        raise AnalysisError("invalid_arguments", "symbols must be a list of symbol records")
    else:
        supplied = symbols
    ctx = _Context(normalized_ir, language, supplied)
    sequence, label_positions = _build_sequence(ctx)
    body, structured = _structure(ctx, sequence, label_positions)

    function_id = str(normalized_ir.get("function_id") or "fn_unknown")
    entry = str(normalized_ir.get("entry") or "0x0")
    cpu = str(normalized_ir.get("cpu") or "unknown")
    if ctx.ts:
        header = [
            ctx.line(f"// decompiled function {function_id} (cpu={cpu}, entry={entry})", 0, None, kind="comment"),
            ctx.line("// inferred: parameter list and return type are unknown", 0, None, kind="comment"),
            ctx.line(f"function {function_id}(/* inferred: parameters unknown */) {{", 0, None, kind="header"),
        ]
    else:
        header = [
            ctx.line(f"/* decompiled function {function_id} (cpu={cpu}, entry={entry}) */", 0, None, kind="comment"),
            ctx.line("/* inferred: parameter list and return type are unknown */", 0, None, kind="comment"),
            ctx.line(f"{function_id}() {{", 0, None, kind="header"),
        ]
    ctx.note_inferred(function_id, "function name from IR function_id; signature inferred")
    footer = [ctx.line("}", 0, None, kind="footer")]
    all_lines = header + body + footer
    code = "\n".join("  " * line["indent"] + line["text"] for line in all_lines) + "\n"

    limitations = [
        "Pseudocode is an explicit IR rendering; semantic equivalence to source is not claimed.",
        "Flag formulas, helper primitives and IR temporaries are marked inferred.",
        "No parameter, return or higher-level variable types are inferred.",
    ]
    if structured["unstructured_edges"]:
        limitations.append(
            "Some control-flow edges are represented with explicit labels and goto; "
            "they were not proven to be structured."
        )
    unresolved = sorted(
        {str(node["id"]) for node in ctx.nodes if node.get("unresolved")}
        | {str(item) for item in (normalized_ir.get("unresolved") or [])}
    )
    opaque = sorted(str(node["id"]) for node in ctx.nodes if node.get("opaque"))
    if language == "ir":
        code = contracts.json_dumps(normalized_ir) + "\n"

    return {
        "schema": "Decompilation",
        "schema_version": 1,
        "function_id": function_id,
        "cpu": cpu,
        "entry": entry,
        "language": language,
        "code": code,
        "statements": all_lines,
        "symbols_applied": ctx.applied,
        "symbols": [dict(item) for item in supplied],
        "inferred_names": ctx.inferred,
        "labels": [{"label": name, "address": address}
                   for address, name in sorted(ctx.labels.items())],
        "unresolved": unresolved,
        "opaque": opaque,
        "structured": structured,
        "limitations": limitations,
        "ir": copy.deepcopy(normalized_ir),
    }


def export_decompilation(result: dict, fmt: str) -> str:
    """Export a decompilation result deterministically in the requested format."""
    if not isinstance(result, Mapping) or not isinstance(fmt, str):
        raise AnalysisError("invalid_arguments", "result must be a mapping and fmt must be a string")
    if fmt not in FORMATS:
        raise AnalysisError(
            "invalid_arguments",
            f"unsupported export format {fmt!r}; expected one of {sorted(FORMATS)}",
            details={"fmt": fmt},
        )
    if fmt == "json":
        return contracts.json_dumps(result)
    if fmt == "ir":
        return contracts.json_dumps(result.get("ir") or {})
    language = str(result.get("language") or "c")
    if language != fmt:
        # decompile_function validates the IR mapping (including a missing one).
        ir = cast(dict, result.get("ir"))
        return decompile_function(
            ir, language=fmt, symbols=list(result.get("symbols") or [])
        )["code"]
    return str(result.get("code") or "")
