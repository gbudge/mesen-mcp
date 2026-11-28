"""Deterministic lifting of decoded instructions into architecture-neutral IR."""

from __future__ import annotations

from typing import Any, Mapping, Sequence, cast

from .. import contracts
from ..errors import AnalysisError
from . import model
from .semantics import effects_source

CALL_MNEMONICS = frozenset({"jsr", "jsl", "call", "callf", "callt"})
RETURN_MNEMONICS = frozenset({"rts", "rtl", "rti", "ret", "reti", "retf"})
JUMP_MNEMONICS = frozenset({"jmp", "bra", "brl", "goto", "b"})
HALT_MNEMONICS = frozenset({"stp", "wai", "halt", "stop"})
NOP_MNEMONICS = frozenset({"nop", "nop3", "nopw"})

BRANCH_CONDITIONS = {
    "beq": ("eq", "Z", 1),
    "bne": ("eq", "Z", 0),
    "bcc": ("eq", "C", 0),
    "bcs": ("eq", "C", 1),
    "bpl": ("eq", "N", 0),
    "bmi": ("eq", "N", 1),
    "bvc": ("eq", "V", 0),
    "bvs": ("eq", "V", 1),
    "bbr0": ("bit_clear", "0", 0),
    "bbs0": ("bit_clear", "0", 1),
    "cbne": ("not_eq", "A", None),
    "dbnz": ("not_eq", "X", None),
    "bloop": ("not_eq", "Y", None),
}

FLAG_ASSIGNMENTS = {
    "clc": ("C", False), "sec": ("C", True),
    "cld": ("D", False), "sed": ("D", True),
    "cli": ("I", False), "sei": ("I", True),
    "clv": ("V", False),
}

FLAG_WRITES = {
    "adc": ("N", "V", "Z", "C"), "sbc": ("N", "V", "Z", "C"),
    "add": ("N", "V", "Z", "C"), "sub": ("N", "V", "Z", "C"),
    "cmp": ("N", "Z", "C"), "cpx": ("N", "Z", "C"), "cpy": ("N", "Z", "C"),
    "and": ("N", "Z"), "ora": ("N", "Z"), "eor": ("N", "Z"),
    "bit": ("N", "V", "Z"), "asl": ("N", "Z", "C"), "lsr": ("N", "Z", "C"),
    "rol": ("N", "Z", "C"), "ror": ("N", "Z", "C"),
    "inc": ("N", "Z"), "dec": ("N", "Z"), "inx": ("N", "Z"), "dex": ("N", "Z"),
    "iny": ("N", "Z"), "dey": ("N", "Z"),
    "lda": ("N", "Z"), "ldx": ("N", "Z"), "ldy": ("N", "Z"),
    "pla": ("N", "Z"), "plx": ("N", "Z"), "ply": ("N", "Z"),
    "mov": ("N", "Z"), "movw": ("N", "Z"),
}

LOAD_MNEMONICS = frozenset({"lda", "ldx", "ldy", "ld", "lds", "ldr"})
STORE_MNEMONICS = frozenset({"sta", "stx", "sty", "st", "str"})
ARITH_MNEMONICS = frozenset({"adc", "sbc", "add", "sub", "cmp", "cpx", "cpy",
                             "inc", "dec", "inx", "dex", "iny", "dey", "neg"})
LOGIC_MNEMONICS = frozenset({"and", "ora", "eor", "bit", "tsb", "trb"})
SHIFT_MNEMONICS = frozenset({"asl", "lsr", "rol", "ror", "sla", "sra"})
TRANSFER_MNEMONICS = frozenset({"tax", "txa", "tay", "tya", "tsx", "txs",
                                "txy", "tyx", "tcd", "tdc", "tcs", "tsc",
                                "xba", "xce"})
PUSH_MNEMONICS = {
    "pha": "A", "phx": "X", "phy": "Y", "phb": "B", "phd": "D",
    "php": "P", "push": "A",
}
POP_MNEMONICS = {
    "pla": "A", "plx": "X", "ply": "Y", "plb": "B", "pld": "D",
    "plp": "P", "pop": "A",
}

WIDTH_SUFFIXES = {".b": 8, ".8": 8, ".w": 16, ".16": 16, ".l": 24, ".24": 24,
                  ".32": 32}
REGISTER_NAMES = frozenset({
    "A", "X", "Y", "S", "SP", "P", "B", "D", "DB", "PB", "DP", "ACC",
    "YA", "IR", "YA_REG",
})


def _base_mnemonic(text: str) -> str:
    name = str(text or "").strip().lower().lstrip(".")
    for suffix, _width in WIDTH_SUFFIXES.items():
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            break
    return name


def _is_register(token: Any) -> bool:
    return isinstance(token, str) and token.strip().upper() in REGISTER_NAMES


def _normalize_instruction(item: Mapping[str, Any], index: int) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise AnalysisError("invalid_arguments", "each decoded instruction must be a mapping")
    decoded: Mapping[str, Any] = item
    if "mnemonic" not in item and isinstance(item.get("decoded"), Mapping):
        decoded = item["decoded"]
    result = dict(decoded)
    for key in ("address", "sequence", "frame", "cpu"):
        if key in item and key not in result:
            result[key] = item[key]
    operands = result.get("operands") or []
    if isinstance(operands, str):
        operands = [operands]
    if not isinstance(operands, (list, tuple)):
        operands = [str(operands)]
    result["operands"] = [str(part) for part in operands]
    result["address"] = model.canonical_address(result.get("address"))
    result["mnemonic"] = str(result.get("mnemonic") or "").strip()
    result["base_mnemonic"] = _base_mnemonic(result["mnemonic"])
    result["state_context"] = dict(result.get("state_context") or {})
    result["effects"] = dict(result.get("effects") or {})
    result["targets"] = dict(result.get("targets") or {})
    memory_access = result.get("memory_access") or []
    result["memory_access"] = [
        dict(access) for access in memory_access if isinstance(access, Mapping)
    ]
    result["index"] = index
    result["evidence"] = list(result.get("evidence") or [])
    if result.get("sequence") is None:
        for record in result["evidence"]:
            if isinstance(record, Mapping) and record.get("sequence") is not None:
                result["sequence"] = record["sequence"]
                break
    return result


def _resolve_width(cpu: str, instruction: Mapping[str, Any], effects: Mapping[str, Any],
                   mnemonic: str) -> int | None:
    for key in ("width_bits", "width", "operand_width", "bits", "size", "a_width",
                "accumulator_width"):
        value = instruction["state_context"].get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value in (1, 8, 16, 24, 32, 64):
            return value
    explicit = effects.get("width")
    if isinstance(explicit, int) and explicit in (1, 8, 16, 24, 32, 64):
        return explicit
    lowered = mnemonic.lower()
    for suffix, width in WIDTH_SUFFIXES.items():
        if lowered.endswith(suffix):
            return width
    address_mode = str(instruction.get("address_mode") or "").lower()
    for suffix, width in (("imm8", 8), ("imm16", 16), ("imm24", 24), ("imm32", 32)):
        if suffix in address_mode:
            return width
    if cpu == "spc":
        return 16 if "movw" in lowered or "w" in lowered.split(".")[0][-1:] else 8
    affected = "x" if mnemonic in ("ldx", "stx", "cpx", "inx", "dex", "tax", "txa2", "txy", "tyx") else "a"
    state = instruction["state_context"]
    if affected == "x" and "x" in state and isinstance(state["x"], int):
        return 8 if state["x"] else 16
    if "m" in state and isinstance(state["m"], int):
        return 8 if state["m"] else 16
    return None


def _classify(instruction: Mapping[str, Any], effects: Mapping[str, Any]) -> str:
    mnemonic: str = instruction["base_mnemonic"]
    operands: list[str] = instruction["operands"]
    flow = str(instruction.get("control_flow") or "")
    control_kind = str(effects.get("control_kind") or "")
    effect_op = str(effects.get("op") or "")
    if (mnemonic in CALL_MNEMONICS or flow == "call" or control_kind == "call"
            or effect_op in ("call", "long_call")):
        return "call"
    if (mnemonic in RETURN_MNEMONICS or flow == "return" or control_kind == "return"
            or effect_op in ("return", "long_return", "interrupt_return")):
        return "return"
    if flow == "interrupt" or control_kind == "interrupt" or effect_op in ("interrupt", "software_interrupt"):
        return "interrupt"
    if (mnemonic in JUMP_MNEMONICS or flow in ("unconditional_branch", "indirect_jump", "computed")
            or control_kind in ("unconditional_branch", "indirect_jump", "computed")):
        return "jump"
    if (mnemonic in BRANCH_CONDITIONS or flow == "conditional_branch"
            or control_kind == "conditional_branch" or effect_op == "branch"):
        return "branch"
    if (mnemonic in PUSH_MNEMONICS or mnemonic in POP_MNEMONICS
            or effect_op in ("push", "pull")):
        return "stack"
    if mnemonic in FLAG_ASSIGNMENTS or effect_op in ("flag_op", "clear_bits", "set_bits"):
        return "flag_op"
    if effect_op == "halt":
        return "halt"
    if effect_op == "transfer":
        return "data_move"
    if effect_op == "block_transfer":
        return "unresolved"
    if mnemonic in HALT_MNEMONICS:
        return "halt"
    if mnemonic in NOP_MNEMONICS:
        return "nop"
    if mnemonic == "mov":
        if len(operands) >= 2 and _is_register(operands[0]):
            return "load"
        if len(operands) >= 2 and _is_register(operands[1]):
            return "store"
        return "data_move"
    if mnemonic in STORE_MNEMONICS or effects.get("op") in ("write", "store"):
        return "store"
    if mnemonic in LOAD_MNEMONICS or effects.get("op") in ("read", "load"):
        return "load"
    if mnemonic in ARITH_MNEMONICS or mnemonic in LOGIC_MNEMONICS or mnemonic in SHIFT_MNEMONICS:
        return "arith"
    if mnemonic in TRANSFER_MNEMONICS:
        return "data_move"
    if effect_op in ("add", "sub", "cmp", "and", "or", "xor", "shift", "rotate",
                     "increment", "decrement"):
        return "arith"
    return "unresolved"


def _hardware(instruction: Mapping[str, Any], effects: Mapping[str, Any],
              cpu: str) -> tuple[bool, bool]:
    """Return (is_hardware, inferred_from_numeric_range)."""
    if effects.get("hardware"):
        return True, False
    if model.is_hardware_space(effects.get("address_space")):
        return True, False
    if model.is_hardware_space(instruction.get("address_space")):
        return True, False
    for access in list(instruction["memory_access"]) + list(effects.get("memory_access") or []):
        if isinstance(access, Mapping) and (
            access.get("hardware") or model.is_hardware_space(access.get("space"))
        ):
            return True, False
    if any("hardware" in str(reason).lower() for reason in effects.get("opaque_reasons") or []):
        return True, True
    if instruction["base_mnemonic"] in HALT_MNEMONICS:
        return True, False
    if cpu == "spc":
        for token in instruction["operands"]:
            number = model.parse_number(token)
            if number is not None and 0xF0 <= number <= 0xFF:
                return True, True
    return False, False


def _space(instruction: Mapping[str, Any], effects: Mapping[str, Any],
           control: bool = False) -> str:
    for candidate in (effects.get("address_space"), instruction.get("address_space")):
        if isinstance(candidate, str) and candidate:
            return candidate
    for access in list(instruction["memory_access"]) + list(effects.get("memory_access") or []):
        if not isinstance(access, Mapping):
            continue
        candidate = access.get("space")
        if isinstance(candidate, str) and candidate:
            return candidate
    return "code" if control else "data"


def _target(instruction: Mapping[str, Any], effects: Mapping[str, Any]) -> tuple[str | None, str | None]:
    resolved: list[Any] = []
    unresolved: list[Any] = []
    targets = instruction["targets"]
    if isinstance(targets, Mapping):
        resolved = list(targets.get("resolved") or [])
        unresolved = list(targets.get("unresolved") or [])
    control_targets = effects.get("control_targets") or {}
    if isinstance(control_targets, Mapping):
        resolved = list(control_targets.get("resolved") or []) + resolved
        unresolved = list(control_targets.get("unresolved") or []) + unresolved
    for item in list(effects.get("targets") or []) + list(instruction["operands"]):
        if isinstance(item, Mapping):
            candidate = item.get("address", item.get("value"))
        else:
            candidate = item
        canonical = model.canonical_address(candidate)
        if canonical is not None:
            resolved.append(canonical)
        elif isinstance(candidate, str) and candidate and candidate not in ("A", "X", "Y", "P"):
            unresolved.append(candidate)
    if resolved:
        return model.canonical_address(resolved[0]), None
    if unresolved:
        return None, unresolved[0]
    return None, None


def _flag_names(instruction: Mapping[str, Any], effects: Mapping[str, Any],
                family: str) -> list[str]:
    explicit = effects.get("flags_written") or []
    if explicit:
        return sorted({str(name).upper() for name in explicit if str(name).upper() in model.FLAG_NAMES})
    names = FLAG_WRITES.get(instruction["base_mnemonic"], ())
    if family == "load" and not names:
        names = ("N", "Z")
    return list(names)


def _branch_condition(instruction: Mapping[str, Any], effects: Mapping[str, Any],
                      make_const) -> tuple[dict[str, Any] | None, list[str], bool]:
    mnemonic = instruction["base_mnemonic"]
    explicit = effects.get("condition")
    if isinstance(explicit, Mapping) and explicit.get("kind") == "cond":
        return dict(explicit), [], False
    if isinstance(explicit, str):
        return model.expression(explicit), [], True
    spec = BRANCH_CONDITIONS.get(mnemonic)
    width = _resolve_width("snes", instruction, effects, mnemonic)
    if spec is None:
        return model.expression(mnemonic or "unknown_branch"), [], True
    op, flag, expected = spec
    if flag in model.FLAG_NAMES:
        left = model.flag(flag)
    else:
        left = model.reg(flag, width)
    if expected is None:
        return model.condition(op, left, model.reg("A", width)), [], False
    return model.condition(op, left, make_const(expected, 1, False)), [], False


def _operand(value: Any, *, space: str, mode: str | None, width: int | None,
             follow_constant: bool = True) -> tuple[dict[str, Any], bool]:
    """Map a decoded operand token to an IR operand, flagging unknowns."""
    if isinstance(value, Mapping):
        kind = value.get("kind")
        if kind == "const" and isinstance(value.get("value"), int):
            return model.const(int(value["value"]), value.get("width") or width), False
        if kind == "reg":
            return model.reg(str(value.get("name", "?")), value.get("width") or width), False
        if kind == "flag":
            return model.flag(str(value.get("name", "?"))), False
        if kind == "addr":
            return model.addr(value.get("value"), value.get("space") or space, mode), False
        return model.expression(str(value.get("text") or value)), True
    number = model.parse_number(value)
    if number is not None:
        text = str(value).strip()
        if text.startswith("#") or follow_constant:
            return model.const(number, width), False
        return model.addr(number, space, mode), False
    if isinstance(value, str) and _is_register(value):
        return model.reg(value.strip().upper(), width), False
    if isinstance(value, str) and value.strip().upper() in model.FLAG_NAMES:
        return model.flag(value.strip().upper()), False
    if isinstance(value, str) and value.strip():
        return model.expression(value.strip()), True
    return model.expression("unknown_operand"), True


def _immediate(value: Any) -> tuple[int | None, str | None]:
    text = str(value).strip()
    if not text.startswith("#"):
        return None, None
    number = model.parse_number(text)
    if number is None:
        return None, text[1:]
    return number, None


def _destination_register(instruction: Mapping[str, Any], effects: Mapping[str, Any]) -> str | None:
    mnemonic = instruction["base_mnemonic"]
    mapping = {"lda": "A", "ldx": "X", "ldy": "Y", "adc": "A", "sbc": "A",
               "and": "A", "ora": "A", "eor": "A", "asl": "A", "lsr": "A",
               "rol": "A", "ror": "A", "inc": "A", "dec": "A", "neg": "A"}
    if mnemonic in mapping:
        return mapping[mnemonic]
    for item in effects.get("writes") or []:
        operand, _unknown = _operand(item, space="data", mode=None, width=None)
        if operand.get("kind") == "reg":
            return str(operand["name"])
    for token in instruction["operands"]:
        if _is_register(token):
            return str(token).strip().upper()
    return None


def _source_register(instruction: Mapping[str, Any], effects: Mapping[str, Any]) -> str | None:
    mnemonic = instruction["base_mnemonic"]
    mapping = {"sta": "A", "stx": "X", "sty": "Y"}
    if mnemonic in mapping:
        return mapping[mnemonic]
    for item in effects.get("reads") or []:
        operand, _unknown = _operand(item, space="data", mode=None, width=None)
        if operand.get("kind") == "reg":
            return str(operand["name"])
    return None


def generate_ir(
    instructions: list[dict],
    *,
    cpu: str,
    function_id: str | None = None,
    entry: int | None = None,
    cfg: dict | None = None,
) -> dict:
    """Lift decoded instructions into a deterministic IR function.

    No CPU semantics are guessed: when a width, target or operation is not
    determinable from the decoded record the corresponding node is marked
    unresolved and keeps provenance.  CPU-specific ``semantic_effects`` are
    used lazily when the architecture module exists.
    """
    if not isinstance(instructions, list):
        raise AnalysisError("invalid_arguments", "instructions must be a list of decoded instruction dicts")
    if not isinstance(cpu, str) or not cpu.strip():
        raise AnalysisError("invalid_arguments", "cpu must be a non-empty string")
    if cfg is not None and not isinstance(cfg, Mapping):
        raise AnalysisError("invalid_arguments", "cfg must be a mapping when supplied")

    normalized = [_normalize_instruction(item, index) for index, item in enumerate(instructions)]
    first_address = next((item["address"] for item in normalized if item["address"]), None)
    if entry is None and first_address is None:
        raise AnalysisError(
            "invalid_arguments",
            "entry or at least one decoded instruction address is required",
        )
    # The check above guarantees a canonical first address when entry is absent.
    resolved_entry = contracts.hex_addr(entry) if entry is not None else cast(str, first_address)
    fn_id = function_id or f"fn_{resolved_entry[2:]}"
    nodes: list[dict[str, Any]] = []
    unresolved_ids: set[str] = set()

    for index, instruction in enumerate(normalized):
        effects, source = effects_source(cpu, instruction)
        provenance = model.provenance_for(instruction, index)
        base_metadata: dict[str, Any] = {
            "instruction_index": index,
            "mnemonic": instruction["mnemonic"],
            "address_mode": instruction.get("address_mode") or "unknown",
            "semantic_source": source,
            "ambiguous": bool(instruction.get("ambiguous")),
        }
        if instruction["address"]:
            base_metadata["source_address"] = instruction["address"]
        if instruction.get("sequence") is not None:
            base_metadata["source_sequence"] = instruction["sequence"]
        family = _classify(instruction, effects)

        def add(
            op: str,
            operands: Sequence[Any] = (),
            *,
            width: int | None = None,
            signed: bool | None = None,
            address_space: str | None = None,
            opaque: bool = False,
            unresolved: bool = False,
            metadata: Mapping[str, Any] | None = None,
            instruction: Mapping[str, Any] = instruction,
            provenance: Sequence[int | str] = provenance,
            base_metadata: Mapping[str, Any] = base_metadata,
        ) -> dict[str, Any]:
            ambiguous = bool(instruction.get("ambiguous"))
            node = contracts.ir_node(
                id=model.node_id(len(nodes)),
                op=op,
                operands=list(operands),
                width=width,
                signed=signed,
                address_space=address_space,
                provenance=provenance,
                opaque=opaque,
                unresolved=bool(unresolved or ambiguous),
                metadata={**base_metadata, **(dict(metadata) if metadata else {})},
            )
            nodes.append(node)
            if unresolved or ambiguous:
                unresolved_ids.add(node["id"])
            return node

        def make_const(value: int, width_value: int | None = None, signed: bool = False) -> dict[str, Any]:
            node = add(
                "const",
                [model.const(value, width_value, signed)],
                width=width_value,
                signed=signed,
            )
            return model.ref(node["id"])

        def make_reg(name: str, width_value: int | None = None) -> dict[str, Any]:
            node = add("reg_read", [model.reg(name, width_value)], width=width_value)
            return model.ref(node["id"])

        def make_flag(name: str) -> dict[str, Any]:
            node = add("flag_read", [model.flag(name)], width=1)
            return model.ref(node["id"])

        def emit_flags(value: dict[str, Any], width_value: int | None,
                      bcd: bool | None, rule: str = "derived_from_result",
                      *, instruction: Mapping[str, Any] = instruction,
                      effects: Mapping[str, Any] = effects,
                      family: str = family) -> None:
            for name in _flag_names(instruction, effects, family):
                add(
                    "flag_write",
                    [model.flag(name), value],
                    width=1 if name in ("C", "Z", "N", "V", "D", "I") else None,
                    metadata={
                        "flag": name,
                        "rule": rule,
                        "bcd": bool(bcd),
                        "bcd_mode": "decimal" if bcd else ("binary" if bcd is False else "unknown"),
                        "inferred": True,
                    },
                    unresolved=bool(bcd),
                )

        width = _resolve_width(cpu, instruction, effects, instruction["mnemonic"])
        space = _space(instruction, effects, control=family in ("jump", "branch", "call", "return"))
        hardware, hardware_inferred = _hardware(instruction, effects, cpu)
        state = instruction["state_context"]
        bcd_mode = effects.get("bcd")
        if bcd_mode is None and "d" in state and isinstance(state["d"], int):
            bcd_mode = bool(state["d"])
        mode = instruction.get("address_mode")
        operands = instruction["operands"]
        unknown_operand = False

        if family == "unresolved":
            add(
                "unresolved",
                [model.expression(instruction["mnemonic"] or "unknown_mnemonic")],
                width=width,
                address_space=space,
                unresolved=True,
                metadata={"reason": "no deterministic semantic mapping", "mnemonic": instruction["mnemonic"]},
            )

        elif family == "nop":
            add("nop")

        elif family == "halt":
            add("halt", metadata={"mnemonic": instruction["base_mnemonic"]})
            if hardware:
                add(
                    "side_effect",
                    [model.expression(instruction["mnemonic"])],
                    opaque=True,
                    metadata={"hardware": True, "description": instruction["mnemonic"]},
                )

        elif family == "call":
            target, unresolved_target = _target(instruction, effects)
            link_width = 24 if instruction["base_mnemonic"] == "jsl" else 16
            if instruction["base_mnemonic"] in ("jsr", "jsl"):
                add(
                    "stack_push",
                    [model.const(
                        (int(model.parse_number(instruction["address"]) or 0) + int(instruction.get("length") or 1)),
                        link_width,
                    )],
                    width=link_width,
                    metadata={"return_address": True},
                )
            add(
                "call",
                [model.addr(target or unresolved_target or "unresolved_call_target", space)],
                unresolved=target is None,
                metadata={
                    "target": target,
                    "unresolved_target": unresolved_target,
                    "push_return": instruction["base_mnemonic"] in ("jsr", "jsl"),
                },
            )

        elif family == "return":
            add("return", metadata={"kind": instruction["base_mnemonic"]})

        elif family == "interrupt":
            target, unresolved_target = _target(instruction, effects)
            add(
                "interrupt",
                [model.addr(target or unresolved_target or "unresolved_vector", space)],
                unresolved=target is None,
                metadata={"mnemonic": instruction["mnemonic"]},
            )

        elif family == "jump":
            target, unresolved_target = _target(instruction, effects)
            add(
                "jump",
                [model.addr(target or unresolved_target or "unresolved_jump_target", space)],
                unresolved=target is None,
                metadata={"target": target, "unresolved_target": unresolved_target},
            )

        elif family == "branch":
            condition, _needed, unknown_condition = _branch_condition(instruction, effects, make_const)
            target, unresolved_target = _target(instruction, effects)
            fallthrough = None
            address_value = model.parse_number(instruction["address"])
            length_value = instruction.get("length")
            if address_value is not None and isinstance(length_value, int):
                fallthrough = model.canonical_address(address_value + length_value)
            if not fallthrough:
                fallthrough = model.canonical_address(
                    (effects.get("control_details") or {}).get("fallthrough")
                )
            add(
                "branch_cond",
                [condition, model.addr(target or unresolved_target or "unresolved_branch_target", space),
                 model.addr(fallthrough or "unknown_fallthrough", space)],
                unresolved=unknown_condition or target is None,
                metadata={
                    "condition": condition,
                    "true_target": target,
                    "unresolved_target": unresolved_target,
                    "fallthrough": fallthrough,
                },
            )

        elif family == "stack":
            mnemonic = instruction["base_mnemonic"]
            if mnemonic in PUSH_MNEMONICS:
                name = PUSH_MNEMONICS[mnemonic]
                value = make_flag(name) if name == "P" else make_reg(name, width)
                add("stack_push", [value], width=width, metadata={"source_register": name})
            else:
                name = POP_MNEMONICS.get(mnemonic, "A")
                popped = add("stack_pop", [model.reg(name, width)], width=width,
                             metadata={"destination_register": name})
                value = model.ref(popped["id"])
                if name == "P":
                    add("flag_write", [model.flag("P"), value], metadata={"flag": "P", "rule": "stack_restore"})
                else:
                    add("reg_write", [model.reg(name, width), value], width=width)

        elif family == "flag_op":
            flag_name, flag_value = FLAG_ASSIGNMENTS[instruction["base_mnemonic"]]
            add(
                "flag_write",
                [model.flag(flag_name), make_const(int(flag_value), 1)],
                width=1,
                metadata={"flag": flag_name, "rule": "explicit_flag_instruction", "inferred": False},
            )

        elif family in ("load", "store", "data_move", "arith"):
            if family == "store":
                source_name = _source_register(instruction, effects) or "A"
                value = make_reg(source_name, width)
                addr_token = operands[0] if operands else None
                address_operand, unknown = _operand(addr_token, space=space, mode=mode,
                                                    width=None, follow_constant=False)
                unknown_operand = unknown
                add(
                    "mem_write", [address_operand, value], width=width, address_space=space,
                    opaque=hardware, unresolved=unknown,
                    metadata={"hardware": hardware, "hardware_inferred": hardware_inferred},
                )
                if hardware:
                    add(
                        "side_effect", [address_operand], opaque=True,
                        metadata={"hardware": True, "description": "memory-mapped write"},
                    )

            elif family == "load":
                dest_name = _destination_register(instruction, effects) or "A"
                if operands:
                    immediate, bad = _immediate(operands[0])
                    if immediate is not None:
                        value = make_const(immediate, width)
                    else:
                        operand, unknown = _operand(operands[0], space=space, mode=mode,
                                                    width=width, follow_constant=False)
                        unknown_operand = unknown
                        if operand.get("kind") == "reg":
                            value = make_reg(str(operand["name"]), width)
                        else:
                            value_ref = add(
                                "mem_read", [operand], width=width, address_space=space,
                                opaque=hardware, unresolved=unknown,
                                metadata={"hardware": hardware, "hardware_inferred": hardware_inferred},
                            )
                            value = model.ref(value_ref["id"])
                            if hardware:
                                add("side_effect", [operand], opaque=True,
                                    metadata={"hardware": True, "description": "memory-mapped read"})
                else:
                    value = make_reg("A", width)
                add("reg_write", [model.reg(dest_name, width), value], width=width)
                emit_flags(value, width, bcd_mode)

            elif family == "data_move":
                transfer_dest = _destination_register(instruction, effects)
                if transfer_dest is None:
                    add("unresolved", [model.expression(instruction["mnemonic"])],
                        unresolved=True, metadata={"reason": "undetermined transfer destination"})
                else:
                    source_token = operands[1] if len(operands) >= 2 else operands[0] if operands else transfer_dest
                    source_operand, unknown = _operand(source_token, space=space, mode=mode,
                                                       width=width, follow_constant=False)
                    unknown_operand = unknown
                    if source_operand.get("kind") == "reg":
                        value = make_reg(str(source_operand["name"]), width)
                    else:
                        value = make_const(int(source_operand.get("value", 0)), width) if source_operand.get("kind") == "const" else model.expression(str(source_operand))
                    add("reg_write", [model.reg(transfer_dest, width), value], width=width)
                    emit_flags(value, width, bcd_mode)

            else:  # arithmetic, logical, shift and compare family
                mnemonic = instruction["base_mnemonic"]
                operation = {
                    "adc": "add", "sbc": "sub", "add": "add", "sub": "sub",
                    "inc": "add", "dec": "sub", "inx": "add", "dex": "sub",
                    "iny": "add", "dey": "sub", "neg": "sub",
                    "cmp": "cmp", "cpx": "cmp", "cpy": "cmp",
                    "ora": "or", "eor": "xor", "and": "and",
                    "asl": "shl", "sla": "shl", "lsr": "shr", "sra": "shr",
                    "rol": "rol", "ror": "ror", "bit": "and", "tsb": "or", "trb": "and",
                }.get(mnemonic)
                if operation is None:
                    add("unresolved", [model.expression(instruction["mnemonic"])],
                        width=width, unresolved=True,
                        metadata={"reason": "arithmetic operation not modelled"})
                else:
                    lhs_name = _source_register(instruction, effects) or "A"
                    lhs = make_reg(lhs_name, width)
                    rhs: dict[str, Any]
                    carry = None
                    if mnemonic in ("adc", "sbc"):
                        carry = make_flag("C")
                    immediate, bad = _immediate(operands[0]) if operands else (None, None)
                    if mnemonic in ("inc", "dec", "inx", "dex", "iny", "dey", "neg"):
                        rhs = make_const(1 if mnemonic not in ("dec", "dex", "dey", "neg") else -1, width)
                    elif immediate is not None:
                        rhs = make_const(immediate, width)
                    elif operands:
                        operand, unknown = _operand(operands[0], space=space, mode=mode,
                                                    width=width, follow_constant=False)
                        unknown_operand = unknown
                        if operand.get("kind") == "reg":
                            rhs = make_reg(str(operand["name"]), width)
                        elif operand.get("kind") == "const":
                            rhs = make_const(int(operand["value"]), width)
                        else:
                            read = add("mem_read", [operand], width=width, address_space=space,
                                       unresolved=unknown)
                            rhs = model.ref(read["id"])
                    else:
                        rhs = model.expression("missing_operand")
                        unknown_operand = True
                    operands_for_op = [lhs, rhs] + ([carry] if carry is not None else [])
                    result = add(
                        operation,
                        operands_for_op,
                        width=width,
                        signed=False,
                        address_space=space if operation == "cmp" else None,
                        unresolved=width is None or unknown_operand,
                        metadata={
                            "carry_input": mnemonic in ("adc", "sbc"),
                            "bcd_mode": "decimal" if bcd_mode else ("binary" if bcd_mode is False else "unknown"),
                            "signed_value_arithmetic": False,
                        },
                    )
                    value = model.ref(result["id"])
                    if bcd_mode is True:
                        corrected = add(
                            "bcd_adjust", [value, make_flag("D")], width=width,
                            opaque=True, metadata={"bcd": True, "bcd_mode": "decimal"},
                        )
                        value = model.ref(corrected["id"])
                    elif bcd_mode is None:
                        result["metadata"]["bcd_mode_unknown"] = True
                    result_dest = None if mnemonic in ("cmp", "cpx", "cpy", "bit", "tsb", "trb") else _destination_register(instruction, effects)
                    if result_dest is not None:
                        add("reg_write", [model.reg(result_dest, width), value], width=width)
                    emit_flags(value, width, bcd_mode)

        if effects.get("unknown_keys") or effects.get("opaque"):
            add(
                "opaque",
                [model.expression(instruction["mnemonic"] or "unknown_effect")],
                width=width,
                opaque=True,
                metadata={
                    "unknown_effect_keys": list(effects.get("unknown_keys") or []),
                    "opaque_reasons": list(effects.get("opaque_reasons") or []),
                    "extra_effects": dict(effects.get("extra") or {}),
                    "reason": "CPU-specific effects require values not present in the decoded record",
                },
            )
        if unknown_operand:
            for node in reversed(nodes):
                if node["metadata"].get("instruction_index") == index:
                    if node["op"] not in ("opaque", "unresolved"):
                        node["unresolved"] = True
                        unresolved_ids.add(node["id"])
                    break

    ir = contracts.ir_function(
        function_id=fn_id,
        cpu=cpu,
        nodes=nodes,
        entry=resolved_entry,
        cfg=dict(cfg or {}),
        unresolved=sorted(unresolved_ids),
    )
    ir["metadata"] = {
        "source": "generate_ir",
        "instruction_count": len(normalized),
        "semantic_sources": sorted({
            str(node["metadata"].get("semantic_source")) for node in nodes
            if node["metadata"].get("semantic_source")
        }),
    }
    ir["transformations"] = []
    for node in nodes:
        if not node["provenance"]:
            node["provenance"] = [f"index:{node['metadata']['instruction_index']}"]
    return ir
