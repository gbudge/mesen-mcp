"""Exhaustive, deterministic SPC700 opcode descriptions.

The table is derived from the SPC700 instruction chart on the Super Famicom
Development Wiki and cross-checked against Mesen2's ``SpcDisUtils.cpp`` opcode
matrix (native mnemonics and instruction sizes) and ``Spc.Instructions.cpp``
implementation.  Every entry has a stable ``semantic_id`` so that later IR
lifts do not depend on mnemonic spelling.

Addressing-mode names and operand keys are local to this package:

* ``implied``, ``imm8``, ``dp``, ``dp+X``, ``dp+Y``, ``abs``, ``abs+X``,
  ``abs+Y``, ``(X)``, ``(X)+``, ``[dp+X]``, ``[dp]+Y``, ``rel8``;
* ``dp.bit`` (bit number encoded in the opcode);
* ``abs.bit`` (bit number encoded in bits 5..7 of the second operand byte,
  effective address masked to 13 bits, as in Mesen's ``Addr_AbsBit``);
* ``dp,dp`` and ``dp,imm8`` (first byte source/immediate, second byte
  destination, following Mesen's ``Addr_DirToDir``/``Addr_DirImm``).

``P`` is PSW bit 5 and selects direct page 0x0000 (P=0) or 0x0100 (P=1).
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from ...contracts import CONTROL_FLOW_KINDS

FLAG_NAMES: tuple[str, ...] = ("N", "V", "P", "B", "H", "I", "Z", "C")
REGISTER_NAMES: tuple[str, ...] = ("A", "X", "Y", "SP", "PC", "PSW", "YA")


@dataclass(frozen=True)
class EffectSpec:
    """Reusable register/flag/memory effect pattern for one opcode family."""

    flags_read: tuple[str, ...] = ()
    flags_written: tuple[str, ...] = ()
    registers_read: tuple[str, ...] = ()
    registers_written: tuple[str, ...] = ()
    stack_push: tuple[str, ...] = ()
    stack_pop: tuple[str, ...] = ()
    memory_reads: tuple[str, ...] = ()
    memory_writes: tuple[str, ...] = ()
    operation: str = "unknown"


@dataclass(frozen=True)
class OpcodeInfo:
    """Stable description of one SPC700 opcode (one of exactly 256)."""

    opcode: int
    mnemonic: str
    address_mode: str
    length: int
    operands: tuple[str, ...]
    flags_read: tuple[str, ...]
    flags_written: tuple[str, ...]
    registers_read: tuple[str, ...]
    registers_written: tuple[str, ...]
    stack_push: tuple[str, ...]
    stack_pop: tuple[str, ...]
    memory_reads: tuple[str, ...]
    memory_writes: tuple[str, ...]
    control_flow: str
    semantic_id: str
    category: str
    operation: str
    condition: str | None = None
    aliases: tuple[str, ...] = ()
    note: str = ""

    def as_dict(self) -> dict[str, object]:
        """Return a JSON-safe, sorted-friendly description of the opcode."""
        return {
            "opcode": self.opcode,
            "mnemonic": self.mnemonic,
            "address_mode": self.address_mode,
            "length": self.length,
            "operands": list(self.operands),
            "flags_read": list(self.flags_read),
            "flags_written": list(self.flags_written),
            "registers_read": list(self.registers_read),
            "registers_written": list(self.registers_written),
            "stack_push": list(self.stack_push),
            "stack_pop": list(self.stack_pop),
            "memory_reads": list(self.memory_reads),
            "memory_writes": list(self.memory_writes),
            "control_flow": self.control_flow,
            "semantic_id": self.semantic_id,
            "category": self.category,
            "operation": self.operation,
            "condition": self.condition,
            "aliases": list(self.aliases),
            "note": self.note,
        }


_NZ = ("N", "Z")
_NZC = ("N", "Z", "C")
_ARITH_FLAGS = ("N", "V", "H", "Z", "C")

_EFFECTS: dict[str, EffectSpec] = {
    "none": EffectSpec(),
    "load_a": EffectSpec(
        flags_written=_NZ,
        registers_written=("A",),
        memory_reads=("operand",),
        operation="A <- mem[operand]",
    ),
    "load_a_imm": EffectSpec(
        flags_written=_NZ, registers_written=("A",), operation="A <- imm8"
    ),
    "load_x": EffectSpec(
        flags_written=_NZ,
        registers_written=("X",),
        memory_reads=("operand",),
        operation="X <- mem[operand]",
    ),
    "load_x_imm": EffectSpec(
        flags_written=_NZ, registers_written=("X",), operation="X <- imm8"
    ),
    "load_y": EffectSpec(
        flags_written=_NZ,
        registers_written=("Y",),
        memory_reads=("operand",),
        operation="Y <- mem[operand]",
    ),
    "load_y_imm": EffectSpec(
        flags_written=_NZ, registers_written=("Y",), operation="Y <- imm8"
    ),
    "load_sp": EffectSpec(
        registers_read=("X",), registers_written=("SP",), operation="SP <- X"
    ),
    "load_x_sp": EffectSpec(
        registers_read=("SP",),
        registers_written=("X",),
        flags_written=_NZ,
        operation="X <- SP",
    ),
    "load_a_inc_x": EffectSpec(
        flags_written=_NZ,
        registers_read=("X",),
        registers_written=("A", "X"),
        memory_reads=("operand",),
        operation="A <- mem[X], X++",
    ),
    "store_a": EffectSpec(
        registers_read=("A",), memory_writes=("operand",), operation="mem[operand] <- A"
    ),
    "store_a_inc_x": EffectSpec(
        registers_read=("A", "X"),
        registers_written=("X",),
        memory_writes=("operand",),
        operation="mem[X] <- A, X++",
    ),
    "store_x": EffectSpec(
        registers_read=("X",), memory_writes=("operand",), operation="mem[operand] <- X"
    ),
    "store_y": EffectSpec(
        registers_read=("Y",), memory_writes=("operand",), operation="mem[operand] <- Y"
    ),
    "store_ya": EffectSpec(
        registers_read=("YA",),
        memory_writes=("operand16",),
        operation="word[operand] <- YA",
    ),
    "load_ya": EffectSpec(
        flags_written=_NZ,
        registers_written=("YA",),
        memory_reads=("operand16",),
        operation="YA <- word[operand]",
    ),
    "mov_mem": EffectSpec(
        memory_reads=("operand_src",),
        memory_writes=("operand_dst",),
        operation="mem[dst] <- mem[src]",
    ),
    "mov_mem_imm": EffectSpec(
        memory_writes=("operand_dst",), operation="mem[dst] <- imm8"
    ),
    "transfer": EffectSpec(
        flags_written=_NZ,
        registers_read=("reg",),
        registers_written=("reg",),
        operation="dst <- src",
    ),
    "logic_a": EffectSpec(
        flags_written=_NZ,
        registers_read=("A",),
        registers_written=("A",),
        memory_reads=("operand",),
        operation="A <- A op mem[operand]",
    ),
    "logic_a_imm": EffectSpec(
        flags_written=_NZ,
        registers_read=("A",),
        registers_written=("A",),
        operation="A <- A op imm8",
    ),
    "logic_mem": EffectSpec(
        flags_written=_NZ,
        memory_reads=("operand_src", "operand_dst"),
        memory_writes=("operand_dst",),
        operation="mem[dst] <- mem[dst] op mem[src]",
    ),
    "logic_mem_imm": EffectSpec(
        flags_written=_NZ,
        memory_reads=("operand_dst",),
        memory_writes=("operand_dst",),
        operation="mem[dst] <- mem[dst] op imm8",
    ),
    "logic_ind": EffectSpec(
        flags_written=_NZ,
        memory_reads=("operand_x", "operand_y"),
        memory_writes=("operand_x",),
        operation="mem[X] <- mem[X] op mem[Y]",
    ),
    "cmp_a": EffectSpec(
        flags_written=_NZC,
        registers_read=("A",),
        memory_reads=("operand",),
        operation="flags <- A - mem[operand]",
    ),
    "cmp_a_imm": EffectSpec(
        flags_written=_NZC, registers_read=("A",), operation="flags <- A - imm8"
    ),
    "cmp_x": EffectSpec(
        flags_written=_NZC,
        registers_read=("X",),
        memory_reads=("operand",),
        operation="flags <- X - mem[operand]",
    ),
    "cmp_x_imm": EffectSpec(
        flags_written=_NZC, registers_read=("X",), operation="flags <- X - imm8"
    ),
    "cmp_y": EffectSpec(
        flags_written=_NZC,
        registers_read=("Y",),
        memory_reads=("operand",),
        operation="flags <- Y - mem[operand]",
    ),
    "cmp_y_imm": EffectSpec(
        flags_written=_NZC, registers_read=("Y",), operation="flags <- Y - imm8"
    ),
    "cmp_mem": EffectSpec(
        flags_written=_NZC,
        memory_reads=("operand_src", "operand_dst"),
        operation="flags <- mem[dst] - mem[src]",
    ),
    "cmp_mem_imm": EffectSpec(
        flags_written=_NZC,
        memory_reads=("operand_dst",),
        operation="flags <- mem[dst] - imm8",
    ),
    "cmp_ind": EffectSpec(
        flags_written=_NZC,
        memory_reads=("operand_x", "operand_y"),
        operation="flags <- mem[X] - mem[Y]",
    ),
    "cmpw": EffectSpec(
        flags_written=_NZC,
        registers_read=("YA",),
        memory_reads=("operand16",),
        operation="flags <- YA - word[operand]",
    ),
    "arith_a": EffectSpec(
        flags_read=("C",),
        flags_written=_ARITH_FLAGS,
        registers_read=("A",),
        registers_written=("A",),
        memory_reads=("operand",),
        operation="A <- A op mem[operand] (carry in/out)",
    ),
    "arith_a_imm": EffectSpec(
        flags_read=("C",),
        flags_written=_ARITH_FLAGS,
        registers_read=("A",),
        registers_written=("A",),
        operation="A <- A op imm8 (carry in/out)",
    ),
    "arith_mem": EffectSpec(
        flags_read=("C",),
        flags_written=_ARITH_FLAGS,
        memory_reads=("operand_src", "operand_dst"),
        memory_writes=("operand_dst",),
        operation="mem[dst] <- mem[dst] op mem[src] (carry in/out)",
    ),
    "arith_mem_imm": EffectSpec(
        flags_read=("C",),
        flags_written=_ARITH_FLAGS,
        memory_reads=("operand_dst",),
        memory_writes=("operand_dst",),
        operation="mem[dst] <- mem[dst] op imm8 (carry in/out)",
    ),
    "arith_ind": EffectSpec(
        flags_read=("C",),
        flags_written=_ARITH_FLAGS,
        memory_reads=("operand_x", "operand_y"),
        memory_writes=("operand_x",),
        operation="mem[X] <- mem[X] op mem[Y] (carry in/out)",
    ),
    "arithw": EffectSpec(
        flags_read=("C",),
        flags_written=_ARITH_FLAGS,
        registers_read=("YA",),
        registers_written=("YA",),
        memory_reads=("operand16",),
        operation="YA <- YA op word[operand]",
    ),
    "inc_dec_reg": EffectSpec(
        flags_written=_NZ,
        registers_read=("reg",),
        registers_written=("reg",),
        operation="reg <- reg +/- 1",
    ),
    "inc_dec_mem": EffectSpec(
        flags_written=_NZ,
        memory_reads=("operand",),
        memory_writes=("operand",),
        operation="mem[operand] <- mem[operand] +/- 1",
    ),
    "inc_dec_word": EffectSpec(
        flags_written=_NZ,
        registers_read=("YA",),
        registers_written=("YA",),
        memory_reads=("operand16",),
        memory_writes=("operand16",),
        operation="word[operand] <- word[operand] +/- 1",
    ),
    "shift_reg_c_read": EffectSpec(
        flags_read=("C",),
        flags_written=_NZC,
        registers_read=("A",),
        registers_written=("A",),
        operation="A <- rotate(A, C)",
    ),
    "shift_reg": EffectSpec(
        flags_written=_NZC,
        registers_read=("A",),
        registers_written=("A",),
        operation="A <- shift(A)",
    ),
    "shift_mem_c_read": EffectSpec(
        flags_read=("C",),
        flags_written=_NZC,
        memory_reads=("operand",),
        memory_writes=("operand",),
        operation="mem[operand] <- rotate(mem[operand], C)",
    ),
    "shift_mem": EffectSpec(
        flags_written=_NZC,
        memory_reads=("operand",),
        memory_writes=("operand",),
        operation="mem[operand] <- shift(mem[operand])",
    ),
    "mul": EffectSpec(
        flags_written=_NZ,
        registers_read=("A", "Y"),
        registers_written=("A", "Y"),
        operation="YA <- Y * A; N/Z from Y",
    ),
    "div": EffectSpec(
        flags_read=("H",),
        flags_written=("N", "V", "H", "Z"),
        registers_read=("A", "X", "Y"),
        registers_written=("A", "Y"),
        operation="A <- YA / X; Y <- YA % X; V on overflow; H from low nibbles",
    ),
    "decimal": EffectSpec(
        flags_read=("C", "H"),
        flags_written=_NZC,
        registers_read=("A",),
        registers_written=("A",),
        operation="A <- decimal_adjust(A)",
    ),
    "xcn": EffectSpec(
        flags_written=_NZ,
        registers_read=("A",),
        registers_written=("A",),
        operation="A <- (A >> 4) | (A << 4)",
    ),
    "bit_write": EffectSpec(
        memory_reads=("operand_bit",),
        memory_writes=("operand_bit",),
        operation="mem[operand].bit <- value",
    ),
    "bit_branch": EffectSpec(
        memory_reads=("operand_bit",),
        operation="PC <- PC + rel if mem[operand].bit matches",
    ),
    "bit_to_c": EffectSpec(
        flags_read=("C",),
        flags_written=("C",),
        memory_reads=("operand_bit",),
        operation="C <- C op mem[operand].bit",
    ),
    "c_to_bit": EffectSpec(
        flags_read=("C",),
        memory_reads=("operand_bit",),
        memory_writes=("operand_bit",),
        operation="mem[operand].bit <- C",
    ),
    "bit_test_set": EffectSpec(
        flags_written=_NZ,
        registers_read=("A",),
        memory_reads=("operand",),
        memory_writes=("operand",),
        operation="flags <- A - mem[operand]; mem[operand] <- mem[operand] | A",
    ),
    "bit_test_clear": EffectSpec(
        flags_written=_NZ,
        registers_read=("A",),
        memory_reads=("operand",),
        memory_writes=("operand",),
        operation="flags <- A - mem[operand]; mem[operand] <- mem[operand] & ~A",
    ),
    "branch": EffectSpec(operation="PC <- PC + rel if condition holds"),
    "cbne": EffectSpec(
        memory_reads=("operand",),
        registers_read=("A",),
        operation="PC <- PC + rel if A != mem[operand]",
    ),
    "dbnz_mem": EffectSpec(
        memory_reads=("operand",),
        memory_writes=("operand",),
        operation="mem[operand]--; PC <- PC + rel if mem[operand] != 0",
    ),
    "dbnz_y": EffectSpec(
        registers_read=("Y",),
        registers_written=("Y",),
        operation="Y--; PC <- PC + rel if Y != 0",
    ),
    "bra": EffectSpec(operation="PC <- PC + rel"),
    "jmp_abs": EffectSpec(operation="PC <- abs16"),
    "jmp_ind": EffectSpec(
        memory_reads=("indirect_vector",), operation="PC <- word[abs16 + X]"
    ),
    "call_abs": EffectSpec(stack_push=("PCh", "PCl"), operation="push PC; PC <- abs16"),
    "call_pcall": EffectSpec(
        stack_push=("PCh", "PCl"), operation="push PC; PC <- 0xFF00 | operand"
    ),
    "call_tcall": EffectSpec(
        stack_push=("PCh", "PCl"),
        memory_reads=("vector",),
        operation="push PC; PC <- word[vector]",
    ),
    "ret": EffectSpec(stack_pop=("PCl", "PCh"), operation="PC <- pop16()"),
    "reti": EffectSpec(
        stack_pop=("PSW", "PCl", "PCh"),
        flags_written=FLAG_NAMES,
        operation="PSW <- pop(); PC <- pop16()",
    ),
    "brk": EffectSpec(
        stack_push=("PCh", "PCl", "PSW"),
        flags_written=("B", "I"),
        memory_reads=("vector",),
        operation="push PC, PSW; PC <- word[0xFFDE]; B=1, I=0",
    ),
    "push": EffectSpec(stack_push=("reg",), operation="push(reg)"),
    "push_psw": EffectSpec(
        stack_push=("PSW",), flags_read=FLAG_NAMES, operation="push(PSW)"
    ),
    "pop": EffectSpec(stack_pop=("reg",), operation="reg <- pop()"),
    "pop_psw": EffectSpec(
        stack_pop=("PSW",), flags_written=FLAG_NAMES, operation="PSW <- pop()"
    ),
    "flag_write": EffectSpec(operation="flag <- constant"),
    "flag_not_c": EffectSpec(
        flags_read=("C",), flags_written=("C",), operation="C <- ~C"
    ),
    "halt": EffectSpec(operation="clocked execution halted until reset"),
}

_MODE_LENGTH: dict[str, int] = {
    "implied": 1,
    "(X)": 1,
    "(X)+": 1,
    "(X),(Y)": 1,
    "imm8": 2,
    "dp": 2,
    "dp+X": 2,
    "dp+Y": 2,
    "dp.bit": 2,
    "dp.bit+rel": 3,
    "dp+rel": 3,
    "dp+X+rel": 3,
    "rel8": 2,
    "abs": 3,
    "abs+X": 3,
    "abs+Y": 3,
    "[dp+X]": 2,
    "[dp]+Y": 2,
    "abs.bit": 3,
    "dp,dp": 3,
    "dp,imm8": 3,
}

_MODE_OPERANDS: dict[str, tuple[str, ...]] = {
    "implied": (),
    "(X)": (),
    "(X)+": (),
    "(X),(Y)": ("operand_x", "operand_y"),
    "imm8": ("imm8",),
    "dp": ("dp",),
    "dp+X": ("dp", "X"),
    "dp+Y": ("dp", "Y"),
    "dp.bit": ("dp", "bit"),
    "dp.bit+rel": ("dp", "bit", "rel8"),
    "dp+rel": ("dp", "rel8"),
    "dp+X+rel": ("dp", "X", "rel8"),
    "rel8": ("rel8",),
    "abs": ("abs16",),
    "abs+X": ("abs16", "X"),
    "abs+Y": ("abs16", "Y"),
    "[dp+X]": ("dp", "X"),
    "[dp]+Y": ("dp", "Y"),
    "abs.bit": ("abs16", "bit"),
    "dp,dp": ("dp_src", "dp_dst"),
    "dp,imm8": ("imm8", "dp_dst"),
}


def _semantic_id(mnemonic: str, mode: str, suffix: str = "") -> str:
    parts = [
        mnemonic.lower().replace(" ", "_"),
        mode.lower()
        .replace("+", "_plus_")
        .replace(",", "_")
        .replace("[", "")
        .replace("]", "")
        .replace(".", "_bit"),
    ]
    if suffix:
        parts.append(suffix.lower())
    return "spc:" + ":".join(part for part in parts if part)


def _register_effect(effect: EffectSpec, info: dict[str, object]) -> EffectSpec:
    """Narrow generic transfer/push/pop register lists to the actual register."""
    register = str(info.get("register", ""))
    if not register:
        return effect
    replacements = {
        "registers_read": tuple(
            register if name == "reg" else name for name in effect.registers_read
        ),
        "registers_written": tuple(
            register if name == "reg" else name for name in effect.registers_written
        ),
        "stack_push": tuple(
            register if name == "reg" else name for name in effect.stack_push
        ),
        "stack_pop": tuple(
            register if name == "reg" else name for name in effect.stack_pop
        ),
    }
    return EffectSpec(
        flags_read=effect.flags_read,
        flags_written=effect.flags_written,
        registers_read=replacements["registers_read"],
        registers_written=replacements["registers_written"],
        stack_push=replacements["stack_push"],
        stack_pop=replacements["stack_pop"],
        memory_reads=effect.memory_reads,
        memory_writes=effect.memory_writes,
        operation=effect.operation,
    )


def _build_table() -> dict[int, OpcodeInfo]:
    table: dict[int, OpcodeInfo] = {}

    def add(
        opcode: int,
        mnemonic: str,
        mode: str,
        effect_name: str,
        category: str,
        *,
        control_flow: str = "sequential",
        condition: str | None = None,
        register: str = "",
        suffix: str = "",
        aliases: tuple[str, ...] = (),
        note: str = "",
        operands: tuple[str, ...] | None = None,
        length: int | None = None,
    ) -> None:
        if opcode in table:
            raise AssertionError(f"duplicate opcode 0x{opcode:02X}")
        if control_flow not in CONTROL_FLOW_KINDS:
            raise AssertionError(f"invalid control flow {control_flow}")
        effect = _register_effect(_EFFECTS[effect_name], {"register": register})
        table[opcode] = OpcodeInfo(
            opcode=opcode,
            mnemonic=mnemonic,
            address_mode=mode,
            length=length if length is not None else _MODE_LENGTH[mode],
            operands=operands if operands is not None else _MODE_OPERANDS[mode],
            flags_read=effect.flags_read,
            flags_written=effect.flags_written,
            registers_read=effect.registers_read,
            registers_written=effect.registers_written,
            stack_push=effect.stack_push,
            stack_pop=effect.stack_pop,
            memory_reads=effect.memory_reads,
            memory_writes=effect.memory_writes,
            control_flow=control_flow,
            semantic_id=_semantic_id(mnemonic, mode, suffix),
            category=category,
            operation=effect.operation,
            condition=condition,
            aliases=aliases,
            note=note,
        )

    # Logical / arithmetic families.  The grid is regular: base+0..9 and
    # base+0x14..0x19 for OR, AND, EOR, CMP, ADC, SBC.
    families = (
        (0x04, "OR", "logic"),
        (0x24, "AND", "logic"),
        (0x44, "EOR", "logic"),
        (0x64, "CMP", "compare"),
        (0x84, "ADC", "arithmetic"),
        (0xA4, "SBC", "arithmetic"),
    )
    for base, mnemonic, category in families:
        is_cmp = mnemonic == "CMP"
        is_arith = mnemonic in ("ADC", "SBC")
        effect_a = "cmp_a" if is_cmp else "arith_a" if is_arith else "logic_a"
        effect_imm = (
            "cmp_a_imm" if is_cmp else "arith_a_imm" if is_arith else "logic_a_imm"
        )
        effect_mem = "cmp_mem" if is_cmp else "arith_mem" if is_arith else "logic_mem"
        effect_mem_imm = (
            "cmp_mem_imm"
            if is_cmp
            else "arith_mem_imm"
            if is_arith
            else "logic_mem_imm"
        )
        effect_ind = "cmp_ind" if is_cmp else "arith_ind" if is_arith else "logic_ind"
        add(base + 0x00, mnemonic, "dp", effect_a, category)
        add(base + 0x01, mnemonic, "abs", effect_a, category)
        add(base + 0x02, mnemonic, "(X)", effect_a, category)
        add(base + 0x03, mnemonic, "[dp+X]", effect_a, category, suffix="indirect")
        add(base + 0x04, mnemonic, "imm8", effect_imm, category)
        add(base + 0x05, mnemonic, "dp,dp", effect_mem, category)
        add(base + 0x10, mnemonic, "dp+X", effect_a, category)
        add(base + 0x11, mnemonic, "abs+X", effect_a, category)
        add(base + 0x12, mnemonic, "abs+Y", effect_a, category)
        add(base + 0x13, mnemonic, "[dp]+Y", effect_a, category, suffix="indirect")
        add(base + 0x14, mnemonic, "dp,imm8", effect_mem_imm, category)
        add(
            base + 0x15,
            mnemonic,
            "(X),(Y)",
            effect_ind,
            category,
            operands=("operand_x", "operand_y"),
        )

    # CPX/CPY do not follow the regular logical/arithmetic family grid.
    add(0x1E, "CPX", "abs", "cmp_x", "compare")
    add(0x3E, "CPX", "dp", "cmp_x", "compare")
    add(0xC8, "CPX", "imm8", "cmp_x_imm", "compare")
    add(0x5E, "CPY", "abs", "cmp_y", "compare")
    add(0x7E, "CPY", "dp", "cmp_y", "compare")
    add(0xAD, "CPY", "imm8", "cmp_y_imm", "compare")

    # Loads and stores.
    for opcode, mnemonic, mode, effect in (
        (0xC4, "MOV", "dp", "store_a"),
        (0xC5, "MOV", "abs", "store_a"),
        (0xC6, "MOV", "(X)", "store_a"),
        (0xC7, "MOV", "[dp+X]", "store_a"),
        (0xD4, "MOV", "dp+X", "store_a"),
        (0xD5, "MOV", "abs+X", "store_a"),
        (0xD6, "MOV", "abs+Y", "store_a"),
        (0xD7, "MOV", "[dp]+Y", "store_a"),
        (0xAF, "MOV", "(X)+", "store_a_inc_x"),
        (0xC9, "MOV", "abs", "store_x"),
        (0xD8, "MOV", "dp", "store_x"),
        (0xD9, "MOV", "dp+Y", "store_x"),
        (0xCB, "MOV", "dp", "store_y"),
        (0xCC, "MOV", "abs", "store_y"),
        (0xDB, "MOV", "dp+X", "store_y"),
        (0xDA, "MOVW", "dp", "store_ya"),
    ):
        add(opcode, mnemonic, mode, effect, "store", suffix=f"{effect}_{opcode:02X}")

    for opcode, mnemonic, mode, effect in (
        (0xE4, "MOV", "dp", "load_a"),
        (0xE5, "MOV", "abs", "load_a"),
        (0xE6, "MOV", "(X)", "load_a"),
        (0xE7, "MOV", "[dp+X]", "load_a"),
        (0xE8, "MOV", "imm8", "load_a_imm"),
        (0xF4, "MOV", "dp+X", "load_a"),
        (0xF5, "MOV", "abs+X", "load_a"),
        (0xF6, "MOV", "abs+Y", "load_a"),
        (0xF7, "MOV", "[dp]+Y", "load_a"),
        (0xBF, "MOV", "(X)+", "load_a_inc_x"),
        (0xCD, "MOV", "imm8", "load_x_imm"),
        (0xE9, "MOV", "abs", "load_x"),
        (0xF8, "MOV", "dp", "load_x"),
        (0xF9, "MOV", "dp+Y", "load_x"),
        (0x8D, "MOV", "imm8", "load_y_imm"),
        (0xEB, "MOV", "dp", "load_y"),
        (0xEC, "MOV", "abs", "load_y"),
        (0xFB, "MOV", "dp+X", "load_y"),
        (0xBA, "MOVW", "dp", "load_ya"),
    ):
        add(opcode, mnemonic, mode, effect, "load", suffix=f"{effect}_{opcode:02X}")

    add(0xFA, "MOV", "dp,dp", "mov_mem", "load")
    add(0x8F, "MOV", "dp,imm8", "mov_mem_imm", "store")

    # Register transfers, stack pointer moves and word arithmetic.
    for opcode, mnemonic, src, dst, effect in (
        (0x7D, "MOV", "X", "A", "transfer"),
        (0xDD, "MOV", "Y", "A", "transfer"),
        (0x5D, "MOV", "A", "X", "transfer"),
        (0xFD, "MOV", "A", "Y", "transfer"),
        (0x9D, "MOV", "X", "SP", "load_sp"),
        (0xBD, "MOV", "SP", "X", "load_x_sp"),
    ):
        add(
            opcode,
            mnemonic,
            "implied",
            effect,
            "load",
            register=src,
            suffix=f"{src}_to_{dst}",
            note=f"{dst} <- {src}",
        )
        table[opcode] = replace(
            table[opcode],
            registers_read=(src,),
            registers_written=(dst,),
        )

    for opcode, mnemonic, effect in (
        (0x7A, "ADDW", "arithw"),
        (0x9A, "SUBW", "arithw"),
        (0x3A, "INCW", "inc_dec_word"),
        (0x1A, "DECW", "inc_dec_word"),
        (0x5A, "CMPW", "cmpw"),
    ):
        add(
            opcode,
            mnemonic,
            "dp",
            effect,
            "arithmetic" if mnemonic != "CMPW" else "compare",
        )

    # Increment/decrement and shifts.
    for opcode, mnemonic, mode, effect in (
        (0xBC, "INC", "implied", "inc_dec_reg"),
        (0x3D, "INC", "implied", "inc_dec_reg"),
        (0xFC, "INC", "implied", "inc_dec_reg"),
        (0x9C, "DEC", "implied", "inc_dec_reg"),
        (0x1D, "DEC", "implied", "inc_dec_reg"),
        (0xDC, "DEC", "implied", "inc_dec_reg"),
        (0xAB, "INC", "dp", "inc_dec_mem"),
        (0xBB, "INC", "dp+X", "inc_dec_mem"),
        (0xAC, "INC", "abs", "inc_dec_mem"),
        (0x8B, "DEC", "dp", "inc_dec_mem"),
        (0x9B, "DEC", "dp+X", "inc_dec_mem"),
        (0x8C, "DEC", "abs", "inc_dec_mem"),
        (0x1C, "ASL", "implied", "shift_reg"),
        (0x5C, "LSR", "implied", "shift_reg"),
        (0x3C, "ROL", "implied", "shift_reg_c_read"),
        (0x7C, "ROR", "implied", "shift_reg_c_read"),
        (0x0B, "ASL", "dp", "shift_mem"),
        (0x1B, "ASL", "dp+X", "shift_mem"),
        (0x0C, "ASL", "abs", "shift_mem"),
        (0x4B, "LSR", "dp", "shift_mem"),
        (0x5B, "LSR", "dp+X", "shift_mem"),
        (0x4C, "LSR", "abs", "shift_mem"),
        (0x2B, "ROL", "dp", "shift_mem_c_read"),
        (0x3B, "ROL", "dp+X", "shift_mem_c_read"),
        (0x2C, "ROL", "abs", "shift_mem_c_read"),
        (0x6B, "ROR", "dp", "shift_mem_c_read"),
        (0x7B, "ROR", "dp+X", "shift_mem_c_read"),
        (0x6C, "ROR", "abs", "shift_mem_c_read"),
    ):
        suffix = f"{mnemonic}_{opcode:02X}"
        if mnemonic in ("INC", "DEC") and mode == "implied":
            register = {
                0xBC: "A",
                0x3D: "X",
                0xFC: "Y",
                0x9C: "A",
                0x1D: "X",
                0xDC: "Y",
            }[opcode]
            suffix = f"{mnemonic}_{register.lower()}"
            note = f"{register} <- {register} +/- 1"
        else:
            register = ""
            note = ""
        add(
            opcode,
            mnemonic,
            mode,
            effect,
            "arithmetic" if mnemonic in ("INC", "DEC") else "shift",
            register=register,
            suffix=suffix,
            note=note,
        )

    # Arithmetic specials.
    add(0xCF, "MUL", "implied", "mul", "arithmetic")
    add(0x9E, "DIV", "implied", "div", "arithmetic")
    add(0xDF, "DAA", "implied", "decimal", "arithmetic")
    add(0xBE, "DAS", "implied", "decimal", "arithmetic")
    add(0x9F, "XCN", "implied", "xcn", "shift")

    # Direct-page bit operations: opcode encodes the bit number.
    for bit in range(8):
        add(
            0x02 + (bit << 5),
            "SET1",
            "dp.bit",
            "bit_write",
            "bit",
            suffix=f"bit{bit}",
            note=f"bit={bit}",
        )
        add(
            0x12 + (bit << 5),
            "CLR1",
            "dp.bit",
            "bit_write",
            "bit",
            suffix=f"bit{bit}",
            note=f"bit={bit}",
        )
        add(
            0x03 + (bit << 5),
            "BBS",
            "dp.bit+rel",
            "bit_branch",
            "bit",
            control_flow="conditional_branch",
            condition="mem[dp].bit=1",
            suffix=f"bit{bit}",
            note=f"bit={bit}",
        )
        add(
            0x13 + (bit << 5),
            "BBC",
            "dp.bit+rel",
            "bit_branch",
            "bit",
            control_flow="conditional_branch",
            condition="mem[dp].bit=0",
            suffix=f"bit{bit}",
            note=f"bit={bit}",
        )

    # Absolute-bit operations: bit number lives in the high 3 bits of the
    # second operand byte; effective address is the low 13 bits.
    for opcode, mnemonic, effect, aliases, condition, suffix in (
        (0x0A, "OR1", "bit_to_c", (), "C |= mem[abs].bit", "direct"),
        (0x2A, "OR1", "bit_to_c", ("NOR1",), "C |= ~mem[abs].bit", "complement"),
        (0x4A, "AND1", "bit_to_c", (), "C &= mem[abs].bit", "direct"),
        (0x6A, "AND1", "bit_to_c", ("NAND1",), "C &= ~mem[abs].bit", "complement"),
        (0x8A, "EOR1", "bit_to_c", (), "C ^= mem[abs].bit", "direct"),
        (0xAA, "MOV1", "bit_to_c", ("LDC",), "C <- mem[abs].bit", "to_c"),
        (0xCA, "MOV1", "c_to_bit", ("STC",), "mem[abs].bit <- C", "from_c"),
        (
            0xEA,
            "NOT1",
            "bit_write",
            ("NOT",),
            "mem[abs].bit <- ~mem[abs].bit",
            "invert",
        ),
    ):
        add(
            opcode,
            mnemonic,
            "abs.bit",
            effect,
            "bit",
            condition=condition,
            aliases=aliases,
            suffix=suffix,
            note="bit from operand high bits; address masked to 0x1FFF",
        )
    add(0x0E, "TSET1", "abs", "bit_test_set", "bit")
    add(0x4E, "TCLR1", "abs", "bit_test_clear", "bit")

    # Relative branches and jumps.
    for opcode, mnemonic, condition in (
        (0x10, "BPL", "N=0"),
        (0x30, "BMI", "N=1"),
        (0x50, "BVC", "V=0"),
        (0x70, "BVS", "V=1"),
        (0x90, "BCC", "C=0"),
        (0xB0, "BCS", "C=1"),
        (0xD0, "BNE", "Z=0"),
        (0xF0, "BEQ", "Z=1"),
    ):
        add(
            opcode,
            mnemonic,
            "rel8",
            "branch",
            "branch",
            control_flow="conditional_branch",
            condition=condition,
        )
    add(
        0x2E,
        "CBNE",
        "dp+rel",
        "cbne",
        "branch",
        control_flow="conditional_branch",
        condition="A != mem[dp]",
    )
    add(
        0xDE,
        "CBNE",
        "dp+X+rel",
        "cbne",
        "branch",
        control_flow="conditional_branch",
        condition="A != mem[dp+X]",
    )
    add(
        0x6E,
        "DBNZ",
        "dp+rel",
        "dbnz_mem",
        "branch",
        control_flow="conditional_branch",
        condition="--mem[dp] != 0",
    )
    add(
        0xFE,
        "DBNZ",
        "implied",
        "dbnz_y",
        "branch",
        control_flow="conditional_branch",
        condition="--Y != 0",
        operands=("Y", "rel8"),
        length=2,
        note="Y is both decremented and tested",
    )
    add(0x2F, "BRA", "rel8", "bra", "branch", control_flow="unconditional_branch")
    add(0x5F, "JMP", "abs", "jmp_abs", "branch", control_flow="unconditional_branch")
    add(0x1F, "JMP", "abs+X", "jmp_ind", "branch", control_flow="indirect_jump")

    # Calls, returns, interrupts and halts.
    add(0x3F, "CALL", "abs", "call_abs", "call", control_flow="call")
    add(
        0x4F,
        "PCALL",
        "imm8",
        "call_pcall",
        "call",
        control_flow="call",
        note="target = 0xFF00 | operand",
    )
    for index in range(16):
        add(
            0x01 + (index << 4),
            "TCALL",
            "implied",
            "call_tcall",
            "call",
            control_flow="call",
            condition=f"entry={index}",
            suffix=f"entry{index}",
            operands=(str(index),),
            note=f"vector=0x{0xFFDE - 2 * index:04X}",
        )
    add(0x6F, "RET", "implied", "ret", "return", control_flow="return")
    add(0x7F, "RETI", "implied", "reti", "return", control_flow="return")
    add(
        0x0F,
        "BRK",
        "implied",
        "brk",
        "interrupt",
        control_flow="interrupt",
        note="vector=0xFFDE",
    )
    add(
        0xEF,
        "SLEEP",
        "implied",
        "halt",
        "system",
        control_flow="halt",
        aliases=("WAI",),
    )
    add(
        0xFF,
        "STP",
        "implied",
        "halt",
        "system",
        control_flow="halt",
        aliases=("STOP",),
        note="Mesen mnemonic: STOP",
    )

    # Stack operations.
    for opcode, mnemonic, register, effect in (
        (0x2D, "PUSH", "A", "push"),
        (0x4D, "PUSH", "X", "push"),
        (0x6D, "PUSH", "Y", "push"),
        (0x0D, "PUSH", "PSW", "push_psw"),
        (0xAE, "POP", "A", "pop"),
        (0xCE, "POP", "X", "pop"),
        (0xEE, "POP", "Y", "pop"),
        (0x8E, "POP", "PSW", "pop_psw"),
    ):
        add(
            opcode,
            mnemonic,
            "implied",
            effect,
            "stack",
            register=register,
            suffix=register.lower(),
            operands=(register,),
        )

    # PSW flag operations.
    for opcode, mnemonic, flags, effect in (
        (0x60, "CLRC", ("C",), "flag_write"),
        (0x80, "SETC", ("C",), "flag_write"),
        (0xED, "NOTC", ("C",), "flag_not_c"),
        (0xE0, "CLRV", ("V", "H"), "flag_write"),
        (0x20, "CLRP", ("P",), "flag_write"),
        (0x40, "SETP", ("P",), "flag_write"),
        (0xA0, "EI", ("I",), "flag_write"),
        (0xC0, "DI", ("I",), "flag_write"),
    ):
        info = _EFFECTS[effect]
        add(
            opcode,
            mnemonic,
            "implied",
            effect,
            "flag",
            suffix="clear" if mnemonic.startswith("CLR") else "set",
        )
        entry = table[opcode]
        table[opcode] = OpcodeInfo(
            opcode=entry.opcode,
            mnemonic=entry.mnemonic,
            address_mode=entry.address_mode,
            length=entry.length,
            operands=entry.operands,
            flags_read=info.flags_read,
            flags_written=flags,
            registers_read=entry.registers_read,
            registers_written=entry.registers_written,
            stack_push=entry.stack_push,
            stack_pop=entry.stack_pop,
            memory_reads=entry.memory_reads,
            memory_writes=entry.memory_writes,
            control_flow=entry.control_flow,
            semantic_id=entry.semantic_id,
            category=entry.category,
            operation=info.operation,
            condition=entry.condition,
            aliases=entry.aliases,
            note=entry.note,
        )

    add(0x00, "NOP", "implied", "none", "system")

    if len(table) != 256 or sorted(table) != list(range(256)):
        missing = sorted(set(range(256)) - set(table))
        raise AssertionError(f"incomplete SPC700 opcode table; missing {missing!r}")
    return table


OPCODES: dict[int, OpcodeInfo] = _build_table()


def opcode_table() -> dict[int, dict[str, object]]:
    """Return the 256-entry table as plain JSON-safe dictionaries."""
    return {opcode: info.as_dict() for opcode, info in OPCODES.items()}


__all__ = [
    "FLAG_NAMES",
    "REGISTER_NAMES",
    "EffectSpec",
    "OpcodeInfo",
    "OPCODES",
    "opcode_table",
]
