"""Exhaustive 65C816 opcode metadata for all 256 byte values.

Source of truth for opcode, mnemonic, addressing mode, length and flag columns:
Bruce Clark, "65C816 Opcodes", http://www.6502.org/tutorials/65c816opcodes.html
(fetched 2026-11-28).  The source tables give lengths as ``3-m``/``3-x`` when
immediate width depends on the m/x status flag; emulation mode is always 8-bit.

This module is pure data plus deterministic derivation.  It has no emulator or
ROM dependency and does not guess when a width is unknown.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

MODE_NAMES = {
    "imp": "implied",
    "acc": "accumulator",
    "imm": "immediate",
    "dir": "direct",
    "dir,X": "direct_indexed_x",
    "dir,Y": "direct_indexed_y",
    "(dir,X)": "direct_indexed_x_indirect",
    "(dir)": "direct_indirect",
    "[dir]": "direct_indirect_long",
    "(dir),Y": "direct_indirect_indexed_y",
    "[dir],Y": "direct_indirect_long_indexed_y",
    "abs": "absolute",
    "abs,X": "absolute_indexed_x",
    "abs,Y": "absolute_indexed_y",
    "(abs)": "absolute_indirect",
    "(abs,X)": "absolute_indexed_x_indirect",
    "[abs]": "absolute_indirect_long",
    "long": "long",
    "long,X": "long_indexed_x",
    "rel8": "relative8",
    "rel16": "relative16",
    "src,dest": "source_destination",
    "stk,S": "stack_relative",
    "(stk,S),Y": "stack_relative_indirect_indexed_y",
}

FLAG_BITS = "nvmxdizc"
_FLAG_MEANING = {
    ".": "unchanged",
    "*": "affected",
    "m": "affected_by_width_m",
    "x": "affected_by_width_x",
    "0": "cleared",
    "1": "set",
}

# Mnemonics whose immediate operand width follows the m or x status bit.
_M_WIDTH = {"ORA", "AND", "EOR", "ADC", "SBC", "CMP", "BIT", "LDA", "STA"}
_X_WIDTH = {"LDX", "LDY", "STX", "STY", "CPX", "CPY"}

# Register effects are (read, write) lists.  P always carries flag effects and
# is listed explicitly where it is architecturally modified.  Widths are
# resolved by semantics.py from m/x/e for the current state.
_REGISTER_FX: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "ADC": (("A", "P"), ("A", "P")),
    "AND": (("A", "P"), ("A", "P")),
    "ASL": (("A", "P"), ("A", "P")),
    "BCC": (("P",), ()),
    "BCS": (("P",), ()),
    "BEQ": (("P",), ()),
    "BIT": (("A", "P"), ("P",)),
    "BMI": (("P",), ()),
    "BNE": (("P",), ()),
    "BPL": (("P",), ()),
    "BRA": ((), ()),
    "BRK": (("P", "PB"), ("P", "S")),
    "BRL": ((), ()),
    "BVC": (("P",), ()),
    "BVS": (("P",), ()),
    "CLC": (("P",), ("P",)),
    "CLD": (("P",), ("P",)),
    "COP": (("P", "PB"), ("P", "S")),
    "CLI": (("P",), ("P",)),
    "CLV": (("P",), ("P",)),
    "CMP": (("A", "P"), ("P",)),
    "CPX": (("X", "P"), ("P",)),
    "CPY": (("Y", "P"), ("P",)),
    "DEC": (("A", "P"), ("A", "P")),
    "DEX": (("X", "P"), ("X", "P")),
    "DEY": (("Y", "P"), ("Y", "P")),
    "EOR": (("A", "P"), ("A", "P")),
    "INC": (("A", "P"), ("A", "P")),
    "INX": (("X", "P"), ("X", "P")),
    "INY": (("Y", "P"), ("Y", "P")),
    "JMP": ((), ()),
    "JSR": (("S", "PC"), ("S", "PC")),
    "JSL": (("S", "PB", "PC"), ("S", "PC")),
    "LDA": (("P",), ("A", "P")),
    "LDX": (("P",), ("X", "P")),
    "LDY": (("P",), ("Y", "P")),
    "LSR": (("A", "P"), ("A", "P")),
    "MVP": (("A", "X", "Y"), ("A", "X", "Y")),
    "MVN": (("A", "X", "Y"), ("A", "X", "Y")),
    "NOP": ((), ()),
    "ORA": (("A", "P"), ("A", "P")),
    "PEA": (("S",), ("S",)),
    "PEI": (("S", "D"), ("S",)),
    "PER": (("S", "PC"), ("S",)),
    "PHA": (("A", "S"), ("S",)),
    "PHB": (("DB", "S"), ("S",)),
    "PHD": (("D", "S"), ("S",)),
    "PHK": (("PB", "S"), ("S",)),
    "PHP": (("P", "S"), ("S",)),
    "PHX": (("X", "S"), ("S",)),
    "PHY": (("Y", "S"), ("S",)),
    "PLA": (("S", "P"), ("A", "S", "P")),
    "PLB": (("S", "P"), ("DB", "S", "P")),
    "PLD": (("S", "P"), ("D", "S", "P")),
    "PLP": (("S",), ("P", "S")),
    "PLX": (("S", "P"), ("X", "S", "P")),
    "PLY": (("S", "P"), ("Y", "S", "P")),
    "REP": (("P",), ("P",)),
    "ROL": (("A", "P"), ("A", "P")),
    "ROR": (("A", "P"), ("A", "P")),
    "RTI": (("S",), ("P", "S", "PB", "PC")),
    "RTL": (("S",), ("S", "PB", "PC")),
    "RTS": (("S",), ("S", "PC")),
    "SBC": (("A", "P"), ("A", "P")),
    "SEC": (("P",), ("P",)),
    "SED": (("P",), ("P",)),
    "SEI": (("P",), ("P",)),
    "SEP": (("P",), ("P",)),
    "STA": (("A",), ()),
    "STX": (("X",), ()),
    "STY": (("Y",), ()),
    "STZ": ((), ()),
    "STP": ((), ()),
    "TAX": (("A", "P"), ("X", "P")),
    "TAY": (("A", "P"), ("Y", "P")),
    "TRB": (("A", "P"), ("P",)),
    "TSB": (("A", "P"), ("P",)),
    "TCD": (("A", "P"), ("D", "P")),
    "TCS": (("A", "P"), ("S", "P")),
    "TDC": (("D", "P"), ("A", "P")),
    "TSC": (("S", "P"), ("A", "P")),
    "TSX": (("S", "P"), ("X", "P")),
    "TXA": (("X", "P"), ("A", "P")),
    "TXS": (("X",), ("S",)),
    "TXY": (("X", "P"), ("Y", "P")),
    "TYA": (("Y", "P"), ("A", "P")),
    "TYX": (("Y", "P"), ("X", "P")),
    "WAI": ((), ()),
    "WDM": ((), ()),
    "XBA": (("A", "P"), ("A", "P")),
    "XCE": (("P",), ("P",)),
}

_CONTROL_BY_MNEMONIC = {
    "BCC": "conditional_branch",
    "BCS": "conditional_branch",
    "BEQ": "conditional_branch",
    "BMI": "conditional_branch",
    "BNE": "conditional_branch",
    "BPL": "conditional_branch",
    "BVC": "conditional_branch",
    "BVS": "conditional_branch",
    "BRA": "unconditional_branch",
    "BRL": "unconditional_branch",
    "JMP": "unconditional_branch",
    "JSR": "call",
    "JSL": "call",
    "RTS": "return",
    "RTL": "return",
    "RTI": "return",
    "BRK": "interrupt",
    "COP": "interrupt",
    "WAI": "halt",
    "STP": "halt",
}

_CONTROL_OVERRIDES = {
    0x6C: "indirect_jump",  # JMP (absolute): 16-bit pointer in bank 0
    0x7C: "indirect_jump",  # JMP (absolute,X): 16-bit pointer in bank PB
    0xDC: "indirect_jump",  # JMP [absolute]: 24-bit pointer in bank 0
}

# OP|MNEMONIC|LENGTH_SPEC|SOURCE_MODE|SOURCE_FLAGS(nvmxdizc)
_ROW_TEXT = """\
00|BRK|1|imp|....01..
01|ORA|2|(dir,X)|m.....m.
02|COP|2|imm|....01..
03|ORA|2|stk,S|m.....m.
04|TSB|2|dir|......m.
05|ORA|2|dir|m.....m.
06|ASL|2|dir|m.....mm
07|ORA|2|[dir]|m.....m.
08|PHP|1|imp|........
09|ORA|3-m|imm|m.....m.
0A|ASL|1|acc|m.....mm
0B|PHD|1|imp|........
0C|TSB|3|abs|......m.
0D|ORA|3|abs|m.....m.
0E|ASL|3|abs|m.....mm
0F|ORA|4|long|m.....m.
10|BPL|2|rel8|........
11|ORA|2|(dir),Y|m.....m.
12|ORA|2|(dir)|m.....m.
13|ORA|2|(stk,S),Y|m.....m.
14|TRB|2|dir|......m.
15|ORA|2|dir,X|m.....m.
16|ASL|2|dir,X|m.....mm
17|ORA|2|[dir],Y|m.....m.
18|CLC|1|imp|.......0
19|ORA|3|abs,Y|m.....m.
1A|INC|1|acc|m.....m.
1B|TCS|1|imp|........
1C|TRB|3|abs|......m.
1D|ORA|3|abs,X|m.....m.
1E|ASL|3|abs,X|m.....mm
1F|ORA|4|long,X|m.....m.
20|JSR|3|abs|........
21|AND|2|(dir,X)|m.....m.
22|JSL|4|long|........
23|AND|2|stk,S|m.....m.
24|BIT|2|dir|mm....m.
25|AND|2|dir|m.....m.
26|ROL|2|dir|m.....mm
27|AND|2|[dir]|m.....m.
28|PLP|1|imp|********
29|AND|3-m|imm|m.....m.
2A|ROL|1|acc|m.....mm
2B|PLD|1|imp|*.....*.
2C|BIT|3|abs|mm....m.
2D|AND|3|abs|m.....m.
2E|ROL|3|abs|m.....mm
2F|AND|4|long|m.....m.
30|BMI|2|rel8|........
31|AND|2|(dir),Y|m.....m.
32|AND|2|(dir)|m.....m.
33|AND|2|(stk,S),Y|m.....m.
34|BIT|2|dir,X|mm....m.
35|AND|2|dir,X|m.....m.
36|ROL|2|dir,X|m.....mm
37|AND|2|[dir],Y|m.....m.
38|SEC|1|imp|.......1
39|AND|3|abs,Y|m.....m.
3A|DEC|1|acc|m.....m.
3B|TSC|1|imp|*.....*.
3C|BIT|3|abs,X|mm....m.
3D|AND|3|abs,X|m.....m.
3E|ROL|3|abs,X|m.....mm
3F|AND|4|long,X|m.....m.
40|RTI|1|imp|********
41|EOR|2|(dir,X)|m.....m.
42|WDM|2|imm|........
43|EOR|2|stk,S|m.....m.
44|MVP|3|src,dest|........
45|EOR|2|dir|m.....m.
46|LSR|2|dir|0.....m*
47|EOR|2|[dir]|m.....m.
48|PHA|1|imp|........
49|EOR|3-m|imm|m.....m.
4A|LSR|1|acc|0.....m*
4B|PHK|1|imp|........
4C|JMP|3|abs|........
4D|EOR|3|abs|m.....m.
4E|LSR|3|abs|0.....m*
4F|EOR|4|long|m.....m.
50|BVC|2|rel8|........
51|EOR|2|(dir),Y|m.....m.
52|EOR|2|(dir)|m.....m.
53|EOR|2|(stk,S),Y|m.....m.
54|MVN|3|src,dest|........
55|EOR|2|dir,X|m.....m.
56|LSR|2|dir,X|0.....m*
57|EOR|2|[dir],Y|m.....m.
58|CLI|1|imp|.....0..
59|EOR|3|abs,Y|m.....m.
5A|PHY|1|imp|........
5B|TCD|1|imp|*.....*.
5C|JMP|4|long|........
5D|EOR|3|abs,X|m.....m.
5E|LSR|3|abs,X|0.....m*
5F|EOR|4|long,X|m.....m.
60|RTS|1|imp|........
61|ADC|2|(dir,X)|mm....mm
62|PER|3|imm|........
63|ADC|2|stk,S|mm....mm
64|STZ|2|dir|........
65|ADC|2|dir|mm....mm
66|ROR|2|dir|m.....m*
67|ADC|2|[dir]|mm....mm
68|PLA|1|imp|m.....m.
69|ADC|3-m|imm|mm....mm
6A|ROR|1|acc|m.....m*
6B|RTL|1|imp|........
6C|JMP|3|(abs)|........
6D|ADC|3|abs|mm....mm
6E|ROR|3|abs|m.....m*
6F|ADC|4|long|mm....mm
70|BVS|2|rel8|........
71|ADC|2|(dir),Y|mm....mm
72|ADC|2|(dir)|mm....mm
73|ADC|2|(stk,S),Y|mm....mm
74|STZ|2|dir,X|........
75|ADC|2|dir,X|mm....mm
76|ROR|2|dir,X|m.....m*
77|ADC|2|[dir],Y|mm....mm
78|SEI|1|imp|.....1..
79|ADC|3|abs,Y|mm....mm
7A|PLY|1|imp|x.....x.
7B|TDC|1|imp|*.....*.
7C|JMP|3|(abs,X)|........
7D|ADC|3|abs,X|mm....mm
7E|ROR|3|abs,X|m.....m*
7F|ADC|4|long,X|mm....mm
80|BRA|2|rel8|........
81|STA|2|(dir,X)|........
82|BRL|3|rel16|........
83|STA|2|stk,S|........
84|STY|2|dir|........
85|STA|2|dir|........
86|STX|2|dir|........
87|STA|2|[dir]|........
88|DEY|1|imp|x.....x.
89|BIT|3-m|imm|......m.
8A|TXA|1|imp|m.....m.
8B|PHB|1|imp|........
8C|STY|3|abs|........
8D|STA|3|abs|........
8E|STX|3|abs|........
8F|STA|4|long|........
90|BCC|2|rel8|........
91|STA|2|(dir),Y|........
92|STA|2|(dir)|........
93|STA|2|(stk,S),Y|........
94|STY|2|dir,X|........
95|STA|2|dir,X|........
96|STX|2|dir,Y|........
97|STA|2|[dir],Y|........
98|TYA|1|imp|m.....m.
99|STA|3|abs,Y|........
9A|TXS|1|imp|........
9B|TXY|1|imp|x.....x.
9C|STZ|3|abs|........
9D|STA|3|abs,X|........
9E|STZ|3|abs,X|........
9F|STA|4|long,X|........
A0|LDY|3-x|imm|x.....x.
A1|LDA|2|(dir,X)|m.....m.
A2|LDX|3-x|imm|x.....x.
A3|LDA|2|stk,S|m.....m.
A4|LDY|2|dir|x.....x.
A5|LDA|2|dir|m.....m.
A6|LDX|2|dir|x.....x.
A7|LDA|2|[dir]|m.....m.
A8|TAY|1|imp|x.....x.
A9|LDA|3-m|imm|m.....m.
AA|TAX|1|imp|x.....x.
AB|PLB|1|imp|*.....*.
AC|LDY|3|abs|x.....x.
AD|LDA|3|abs|m.....m.
AE|LDX|3|abs|x.....x.
AF|LDA|4|long|m.....m.
B0|BCS|2|rel8|........
B1|LDA|2|(dir),Y|m.....m.
B2|LDA|2|(dir)|m.....m.
B3|LDA|2|(stk,S),Y|m.....m.
B4|LDY|2|dir,X|x.....x.
B5|LDA|2|dir,X|m.....m.
B6|LDX|2|dir,Y|x.....x.
B7|LDA|2|[dir],Y|m.....m.
B8|CLV|1|imp|.0......
B9|LDA|3|abs,Y|m.....m.
BA|TSX|1|imp|x.....x.
BB|TYX|1|imp|x.....x.
BC|LDY|3|abs,X|x.....x.
BD|LDA|3|abs,X|m.....m.
BE|LDX|3|abs,Y|x.....x.
BF|LDA|4|long,X|m.....m.
C0|CPY|3-x|imm|x.....xx
C1|CMP|2|(dir,X)|m.....mm
C2|REP|2|imm|********
C3|CMP|2|stk,S|m.....mm
C4|CPY|2|dir|x.....xx
C5|CMP|2|dir|m.....mm
C6|DEC|2|dir|m.....m.
C7|CMP|2|[dir]|m.....mm
C8|INY|1|imp|x.....x.
C9|CMP|3-m|imm|m.....mm
CA|DEX|1|imp|x.....x.
CB|WAI|1|imp|........
CC|CPY|3|abs|x.....xx
CD|CMP|3|abs|m.....mm
CE|DEC|3|abs|m.....m.
CF|CMP|4|long|m.....mm
D0|BNE|2|rel8|........
D1|CMP|2|(dir),Y|m.....mm
D2|CMP|2|(dir)|m.....mm
D3|CMP|2|(stk,S),Y|m.....mm
D4|PEI|2|dir|........
D5|CMP|2|dir,X|m.....mm
D6|DEC|2|dir,X|m.....m.
D7|CMP|2|[dir],Y|m.....mm
D8|CLD|1|imp|....0...
D9|CMP|3|abs,Y|m.....mm
DA|PHX|1|imp|........
DB|STP|1|imp|........
DC|JMP|3|[abs]|........
DD|CMP|3|abs,X|m.....mm
DE|DEC|3|abs,X|m.....m.
DF|CMP|4|long,X|m.....mm
E0|CPX|3-x|imm|x.....xx
E1|SBC|2|(dir,X)|mm....mm
E2|SEP|2|imm|********
E3|SBC|2|stk,S|mm....mm
E4|CPX|2|dir|x.....xx
E5|SBC|2|dir|mm....mm
E6|INC|2|dir|m.....m.
E7|SBC|2|[dir]|mm....mm
E8|INX|1|imp|x.....x.
E9|SBC|3-m|imm|mm....mm
EA|NOP|1|imp|........
EB|XBA|1|imp|*.....*.
EC|CPX|3|abs|x.....xx
ED|SBC|3|abs|mm....mm
EE|INC|3|abs|m.....m.
EF|SBC|4|long|mm....mm
F0|BEQ|2|rel8|........
F1|SBC|2|(dir),Y|mm....mm
F2|SBC|2|(dir)|mm....mm
F3|SBC|2|(stk,S),Y|mm....mm
F4|PEA|3|imm|........
F5|SBC|2|dir,X|mm....mm
F6|INC|2|dir,X|m.....m.
F7|SBC|2|[dir],Y|mm....mm
F8|SED|1|imp|....1...
F9|SBC|3|abs,Y|mm....mm
FA|PLX|1|imp|x.....x.
FB|XCE|1|imp|.......*
FC|JSR|3|(abs,X)|........
FD|SBC|3|abs,X|mm....mm
FE|INC|3|abs,X|m.....m.
FF|SBC|4|long,X|mm....mm
"""


def _lengths(spec: str) -> tuple[int, int, int, str | None]:
    """Return (narrow native, wide native, emulation, width dependency)."""
    if spec == "3-m":
        return 2, 3, 2, "m"
    if spec == "3-x":
        return 2, 3, 2, "x"
    fixed = int(spec)
    return fixed, fixed, fixed, None


def _flag_effects(bits: str) -> dict[str, str]:
    if len(bits) != len(FLAG_BITS):
        raise ValueError(f"bad flag column {bits!r}")
    return {bit: _FLAG_MEANING[token] for bit, token in zip(FLAG_BITS, bits, strict=False)}


def _register_effects(mnemonic: str) -> dict[str, list[str]]:
    reads, writes = _REGISTER_FX.get(mnemonic, ((), ()))
    return {"read": list(reads), "write": list(writes)}


def _build_table() -> dict[int, dict[str, Any]]:
    table: dict[int, dict[str, Any]] = {}
    for line in _ROW_TEXT.splitlines():
        opcode_hex, mnemonic, length_spec, source_mode, flag_bits = line.split("|")
        opcode = int(opcode_hex, 16)
        narrow, wide, emulation, width_from_length = _lengths(length_spec)
        mode = MODE_NAMES[source_mode]
        semantic_id = f"{mnemonic.lower()}.{mode}"
        entry: dict[str, Any] = {
            "opcode": opcode,
            "mnemonic": mnemonic,
            "address_mode": mode,
            "source_mode": source_mode,
            "length_spec": length_spec,
            "length": {
                "native_narrow": narrow,
                "native_wide": wide,
                "emulation": emulation,
            },
            "length_native": {"narrow": narrow, "wide": wide},
            "length_emulation": emulation,
            "width_dependency": width_from_length,
            "m_width": mnemonic in _M_WIDTH,
            "x_width": mnemonic in _X_WIDTH,
            "flags": _flag_effects(flag_bits),
            "register_effects": _register_effects(mnemonic),
            "control_flow": _CONTROL_OVERRIDES.get(
                opcode, _CONTROL_BY_MNEMONIC.get(mnemonic, "sequential")
            ),
            "semantic_id": semantic_id,
            "source_flag_column": flag_bits,
        }
        table[opcode] = entry
    if set(table) != set(range(256)):
        missing = sorted(set(range(256)) - set(table))
        raise ValueError(f"opcode table is not exhaustive; missing {missing}")
    return table


OPCODES: dict[int, dict[str, Any]] = _build_table()


def opcode_table() -> dict[int, dict[str, Any]]:
    """Return a detached copy of all 256 opcode descriptions."""
    return deepcopy(OPCODES)
