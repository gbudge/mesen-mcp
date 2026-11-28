"""Deterministic SPC700 instruction decoder.

The decoder consumes exactly one instruction from a `DecodeContext`.  It never
guesses missing processor state: direct-page modes need either `p` (PSW bit 5)
or an explicit `dp` page base, and indexed/indirect modes need `x` and/or `y`.
Instruction fetches inside the IPL window (``0xFFC0..0xFFFF``) require explicit
``ipl_overlay``/``ipl_offset`` context, because that window is backed by the
64-byte IPL ROM rather than ordinary ARAM.

Addresses wrap modulo 0x10000.  Direct-page addressing wraps inside the
selected 256-byte page, matching Mesen2's ``GetDirectAddress``.  All outputs use
the shared `Instruction` contract; CPU-specific facts live in `state_context`,
`targets`, `memory_access` and `evidence`.
"""

from __future__ import annotations

from typing import Any, Mapping

from ... import contracts
from ..base import CpuDecoder, DecodeContext, DecodeFailure
from .opcodes import OPCODES, OpcodeInfo, opcode_table

_IPL_START = 0xFFC0
_IPL_SIZE = 0x40
_ARAM_MASK = 0xFFFF

# SPC700 register window.  $F8/$F9 are not hardware registers; the others are
# timers, communication ports, DSP access or control/test registers.
_HARDWARE: dict[int, tuple[str, str, str]] = {
    0xF0: ("test_register", "undocumented test register", "hardware"),
    0xF1: (
        "control_register",
        "APU control; affects timers, IPL and DSP writes",
        "hardware",
    ),
    0xF2: ("dsp_address", "DSP register address latch", "dsp"),
    0xF3: ("dsp_data", "DSP register data port", "dsp"),
    0xF4: ("cpu_port_0", "CPU/APU communication port 0", "port"),
    0xF5: ("cpu_port_1", "CPU/APU communication port 1", "port"),
    0xF6: ("cpu_port_2", "CPU/APU communication port 2", "port"),
    0xF7: ("cpu_port_3", "CPU/APU communication port 3", "port"),
    0xF8: ("general_purpose_f8", "ordinary RAM in the register window", "ram"),
    0xF9: ("general_purpose_f9", "ordinary RAM in the register window", "ram"),
    0xFA: ("timer_0_target", "timer 0 period/target", "timer"),
    0xFB: ("timer_1_target", "timer 1 period/target", "timer"),
    0xFC: ("timer_2_target", "timer 2 period/target", "timer"),
    0xFD: ("timer_0_counter", "timer 0 output counter", "timer"),
    0xFE: ("timer_1_counter", "timer 1 output counter", "timer"),
    0xFF: ("timer_2_counter", "timer 2 output counter", "timer"),
}


def _state_value(state: Mapping[str, Any], *names: str) -> Any:
    """Fetch a state value by canonical or lowercase spelling."""
    for name in names:
        if name in state:
            return state[name]
    folded = {str(key).lower(): value for key, value in state.items()}
    for name in names:
        if name.lower() in folded:
            return folded[name.lower()]
    return None


def _byte(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DecodeFailure(f"{name} must be an integer byte", details={"name": name})
    if not 0 <= value <= 0xFF:
        raise DecodeFailure(
            f"{name} is outside the byte range", details={"name": name, "value": value}
        )
    return value


def _word(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DecodeFailure(f"{name} must be an integer", details={"name": name})
    if not 0 <= value <= 0xFFFF:
        raise DecodeFailure(
            f"{name} is outside the 16-bit range",
            details={"name": name, "value": value},
        )
    return value


def _signed(value: int) -> int:
    return value - 0x100 if value & 0x80 else value


def _hint(address: int) -> dict[str, Any] | None:
    if _IPL_START <= address <= 0xFFFF:
        return {
            "kind": "ipl",
            "name": "ipl_rom_window",
            "offset": address - _IPL_START,
            "detail": "IPL ROM overlay; execution requires explicit ipl_overlay/ipl_offset",
        }
    if 0xF0 <= address <= 0xFF:
        name, detail, kind = _HARDWARE[address]
        return {"kind": kind, "name": name, "detail": detail}
    return None


def _access(
    address: int,
    access: str,
    *,
    width: int = 1,
    role: str = "operand",
    note: str | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "space": "aram",
        "logical": contracts.hex_addr(address, 4),
        "access": access,
        "width": width,
        "role": role,
    }
    hint = _hint(address)
    if hint is not None:
        entry["memory_hint"] = hint
    if note is not None:
        entry["note"] = note
    return entry


class _Fetcher:
    """Instruction-byte fetcher with ARAM wrapping and IPL overlay support."""

    def __init__(self, context: DecodeContext) -> None:
        self.start = _word(context.address, "address")
        self.data = bytes(context.data)
        self.overlay: bool | bytes = False
        self.ipl_offset: int | None = None
        self.from_ipl = False
        self._ipl_anchor_address: int | None = None
        self._ipl_anchor_offset: int = 0

        raw_overlay = _state_value(context.state, "ipl_overlay")
        raw_offset = _state_value(context.state, "ipl_offset")
        if raw_overlay is not None:
            if isinstance(raw_overlay, bool):
                self.overlay = raw_overlay
            elif isinstance(raw_overlay, (bytes, bytearray, memoryview, list, tuple)):
                overlay = bytes(raw_overlay)
                if len(overlay) != _IPL_SIZE:
                    raise DecodeFailure(
                        "ipl_overlay must contain exactly 64 bytes",
                        details={"length": len(overlay)},
                    )
                self.overlay = overlay
            else:
                raise DecodeFailure("ipl_overlay must be a boolean or 64 bytes")
        if raw_offset is not None:
            self.ipl_offset = _byte(raw_offset, "ipl_offset")
            if self.ipl_offset >= _IPL_SIZE:
                raise DecodeFailure(
                    "ipl_offset must be 0..0x3F",
                    details={"ipl_offset": self.ipl_offset},
                )

    def _validate_ipl(self, address: int) -> None:
        if not (_IPL_START <= address <= 0xFFFF):
            return
        if self.overlay is False:
            raise DecodeFailure(
                "IPL window fetch requires explicit ipl_overlay",
                details={"address": contracts.hex_addr(address, 4)},
                code="ambiguous_processor_state",
            )
        if self.ipl_offset is None:
            raise DecodeFailure(
                "IPL window fetch requires ipl_offset",
                details={"address": contracts.hex_addr(address, 4)},
                code="ambiguous_processor_state",
            )

        if self._ipl_anchor_address is None:
            # First IPL fetch.  When the instruction starts in the IPL window,
            # ipl_offset identifies the context address; otherwise it must
            # identify this first fetched IPL byte.
            anchor = self.start if _IPL_START <= self.start <= 0xFFFF else address
            expected = (anchor - _IPL_START) & 0x3F
            if self.ipl_offset != expected:
                raise DecodeFailure(
                    "ipl_offset does not match the IPL fetch address",
                    details={
                        "address": contracts.hex_addr(anchor, 4),
                        "expected": expected,
                        "ipl_offset": self.ipl_offset,
                    },
                    code="ambiguous_processor_state",
                )
            self._ipl_anchor_address = anchor
            self._ipl_anchor_offset = expected
            return

        if address < self._ipl_anchor_address or address > 0xFFFF:
            raise DecodeFailure(
                "instruction fetch leaves the IPL window",
                details={"address": contracts.hex_addr(address, 4)},
                code="ambiguous_processor_state",
            )
        # Later IPL bytes are derived from the anchor offset; the caller only
        # supplies the offset for context.address (or the first IPL fetch).

    def fetch(self, address: int) -> int:
        address &= _ARAM_MASK
        self._validate_ipl(address)
        if _IPL_START <= address <= 0xFFFF:
            self.from_ipl = True
            if isinstance(self.overlay, bytes):
                return self.overlay[(address - _IPL_START) & 0x3F]
            index = (address - self.start) & _ARAM_MASK
            if index >= len(self.data):
                raise DecodeFailure(
                    "truncated instruction at IPL boundary",
                    details={"address": contracts.hex_addr(address, 4)},
                    code="invalid_instruction_boundary",
                )
            return self.data[index]
        index = (address - self.start) & _ARAM_MASK
        if index >= len(self.data):
            raise DecodeFailure(
                "truncated instruction bytes",
                details={
                    "address": contracts.hex_addr(address, 4),
                    "index": index,
                    "length": len(self.data),
                },
                code="invalid_instruction_boundary",
            )
        return self.data[index]

    def peek(self, address: int) -> int | None:
        """Read an ARAM byte if it is present in the supplied window."""
        address &= _ARAM_MASK
        self._validate_ipl(address)
        if _IPL_START <= address <= 0xFFFF and isinstance(self.overlay, bytes):
            self.from_ipl = True
            return self.overlay[(address - _IPL_START) & 0x3F]
        index = (address - self.start) & _ARAM_MASK
        if index >= len(self.data):
            return None
        return self.data[index]


class _State:
    """Normalised view of the caller-supplied SPC700 register state."""

    def __init__(self, mapping: Mapping[str, Any], pc: int) -> None:
        self.source = mapping
        self.values: dict[str, int] = {}
        self.flags: dict[str, bool] = {}
        self.ambiguous: list[str] = []

        for key, names in (
            ("A", ("A", "a")),
            ("X", ("X", "x")),
            ("Y", ("Y", "y")),
            ("SP", ("SP", "sp")),
            ("PSW", ("PSW", "psw", "P_SW")),
            ("P", ("P", "p", "direct_page")),
        ):
            value = _state_value(mapping, *names)
            if value is not None:
                self.values[key] = _byte(value, key)

        psw = self.values.get("PSW")
        if psw is not None:
            flag_names = ("N", "V", "P", "B", "H", "I", "Z", "C")
            self.flags = {
                name: bool(psw & (1 << index)) for index, name in enumerate(flag_names)
            }
        raw_flags = _state_value(mapping, "flags")
        if isinstance(raw_flags, Mapping):
            for name in ("N", "V", "P", "B", "H", "I", "Z", "C"):
                value = raw_flags.get(name, raw_flags.get(name.lower()))
                if isinstance(value, bool):
                    self.flags[name] = value
        for name in ("N", "V", "P", "B", "H", "I", "Z", "C"):
            value = _state_value(mapping, name)
            if isinstance(value, bool):
                self.flags[name] = value

        raw_dp = _state_value(mapping, "dp")
        self.dp: int | None = None
        if raw_dp is not None:
            self.dp = _word(raw_dp, "dp")
            if self.dp not in (0x0000, 0x0100):
                raise DecodeFailure(
                    "dp must be the direct-page base 0x0000 or 0x0100",
                    details={"dp": contracts.hex_addr(self.dp, 4)},
                    code="ambiguous_processor_state",
                )

        self.pc = pc

    def byte(self, name: str) -> int | None:
        return self.values.get(name)

    def require_byte(self, name: str, mode: str) -> int:
        value = self.values.get(name)
        if value is None:
            self.ambiguous.append(name)
            raise DecodeFailure(
                f"{name} is required to resolve {mode} addressing",
                details={"address_mode": mode, "missing": name},
                code="ambiguous_processor_state",
            )
        return value

    def page(self, mode: str) -> int:
        if self.dp is not None:
            return self.dp
        if "P" in self.values:
            p_value = self.values["P"]
            if p_value in (0, 1):
                return 0x0100 if p_value else 0x0000
            return 0x0100 if p_value & 0x20 else 0x0000
        if "P" in self.flags:
            return 0x0100 if self.flags["P"] else 0x0000
        self.ambiguous.append("P")
        raise DecodeFailure(
            f"P or dp is required to resolve {mode} addressing",
            details={"address_mode": mode},
            code="ambiguous_processor_state",
        )

    def flag(self, name: str) -> bool | None:
        return self.flags.get(name)

    def before(self) -> dict[str, Any]:
        result: dict[str, Any] = {"PC": contracts.hex_addr(self.pc, 4)}
        for name in ("A", "X", "Y", "SP", "PSW", "P"):
            if name in self.values:
                result[name] = self.values[name]
        if self.flags:
            result["flags"] = dict(sorted(self.flags.items()))
        return result


def _direct(page: int, offset: int) -> int:
    return page | (offset & 0xFF)


def _format_operand(name: str, value: Any) -> str:
    if name == "imm8":
        return f"#${int(value):02X}"
    if name in ("dp", "dp_src", "dp_dst"):
        return f"${int(value):02X}"
    if name == "index":
        return str(value)
    if name == "abs16":
        return f"!${int(value):04X}"
    if name == "abs_bit_addr":
        return f"${int(value):04X}"
    if name == "rel8":
        return f"${int(value) & 0xFFFF:04X}"
    if name == "bit":
        return str(int(value))
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return f"${value:02X}"
    return str(value)


class SpcDecoder(CpuDecoder):
    """Decode one SPC700 instruction into the shared instruction contract."""

    cpu = contracts.CPU_SPC

    def opcode_table(self) -> dict[int, dict[str, Any]]:
        return opcode_table()

    def decode(self, context: DecodeContext) -> dict[str, Any]:
        address = _word(context.address, "address")
        fetcher = _Fetcher(context)
        opcode_byte = fetcher.fetch(address)
        info: OpcodeInfo = OPCODES[opcode_byte]
        length = info.length
        raw = bytearray([opcode_byte])
        for index in range(1, length):
            raw.append(fetcher.fetch((address + index) & _ARAM_MASK))
        data = bytes(raw)

        state = _State(context.state, address)
        operands, addresses, targets, extra_access = self._operands(
            info, data, address, state, fetcher
        )
        memory_access = self._memory_access(info, addresses, state, extra_access)
        after = self._state_after(info, data, address, state, addresses, targets)
        evidence = [
            contracts.evidence(
                "static_deduction",
                "spc700-opcode-table",
                detail=f"opcode 0x{opcode_byte:02X} {info.mnemonic}; mode {info.address_mode}",
            )
        ]
        if fetcher.from_ipl:
            evidence.append(
                contracts.evidence(
                    "user_supplied",
                    "context.state.ipl_overlay",
                    detail="instruction fetch used the explicit IPL overlay",
                )
            )

        state_context: dict[str, Any] = {
            "state_before": state.before(),
            "state_after": after,
            "semantic_id": info.semantic_id,
            "category": info.category,
            "operation": info.operation,
            "condition": info.condition,
            "aliases": list(info.aliases),
        }
        if state.ambiguous:
            state_context["ambiguous_state"] = sorted(set(state.ambiguous))

        return contracts.instruction(
            cpu=self.cpu,
            address_value=address,
            raw=data,
            opcode=opcode_byte,
            mnemonic=info.mnemonic,
            operands=[_format_operand(name, value) for name, value in operands],
            address_mode=info.address_mode,
            length=length,
            state_context=state_context,
            effects={
                "flags_read": list(info.flags_read),
                "flags_written": list(info.flags_written),
                "registers_read": list(info.registers_read),
                "registers_written": list(info.registers_written),
                "stack_push": list(info.stack_push),
                "stack_pop": list(info.stack_pop),
            },
            control_flow=info.control_flow,
            targets={
                "resolved": sorted(set(targets["resolved"])),
                "unresolved": sorted(set(targets["unresolved"])),
            },
            memory_access=memory_access,
            disassembly=" ".join(
                [info.mnemonic]
                + [_format_operand(name, value) for name, value in operands]
            )
            if operands
            else info.mnemonic,
            evidence_records=evidence,
        )

    def _operands(
        self,
        info: OpcodeInfo,
        data: bytes,
        address: int,
        state: _State,
        fetcher: _Fetcher,
    ) -> tuple[
        list[tuple[str, Any]],
        dict[str, int | None],
        dict[str, list[str]],
        list[dict[str, Any]],
    ]:
        mode = info.address_mode
        ops: list[tuple[str, Any]] = []
        addresses: dict[str, int | None] = {}
        targets: dict[str, list[str]] = {"resolved": [], "unresolved": []}
        extra: list[dict[str, Any]] = []
        fallthrough = (address + len(data)) & _ARAM_MASK

        def add_op(name: str, value: Any) -> None:
            ops.append((name, value))

        if mode == "implied":
            if info.mnemonic in ("PUSH", "POP"):
                add_op(info.operands[0], info.operands[0])
            if info.mnemonic == "TCALL":
                index = int(info.operands[0])
                add_op("index", index)
                vector = (0xFFDE - 2 * index) & _ARAM_MASK
                addresses["vector"] = vector
                extra.append(
                    _access(vector, "read", role="vector", width=2, note="TCALL vector")
                )
                targets["unresolved"].append(f"word[{contracts.hex_addr(vector, 4)}]")
        elif mode == "imm8":
            value = data[1]
            add_op("imm8", value)
            if info.mnemonic == "PCALL":  # target page FF
                targets["resolved"].append(contracts.hex_addr(0xFF00 | value, 4))
        elif mode == "rel8":
            target = (fallthrough + _signed(data[1])) & _ARAM_MASK
            add_op("rel8", target)
            targets["resolved"].append(contracts.hex_addr(target, 4))
        elif mode == "dp":
            offset = data[1]
            add_op("dp", offset)
            addresses["operand"] = _direct(state.page(mode), offset)
        elif mode == "dp+X":
            offset = data[1]
            add_op("dp", offset)
            addresses["operand"] = _direct(
                state.page(mode), offset + state.require_byte("X", mode)
            )
        elif mode == "dp+Y":
            offset = data[1]
            add_op("dp", offset)
            addresses["operand"] = _direct(
                state.page(mode), offset + state.require_byte("Y", mode)
            )
        elif mode == "dp.bit":
            offset = data[1]
            bit = (info.opcode >> 5) & 0x07
            add_op("dp", offset)
            add_op("bit", bit)
            addresses["operand_bit"] = _direct(state.page(mode), offset)
        elif mode == "dp.bit+rel":
            offset = data[1]
            bit = (info.opcode >> 5) & 0x07
            target = (fallthrough + _signed(data[2])) & _ARAM_MASK
            add_op("dp", offset)
            add_op("bit", bit)
            add_op("rel8", target)
            targets["resolved"].append(contracts.hex_addr(target, 4))
            addresses["operand_bit"] = _direct(state.page(mode), offset)
        elif mode == "dp+rel":
            offset = data[1]
            target = (fallthrough + _signed(data[2])) & _ARAM_MASK
            add_op("dp", offset)
            add_op("rel8", target)
            targets["resolved"].append(contracts.hex_addr(target, 4))
            addresses["operand"] = _direct(state.page(mode), offset)
        elif mode == "dp+X+rel":
            offset = data[1]
            target = (fallthrough + _signed(data[2])) & _ARAM_MASK
            add_op("dp", offset)
            add_op("X", "X")
            add_op("rel8", target)
            targets["resolved"].append(contracts.hex_addr(target, 4))
            addresses["operand"] = _direct(
                state.page(mode), offset + state.require_byte("X", mode)
            )
        elif mode == "abs":
            value = data[1] | (data[2] << 8)
            add_op("abs16", value)
            addresses["operand"] = value
            addresses["operand16"] = value
            if info.mnemonic == "CALL":
                targets["resolved"].append(contracts.hex_addr(value, 4))
        elif mode in ("abs+X", "abs+Y"):
            value = data[1] | (data[2] << 8)
            add_op("abs16", value)
            add_op("X" if mode == "abs+X" else "Y", "X" if mode == "abs+X" else "Y")
            register = "X" if mode == "abs+X" else "Y"
            effective = (value + state.require_byte(register, mode)) & _ARAM_MASK
            addresses["operand"] = effective
            addresses["operand16"] = effective
            if info.mnemonic == "JMP":
                addresses["vector"] = effective
                extra.append(
                    _access(
                        effective,
                        "read",
                        role="vector",
                        width=2,
                        note="indirect JMP vector",
                    )
                )
                low = fetcher.peek(effective)
                high = fetcher.peek((effective + 1) & _ARAM_MASK)
                if low is not None and high is not None:
                    target = low | (high << 8)
                    targets["resolved"].append(contracts.hex_addr(target, 4))
                else:
                    targets["unresolved"].append(
                        f"word[{contracts.hex_addr(effective, 4)}]"
                    )
        elif mode == "abs.bit":
            combined = data[1] | (data[2] << 8)
            bit = (combined >> 13) & 0x07
            effective = combined & 0x1FFF
            add_op("abs_bit_addr", effective)
            add_op("bit", bit)
            addresses["operand_bit"] = effective
        elif mode == "(X)":
            effective = _direct(state.page(mode), state.require_byte("X", mode))
            addresses["operand"] = effective
            addresses["operand_x"] = effective
        elif mode == "(X)+":
            effective = _direct(state.page(mode), state.require_byte("X", mode))
            addresses["operand"] = effective
            addresses["operand_x"] = effective
        elif mode == "(X),(Y)":
            page = state.page(mode)
            addresses["operand_x"] = _direct(page, state.require_byte("X", mode))
            addresses["operand_y"] = _direct(page, state.require_byte("Y", mode))
        elif mode == "[dp+X]":
            offset = data[1]
            add_op("dp", offset)
            add_op("X", "X")
            page = state.page(mode)
            pointer = _direct(page, offset + state.require_byte("X", mode))
            pointer_high = _direct(page, (pointer & 0xFF) + 1)
            addresses["pointer"] = pointer
            extra.append(
                _access(
                    pointer, "read", role="pointer", note="indirect pointer low byte"
                )
            )
            extra.append(
                _access(
                    pointer_high,
                    "read",
                    role="pointer",
                    note="indirect pointer high byte",
                )
            )
            low = fetcher.peek(pointer)
            high = fetcher.peek(pointer_high)
            if low is not None and high is not None:
                addresses["operand"] = low | (high << 8)
                addresses["operand16"] = addresses["operand"]
            else:
                addresses["operand"] = None
                targets["unresolved"].append(f"word[{contracts.hex_addr(pointer, 4)}]")
        elif mode == "[dp]+Y":
            offset = data[1]
            add_op("dp", offset)
            add_op("Y", "Y")
            page = state.page(mode)
            pointer = _direct(page, offset)
            pointer_high = _direct(page, offset + 1)
            addresses["pointer"] = pointer
            extra.append(
                _access(
                    pointer, "read", role="pointer", note="indirect pointer low byte"
                )
            )
            extra.append(
                _access(
                    pointer_high,
                    "read",
                    role="pointer",
                    note="indirect pointer high byte",
                )
            )
            low = fetcher.peek(pointer)
            high = fetcher.peek(pointer_high)
            if low is not None and high is not None:
                effective = (
                    (low | (high << 8)) + state.require_byte("Y", mode)
                ) & _ARAM_MASK
                addresses["operand"] = effective
                addresses["operand16"] = effective
            else:
                addresses["operand"] = None
                targets["unresolved"].append(
                    f"word[{contracts.hex_addr(pointer, 4)}]+Y"
                )
        elif mode == "dp,dp":
            src_offset, dst_offset = data[1], data[2]
            add_op("dp_src", src_offset)
            add_op("dp_dst", dst_offset)
            page = state.page(mode)
            addresses["operand_src"] = _direct(page, src_offset)
            addresses["operand_dst"] = _direct(page, dst_offset)
        elif mode == "dp,imm8":
            imm, dst_offset = data[1], data[2]
            add_op("imm8", imm)
            add_op("dp_dst", dst_offset)
            addresses["operand_dst"] = _direct(state.page(mode), dst_offset)
        else:  # pragma: no cover - table validation prevents unknown modes
            raise DecodeFailure(
                f"unsupported SPC700 address mode: {mode}",
                details={"address_mode": mode},
                code="internal_error",
            )

        if info.mnemonic == "DBNZ" and mode == "implied":
            target = (fallthrough + _signed(data[1])) & _ARAM_MASK
            add_op("Y", "Y")
            add_op("rel8", target)
            targets["resolved"].append(contracts.hex_addr(target, 4))
        if info.control_flow == "halt":
            targets["unresolved"].append("clocked halt until reset")

        return ops, addresses, targets, extra

    def _memory_access(
        self,
        info: OpcodeInfo,
        addresses: dict[str, int | None],
        state: _State,
        extra: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        roles: dict[str, tuple[str, int]] = {
            "operand": ("read_write", 1),
            "operand16": ("read_write", 2),
            "operand_bit": ("read_write", 1),
            "operand_src": ("read", 1),
            "operand_dst": ("write", 1),
            "operand_x": ("read_write", 1),
            "operand_y": ("read", 1),
        }
        for key in info.memory_reads:
            address = addresses.get(key)
            if address is None:
                continue
            access, width = roles.get(key, ("read", 1))
            if access in ("write", "read_write"):
                access = "read"
            result.append(_access(address, access, width=width, role=key))
        for key in info.memory_writes:
            address = addresses.get(key)
            if address is None:
                continue
            access, width = roles.get(key, ("write", 1))
            if access in ("read", "read_write"):
                access = "write"
            result.append(_access(address, access, width=width, role=key))

        result.extend(extra)
        result.extend(self._stack_access(info, state))
        return result

    @staticmethod
    def _stack_access(info: OpcodeInfo, state: _State) -> list[dict[str, Any]]:
        if not info.stack_push and not info.stack_pop:
            return []
        sp = state.byte("SP")
        result: list[dict[str, Any]] = []
        for index, name in enumerate(info.stack_push):
            item: dict[str, Any] = {
                "space": "stack",
                "access": "write",
                "width": 1,
                "role": "stack",
                "value": name,
                "slot": f"push{index}",
            }
            if sp is not None:
                item["logical"] = contracts.hex_addr(0x0100 | ((sp - index) & 0xFF), 4)
            result.append(item)
        for index, name in enumerate(info.stack_pop):
            item = {
                "space": "stack",
                "access": "read",
                "width": 1,
                "role": "stack",
                "value": name,
                "slot": f"pop{index}",
            }
            if sp is not None:
                item["logical"] = contracts.hex_addr(0x0100 | ((sp + index) & 0xFF), 4)
            result.append(item)
        return result

    @staticmethod
    def _state_after(
        info: OpcodeInfo,
        data: bytes,
        address: int,
        state: _State,
        addresses: dict[str, int | None],
        targets: dict[str, list[str]],
    ) -> dict[str, Any]:
        after = state.before()
        fallthrough = (address + len(data)) & _ARAM_MASK
        pc: Any = contracts.hex_addr(fallthrough, 4)
        if info.control_flow == "unconditional_branch":
            if targets["resolved"]:
                pc = targets["resolved"][0]
            else:
                pc = {"options": [], "unresolved": list(targets["unresolved"])}
        elif info.control_flow == "conditional_branch":
            taken = _branch_taken(info.mnemonic, state)
            options = [contracts.hex_addr(fallthrough, 4)] + list(targets["resolved"])
            if taken is None:
                pc = {
                    "options": sorted(set(options)),
                    "condition": info.condition,
                    "resolved": None,
                }
            elif taken:
                pc = targets["resolved"][0] if targets["resolved"] else fallthrough
            else:
                pc = contracts.hex_addr(fallthrough, 4)
        elif info.control_flow in ("call", "interrupt"):
            pc = {
                "options": list(targets["resolved"]),
                "unresolved": list(targets["unresolved"]),
                "return": contracts.hex_addr(fallthrough, 4),
            }
        elif info.control_flow == "return":
            pc = {
                "options": [],
                "unresolved": ["top of stack"],
                "note": "runtime stack value",
            }
        elif info.control_flow == "halt":
            pc = {"options": [], "unresolved": list(targets["unresolved"])}

        after["PC"] = pc
        updates = _register_updates(info, data, state, addresses)
        for key, value in updates.items():
            after[key] = value
        return after


def _branch_taken(mnemonic: str, state: _State) -> bool | None:
    """Evaluate flag branches from supplied flags; memory/register tests stay None."""
    tests = {
        "BPL": ("N", False),
        "BMI": ("N", True),
        "BVC": ("V", False),
        "BVS": ("V", True),
        "BCC": ("C", False),
        "BCS": ("C", True),
        "BNE": ("Z", False),
        "BEQ": ("Z", True),
    }
    test = tests.get(mnemonic)
    if test is None:
        return None
    flag, expected = test
    value = state.flag(flag)
    if value is None:
        return None
    return value is expected


def _register_updates(
    info: OpcodeInfo,
    data: bytes,
    state: _State,
    addresses: dict[str, int | None],
) -> dict[str, Any]:
    updates: dict[str, Any] = {}
    mnemonic = info.mnemonic
    a = state.byte("A")
    x = state.byte("X")
    y = state.byte("Y")
    sp = state.byte("SP")

    if info.control_flow == "call":
        if sp is not None:
            updates["SP"] = (sp - 2) & 0xFF
    elif info.control_flow in ("interrupt",):
        if sp is not None:
            updates["SP"] = (sp - 3) & 0xFF
    elif info.control_flow == "return":
        if sp is not None:
            updates["SP"] = (sp + (3 if mnemonic == "RETI" else 2)) & 0xFF

    if mnemonic == "PUSH" and sp is not None:
        updates["SP"] = (sp - 1) & 0xFF
    elif mnemonic == "POP" and sp is not None:
        updates["SP"] = (sp + 1) & 0xFF

    if "SP" in info.registers_written:
        if mnemonic == "MOV" and info.note == "SP <- X" and x is not None:
            updates["SP"] = x
    if (
        "X" in info.registers_written
        and mnemonic == "MOV"
        and info.note == "X <- SP"
        and sp is not None
    ):
        updates["X"] = sp

    if mnemonic in ("INC", "DEC") and info.address_mode == "implied":
        target = info.note.split(" ")[0] if info.note else "A"
        value = state.byte(target)
        if value is not None:
            updates[target] = (value + (1 if mnemonic == "INC" else -1)) & 0xFF
    if mnemonic == "DBNZ" and info.address_mode == "implied" and y is not None:
        updates["Y"] = (y - 1) & 0xFF

    if mnemonic == "MOV" and info.address_mode == "(X)+" and x is not None:
        updates["X"] = (x + 1) & 0xFF

    if mnemonic in ("CLRP", "SETP"):
        value = 0 if mnemonic == "CLRP" else 1
        psw = state.byte("PSW")
        if psw is not None:
            updates["PSW"] = (psw & ~(1 << 5)) | (value << 5)
        updates["P"] = value << 5
    elif mnemonic == "BRK":
        psw = state.byte("PSW")
        if psw is not None:
            updates["PSW"] = (psw | (1 << 4)) & ~(1 << 2)
    elif mnemonic == "POP" and "PSW" in info.stack_pop:
        updates["PSW"] = None
        updates["P"] = None

    if mnemonic in (
        "MOV",
        "ADDW",
        "SUBW",
        "INCW",
        "DECW",
        "MUL",
        "DIV",
        "DAA",
        "DAS",
        "XCN",
    ):
        # Register results depend on operand bytes not supplied by the decoder.
        for name in info.registers_written:
            if name == "YA":
                updates.setdefault("YA", None)
            elif name in ("A", "X", "Y"):
                updates.setdefault(name, None)

    if (
        a is not None
        and mnemonic in ("ASL", "LSR", "ROL", "ROR")
        and info.address_mode == "implied"
    ):
        updates["A"] = None
    if mnemonic in ("POP",) and info.operands and isinstance(info.operands[0], str):
        register = info.operands[0]
        if register in ("A", "X", "Y", "PSW"):
            updates[register] = None

    return updates
