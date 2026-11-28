# A5 report — SNES cartridge detection and address translation

**Agent:** A5  
**Repository:** `/home/budgeg/build/mesen-mcp`  
**Owned files:**

- `src/mesen_re/mapping/__init__.py`
- `src/mesen_re/mapping/model.py`
- `src/mesen_re/mapping/header.py`
- `src/mesen_re/mapping/rules.py`
- `src/mesen_re/mapping/verified.py`
- `tests/unit/test_mapping.py`
- `docs/agents/A5-report.md`

Shared contract, error, architecture and documentation files were read but not
modified. No ROM, emulator binary, save data or extracted game asset was added.
All changes are uncommitted.

## 1. Public interfaces

All functions return plain contract-style dictionaries or lists, not
`ToolResult` wrappers. Invalid caller arguments raise
`mesen_re.errors.AnalysisError`; unresolved addresses are returned as records
with a structured `error` field.

### `detect_cartridge(rom_bytes, override=None, *, verified_mapping=None) -> dict`

Returns a `Cartridge` record with `schema`, `schema_version`, `mapper`,
`map_mode`, `speed`, `copier_header`, `header_offset`, `header`, `rom_size`,
`sram_size`, `wram_size`, `aram_size`, `chip`, `mapping_source`, `supported`,
`mapping_status`, `unsupported_reason`, `error`, `limitations`, `evidence` and
`verified_mapping`.

`override` accepts `mapper`/`map_mode`/`mapping_mode`, `copier_header`,
`header_offset`, `rom_size`, `sram_size`, `chip`/`enhancement_chip`, `speed` and
`verified_mapping`. Explicit overrides set `mapping_source='user_override'` and
add `user_supplied` evidence. `header_offset` is supplied as an absolute file
offset and is stored relative to PRG ROM after any copier prefix is removed.
`verified_mapping` may also be passed as a keyword; verified metadata wins and
sets `mapping_source='verified_emulator'`.

### `build_memory_map(cart) -> list[dict]`

Returns contract `MemoryRegion` records for PRG ROM windows, SRAM, WRAM,
hardware registers, expansion I/O, ARAM and physical regions. Each record
carries `name`, `cpu`, `start`, `end`, `space`, `aliases`, `hardware`,
`mapping_source`, `note`, `schema` and `schema_version`. Unsupported
cartridges return `[]`.

### `translate(cart, address, direction='logical_to_physical', *, region=None, cpu=None) -> dict`

Returns a contract `Address` record. `address` accepts an integer, a `0x...`
string, or a prefixed form such as `prg_rom:0x008000`, `spc:0x1234`,
`sram:0x6000`, `registers:0x2140` or `expansion:0x4400`. Supported prefixes map
to regions `prg_rom`, `wram`, `sram`, `hardware_registers`, `expansion_bus`,
`aram`; `snes`/`cpu` select the CPU without forcing a region. Directions are
`logical_to_physical` and `physical_to_logical`.

Aliases are the complete applicable logical aliases derived from the same
window wiring. A physical offset that maps to several regions returns
`unresolved_target` with candidate details instead of a silent choice; callers
can add `region=` or a prefix to disambiguate.

### `translate_range(cart, start, end, direction='logical_to_physical', *, max_items=256, region=None) -> dict`

Translates an inclusive range into an `AddressRange` record with `items`,
`count`, `mapped`, `start`, `end`, `direction`, `schema` and `schema_version`.
Ranges larger than `max_items` (1–4096) return `resource_limit_exceeded`; any
unmapped member sets `mapped=False` and reports the first structured error with
its index.

### `verified_mapping(cart, metadata) -> dict`

Returns a **copy** of `cart` with emulator-supplied metadata applied. It never
mutates the input. Metadata keys mirror `detect_cartridge`'s verified support
and may include explicit `regions`/`windows`:

```text
regions: [
  {name, region, cpu, space, start, end, physical_base,
   remove_mask, keep_mask, size, hardware, note}
]
```

`remove_mask` uses bsnes bit-compression semantics; `keep_mask` is a direct
bit-clear mask for simple bus mirrors. Exported helpers include `Window`,
`reduce_address`, `mirror_address`, `inverse_reduce`, `mirror_preimages`,
`normalize_mapper`, `normalize_chip`, `parse_size`,
`normalize_verified_mapping`, `windows_for_cart` and `windows_from_verified`.

## 2. Detection and mapping rules

Internal-header candidate sites are `0x7FC0` (LoROM), `0xFFC0` (HiROM),
`0x407FC0` (ExLoROM) and `0x40FFC0` (ExHiROM), each also checked behind an
optional 512-byte copier prefix. Candidate scoring uses checksum-complement
agreement, printable title bytes, reset vector, expected site and declared ROM
size. A copier prefix is a disclosed heuristic, never silently folded into PRG
ROM offsets.

Makeup-byte low nibbles map as follows: `0x20` LoROM, `0x21` HiROM, `0x25`
ExHiROM, `0x35` fast ExHiROM. `0x22` (S-DD1), `0x23` (SA-1) and `0x2A`
(SPC7110) select their base address mode for description, but the detected
chip makes the cartridge explicitly unsupported. ExLoROM is recognised from a
LoROM makeup byte at `0x407FC0`; ExHiROM from a HiROM makeup byte at
`0x40FFC0` or makeup mode `0x05`/`0x15`.

Address reduction mirrors bsnes `Bus::reduce` / `Bus::mirror`: set bits in
`remove_mask` are **removed and upper bits compressed**, not merely cleared.
Aliases are derived by inverting that reduction and mirroring, so they are not
a hand-maintained lookup table.

| Mapper | Window rule | Representative translations |
| --- | --- | --- |
| LoROM | `remove_mask=0x8000`; banks `00-7D`/`80-FF:8000-FFFF`; mirror through declared size | `0x008000→0x0`, `0x408000→0x200000`, `0x808000→0x0`, `0xC08000→0x200000` for a 4 MiB ROM |
| HiROM | no ROM-bit removal; banks `00-3F`/`80-BF:8000-FFFF` and full banks `40-7D`/`C0-FF` | `0x008000→0x8000`, `0x808000→0x8000`, `0xC00000→0x400000` |
| ExLoROM | `remove_mask=0x808000`; banks `00-7D` base `0x400000`, banks `80-FF` base `0` | `0x008000→0x400000`, `0x408000→0x600000`, `0x808000→0x0` |
| ExHiROM | banks `00-7D` base `0x400000`; banks `80-FF` `remove_mask=0xC00000`, base `0` | `0x008000→0x408000`, `0x408000→0x408000`, `0xC00000→0x0` |

Generic system windows cover the two 64 KiB WRAM banks `7E`/`7F`, the 8 KiB
system-bank WRAM mirror, PPU/APU and CPU/DMA register mirrors, the expansion
I/O window and separate SPC700 ARAM (`cpu='spc'`). SRAM windows follow the
LoROM/ExLoROM or HiROM bank conventions and mirror through the declared SRAM
size.

## 3. Chip handling and evidence

Only `chip='none'` is supported. Identification covers DSP-n, Super FX/GSU,
OBC1, SA-1, S-DD1, S-RTC, BS-X/Satellaview, Super Game Boy, SPC7110,
ST010/ST011, ST018, CX4, Sufami Turbo and an explicit `unknown` bucket using
the chipset byte, map mode, subtype byte, serial marker and
`BANDAI SFC-ADX` signature.

Any enhancement chip sets `supported=False`, `mapping_status='unsupported'`,
`unsupported_reason` and a structured `unsupported_cartridge_mapping` error.
`build_memory_map()` returns `[]` and `translate()` returns an `Address`
record with that error and no `physical` field. There is no fallback that
silently treats a chipped cart as plain LoROM or HiROM.

Evidence attribution follows `docs/CONTRACTS.md`:

| Source | Evidence kind |
| --- | --- |
| Internal header bytes, vectors, checksum | `static_deduction` |
| Copier prefix inference | `heuristic` |
| Caller overrides | `user_supplied` |
| Verified emulator metadata | `emulator_metadata` |

`mapping_source` is one of `header_inferred`, `user_override`,
`verified_emulator` or `unknown` and is copied into every emitted contract
record. Structured error codes used here are `unsupported_cartridge_mapping`,
`unmapped_address`, `unresolved_target` and `resource_limit_exceeded`; invalid
input types, unknown regions/CPUs/directions and out-of-range sizes raise
`AnalysisError` with `invalid_arguments`.

Mesen does not expose a dedicated mapping endpoint in this server, so verified
metadata is caller-supplied rather than fetched. When supplied, it replaces
header-inferred mapper, chip, sizes, speed and copier state and can replace the
whole window set. Explicit regions are retained for later translation and are
never mixed with inferred windows.

## 4. Tests

`tests/unit/test_mapping.py` contains 24 synthetic-header tests and uses no
copyrighted ROM data. Coverage includes:

- bsnes-compatible reduction/mirroring helpers and `Window` bounds;
- LoROM/HiROM/ExLoROM/ExHiROM detection, fast mode and copier-prefix handling;
- explicit overrides, invalid inputs and direct header offsets;
- identification and fail-closed handling of enhancement chips;
- `MemoryRegion` records and aliases;
- bidirectional translation for ROM, WRAM, SRAM-adjacent, register, expansion
  and ARAM regions, including prefix syntax;
- ambiguous and unmapped addresses, bounded ranges and resource limits;
- verified metadata winning over the header, explicit verified regions,
  non-mutation, and metadata validation.

## 5. Validation

Executed in the shared tree:

- `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -m unittest tests.unit.test_mapping -v` — **24 tests OK**.
- `.venv/bin/ruff check src/mesen_re/mapping tests/unit/test_mapping.py` — **clean**.
- `.venv/bin/ruff check --select E4,E7,E9,F src/mesen_re/mapping tests/unit/test_mapping.py` — **clean**.
- `make lint` — **clean**.
- `make unit-test` — **219 tests OK** at the time of the run (whole shared tree).
- Targeted coverage over `src/mesen_re/mapping`: `header.py` **93.95%**,
  `model.py` **97.86%**, `rules.py` **94.93%**, `verified.py` **98.92%**, total
  **95.83%**.
- `make coverage` — **failed the repository-wide `fail_under=91` gate** at
  **87.26%**. A5 files were all at or above 93.95%; the shortfall comes from
  out-of-scope modules such as `src/mesen_re/ir/*`, `src/mesen_re/analysis/*`
  and `src/mesen_re/trace/*`. Those files were not modified.

## 6. Limitations and handoffs

- **A0/A10:** no contract or error file was changed. Tool schemas should accept
  an optional cartridge record or verified mapping and pass through `Address`
  and `MemoryRegion` records unchanged.
- **A6:** `build_memory_map()` and `translate()` can be called with the
  returned `Cartridge` record. Consumers must respect `supported=False` and
  structured errors instead of assuming LoROM.
- **Mesen integration:** no mapping endpoint is available in this server today.
  Callers with authoritative mapping data should pass `verified_mapping` and
  label its source; it is not independently proven here.
- Header inference remains heuristic for unusual boards and copier prefixes.
  ExLoROM is an unofficial map and is flagged with a limitation because
  board-specific mirroring can differ.
- BigLoROM/SpecialLoROM variants above 4 MiB are explicitly limited, not
  guessed. Enhancement-chip bus decoding is not implemented.
- Hardware register and expansion windows model address decoding at bank level;
  they do not emulate register side effects or board-specific mapping chips.
- `physical_to_logical` is intentionally non-unique. Callers must use the
  returned candidate list or supply a region/CPU prefix; no arbitrary winner is
  chosen.

## 7. References checked

- <https://snes.nesdev.org/wiki/Memory_map>
- <https://snes.nesdev.org/wiki/ROM_header>
- <https://snes.nesdev.org/wiki/ROM_file_formats>
- <https://problemkaputt.de/fullsnes.htm>
- <https://en.wikibooks.org/wiki/Super_NES_Programming/SNES_memory_map>
- bsnes `target-bsnes/resource/system/boards.bml` and
  `bsnes/sfc/memory/memory-inline.hpp` (<https://github.com/bsnes-emu/bsnes>)
