"""Synthetic-header tests for SNES cartridge detection and address translation.

No copyrighted ROM images are used: each test builds only the minimal bytes
needed for a valid internal header and reset vector.
"""

from __future__ import annotations

import unittest

from mesen_re.contracts import hex_addr
from mesen_re.errors import AnalysisError
from mesen_re.mapping import (
    Window,
    build_memory_map,
    detect_cartridge,
    inverse_reduce,
    mirror_address,
    normalize_chip,
    normalize_mapper,
    normalize_verified_mapping,
    parse_size,
    reduce_address,
    translate,
    translate_range,
    verified_mapping,
)
from mesen_re.mapping.header import _best_header, _header_at, _size_code
from mesen_re.mapping.model import mirror_preimages
from mesen_re.mapping.verified import windows_from_verified


def make_rom(
    site: int = 0x7FC0,
    *,
    makeup: int = 0x20,
    chipset: int = 0x00,
    rom_code: int = 8,
    ram_code: int = 0,
    size: int | None = None,
    prefix: int = 0,
    subtype: int | None = None,
    serial: bytes | None = None,
    signature: bytes | None = None,
    checksum: int = 0x1234,
    reset_vector: int = 0x8000,
) -> bytes:
    """Build a deterministic ROM with one internal header at ``prefix + site``."""
    total = max(size or 0, site + 0x40 + prefix)
    data = bytearray(total)
    if signature:
        data[prefix : prefix + len(signature)] = signature
    if serial:
        data[prefix + site - 0x0E : prefix + site - 0x0A] = serial
    if subtype is not None:
        data[prefix + site - 1] = subtype
    offset = prefix + site
    data[offset : offset + 0x15] = b"TEST".ljust(0x15, b" ")
    data[offset + 0x15] = makeup
    data[offset + 0x16] = chipset
    data[offset + 0x17] = rom_code
    data[offset + 0x18] = ram_code
    data[offset + 0x1C : offset + 0x1E] = (checksum ^ 0xFFFF).to_bytes(2, "little")
    data[offset + 0x1E : offset + 0x20] = checksum.to_bytes(2, "little")
    data[offset + 0x3E : offset + 0x40] = reset_vector.to_bytes(2, "little")
    return bytes(data)


class TestModelHelpers(unittest.TestCase):
    def test_reduce_matches_bsnes_bit_compression(self) -> None:
        self.assertEqual(reduce_address(0x408000, 0x8000), 0x200000)
        self.assertEqual(reduce_address(0xC08000, 0x8000), 0x600000)
        self.assertEqual(reduce_address(0xC00000, 0xC00000), 0)
        self.assertEqual(reduce_address(0x408000, 0x808000), 0x200000)

    def test_mirror_and_inverse_reduce(self) -> None:
        self.assertEqual(mirror_address(0x600000, 0x400000), 0x200000)
        self.assertEqual(mirror_address(0x3FFF, 0x2000), 0x1FFF)
        self.assertEqual(mirror_address(0x100, 0), 0)
        self.assertIn(0x6000, inverse_reduce(0, 0xE000))
        self.assertIn(0x8000, inverse_reduce(0, 0x8000))
        self.assertEqual(inverse_reduce(0x1234, 0), [0x1234])

    def test_mirror_edge_cases_and_size_parser_failures(self) -> None:
        self.assertEqual(mirror_address(0x1000000, 1), 0)
        self.assertEqual(mirror_address(0x1000, 0x3000), 0x1000)
        self.assertIn(0, mirror_preimages(0, 0x3000))
        self.assertIsNone(parse_size("not-a-number"))
        self.assertIsNone(parse_size(None))

    def test_window_physical_and_bounds(self) -> None:
        window = Window(
            "lorom", "prg_rom", "snes", "logical", 0, 1, 0x8000, 0xFFFF,
            remove_mask=0x8000, size=0x40000,
        )
        self.assertEqual(window.physical(0x008000), 0)
        self.assertEqual(window.physical(0x018000), 0x8000)
        self.assertIsNone(window.physical(0x007FFF))
        self.assertFalse(window.contains(0x1000000))

    def test_normalizers_and_size_parser(self) -> None:
        self.assertEqual(normalize_mapper("mode-20"), "LoROM")
        self.assertEqual(normalize_mapper(0x25), "ExHiROM")
        self.assertIsNone(normalize_mapper(True))
        self.assertEqual(normalize_chip("Super_FX"), "gsu")
        self.assertEqual(normalize_chip("Satellaview"), "bsx")
        self.assertIsNone(normalize_chip(12))
        self.assertEqual(parse_size("0x2000"), 0x2000)
        self.assertIsNone(parse_size("-1"))
        self.assertEqual(_size_code(0), 0)


class TestHeaderDetection(unittest.TestCase):
    def test_lorom_and_hirom_headers(self) -> None:
        for site, makeup, mapper, physical in (
            (0x7FC0, 0x20, "LoROM", 0x7FC0),
            (0xFFC0, 0x21, "HiROM", 0xFFC0),
        ):
            with self.subTest(mapper=mapper):
                cart = detect_cartridge(make_rom(site, makeup=makeup))
                self.assertEqual(cart["mapper"], mapper)
                self.assertEqual(cart["header_offset"], physical)
                self.assertTrue(cart["supported"])
                self.assertEqual(cart["rom_size"], 0x40000)
                self.assertEqual(cart["mapping_source"], "header_inferred")
                self.assertEqual(cart["speed"], "slow")

    def test_ex_headers_and_fast_mode(self) -> None:
        lorom = detect_cartridge(
            make_rom(0x407FC0, makeup=0x20, size=0x420000),
            {"rom_size": 0x800000},
        )
        hirom = detect_cartridge(
            make_rom(0x40FFC0, makeup=0x35, size=0x420000),
            {"rom_size": 0x800000},
        )
        self.assertEqual(lorom["mapper"], "ExLoROM")
        self.assertEqual(hirom["mapper"], "ExHiROM")
        self.assertEqual(hirom["speed"], "fast")
        self.assertIn("unofficial", " ".join(lorom["limitations"]))

    def test_copier_header_autodetected_and_overridden(self) -> None:
        data = make_rom(prefix=0x200)
        detected = detect_cartridge(data)
        self.assertTrue(detected["copier_header"])
        self.assertEqual(detected["header_offset"], 0x7FC0)
        self.assertIn("copier prefix", " ".join(detected["limitations"]))

        explicit = detect_cartridge(data, {"copier_header": True})
        self.assertEqual(explicit["mapping_source"], "user_override")
        self.assertEqual(explicit["header_offset"], 0x7FC0)

        by_offset = detect_cartridge(data, {"header_offset": 0x81C0})
        self.assertTrue(by_offset["copier_header"])
        self.assertEqual(by_offset["header_offset"], 0x7FC0)

        direct = detect_cartridge(make_rom(site=0x8200), {"header_offset": 0x8200})
        self.assertEqual(direct["header_offset"], 0x8200)

    def test_header_scoring_helpers(self) -> None:
        data = make_rom()
        self.assertIsNotNone(_header_at(data, 0x7FC0))
        self.assertIsNone(_header_at(data, 0x7FBF))
        self.assertEqual(_best_header(data, 0)["score"] > 0, True)
        self.assertIsNone(_best_header(b"\x00" * 0x100, 0))

    def test_explicit_override_without_header(self) -> None:
        cart = detect_cartridge(
            bytes(0x10000),
            {
                "mapper": "HiROM",
                "chip": "plain",
                "rom_size": "0x8000",
                "sram_size": 0x2000,
                "speed": "fast",
            },
        )
        self.assertEqual(cart["mapper"], "HiROM")
        self.assertTrue(cart["supported"])
        self.assertEqual(cart["speed"], "fast")
        self.assertEqual(cart["sram_size"], 0x2000)
        self.assertEqual(cart["mapping_source"], "user_override")

    def test_unsupported_chip_is_structured(self) -> None:
        cart = detect_cartridge(make_rom(makeup=0x23, chipset=0x31))
        self.assertEqual(cart["chip"], "sa1")
        self.assertFalse(cart["supported"])
        self.assertEqual(cart["mapping_status"], "unsupported")
        self.assertEqual(cart["error"]["code"], "unsupported_cartridge_mapping")
        self.assertEqual(build_memory_map(cart), [])
        result = translate(cart, 0x008000)
        self.assertEqual(result["error"]["code"], "unsupported_cartridge_mapping")
        self.assertNotIn("physical", result)

    def test_chip_identification(self) -> None:
        cases = (
            ({"chipset": 0x03}, "dsp"),
            ({"chipset": 0x10}, "gsu"),
            ({"chipset": 0x30}, "sa1"),
            ({"chipset": 0x40}, "sdd1"),
            ({"chipset": 0x50}, "srtc"),
            ({"chipset": 0xE5}, "bsx"),
            ({"chipset": 0xF0, "subtype": 0x10}, "cx4"),
            ({"makeup": 0x2A, "site": 0xFFC0}, "spc7110"),
            ({"signature": b"BANDAI SFC-ADX"}, "sufami_turbo"),
            ({"serial": b"ZBS1"}, "bsx"),
        )
        for options, expected in cases:
            with self.subTest(expected=expected):
                site = options.pop("site", 0x7FC0)
                cart = detect_cartridge(make_rom(site, **options))
                self.assertEqual(cart["chip"], expected)
                self.assertFalse(cart["supported"])

    def test_invalid_inputs(self) -> None:
        for args, kwargs in (
            ((b"",), {}),
            (("not bytes",), {}),
            ((b"\x00" * 0x100,), {"override": []}),
            ((b"\x00" * 0x100,), {"override": {"mapper": "nope"}}),
            ((b"\x00" * 0x100,), {"override": {"chip": 3}}),
            ((b"\x00" * 0x100,), {"override": {"copier_header": 1}}),
            ((b"\x00" * 0x100,), {"override": {"header_offset": 0x100}}),
            ((b"\x00" * 0x100,), {"override": {"speed": "turbo"}}),
            ((make_rom(),), {"verified_mapping": []}),
        ):
            with self.subTest(args=args, kwargs=kwargs), self.assertRaises(
                AnalysisError
            ):
                detect_cartridge(*args, **kwargs)


class TestTranslation(unittest.TestCase):
    def cart(self, **options: object) -> dict:
        return detect_cartridge(make_rom(**options))

    def test_memory_map_records(self) -> None:
        cart = self.cart(ram_code=3)
        records = build_memory_map(cart)
        self.assertTrue(records)
        self.assertTrue(all(item["schema"] == "MemoryRegion" for item in records))
        self.assertTrue(
            all(item["mapping_source"] == "header_inferred" for item in records)
        )
        names = {item["name"] for item in records}
        self.assertTrue(
            {
                "lorom_low_banks",
                "lorom_fast_banks",
                "sram_system_window",
                "wram_full_bank_7e",
                "ppu_apu_registers",
                "expansion_io",
                "aram",
                "prg_rom_physical",
            }.issubset(names)
        )
        first = records[0]
        self.assertIn("0x808000", first.get("aliases", []))
        hardware = next(item for item in records if item["name"] == "ppu_apu_registers")
        self.assertTrue(hardware["hardware"])

    def test_lorom_translation_and_aliases(self) -> None:
        cart = detect_cartridge(make_rom(size=0x400000, rom_code=12))
        expected = {
            0x008000: 0x000000,
            0x408000: 0x200000,
            0x808000: 0x000000,
            0xC08000: 0x200000,
        }
        for logical, physical in expected.items():
            with self.subTest(logical=hex(logical)):
                record = translate(cart, logical)
                self.assertEqual(record["physical"], hex_addr(physical))
                self.assertEqual(record["region"], "prg_rom")
                self.assertEqual(record["mapping_source"], "header_inferred")
        record = translate(cart, 0x008000)
        self.assertIn("0x808000", record["aliases"])
        reverse = translate(cart, 0x200000, "physical_to_logical", region="prg_rom")
        self.assertEqual(reverse["logical"], "0x408000")
        self.assertIn("0xC08000", reverse["aliases"] + [reverse["logical"]])

    def test_hirom_translation(self) -> None:
        cart = detect_cartridge(
            make_rom(0xFFC0, makeup=0x21), {"rom_size": 0x800000}
        )
        for logical, physical in (
            (0x008000, 0x008000),
            (0x808000, 0x008000),
            (0x408000, 0x408000),
            (0xC00000, 0x400000),
        ):
            with self.subTest(logical=hex(logical)):
                self.assertEqual(
                    translate(cart, logical)["physical"], hex_addr(physical)
                )

    def test_ex_rom_translation(self) -> None:
        exlorom = detect_cartridge(
            make_rom(0x407FC0, size=0x420000), {"rom_size": 0x800000}
        )
        self.assertEqual(translate(exlorom, 0x008000)["physical"], "0x400000")
        self.assertEqual(translate(exlorom, 0x408000)["physical"], "0x600000")
        self.assertEqual(translate(exlorom, 0x808000)["physical"], "0x0")

        exhirom = detect_cartridge(
            make_rom(0x40FFC0, makeup=0x25, size=0x420000),
            {"rom_size": 0x800000},
        )
        self.assertEqual(translate(exhirom, 0x008000)["physical"], "0x408000")
        self.assertEqual(translate(exhirom, 0x408000)["physical"], "0x408000")
        self.assertEqual(translate(exhirom, 0xC00000)["physical"], "0x0")

    def test_system_regions_and_address_prefixes(self) -> None:
        cart = self.cart()
        for logical, physical, region in (
            (0x7E0000, 0x000000, "wram"),
            (0x7F1234, 0x11234, "wram"),
            (0x001000, 0x001000, "wram"),
            (0x002140, 0x002140, "hardware_registers"),
            (0x802140, 0x002140, "hardware_registers"),
            (0x004400, 0x004400, "expansion_bus"),
        ):
            with self.subTest(logical=hex(logical)):
                record = translate(cart, logical)
                self.assertEqual(record["physical"], hex_addr(physical))
                self.assertEqual(record["region"], region)
        spc = translate(cart, "spc:0x1234")
        self.assertEqual(spc["cpu"], "spc")
        self.assertEqual(spc["region"], "aram")
        self.assertEqual(spc["physical"], "0x1234")
        self.assertEqual(
            translate(cart, "prg_rom:0x008000")["region"], "prg_rom"
        )
        reverse = translate(cart, "spc:0x1234", "physical_to_logical")
        self.assertEqual(reverse["logical"], "0x1234")

    def test_ambiguous_unmapped_and_invalid_requests(self) -> None:
        cart = self.cart()
        ambiguous = translate(cart, 0, "physical_to_logical")
        self.assertEqual(ambiguous["error"]["code"], "unresolved_target")
        self.assertGreater(len(ambiguous["candidates"]), 1)
        self.assertEqual(
            translate(cart, 0, "physical_to_logical", region="prg_rom")["region"],
            "prg_rom",
        )
        unmapped = translate(cart, 0x600000)
        self.assertEqual(unmapped["error"]["code"], "unmapped_address")
        self.assertEqual(
            translate(cart, 0x1000000)["error"]["code"], "unmapped_address"
        )
        with self.assertRaises(AnalysisError):
            translate(cart, 0, "sideways")
        with self.assertRaises(AnalysisError):
            translate(cart, 0, region="nope")
        with self.assertRaises(AnalysisError):
            translate(cart, 0, cpu="gb")
        with self.assertRaises(AnalysisError):
            translate(cart, "bogus:0x1")
        with self.assertRaises(AnalysisError):
            translate("not a cart", 0)

    def test_translate_range(self) -> None:
        cart = self.cart()
        result = translate_range(cart, 0x008000, 0x008003)
        self.assertTrue(result["mapped"])
        self.assertEqual(result["count"], 4)
        self.assertEqual(
            [item["physical"] for item in result["items"]],
            [hex_addr(0), hex_addr(1), hex_addr(2), hex_addr(3)],
        )
        limited = translate_range(cart, 0x008000, 0x008100, max_items=4)
        self.assertFalse(limited["mapped"])
        self.assertEqual(limited["error"]["code"], "resource_limit_exceeded")
        failed = translate_range(cart, 0x5FFFFE, 0x600001)
        self.assertFalse(failed["mapped"])
        self.assertEqual(failed["error"]["code"], "unmapped_address")
        with self.assertRaises(AnalysisError):
            translate_range(cart, 0x10, 0)
        with self.assertRaises(AnalysisError):
            translate_range(cart, 0, 1, max_items=0)
        with self.assertRaises(AnalysisError):
            translate_range(cart, 0, 1, direction="nope")


class TestVerifiedMapping(unittest.TestCase):
    def test_verified_metadata_wins(self) -> None:
        cart = detect_cartridge(make_rom())
        verified = verified_mapping(
            cart, {"mapper": "HiROM", "rom_size": 0x40000, "source": "mesen-test"}
        )
        self.assertIsNot(cart, verified)
        self.assertEqual(cart["mapper"], "LoROM")
        self.assertEqual(verified["mapper"], "HiROM")
        self.assertEqual(verified["mapping_source"], "verified_emulator")
        self.assertEqual(translate(verified, 0x008000)["physical"], "0x8000")
        self.assertEqual(
            translate(verified, 0x008000)["mapping_source"], "verified_emulator"
        )

    def test_explicit_verified_regions(self) -> None:
        cart = detect_cartridge(make_rom())
        verified = verified_mapping(
            cart,
            {
                "regions": [
                    {
                        "name": "verified_rom",
                        "region": "prg_rom",
                        "start": "0x008000",
                        "end": "0x00FFFF",
                        "physical_base": 0x100000,
                        "remove_mask": 0x8000,
                        "size": 0x200000,
                        "note": "from emulator",
                    }
                ]
            },
        )
        records = build_memory_map(verified)
        self.assertEqual(records[0]["name"], "verified_rom")
        self.assertEqual(records[0]["mapping_source"], "verified_emulator")
        self.assertEqual(translate(verified, 0x008000)["physical"], "0x100000")
        self.assertEqual(len(windows_from_verified(verified)), 1)

    def test_detection_accepts_verified_keyword_and_override(self) -> None:
        data = make_rom()
        metadata = {"mapper": "HiROM", "chip": "none", "rom_size": 0x40000}
        for cart in (
            detect_cartridge(data, verified_mapping=metadata),
            detect_cartridge(data, {"verified_mapping": metadata}),
        ):
            with self.subTest(source=cart["mapping_source"]):
                self.assertEqual(cart["mapper"], "HiROM")
                self.assertEqual(cart["mapping_source"], "verified_emulator")
        unsupported = detect_cartridge(data, verified_mapping={"chip": "gsu"})
        self.assertFalse(unsupported["supported"])
        self.assertEqual(
            translate(unsupported, 0x008000)["error"]["code"],
            "unsupported_cartridge_mapping",
        )

    def test_verified_metadata_validation(self) -> None:
        for metadata in (
            [],
            {"rom_size": "bad"},
            {"copier_header": "yes"},
            {"regions": {}},
            {"regions": [None]},
            {"regions": [{"name": "missing-bounds"}]},
            {"regions": [{"start": "0x10000", "end": "0x0"}]},
            {"regions": [{"start": 0, "end": 0x100, "region": "bogus"}]},
            {"regions": [{"start": 0, "end": 0x100, "keep_mask": -1}]},
            {"regions": [{"start": 0, "end": 0x100, "remove_mask": "bad"}]},
        ):
            with self.subTest(metadata=metadata), self.assertRaises(AnalysisError):
                normalize_verified_mapping(metadata)
        empty = normalize_verified_mapping({"mapper": "nonsense"})
        self.assertNotIn("mapper", empty)
        self.assertEqual(empty["source"], "mesen")
        normalized = normalize_verified_mapping(
            {"copier_header": False, "speed": "fast", "source": "mesen-test"}
        )
        self.assertFalse(normalized["copier_header"])
        self.assertEqual(normalized["speed"], "fast")
        self.assertEqual(normalized["source"], "mesen-test")
        with self.assertRaises(AnalysisError):
            verified_mapping("not a cart", {})


if __name__ == "__main__":
    unittest.main()
