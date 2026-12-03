from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import legacy_rfcard_parser as legacy


class FlatImage:
    """Minimal VA mapper for descriptor unit tests."""

    records_va = 0x1000
    records_offset = 64

    def __init__(self, data: bytes) -> None:
        self.data = data

    def va_to_offset(self, address: int, size: int = 1) -> int | None:
        offset = self.records_offset + address - self.records_va
        if address >= self.records_va and 0 <= offset <= len(self.data) - size:
            return offset
        return None

    def offset_to_va(self, offset: int, size: int = 1) -> int | None:
        if 0 <= offset <= len(self.data) - size:
            return 0x2000 + offset
        return None


def component(rat: int, band: int, dl_class: int = 1) -> bytes:
    band_code = rat | (band << 2) | (dl_class << 11)
    return struct.pack("<H", band_code) + b"\0" * 6


def inline_fixture(combos: list[list[tuple[int, int]]]) -> bytes:
    data = bytearray(FlatImage.records_offset + len(combos) * 100)
    struct.pack_into(
        "<HHIHHIII",
        data,
        0,
        len(combos),
        0,
        FlatImage.records_va,
        81,
        0,
        0,
        0,
        0,
    )
    for combo_index, entries in enumerate(combos):
        offset = FlatImage.records_offset + combo_index * 100
        for position, (rat, band) in enumerate(entries):
            start = offset + position * 8
            data[start:start + 8] = component(rat, band)
        data[offset + 96] = 2
        data[offset + 98] = len(entries)
    return bytes(data)


def magnus_component(
    rat: int,
    band: int,
    dl_class: int = 1,
    *,
    word_0: int = 0,
    dl_bw: int = 14,
    dl_ant: int = 3,
    ul_class: int = 1,
    ul_bw: int = 14,
    ul_ant: int = 1,
    feature: int = 10,
) -> bytes:
    return struct.pack(
        "<HBBBBBBBBH",
        word_0,
        rat << 5,
        dl_class,
        dl_bw,
        dl_ant,
        ul_class,
        ul_bw,
        ul_ant,
        feature,
        band,
    )


def magnus_fixture(combos: list[list[tuple[int, int, int]]]) -> bytes:
    data = bytearray(FlatImage.records_offset + len(combos) * 150)
    struct.pack_into("<II4I", data, 0, len(combos), FlatImage.records_va, 0, 0, 0, 0)
    for combo_index, entries in enumerate(combos):
        offset = FlatImage.records_offset + combo_index * 150
        for position, (rat, band, dl_class) in enumerate(entries):
            start = offset + position * 12
            data[start:start + 12] = magnus_component(
                rat,
                band,
                dl_class,
                word_0=position + 3,
            )
        if len(entries) < 12:
            sentinel = offset + len(entries) * 12
            data[sentinel:sentinel + 12] = b"\x02\x00" + b"\0" * 10
        data[offset + 146] = 1
        data[offset + 147] = len(entries)
        data[offset + 148] = 5
    return bytes(data)


class HiInlineDescriptorTests(unittest.TestCase):
    def test_nr_ca_inline_descriptor_and_combos(self) -> None:
        data = inline_fixture([[(2, 79), (2, 41)], [(2, 78)]])
        image = FlatImage(data)

        layout = legacy.validate_candidate(data, image, 0, exhaustive=True)
        self.assertIsNotNone(layout)
        self.assertEqual(layout[8], "hi_inline_100")
        self.assertEqual(layout[0], 2)

        descriptor = legacy.make_descriptor(data, image, 0, layout)
        self.assertEqual(legacy.classify_descriptor(data, descriptor), "nrca")
        parsed = legacy.parse_descriptor(
            Path("660_0_0.mbn"),
            data,
            descriptor,
            discovery="unit test",
            table_kind="nrca",
            detected_table_count=1,
        )
        self.assertEqual(
            [combo["combination"] for combo in parsed["combinations"]],
            ["NRCA_n41+n79", "NRCA_n78"],
        )
        self.assertEqual(parsed["combinations"][0]["num_band_entries"], 2)
        self.assertEqual(parsed["descriptor"]["descriptor_layout"], "hi_inline_100")

    def test_endc_inline_descriptor(self) -> None:
        data = inline_fixture([[(1, 3), (2, 78)]])
        image = FlatImage(data)
        descriptor = legacy.make_descriptor(data, image, 0)

        self.assertEqual(legacy.classify_descriptor(data, descriptor), "endc")
        parsed = legacy.parse_descriptor(
            Path("660_0_0.mbn"),
            data,
            descriptor,
            discovery="unit test",
            table_kind="endc",
            detected_table_count=1,
        )
        combo = parsed["combinations"][0]
        self.assertEqual(combo["combination"], "DC_B3_n78")
        self.assertEqual(combo["bcs_num"], 0)

    def test_nonzero_unused_component_is_rejected(self) -> None:
        data = bytearray(inline_fixture([[(2, 78)]]))
        data[FlatImage.records_offset + 8] = 1
        self.assertIsNone(
            legacy.validate_candidate(
                bytes(data),
                FlatImage(bytes(data)),
                0,
                exhaustive=True,
            )
        )


class MagnusInlineDescriptorTests(unittest.TestCase):
    def test_native_150_endc_descriptor_and_band_location(self) -> None:
        data = magnus_fixture([[(1, 39, 1), (2, 79, 3)]])
        image = FlatImage(data)

        layout = legacy.validate_candidate(data, image, 0, exhaustive=True)
        self.assertIsNotNone(layout)
        self.assertEqual(layout[8], "magnus_inline_150")
        self.assertEqual(layout[9], "magnus_native_12")

        descriptor = legacy.make_descriptor(data, image, 0, layout)
        self.assertEqual(legacy.classify_descriptor(data, descriptor), "endc")
        parsed = legacy.parse_descriptor(
            Path("625_0_0.mbn"),
            data,
            descriptor,
            discovery="unit test",
            table_kind="endc",
            detected_table_count=1,
        )
        combo = parsed["combinations"][0]
        self.assertEqual(combo["combination"], "DC_B39_n79")
        self.assertEqual(combo["combination_with_classes"], "DC_B39A_n79C")
        self.assertEqual(combo["bcs_num"], 5)
        self.assertEqual(combo["power_class_raw"], 1)
        self.assertEqual(
            [(entry["rat"], entry["band"]) for entry in combo["entries"]],
            [("LTE", 39), ("NR", 79)],
        )

    def test_bad_native_150_sentinel_is_rejected(self) -> None:
        data = bytearray(magnus_fixture([[(2, 78, 1)]]))
        data[FlatImage.records_offset + 12] = 3
        self.assertIsNone(
            legacy.validate_candidate(
                bytes(data),
                FlatImage(bytes(data)),
                0,
                exhaustive=True,
            )
        )


class LegacyFilenameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sys.path.insert(0, str(ROOT / "gui_version"))
        import qualcomm_rf_combo_analyzer

        cls.analyzer = qualcomm_rf_combo_analyzer

    def test_two_component_mmwave_name(self) -> None:
        matched = self.analyzer._matches_candidate("710_0.mbn")
        self.assertIsNotNone(matched)
        generation, match = matched
        self.assertEqual(generation, "Legacy ELF")
        self.assertEqual(self.analyzer._identity_value(match, "hwid"), 710)
        self.assertEqual(self.analyzer._identity_value(match, "fsid"), 0)
        self.assertEqual(self.analyzer._identity_value(match, "bid"), 0)


class ModuleRecordComboTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sys.path.insert(0, str(ROOT / "gui_version"))
        import qualcomm_rf_combo_analyzer

        cls.analyzer = qualcomm_rf_combo_analyzer

    def test_zero_combos_is_discarded(self) -> None:
        record = self.analyzer.ModuleRecord(
            inner_path="test.mbn",
            name="rf_config_2901_0_0.mbn",
            generation="DAT/protobuf",
            size=1000,
            hwid=2901,
            fsid=0,
            bid=0,
            lte_combos=0,
            nr_combos="0+0+0=0",
        )
        self.assertEqual(record.total_combos, 0)
        self.assertFalse(record.has_combos)

    def test_blank_combos_is_discarded(self) -> None:
        record = self.analyzer.ModuleRecord(
            inner_path="test.mbn",
            name="rf_config_2901_0_0.mbn",
            generation="DAT/protobuf",
            size=1000,
            hwid=2901,
            fsid=0,
            bid=0,
            lte_combos=-1,
            nr_combos="—",
        )
        self.assertEqual(record.total_combos, 0)
        self.assertFalse(record.has_combos)

    def test_positive_combos_is_kept(self) -> None:
        record_lte = self.analyzer.ModuleRecord(
            inner_path="test.mbn",
            name="rf_config_2025_0_0.mbn",
            generation="DAT/protobuf",
            size=1000,
            hwid=2025,
            fsid=0,
            bid=0,
            lte_combos=500,
            nr_combos="0+0+0=0",
        )
        self.assertEqual(record_lte.total_combos, 500)
        self.assertTrue(record_lte.has_combos)

        record_nr = self.analyzer.ModuleRecord(
            inner_path="test.mbn",
            name="rf_config_2025_0_0.mbn",
            generation="DAT/protobuf",
            size=1000,
            hwid=2025,
            fsid=0,
            bid=0,
            lte_combos=0,
            nr_combos="3131+420+34=3585",
        )
        self.assertEqual(record_nr.total_combos, 3585)
        self.assertTrue(record_nr.has_combos)


def pack_bg12(
    rat: int,
    band: int,
    *,
    bw_bits: int,
    dl_cls: int = 1,
    dl_bw: int = 21,
    ul_cls: int = 1,
    ul_bw: int = 21,
    dl_ant: int = 3,
    ul_ant: int = 1,
) -> bytes:
    w0 = rat | (band << 2) | (dl_cls << 11)
    if bw_bits == 7:
        w1 = (dl_bw & 0x7F) | ((ul_cls & 0x1F) << 7)
        w2 = (ul_bw & 0x7F) | ((dl_ant & 0x7F) << 7) | ((ul_ant & 0x03) << 14)
        w3 = (ul_ant >> 2) & 0x1F
    else:
        w1 = (dl_bw & 0x3F) | ((ul_cls & 0x1F) << 6)
        w2 = (ul_bw & 0x3F) | ((dl_ant & 0x7F) << 6) | ((ul_ant & 0x07) << 13)
        w3 = (ul_ant >> 3) & 0x0F
    return struct.pack("<6H", w0, w1, w2, w3, 0, 0)


def shared_40_fixture(
    groups: list[bytes],
    combos: list[tuple[list[int], int, int]],
    *,
    count_offset: int = 27,
    antenna_count: int = 86,
) -> bytes:
    combos_va = FlatImage.records_va
    groups_va = combos_va + len(combos) * 40
    total = FlatImage.records_offset + len(combos) * 40 + len(groups) * 12
    data = bytearray(total)
    struct.pack_into("<5I", data, 0, len(combos), combos_va, groups_va, antenna_count, 0)
    for idx, (gidxs, prop_byte, b26_extra) in enumerate(combos):
        off = FlatImage.records_offset + idx * 40
        padded = list(gidxs) + [0xFFFF] * (12 - len(gidxs))
        struct.pack_into("<12H", data, off, *padded)
        data[off + 24] = prop_byte
        if count_offset == 26:
            data[off + 26] = len(gidxs) | b26_extra
        else:
            data[off + 27] = len(gidxs)
    gbase = FlatImage.records_offset + len(combos) * 40
    for gi, gb in enumerate(groups):
        data[gbase + gi * 12 : gbase + (gi + 1) * 12] = gb
    return bytes(data)


class SelfCalibratingLegacyTests(unittest.TestCase):
    def test_compact_8_hi_inline_real_x60_bytes(self) -> None:
        # Exact bytes of ENDC[2185] (DC_B1A+B3A+B42D_n78A) from X60 MPSS.HI.4.0 dump:
        raw_ccs = [
            bytes.fromhex("3a 09 35 54 83 80 24 00"),  # n78A 100MHz 4x4 DL, A 100MHz 1T UL
            bytes.fromhex("a9 20 06 00 0f 40 08 00"),  # B42D 4+4+4 DL, no UL
            bytes.fromhex("0d 08 24 10 83 40 0c 00"),  # B3A 20MHz 4x4 DL, A 20MHz 1T UL
            bytes.fromhex("05 08 04 00 03 40 08 00"),  # B1A 20MHz 4x4 DL, no UL
        ]
        data = bytearray(FlatImage.records_offset + 100)
        struct.pack_into("<HHIHHIII", data, 0, 1, 0, FlatImage.records_va, 81, 0, 0, 0, 0)
        off = FlatImage.records_offset
        for i, cc in enumerate(raw_ccs):
            data[off + i * 8 : off + (i + 1) * 8] = cc
        data[off + 96] = 0x33
        data[off + 98] = 4

        image = FlatImage(bytes(data))
        desc = legacy.make_descriptor(bytes(data), image, 0)
        parsed = legacy.parse_descriptor(
            Path("700_0.mbn"),
            bytes(data),
            desc,
            discovery="unit test",
            table_kind="endc",
            detected_table_count=1,
        )
        entries = parsed["combinations"][0]["entries"]
        self.assertEqual(entries[0]["band_label"], "n78")
        self.assertEqual(entries[0]["dl_bw_code"], 21)
        self.assertEqual(entries[0]["dl_antenna"], "ANTENNA_4")
        self.assertEqual(entries[0]["ul_bw_class"], "A")
        self.assertEqual(entries[0]["ul_bw_code"], 21)
        self.assertEqual(entries[0]["ul_antenna"], "ANTENNA_1")
        self.assertEqual(entries[0]["max_scs"], 2)

        self.assertEqual(entries[1]["band_label"], "B42")
        self.assertEqual(entries[1]["dl_bw_class"], "D")
        self.assertEqual(entries[1]["dl_bandwidth"], "20+20+20 MHz")
        self.assertEqual(entries[1]["dl_antenna"], "ANTENNA_4_4_4")
        self.assertFalse(entries[1]["ul_present"])
        self.assertEqual(entries[1]["ul_antenna"], "NONE")
        self.assertEqual(entries[1]["max_scs"], 1)

        self.assertEqual(entries[2]["band_label"], "B3")
        self.assertEqual(entries[2]["dl_bw_code"], 4)
        self.assertEqual(entries[2]["dl_antenna"], "ANTENNA_4")
        self.assertTrue(entries[2]["ul_present"])
        self.assertEqual(entries[2]["ul_antenna"], "ANTENNA_1")

        self.assertEqual(entries[3]["band_label"], "B1")
        self.assertEqual(entries[3]["dl_antenna"], "ANTENNA_4")
        self.assertFalse(entries[3]["ul_present"])

    def test_bw6_count26_does_not_halve_mimo_and_masks_higher_power_limit(self) -> None:
        # 6-bit BW table using count_byte_offset=26 and higher_power_limit (0x80) in byte +26:
        groups = [
            pack_bg12(2, 28, bw_bits=6, dl_bw=4, ul_cls=1, ul_bw=4, dl_ant=2, ul_ant=1),
            pack_bg12(2, 41, bw_bits=6, dl_bw=21, ul_cls=1, ul_bw=21, dl_ant=3, ul_ant=2),
            pack_bg12(2, 78, bw_bits=6, dl_bw=21, ul_cls=0, ul_bw=0, dl_ant=3, ul_ant=0),
            pack_bg12(2, 77, bw_bits=6, dl_bw=21, ul_cls=1, ul_bw=21, dl_ant=3, ul_ant=1),
            pack_bg12(2, 1, bw_bits=6, dl_bw=11, ul_cls=0, ul_bw=0, dl_ant=3, ul_ant=0),
            pack_bg12(2, 3, bw_bits=6, dl_bw=11, ul_cls=0, ul_bw=0, dl_ant=3, ul_ant=0),
            pack_bg12(2, 7, bw_bits=6, dl_bw=11, ul_cls=1, ul_bw=11, dl_ant=3, ul_ant=1),
            pack_bg12(2, 20, bw_bits=6, dl_bw=4, ul_cls=0, ul_bw=0, dl_ant=2, ul_ant=0),
        ]
        combos = [([0, 1], 0x22, 0x80), ([0, 2], 0x23, 0x00), ([3, 4], 0x22, 0x00), ([5, 6, 7], 0x23, 0x00)]
        raw = shared_40_fixture(groups, combos, count_offset=26)
        image = FlatImage(raw)
        desc = legacy.make_descriptor(raw, image, 0)
        self.assertNotEqual(desc.band_group_layout, "native_aligned_12")
        parsed = legacy.parse_descriptor(
            Path("x70_c26.mbn"),
            raw,
            desc,
            discovery="unit test",
            table_kind="nrca",
            detected_table_count=1,
        )
        c0 = parsed["combinations"][0]
        self.assertTrue(c0["higher_power_limit"])
        self.assertEqual(c0["entries"][0]["dl_antenna"], "ANTENNA_2")
        self.assertEqual(c0["entries"][1]["dl_antenna"], "ANTENNA_4")

    def test_bw7_native_aligned_preserves_high_bw_codes_64_plus(self) -> None:
        groups = [
            pack_bg12(2, 78, bw_bits=7, dl_cls=3, dl_bw=64, ul_cls=1, ul_bw=21, dl_ant=8, ul_ant=2),
            pack_bg12(2, 41, bw_bits=7, dl_cls=3, dl_bw=65, ul_cls=0, ul_bw=0, dl_ant=8, ul_ant=0),
            pack_bg12(2, 28, bw_bits=7, dl_cls=1, dl_bw=10, ul_cls=1, ul_bw=10, dl_ant=2, ul_ant=1),
            pack_bg12(2, 1, bw_bits=7, dl_cls=1, dl_bw=11, ul_cls=0, ul_bw=0, dl_ant=3, ul_ant=0),
            pack_bg12(2, 3, bw_bits=7, dl_cls=1, dl_bw=11, ul_cls=1, ul_bw=11, dl_ant=3, ul_ant=1),
            pack_bg12(2, 7, bw_bits=7, dl_cls=1, dl_bw=11, ul_cls=0, ul_bw=0, dl_ant=3, ul_ant=0),
        ]
        combos = [([0, 2], 0x22, 0), ([1, 3], 0x23, 0), ([4, 5], 0x23, 0)]
        raw = shared_40_fixture(groups, combos, count_offset=26)
        image = FlatImage(raw)
        desc = legacy.make_descriptor(raw, image, 0)
        self.assertEqual(desc.band_group_layout, "native_aligned_12")
        parsed = legacy.parse_descriptor(
            Path("x75_bw7.mbn"),
            raw,
            desc,
            discovery="unit test",
            table_kind="nrca",
            detected_table_count=1,
        )
        self.assertEqual(parsed["band_groups"][0]["dl_bw_code"], 64)
        self.assertEqual(parsed["band_groups"][0]["dl_bandwidth"], "100+50 MHz")
        self.assertEqual(parsed["band_groups"][1]["dl_bw_code"], 65)
        self.assertEqual(parsed["band_groups"][1]["dl_bandwidth"], "100+80 MHz")

    def test_zero_based_antenna_table_auto_calibrates_halved_mimo(self) -> None:
        # 0-based external antenna indices: 0=1T/1x1, 1=2x2 (n28), 2=4x4 (n41), 7=4+4 (Class C).
        groups = [
            pack_bg12(2, 28, bw_bits=6, dl_cls=1, dl_bw=4, ul_cls=1, ul_bw=4, dl_ant=1, ul_ant=0),
            pack_bg12(2, 41, bw_bits=6, dl_cls=1, dl_bw=21, ul_cls=1, ul_bw=21, dl_ant=2, ul_ant=1),
            pack_bg12(2, 78, bw_bits=6, dl_cls=3, dl_bw=23, ul_cls=0, ul_bw=0, dl_ant=7, ul_ant=0),
            pack_bg12(2, 3, bw_bits=6, dl_cls=1, dl_bw=11, ul_cls=0, ul_bw=0, dl_ant=2, ul_ant=0),
            pack_bg12(2, 1, bw_bits=6, dl_cls=1, dl_bw=11, ul_cls=0, ul_bw=0, dl_ant=2, ul_ant=0),
        ]
        combos = [([0, 1], 0x22, 0), ([0, 2], 0x23, 0), ([3, 4], 0x23, 0)]
        raw = shared_40_fixture(groups, combos, count_offset=27)
        image = FlatImage(raw)
        desc = legacy.make_descriptor(raw, image, 0)
        parsed = legacy.parse_descriptor(
            Path("zero_based_ant.mbn"),
            raw,
            desc,
            discovery="unit test",
            table_kind="nrca",
            detected_table_count=1,
        )
        self.assertEqual(parsed["metadata"]["antenna_index_offset"], 1)
        self.assertEqual(parsed["metadata"]["antenna_table_source"], "builtin_0based_calibrated")
        c0 = parsed["combinations"][0]
        # n28 + n41 must be 2x2 + 4x4 (not halved 1x1 + 2x2)
        self.assertEqual(c0["entries"][0]["dl_antenna"], "ANTENNA_2")
        self.assertEqual(c0["entries"][1]["dl_antenna"], "ANTENNA_4")

    def test_tx_switch_false_positive_guard_catches_shifted_property_byte(self) -> None:
        # Shifted property byte 0x62 sets bit 6 (0x40) on single-UL combos!
        groups = [
            pack_bg12(2, 28, bw_bits=6, dl_bw=4, ul_cls=1, ul_bw=4, dl_ant=2, ul_ant=1),
            pack_bg12(2, 78, bw_bits=6, dl_bw=21, ul_cls=0, ul_bw=0, dl_ant=3, ul_ant=0),
            pack_bg12(2, 41, bw_bits=6, dl_bw=21, ul_cls=1, ul_bw=21, dl_ant=3, ul_ant=1),
        ]
        combos = [([0, 1], 0x62, 0), ([1, 2], 0x63, 0), ([0, 2], 0x62, 0)]
        raw = shared_40_fixture(groups, combos, count_offset=27)
        image = FlatImage(raw)
        desc = legacy.make_descriptor(raw, image, 0)
        parsed = legacy.parse_descriptor(
            Path("shifted_txsw.mbn"),
            raw,
            desc,
            discovery="unit test",
            table_kind="nrca",
            detected_table_count=1,
        )
        pv = parsed["metadata"]["property_validation"]
        self.assertFalse(pv["ul_tx_switch_reliable"])
        for c in parsed["combinations"]:
            self.assertIsNone(c["ul_tx_switch_type"])
            self.assertEqual(c["ul_tx_switch_label"], "unverified")

    def test_tx_switch_preserved_on_legitimate_multi_ul_combos(self) -> None:
        # Real Rel-16 UL TX switching: bit 6 set ONLY on the 2-UL combo, 0 on 1-UL combos.
        groups = [
            pack_bg12(2, 28, bw_bits=6, dl_bw=4, ul_cls=1, ul_bw=4, dl_ant=2, ul_ant=1),
            pack_bg12(2, 78, bw_bits=6, dl_bw=21, ul_cls=0, ul_bw=0, dl_ant=3, ul_ant=0),
            pack_bg12(2, 78, bw_bits=6, dl_bw=21, ul_cls=1, ul_bw=21, dl_ant=3, ul_ant=1),
        ]
        combos = [([0, 1], 0x22, 0), ([0, 2], 0x62, 0)]
        raw = shared_40_fixture(groups, combos, count_offset=27)
        image = FlatImage(raw)
        desc = legacy.make_descriptor(raw, image, 0)
        parsed = legacy.parse_descriptor(
            Path("valid_txsw.mbn"),
            raw,
            desc,
            discovery="unit test",
            table_kind="nrca",
            detected_table_count=1,
        )
        pv = parsed["metadata"]["property_validation"]
        self.assertTrue(pv["ul_tx_switch_reliable"])
        self.assertEqual(parsed["combinations"][0]["ul_tx_switch_label"], "none")
        self.assertEqual(parsed["combinations"][1]["ul_tx_switch_label"], "switched_ul")


if __name__ == "__main__":
    unittest.main()
