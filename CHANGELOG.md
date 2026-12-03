# Changelog

## 1.9.3 - 2026-12-03

- Fix X60 `hi_inline_100` (`compact_8`, 8-byte) band-group decoding (5-bit DL/UL
  BW, 5-bit UL class, 7-bit DL/UL antenna indices, and 2-bit SCS).
- Self-calibrate 12-byte legacy band-group layouts (`6-bit` vs `7-bit` BW) across
  all BW classes and UL consistency invariants, preventing 1-bit right-shift
  MIMO halving and preserving 7-bit BW codes ≥ 64 on `native_aligned_12`.
- Read embedded ELF antenna tables directly when present and auto-calibrate
  0-based external antenna tables (fixing halved MIMO such as `1+2` instead of
  `2+4`) for both NR/EN-DC and 50-byte legacy LTE CA tables.
- Add semantic `ul_tx_switch_type` / property-byte validation to suppress false
  positive TX switching artifacts on shifted or pre-Rel-16 legacy ELF cards, and
  mask `count_byte_offset == 26` (`& 0x3F`) to decode `higher_power_limit`.
- Restore multi-CC symmetric bandwidth labels (`20+20+20 MHz`, `100+100 MHz`,
  etc.), decode and forward `max_scs` and `ul_qam_cap_index` for legacy ELF
  cards, filter `*_internal_*` descriptors, and add `DT_GNU_HASH` fallback.

## 1.9.0 - 2026-11-03

- Add MPSS.HI Magnus/SM6350 support for 24-byte descriptors and 150-byte
  inline LTE, NR-CA, and EN-DC combination records.
- Decode native 12-byte components from their correct technology, bandwidth,
  antenna, and band fields.
- Include named legacy LTE tables in JSON, CSV, 0xB0CD, and batch combo counts.
- Add UBI/UBIFS extraction through `ubi-reader`, with command-line fallback.
- Discover numeric legacy RFCard MBNs under `so` directories on both Windows
  and POSIX-style paths.
- Expand regression coverage for HI inline layouts, UBI detection, and legacy
  RFCard discovery.
