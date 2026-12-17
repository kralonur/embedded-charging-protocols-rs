//! Shared USB PD wire limits and units, not caller policy.

// Message Header and Extended Header sizes in bytes (Tables 6.2 and 6.57).
pub(crate) const HEADER_BYTES: usize = 2;
pub(crate) const EXTENDED_HEADER_BYTES: usize = 2;
// A Data Object and the CRC each occupy four bytes (sections 6.1 and 5.3.1.1.4).
pub(crate) const OBJECT_BYTES: usize = 4;
pub(crate) const CRC_BYTES: usize = 4;
// Standard Message Header NDO field capacity (Table 6.2).
pub(crate) const MAX_OBJECTS: usize = 7;
// MaxExtendedMsgChunkLen and MaxExtendedMsgLen, in bytes (section 6.6).
pub(crate) const MAX_CHUNK_BYTES: u16 = 26;
pub(crate) const MAX_EXTENDED_BYTES: u16 = 260;
// Standard packet ceiling: Message Header followed by seven Data Objects.
pub(crate) const MAX_MESSAGE_BYTES: usize = HEADER_BYTES + MAX_OBJECTS * OBJECT_BYTES;
// Message Header Type field, bit 15 (Extended), and bits 14..12 (NDO), Table 6.2.
pub(crate) const HEADER_TYPE_MASK: u16 = 0x001f;
pub(crate) const HEADER_EXTENDED: u16 = 0x8000;
pub(crate) const HEADER_OBJECT_COUNT_MASK: u16 = 0x7000;
pub(crate) const HEADER_OBJECT_COUNT_SHIFT: u32 = 12;
// Type, Extended and NDO combined, ignoring roles, revision and MessageID (Table 6.2).
pub(crate) const HEADER_KIND_COUNT_MASK: u16 = 0xf01f;
// Type plus Extended, ignoring NDO (Table 6.2).
pub(crate) const HEADER_KIND_MASK: u16 = HEADER_TYPE_MASK | HEADER_EXTENDED;
// Specification Revision bits 7..6 and PD2 encoding (Table 6.2).
pub(crate) const HEADER_REVISION_MASK: u16 = 0x00c0;
pub(crate) const HEADER_REVISION_SHIFT: u32 = 6;
pub(crate) const HEADER_PD2_REVISION: u16 = 0x0040;
// Everything except MessageID; used to match exact Sink/UFP responses (Table 6.2).
pub(crate) const HEADER_WITHOUT_ID_MASK: u16 = 0xf1ff;
// Extended Header Chunked, Request Chunk and Data Size fields (Table 6.57).
pub(crate) const EXTENDED_CHUNKED: u16 = 0x8000;
pub(crate) const EXTENDED_REQUEST_CHUNK: u16 = 0x0400;
pub(crate) const EXTENDED_SIZE_MASK: u16 = 0x01ff;
// Chunk Number and Request Chunk must be clear for a complete single Chunk (Table 6.57).
pub(crate) const EXTENDED_INCOMPLETE_MASK: u16 = 0x7c00;
// Power units used by fixed PDO/RDOs and PPS PDO/RDOs (Tables 6.8–6.14, 6.19, 6.21).
pub(crate) const FIXED_VOLTAGE_UNIT_MV: u32 = 50;
pub(crate) const FIXED_CURRENT_UNIT_MA: u32 = 10;
// Battery PDO power unit, in mW (Table 6.11).
pub(crate) const BATTERY_POWER_UNIT_MW: u32 = 250;
pub(crate) const PPS_PDO_VOLTAGE_UNIT_MV: u32 = 100;
// EPR AVS APDO voltage unit, in mV (Tables 6.16, 6.17).
pub(crate) const AVS_PDO_VOLTAGE_UNIT_MV: u32 = 100;
pub(crate) const PPS_RDO_VOLTAGE_UNIT_MV: u32 = 20;
pub(crate) const PPS_CURRENT_UNIT_MA: u32 = 50;
// AVS RDO Output Voltage unit, and its effective step: bits 10..9 are zero (Table 6.22).
pub(crate) const AVS_RDO_VOLTAGE_UNIT_MV: u32 = 25;
pub(crate) const AVS_VOLTAGE_STEP_MV: u32 = 100;
// SPR AVS APDO Maximum Current unit and largest valid value, 5 A (Table 6.15).
pub(crate) const AVS_PDO_CURRENT_UNIT_MA: u32 = 10;
pub(crate) const AVS_PDO_MAX_MA: u32 = 5_000;
// SPR AVS ranges: 9 V up to 15 V, or up to 20 V when the APDO has a 15-20 V
// current; the 15 V current applies up to 15 V (Tables 4.3, 6.15).
pub(crate) const SPR_AVS_MIN_MV: u32 = 9_000;
pub(crate) const SPR_AVS_15V_MAX_MV: u32 = 15_000;
pub(crate) const SPR_AVS_MAX_MV: u32 = 20_000;
// Millivolts times milliamperes per watt, from SI unit conversion.
pub(crate) const MV_MA_PER_WATT: u32 = 1_000_000;
// vSafe5V and SPR fixed/PPS voltage and power ceilings (section 6.4.1, Tables 2.4, 4.2).
pub(crate) const VSAFE5V_MV: u32 = 5_000;
pub(crate) const SPR_FIXED_MAX_MV: u32 = 20_000;
pub(crate) const SPR_PPS_MAX_MV: u32 = 21_000;
pub(crate) const SPR_MAX_W: u32 = 100;
// Legacy SPR PPS minimum accepted by this profile (deprecated in Table 6.13).
pub(crate) const SPR_PPS_MIN_MV: u32 = 3_300;
// Reflected IEEE CRC-32 polynomial used by PD packets (section 5.3.1.1.4).
pub(crate) const CRC32_POLYNOMIAL: u32 = 0xedb8_8320;
