//! What the Source says about itself: the Sink's information requests (Table
//! 7.4 Recommended initiators) and their decoded answers. Every value is the
//! Source's claim, not a measurement. Pure functions; no transport or caller state.
//!
//! - Get_Source_Cap_Extended -> Source_Capabilities_Extended (sections 6.3.17,
//!   6.5.2, 7.19, PE_SNK_Get_Source_Cap_Ext 9.2.9.1.1);
//! - Get_Revision -> Revision (sections 6.3.24, 6.4.11, 7.25, PE_Get_Revision 9.2.16.1.1);
//! - Get_Manufacturer_Info -> Manufacturer_Info (sections 6.5.7, 6.5.8, 7.22,
//!   PE_Get_Manufacturer_Info 9.2.14.1.1);
//! - Get_Source_Info -> Source_Info (sections 6.3.23, 6.4.10, 7.26,
//!   PE_SNK_Get_Source_Info 9.2.10.1.1);
//! - Get_Status -> Status (sections 6.3.18, 6.5.3, 7.15, PE_Get_Status 9.2.11.1.1),
//!   once per session and again after an Alert with a non-Battery event (7.14.1);
//! - Get_Battery_Cap -> Battery_Capabilities and Get_Battery_Status ->
//!   Battery_Status (sections 6.5.4..6.5.6, 6.4.4, 7.20, 7.21, PE_Get_Battery_Cap
//!   9.2.12.1.1, PE_Get_Battery_Status 9.2.13.1.1), for the first Battery
//!   the SCEDB reports. Alerts can refresh earlier answers (Table 7.9).
//!
//! Explicit port scans additionally ask Get_Sink_Cap and SOP Discover Identity
//! without changing power role.
use pd_message::{MAX_DATA_OBJECTS, OBJECT_LEN, message::Objects, vdm::Identity};

/// One information request to the port partner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartnerQuery {
    /// Get_Sink_Cap -> the partner's SPR Sink_Capabilities.
    SinkCapabilities,
    /// SOP Structured VDM Discover Identity, without a data-role swap.
    DiscoverIdentity,
    SourceCapabilitiesExtended,
    Revision,
    ManufacturerInfo,
    SourceInfo,
    Status,
    /// Get_Battery_Cap for this Battery reference (Table 6.62).
    BatteryCapabilities(u8),
    /// Get_Battery_Status for this Battery reference (Table 6.63).
    BatteryStatus(u8),
}

// SCEDB field units and limits from Table 6.59, not caller ratings.
const PEAK_OVERLOAD_MAX: u16 = 25;
const PEAK_OVERLOAD_STEP_PERCENT: u16 = 10;
const PEAK_PERIOD_STEP_MS: u16 = 20;
const PEAK_DUTY_STEP_PERCENT: u8 = 5;
const LOAD_STEP_NORMAL_MA_PER_US: u16 = 150;
const LOAD_STEP_HIGH_MA_PER_US: u16 = 500;
const IOC_NORMAL_PERCENT: u8 = 25;
const IOC_HIGH_PERCENT: u8 = 90;
const MAX_BATTERIES_PER_KIND: u8 = 4;
// SPR maximum PDP in watts (Table 2.4).
const SPR_MAX_W: u8 = 100;
// EPR maximum PDP in watts (section 3.2.5.3).
const EPR_MAX_W: u8 = 240;
// Battery references: fixed Batteries 0..3, hot swappable Battery Slots 4..7
// (Tables 6.62, 6.63).
const FIRST_FIXED_BATTERY: u8 = 0;
const FIRST_HOT_SWAP_BATTERY: u8 = 4;
// Battery capacity field values (Tables 6.24, 6.64): 0 no Battery, FFFFh unknown.
const BATTERY_NOT_PRESENT: u16 = 0;
const BATTERY_CAPACITY_UNKNOWN: u16 = 0xffff;
// Battery Capability Data Block length in bytes (Table 6.64).
const BCDB_LEN: usize = 9;

/// The order in which a session asks, once each. Get_Status is asked again
/// after Alerts.
pub const QUERIES: [PartnerQuery; 5] = [
    PartnerQuery::SourceCapabilitiesExtended,
    PartnerQuery::Revision,
    PartnerQuery::ManufacturerInfo,
    PartnerQuery::SourceInfo,
    PartnerQuery::Status,
];

/// Alert Data Object events that call for Get_Status (section 7.14.1: a
/// non-Battery status change; Table 6.25): Extended Alert (31), OVP (30),
/// Source Input Change (29), Operating Condition Change (28), OTP (27), OCP (26).
/// Battery Status Change (25) calls for Get_Battery_Status instead.
pub const fn alert_wants_status(ado: u32) -> bool {
    ado & 0xfc00_0000 != 0
}

/// What became of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer<T> {
    /// Not asked yet.
    Pending,
    Value(T),
    /// The Source answered Not_Supported.
    NotSupported,
    /// Structured VDM discovery was declined.
    Nak,
    /// Structured VDM discovery returned BUSY; not retried automatically.
    Busy,
    /// No answer within SenderResponseTimer (a normal outcome, no reset).
    Timeout,
    /// Never sent: SinkTxOK did not allow it, or a Source Message came first
    /// (sections 7.2, 7.3), in every attempt.
    Deferred,
    /// A Soft Reset ended the request before its answer; it is not repeated.
    Interrupted,
    /// Not asked: unavailable at this revision, or the partner did not advertise
    /// the role needed by this query.
    NotSent,
}
impl<T> Answer<T> {
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// Source Capabilities Extended Data Block (SCEDB, Table 6.59).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceExtended {
    pub vid: u16,
    pub pid: u16,
    pub xid: u32,
    pub fw_version: u8,
    pub hw_version: u8,
    /// Voltage Regulation bits 1..0: 150 or 500 mA/us load step (10b/11b are
    /// Invalid: the default 150 is assumed).
    pub load_step_ma_per_us: u16,
    /// Voltage Regulation bit 2: 25 % or 90 % IoC.
    pub ioc_percent: u8,
    /// Holdup Time in ms; 0 = not supported.
    pub holdup_ms: u8,
    /// Compliance bits 0..2.
    pub lps: bool,
    pub ps1: bool,
    pub ps2: bool,
    /// Touch Current bits 0..2: low touch current EPS, ground pin, protective earth.
    pub low_touch_current: bool,
    pub ground_pin: bool,
    pub protective_earth: bool,
    /// Peak Current 1..3 (section 6.5.2.2); all zero = no overload capability.
    pub peak: [PeakCurrent; 3],
    /// Touch Temp: 0 IEC 60950-1, 1 IEC 62368-1 TS1, 2 TS2 (Invalid -> 0).
    pub touch_temp: u8,
    /// Source Inputs: External Supply present; unconstrained (only when
    /// present, otherwise the bit is Reserved); internal Battery present.
    pub external_supply: bool,
    pub external_unconstrained: bool,
    pub internal_battery: bool,
    /// Fixed Batteries and Hot Swappable Battery Slots (5..15 are Invalid -> 0).
    pub fixed_batteries: u8,
    pub hot_swap_slots: u8,
    /// SPR Source PDP Rating in W; `None` when Invalid (101..255).
    pub spr_pdp_w: Option<u8>,
    /// EPR Source PDP Rating in W; `None` when Invalid (241..255) or absent
    /// (a 24-byte PD R3.0 block). An SPR Source sends 0.
    pub epr_pdp_w: Option<u8>,
}

/// One Peak Current field (Table 6.59, bytes 15..14 and so on).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeakCurrent {
    /// Percent overload, 10 % steps (26..31 are Invalid and read as 25: 250 %).
    pub overload_percent: u16,
    /// Overload Period, 20 ms steps.
    pub period_ms: u16,
    /// Duty Cycle, 5 % steps.
    pub duty_percent: u8,
    /// VBUS may droop an additional 5 % during overload.
    pub droop: bool,
}
impl PeakCurrent {
    pub fn decode(raw: u16) -> Self {
        Self {
            overload_percent: u16::min(raw & 0x1f, PEAK_OVERLOAD_MAX) * PEAK_OVERLOAD_STEP_PERCENT,
            period_ms: ((raw >> 5) & 0x3f) * PEAK_PERIOD_STEP_MS,
            duty_percent: ((raw >> 11) & 0xf) as u8 * PEAK_DUTY_STEP_PERCENT,
            droop: raw & 0x8000 != 0,
        }
    }
}

impl SourceExtended {
    /// 24 or more bytes; reserved bits are ignored. `None` if shorter.
    pub fn decode(block: &[u8]) -> Option<Self> {
        if block.len() < 24 {
            return None;
        }
        let u16_at = |i: usize| u16::from_le_bytes([block[i], block[i + 1]]);
        let count = |nibble: u8| {
            if nibble <= MAX_BATTERIES_PER_KIND {
                nibble
            } else {
                0
            }
        };
        let external_supply = block[21] & 1 != 0;
        Some(Self {
            vid: u16_at(0),
            pid: u16_at(2),
            xid: u32::from_le_bytes([block[4], block[5], block[6], block[7]]),
            fw_version: block[8],
            hw_version: block[9],
            load_step_ma_per_us: if block[10] & 3 == 1 {
                LOAD_STEP_HIGH_MA_PER_US
            } else {
                LOAD_STEP_NORMAL_MA_PER_US
            },
            ioc_percent: if block[10] & 4 != 0 {
                IOC_HIGH_PERCENT
            } else {
                IOC_NORMAL_PERCENT
            },
            holdup_ms: block[11],
            lps: block[12] & 1 != 0,
            ps1: block[12] & 2 != 0,
            ps2: block[12] & 4 != 0,
            low_touch_current: block[13] & 1 != 0,
            ground_pin: block[13] & 2 != 0,
            protective_earth: block[13] & 4 != 0,
            peak: [
                PeakCurrent::decode(u16_at(14)),
                PeakCurrent::decode(u16_at(16)),
                PeakCurrent::decode(u16_at(18)),
            ],
            touch_temp: if block[20] <= 2 { block[20] } else { 0 },
            external_supply,
            external_unconstrained: external_supply && block[21] & 2 != 0,
            internal_battery: block[21] & 4 != 0,
            fixed_batteries: count(block[22] & 0xf),
            hot_swap_slots: count(block[22] >> 4),
            spr_pdp_w: (block[23] <= SPR_MAX_W).then_some(block[23]),
            epr_pdp_w: block.get(24).copied().filter(|&w| w <= EPR_MAX_W),
        })
    }
}

impl SourceExtended {
    /// The Battery reference to ask about: the first fixed Battery, else the
    /// first hot swappable Battery Slot (Tables 6.59, 6.62); `None` without one.
    pub const fn first_battery(&self) -> Option<u8> {
        if self.fixed_batteries > 0 {
            Some(FIRST_FIXED_BATTERY)
        } else if self.hot_swap_slots > 0 {
            Some(FIRST_HOT_SWAP_BATTERY)
        } else {
            None
        }
    }
}

/// A Battery capacity or charge in 0.1 Wh (Tables 6.24, 6.64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capacity {
    DeciWattHours(u16),
    Unknown,
}
impl Capacity {
    const fn decode(raw: u16) -> Self {
        if raw == BATTERY_CAPACITY_UNKNOWN {
            Self::Unknown
        } else {
            Self::DeciWattHours(raw)
        }
    }
}

/// Battery Capability Data Block (BCDB, Table 6.64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryCapabilities {
    pub vid: u16,
    pub pid: u16,
    /// Design and Last Full Charge Capacity; `None` when no Battery is present.
    pub design: Option<Capacity>,
    pub last_full: Option<Capacity>,
    /// Battery Type bit 0: the request named a Battery that does not exist.
    pub invalid_reference: bool,
}
impl BatteryCapabilities {
    /// 9 or more bytes; reserved bits are ignored. `None` if shorter.
    pub fn decode(block: &[u8]) -> Option<Self> {
        let block: &[u8; BCDB_LEN] = block.get(..BCDB_LEN)?.try_into().ok()?;
        let u16_at = |i: usize| u16::from_le_bytes([block[i], block[i + 1]]);
        let capacity = |raw: u16| (raw != BATTERY_NOT_PRESENT).then(|| Capacity::decode(raw));
        Some(Self {
            vid: u16_at(0),
            pid: u16_at(2),
            design: capacity(u16_at(4)),
            last_full: capacity(u16_at(6)),
            invalid_reference: block[8] & 1 != 0,
        })
    }
}

/// Battery Charging Status (Table 6.24 bits 11..10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charging {
    Charging,
    Discharging,
    Idle,
}

/// Battery Status Data Object (BSDO, Table 6.24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryStatus {
    /// Battery Present Capacity (State of Charge).
    pub present: Capacity,
    /// Battery Present, with its Charging Status (`None` when Invalid, 11b).
    pub battery: Option<Option<Charging>>,
    /// The request named a Battery that does not exist.
    pub invalid_reference: bool,
}
impl BatteryStatus {
    /// Reserved bits are ignored.
    pub const fn decode(bsdo: u32) -> Self {
        let charging = match (bsdo >> 10) & 3 {
            0 => Some(Charging::Charging),
            1 => Some(Charging::Discharging),
            2 => Some(Charging::Idle),
            _ => None,
        };
        Self {
            present: Capacity::decode((bsdo >> 16) as u16),
            battery: if bsdo & (1 << 9) != 0 {
                Some(charging)
            } else {
                None
            },
            invalid_reference: bsdo & (1 << 8) != 0,
        }
    }
}

/// Revision Message Data Object (RMDO, Table 6.31): Revision and Version of the
/// highest PD specification the Source supports, e.g. 3.3 and 1.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision {
    pub major: u8,
    pub minor: u8,
    pub version_major: u8,
    pub version_minor: u8,
}
impl Revision {
    /// Bits 15..0 are Reserved and ignored.
    pub const fn decode(rmdo: u32) -> Self {
        Self {
            major: (rmdo >> 28) as u8,
            minor: ((rmdo >> 24) & 0xf) as u8,
            version_major: ((rmdo >> 20) & 0xf) as u8,
            version_minor: ((rmdo >> 16) & 0xf) as u8,
        }
    }
}

/// Manufacturer_Info Data Block (Table 6.66).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManufacturerInfo {
    pub vid: u16,
    pub pid: u16,
    name: [u8; 22],
    name_len: u8,
}
impl ManufacturerInfo {
    /// 4..26 bytes. The string ends at its null terminator, or at the end of
    /// the block if the Source left it out; it is kept as sent.
    pub fn decode(block: &[u8]) -> Option<Self> {
        if !(4..=26).contains(&block.len()) {
            return None;
        }
        let text = &block[4..];
        let len = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        let mut name = [0; 22];
        name[..len].copy_from_slice(&text[..len]);
        Some(Self {
            vid: u16::from_le_bytes([block[0], block[1]]),
            pid: u16::from_le_bytes([block[2], block[3]]),
            name,
            name_len: len as u8,
        })
    }
    /// The Manufacturer String bytes, without the terminator. Not checked to be
    /// ASCII: a renderer must map what it cannot show.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// Source_Info (Tables 6.29, 6.30). Older Sources may omit SIDO2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceInfo {
    /// Port Type: Guaranteed Capability (true) or Managed Capability (false).
    pub guaranteed: bool,
    /// Port Maximum, Present and Reported PDP in W.
    pub maximum_w: u8,
    pub present_w: u8,
    pub reported_w: u8,
    pub second: Option<SourceInfo2>,
}
/// Source_Info Data Object 2 (Table 6.30).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceInfo2 {
    /// Dynamic Power Source.
    pub dps: bool,
    /// Port Maximum and Guaranteed PDP in 0.5 W units.
    pub maximum_half_w: u16,
    pub guaranteed_half_w: u16,
}
impl SourceInfo {
    /// SIDO1, then SIDO2 if present (little-endian, 4 or 8 bytes); reserved
    /// bits are ignored. `None` for any other length.
    pub fn decode(block: &[u8]) -> Option<Self> {
        if block.len() != 4 && block.len() != 8 {
            return None;
        }
        let word =
            |i: usize| u32::from_le_bytes([block[i], block[i + 1], block[i + 2], block[i + 3]]);
        let first = word(0);
        Some(Self {
            guaranteed: first >> 31 != 0,
            maximum_w: (first >> 16) as u8,
            present_w: (first >> 8) as u8,
            reported_w: first as u8,
            second: (block.len() == 8).then(|| {
                let second = word(4);
                SourceInfo2 {
                    dps: second & 0x4000_0000 != 0,
                    maximum_half_w: ((second >> 9) & 0x1ff) as u16,
                    guaranteed_half_w: (second & 0x1ff) as u16,
                }
            }),
        })
    }
}

/// SOP Status Data Block (Table 6.60). Bytes 5 and 6 came with later
/// revisions; a shorter block leaves them `None` (section 6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Internal Temp: 0 not supported, 1 below 2 degrees C, else degrees C.
    pub internal_temp: u8,
    /// Present Input bits 2..1: 0 internal, 1 DC external, 3 AC external (2 Invalid -> 0).
    pub external_power: u8,
    /// Present Input bits 3, 4: internal power from a Battery, from a non-Battery source.
    pub battery_powered: bool,
    pub non_battery_powered: bool,
    /// Present Input bit 5: powered by VCONN (Table 6.60).
    pub vconn_powered: bool,
    /// Event Flags: OCP, OTP, OVP, and PPS Current Limit mode (CV when false).
    pub ocp: bool,
    pub otp: bool,
    pub ovp: bool,
    pub current_limit: bool,
    /// Temperature Status: 0 not supported, 1 normal, 2 warning, 3 over-temperature.
    pub temperature: u8,
    /// Power Status bits 5..1, shifted down: cable, other ports, external power,
    /// event flags, temperature.
    pub power_limited: Option<u8>,
    /// Power State Change bits 2..0 (7 Invalid -> 0).
    pub power_state: Option<u8>,
}
impl Status {
    /// 5 or more bytes; reserved bits are ignored.
    pub fn decode(block: &[u8]) -> Option<Self> {
        if block.len() < 5 {
            return None;
        }
        let external = (block[1] >> 1) & 3;
        Some(Self {
            internal_temp: block[0],
            external_power: if external == 2 { 0 } else { external },
            battery_powered: block[1] & 0x08 != 0,
            non_battery_powered: block[1] & 0x10 != 0,
            vconn_powered: block[1] & 0x20 != 0,
            ocp: block[3] & 0x02 != 0,
            otp: block[3] & 0x04 != 0,
            ovp: block[3] & 0x08 != 0,
            current_limit: block[3] & 0x10 != 0,
            temperature: (block[4] >> 1) & 3,
            power_limited: block.get(5).map(|b| (b >> 1) & 0x1f),
            power_state: block.get(6).map(|b| if b & 7 == 7 { 0 } else { b & 7 }),
        })
    }
}

/// All data objects of one message; `None` for a length that no message has.
pub fn objects(block: &[u8]) -> Option<Objects> {
    let (words, []) = block.as_chunks::<OBJECT_LEN>() else {
        return None;
    };
    let mut raw = [0; MAX_DATA_OBJECTS];
    let used = raw.get_mut(..words.len()).filter(|used| !used.is_empty())?;
    for (slot, word) in used.iter_mut().zip(words) {
        *slot = u32::from_le_bytes(*word);
    }
    Objects::new(used)
}

/// Outcomes of one explicitly requested SOP partner scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortInfo {
    pub sink: Answer<Objects>,
    pub identity: Answer<Identity>,
}
/// Everything learned from the information requests in one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartnerInfo {
    pub source_extended: Answer<SourceExtended>,
    pub revision: Answer<Revision>,
    pub manufacturer: Answer<ManufacturerInfo>,
    pub source_info: Answer<SourceInfo>,
    /// The latest Get_Status outcome, and how many Status answers arrived.
    pub status: Answer<Status>,
    pub status_reads: u8,
    /// Asked only when the SCEDB reports a Battery ([`SourceExtended::first_battery`]).
    pub battery_capabilities: Answer<BatteryCapabilities>,
    pub battery_status: Answer<BatteryStatus>,
    /// Explicitly requested port scan, never started automatically.
    pub port: Option<PortInfo>,
}
impl PartnerInfo {
    pub const PENDING: Self = Self {
        source_extended: Answer::Pending,
        revision: Answer::Pending,
        manufacturer: Answer::Pending,
        source_info: Answer::Pending,
        status: Answer::Pending,
        status_reads: 0,
        battery_capabilities: Answer::Pending,
        battery_status: Answer::Pending,
        port: None,
    };
    /// The next Battery request, once each, for the first Battery the SCEDB reports.
    pub fn battery_query(&self) -> Option<PartnerQuery> {
        let Answer::Value(source) = self.source_extended else {
            return None;
        };
        let reference = source.first_battery()?;
        if self.battery_capabilities.is_pending() {
            Some(PartnerQuery::BatteryCapabilities(reference))
        } else if self.battery_status.is_pending() {
            Some(PartnerQuery::BatteryStatus(reference))
        } else {
            None
        }
    }
    /// Record a non-value outcome for `query`.
    pub fn set(&mut self, query: PartnerQuery, outcome: Answer<()>) {
        fn map<T>(outcome: Answer<()>) -> Answer<T> {
            match outcome {
                Answer::Value(()) | Answer::Pending => Answer::Pending,
                Answer::NotSupported => Answer::NotSupported,
                Answer::Nak => Answer::Nak,
                Answer::Busy => Answer::Busy,
                Answer::Timeout => Answer::Timeout,
                Answer::Deferred => Answer::Deferred,
                Answer::Interrupted => Answer::Interrupted,
                Answer::NotSent => Answer::NotSent,
            }
        }
        match query {
            PartnerQuery::SinkCapabilities => {
                if let Some(port) = &mut self.port {
                    port.sink = map(outcome);
                }
            }
            PartnerQuery::DiscoverIdentity => {
                if let Some(port) = &mut self.port {
                    port.identity = map(outcome);
                }
            }
            PartnerQuery::SourceCapabilitiesExtended => self.source_extended = map(outcome),
            PartnerQuery::Revision => self.revision = map(outcome),
            PartnerQuery::ManufacturerInfo => self.manufacturer = map(outcome),
            PartnerQuery::SourceInfo => self.source_info = map(outcome),
            PartnerQuery::Status => self.status = map(outcome),
            PartnerQuery::BatteryCapabilities(_) => self.battery_capabilities = map(outcome),
            PartnerQuery::BatteryStatus(_) => self.battery_status = map(outcome),
        }
    }
    /// Record the answer block for `query`. `false` if it does not decode.
    pub fn answer(&mut self, query: PartnerQuery, block: &[u8]) -> bool {
        match query {
            PartnerQuery::SinkCapabilities => self.port.as_mut().is_some_and(|port| {
                objects(block)
                    .map(|objects| port.sink = Answer::Value(objects))
                    .is_some()
            }),
            PartnerQuery::DiscoverIdentity => self.port.as_mut().is_some_and(|port| {
                objects(block)
                    .and_then(Identity::from_ack)
                    .map(|identity| port.identity = Answer::Value(identity))
                    .is_some()
            }),
            PartnerQuery::SourceCapabilitiesExtended => SourceExtended::decode(block)
                .map(|value| self.source_extended = Answer::Value(value))
                .is_some(),
            PartnerQuery::Revision => <[u8; 4]>::try_from(block)
                .ok()
                .map(|rmdo| {
                    self.revision = Answer::Value(Revision::decode(u32::from_le_bytes(rmdo)))
                })
                .is_some(),
            PartnerQuery::ManufacturerInfo => ManufacturerInfo::decode(block)
                .map(|value| self.manufacturer = Answer::Value(value))
                .is_some(),
            PartnerQuery::SourceInfo => SourceInfo::decode(block)
                .map(|value| self.source_info = Answer::Value(value))
                .is_some(),
            PartnerQuery::Status => Status::decode(block)
                .map(|value| {
                    self.status = Answer::Value(value);
                    self.status_reads = self.status_reads.saturating_add(1);
                })
                .is_some(),
            PartnerQuery::BatteryCapabilities(_) => BatteryCapabilities::decode(block)
                .map(|value| self.battery_capabilities = Answer::Value(value))
                .is_some(),
            PartnerQuery::BatteryStatus(_) => <[u8; 4]>::try_from(block)
                .ok()
                .map(|bsdo| {
                    self.battery_status =
                        Answer::Value(BatteryStatus::decode(u32::from_le_bytes(bsdo)))
                })
                .is_some(),
        }
    }
}

pub const fn is_port_query(query: PartnerQuery) -> bool {
    matches!(
        query,
        PartnerQuery::SinkCapabilities | PartnerQuery::DiscoverIdentity
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scedb_decodes_every_field_and_ignores_reserved_bits() {
        let mut block = [0u8; 25];
        block[..10].copy_from_slice(&[0xd1, 0x2b, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 7, 2]);
        block[10] = 0xf9; // 500 mA/us, 25 % IoC, reserved bits set
        block[11] = 3;
        block[12] = 0xfb; // LPS, PS1, reserved
        block[13] = 0x06;
        block[14..16].copy_from_slice(&(0x8000u16 | 1 << 11 | 5 << 5 | 31).to_le_bytes());
        block[20] = 7; // Invalid touch temp -> default
        block[21] = 0x02; // unconstrained bit without an External Supply is Reserved
        block[22] = 0x52; // 2 fixed, 5 slots (Invalid -> 0)
        block[23] = 65;
        block[24] = 140;
        let source = SourceExtended::decode(&block).unwrap();
        assert_eq!(
            (
                source.vid,
                source.pid,
                source.xid,
                source.fw_version,
                source.hw_version
            ),
            (0x2bd1, 0x1234, 0x1234_5678, 7, 2)
        );
        assert_eq!(
            (
                source.load_step_ma_per_us,
                source.ioc_percent,
                source.holdup_ms
            ),
            (500, 25, 3)
        );
        assert_eq!((source.lps, source.ps1, source.ps2), (true, true, false));
        assert_eq!(
            (
                source.low_touch_current,
                source.ground_pin,
                source.protective_earth
            ),
            (false, true, true)
        );
        assert_eq!(
            source.peak[0],
            PeakCurrent {
                overload_percent: 250,
                period_ms: 100,
                duty_percent: 5,
                droop: true
            }
        );
        assert_eq!(source.peak[1], PeakCurrent::default());
        assert_eq!(source.touch_temp, 0);
        assert_eq!(
            (
                source.external_supply,
                source.external_unconstrained,
                source.internal_battery
            ),
            (false, false, false)
        );
        assert_eq!((source.fixed_batteries, source.hot_swap_slots), (2, 0));
        assert_eq!((source.spr_pdp_w, source.epr_pdp_w), (Some(65), Some(140)));
        // PD R3.0 block: no EPR byte; Invalid PDP values are ignored.
        block[23] = 101;
        assert_eq!(
            SourceExtended::decode(&block[..24]).map(|s| (s.spr_pdp_w, s.epr_pdp_w)),
            Some((None, None))
        );
        block[24] = 241;
        assert_eq!(SourceExtended::decode(&block).unwrap().epr_pdp_w, None);
        assert!(SourceExtended::decode(&block[..23]).is_none());
        // Load step 10b/11b are Invalid: the default.
        block[10] = 2;
        assert_eq!(
            SourceExtended::decode(&block).unwrap().load_step_ma_per_us,
            150
        );
    }

    // Only a complete message may become an answer; a cut-off identity must not
    // be shown with invented objects.
    #[test]
    fn port_answers_need_complete_messages() {
        let mut info = PartnerInfo {
            port: Some(PortInfo {
                sink: Answer::Pending,
                identity: Answer::Pending,
            }),
            ..PartnerInfo::PENDING
        };
        let bytes = |objects: &[u32]| -> std::vec::Vec<u8> {
            objects.iter().flat_map(|raw| raw.to_le_bytes()).collect()
        };
        let sink = bytes(&[0x3601_912c; 7]);
        for bad in [&sink[..0], &sink[..27], &[0; 32]] {
            assert!(!info.answer(PartnerQuery::SinkCapabilities, bad));
        }
        assert!(info.answer(PartnerQuery::SinkCapabilities, &sink));
        let ack = [0xff00_a041, 0xd040_04e8, 0, 0x6860_0000];
        for bad in [
            &ack[..3],
            &[0xff00_a081],
            &[0xff00_a042, ack[1], ack[2], ack[3]],
        ] {
            assert!(!info.answer(PartnerQuery::DiscoverIdentity, &bytes(bad)));
        }
        assert!(info.answer(PartnerQuery::DiscoverIdentity, &bytes(&ack)));
        let Some(PortInfo {
            sink: Answer::Value(sink),
            identity: Answer::Value(identity),
        }) = info.port
        else {
            panic!("missing answers");
        };
        assert_eq!(sink.as_slice(), [0x3601_912c; 7]);
        assert_eq!(identity.objects(), ack);
        assert_eq!(
            (identity.header().vid(), identity.product().pid()),
            (0x04e8, 0x6860)
        );
        assert!(identity.ufp_vdo().is_none() && identity.dfp_vdo().is_none());
    }

    #[test]
    fn revision_and_manufacturer_info_decode() {
        assert_eq!(
            Revision::decode(0x3118_ffff),
            Revision {
                major: 3,
                minor: 1,
                version_major: 1,
                version_minor: 8
            }
        );
        let info = ManufacturerInfo::decode(b"\x34\x12\x78\x56ACME 65W\0junk").unwrap();
        assert_eq!(
            (info.vid, info.pid, info.name()),
            (0x1234, 0x5678, &b"ACME 65W"[..])
        );
        // No terminator: the whole string; 22 bytes at most.
        let long = [b'A'; 26];
        assert_eq!(ManufacturerInfo::decode(&long).unwrap().name().len(), 22);
        assert_eq!(ManufacturerInfo::decode(&long[..4]).unwrap().name(), b"");
        assert!(ManufacturerInfo::decode(&long[..3]).is_none());
        assert!(ManufacturerInfo::decode(&[0; 27]).is_none());
    }

    #[test]
    fn partner_info_records_outcomes_per_request() {
        let mut info = PartnerInfo::PENDING;
        assert!(info.answer(PartnerQuery::Revision, &0x3212_0000u32.to_le_bytes()));
        assert!(!info.answer(PartnerQuery::SourceCapabilitiesExtended, &[0; 23]));
        info.set(PartnerQuery::SourceCapabilitiesExtended, Answer::Timeout);
        info.set(PartnerQuery::ManufacturerInfo, Answer::NotSupported);
        assert!(info.answer(PartnerQuery::Status, &[30, 0, 0, 0, 2]));
        assert!(info.answer(PartnerQuery::Status, &[31, 0, 0, 0, 2]));
        assert_eq!(info.status_reads, 2);
        info.set(PartnerQuery::Status, Answer::Timeout);
        assert_eq!((info.status, info.status_reads), (Answer::Timeout, 2));
        assert_eq!(
            info.revision,
            Answer::Value(Revision {
                major: 3,
                minor: 2,
                version_major: 1,
                version_minor: 2
            })
        );
        assert_eq!(info.source_extended, Answer::Timeout);
        assert_eq!(info.manufacturer, Answer::NotSupported);
    }

    #[test]
    fn source_info_and_status_decode() {
        // SIDO1 Managed 140/65/140 W, then SIDO2 DPS 140 W max, 70 W guaranteed.
        let info = SourceInfo::decode(&[0x8c, 0x41, 0x8c, 0x7f, 0x8c, 0x30, 0x02, 0xff]).unwrap();
        assert_eq!(
            (
                info.guaranteed,
                info.maximum_w,
                info.present_w,
                info.reported_w
            ),
            (false, 140, 65, 140)
        );
        assert_eq!(
            info.second,
            Some(SourceInfo2 {
                dps: true,
                maximum_half_w: 280,
                guaranteed_half_w: 140
            })
        );
        assert_eq!(
            SourceInfo::decode(&[0x8c, 0x41, 0x8c, 0x80]).map(|i| (i.guaranteed, i.second)),
            Some((true, None))
        );
        assert!(SourceInfo::decode(&[0; 5]).is_none());
        let status = Status::decode(&[40, 0xff, 0, 0xff, 0xff, 0xff, 0xff]).unwrap();
        assert_eq!(status.internal_temp, 40);
        assert!(status.vconn_powered);
        assert!(!Status::decode(&[40, 0xdf, 0, 0, 0]).unwrap().vconn_powered);
        assert_eq!(
            (
                status.external_power,
                status.battery_powered,
                status.non_battery_powered
            ),
            (3, true, true)
        );
        assert_eq!(
            (status.ocp, status.otp, status.ovp, status.current_limit),
            (true, true, true, true)
        );
        assert_eq!(
            (status.temperature, status.power_limited, status.power_state),
            (3, Some(0x1f), Some(0))
        );
        // PD R3.0 block of 5 bytes; Invalid external input bits read as internal.
        let old = Status::decode(&[1, 0x04, 0, 0, 0x02]).unwrap();
        assert_eq!(
            (old.internal_temp, old.external_power, old.temperature),
            (1, 0, 1)
        );
        assert_eq!((old.power_limited, old.power_state), (None, None));
        assert!(Status::decode(&[0; 4]).is_none());
    }

    #[test]
    fn only_non_battery_alerts_want_status() {
        for bit in 26..=31 {
            assert!(alert_wants_status(1 << bit), "{bit}");
        }
        assert!(!alert_wants_status(1 << 25 | 0xf << 20 | 0xffff));
    }

    // Battery answers must decode the no-Battery, unknown and invalid-reference
    // codes apart.
    #[test]
    fn battery_answers_decode() {
        let caps =
            BatteryCapabilities::decode(&[0x34, 0x12, 0x78, 0x56, 0xa0, 0x02, 0xff, 0xff, 0xfe])
                .unwrap();
        assert_eq!(
            (
                caps.vid,
                caps.pid,
                caps.design,
                caps.last_full,
                caps.invalid_reference
            ),
            (
                0x1234,
                0x5678,
                Some(Capacity::DeciWattHours(672)),
                Some(Capacity::Unknown),
                false
            )
        );
        let none = BatteryCapabilities::decode(&[0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap();
        assert_eq!((none.design, none.invalid_reference), (None, true));
        assert!(BatteryCapabilities::decode(&[0; 8]).is_none());
        // 33.6 Wh, present, discharging; then no Battery at an invalid reference.
        let status = BatteryStatus::decode(0x0150_0600);
        assert_eq!(
            (status.present, status.battery, status.invalid_reference),
            (
                Capacity::DeciWattHours(336),
                Some(Some(Charging::Discharging)),
                false
            )
        );
        let missing = BatteryStatus::decode(0xffff_0d00);
        assert_eq!(
            (missing.present, missing.battery, missing.invalid_reference),
            (Capacity::Unknown, None, true)
        );
    }

    #[test]
    fn battery_requests_follow_the_scedb() {
        let mut info = PartnerInfo::PENDING;
        assert_eq!(info.battery_query(), None);
        let mut scedb = [0u8; 25];
        assert!(info.answer(PartnerQuery::SourceCapabilitiesExtended, &scedb));
        assert_eq!(info.battery_query(), None); // no Battery
        scedb[22] = 0x10; // one hot swappable Battery Slot
        assert!(info.answer(PartnerQuery::SourceCapabilitiesExtended, &scedb));
        assert_eq!(
            info.battery_query(),
            Some(PartnerQuery::BatteryCapabilities(4))
        );
        info.set(PartnerQuery::BatteryCapabilities(4), Answer::NotSupported);
        assert_eq!(info.battery_query(), Some(PartnerQuery::BatteryStatus(4)));
        assert!(info.answer(
            PartnerQuery::BatteryStatus(4),
            &0x0150_0600u32.to_le_bytes()
        ));
        assert_eq!(info.battery_query(), None);
    }
}
