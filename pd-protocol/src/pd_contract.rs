//! What a Sink holds or asks for, in words that a display or log can show.
//! Plain data: negotiation belongs to the caller's PD stack.

/// Object positions of SPR Capabilities (section 6.4.1).
pub const SPR_OBJECTS: usize = 7;
/// Object positions of EPR Capabilities: 5 V Fixed and up to 10 more (section 6.5.18).
pub const EPR_OBJECTS: usize = 11;
/// SPR PPS iPpsCLMin, the minimum operating current setpoint (1.0 A, Table 4.7).
pub const PPS_MIN_MA: u16 = 1_000;

/// A Fixed Supply, or the PPS or AVS APDO at an advertised object position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supply {
    Fixed,
    Pps(u8),
    Avs(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub mv: u16,
    /// PPS: the Operating Current limit; Fixed and AVS: what the request asks for.
    pub ma: u16,
    pub supply: Supply,
}

/// The Source's EPR offer in this session (EPR_Get_Source_Cap, section 6.5.17.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EprOffer {
    NotAsked,
    /// Requested; sent when Ready next allows.
    Asked,
    /// EPR_Source_Capabilities object positions 1 to 11 as received; 0 is
    /// padding or absent (section 6.5.18).
    Received([u32; EPR_OBJECTS]),
    /// No answer before SenderResponseTimer, or the AMS was interrupted.
    NoAnswer,
    /// The line never allowed the AMS to start (SinkTxNG or a Source Message
    /// first, sections 7.2, 7.3).
    NotSent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EprState {
    Spr,
    Entering,
    Active,
    Exiting,
    /// Source's EPR_Mode Enter Failed data byte (section 6.4.9).
    Failed(u8),
    /// Not_Supported before Enter ACK; still in SPR (section 9.2.27.2.1).
    NotSupported,
    Timeout,
    Deferred,
}
