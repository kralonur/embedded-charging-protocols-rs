//! Receive framing and validation without transmission.
//! Input is one SOP* address plus the wire bytes (header, data, CRC); a PHY
//! adapter (e.g. a FIFO token decoder in its own crate) supplies the address.
//! Ordinary decoding rejects extended frames. Explicit cable-only decoding also
//! accepts complete extended payloads up to 26 bytes. Explicit partner framing
//! accepts single SOP Chunks (any Chunk of a multi-Chunk Message, or a Chunk
//! request) and unchunked payloads up to 26 bytes, so policy can answer them;
//! it never assembles Chunks. CRC covers header + data.

use pd_message::{
    HEADER_LEN, Header, MAX_DATA_OBJECTS, MAX_EXTENDED_MSG_CHUNK_LEN, MAX_EXTENDED_MSG_LEN,
    Message, MessageType, OBJECT_LEN, ParseError, SpecRevision,
    extended::{EXTENDED_HEADER_LEN, ExtendedHeader},
    header::{ControlType, DataType},
    pdo::SourcePdo,
};

const CRC_LEN: usize = 4;
// Reflected IEEE CRC-32 polynomial used by PD packets (section 5.3.1.1.4).
const CRC32_POLYNOMIAL: u32 = 0xedb8_8320;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sop {
    Partner,
    Cable,
    CableDoublePrime,
    Debug,
    DebugDoublePrime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    /// A PHY adapter read an address code that is not a defined SOP* address.
    InvalidToken,
    UnsupportedExtended,
    InvalidExtended,
    ReservedRevision,
    Crc,
    NotSourceCapabilities,
}

/// Which SOP* addresses may carry extended frames into this decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExtendedRx {
    cable: bool,
    partner: bool,
}
const NO_EXTENDED: ExtendedRx = ExtendedRx {
    cable: false,
    partner: false,
};
const CABLE_EXTENDED: ExtendedRx = ExtendedRx {
    cable: true,
    partner: false,
};

/// Borrowed, CRC-checked single frame. Trailing bytes belong to later frames.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    sop: Sop,
    header: Header,
    /// Header and data, without CRC.
    bytes: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn sop(&self) -> Sop {
        self.sop
    }
    pub fn header(&self) -> u16 {
        self.header.0
    }
    pub fn data(&self) -> &'a [u8] {
        &self.bytes[HEADER_LEN..]
    }

    /// Only complete chunk 0 (or unchunked) data up to 26 bytes is supported.
    /// Larger/chunk-request messages fail closed, never silently truncate.
    pub fn extended_data(&self) -> Result<&'a [u8], Error> {
        let addressed = matches!(self.sop, Sop::Partner | Sop::Cable | Sop::CableDoublePrime);
        let Some((header, data)) = self.data().split_first_chunk::<EXTENDED_HEADER_LEN>() else {
            return Err(Error::InvalidExtended);
        };
        let header = ExtendedHeader::from_bytes(*header);
        let size = header.data_size();
        let expected = if header.chunked() {
            (EXTENDED_HEADER_LEN + size).next_multiple_of(OBJECT_LEN) - EXTENDED_HEADER_LEN
        } else {
            size
        };
        if !addressed
            || !self.header.extended()
            || !is_single_chunk(header)
            || expected != data.len()
        {
            return Err(Error::InvalidExtended);
        }
        Ok(&data[..size])
    }

    /// The typed message. The source's identity must still be checked by the caller.
    pub fn message(&self) -> Result<Message<'a>, ParseError> {
        Message::parse(self.bytes)
    }

    /// Raw advertised PDOs, little-endian. No selection, requests or unit guesses.
    /// Ordinary partner Source_Capabilities only, never cable/control messages.
    pub fn source_capabilities(
        &self,
    ) -> Result<impl ExactSizeIterator<Item = u32> + use<'a>, Error> {
        if self.sop != Sop::Partner
            || self.header.message_type() != MessageType::Data(DataType::SourceCapabilities)
        {
            return Err(Error::NotSourceCapabilities);
        }
        let objects = self.data().as_chunks::<OBJECT_LEN>().0;
        Ok(objects.iter().map(|b| u32::from_le_bytes(*b)))
    }

    pub fn advertisements(&self) -> Result<Advertisements, Error> {
        self.source_capabilities().map(Advertisements::new)
    }
}

/// Immutable display-only advertisement, not a selected/requested power level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvertisedPdo {
    pub raw: u32,
    /// Voltage in mV and current in mA of a Fixed Supply.
    pub fixed: Option<(u16, u16)>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advertisements {
    pub objects: [AdvertisedPdo; MAX_DATA_OBJECTS],
    pub count: u8,
}
impl Advertisements {
    /// Raw PDOs in received order; one message has at most seven.
    pub fn new(objects: impl IntoIterator<Item = u32>) -> Self {
        let mut result = Self {
            objects: [AdvertisedPdo {
                raw: 0,
                fixed: None,
            }; MAX_DATA_OBJECTS],
            count: 0,
        };
        for (slot, raw) in result.objects.iter_mut().zip(objects) {
            slot.raw = raw;
            if let SourcePdo::Fixed(pdo) = SourcePdo::from_raw(raw) {
                // Both fields end far below 65.5 V and 65.5 A (Table 6.8).
                slot.fixed = Some((pdo.voltage().0 as u16, pdo.max_current().0 as u16));
            }
            result.count += 1;
        }
        result
    }
}

/// Controller-neutral packet: address supplied separately, bytes contain the
/// PD header, data and little-endian CRC, without any controller prefix.
/// Extended reception is opt-in and still bounded to the currently supported
/// cable messages. Prefer this API when the controller exposes CRC bytes.
/// Caller must stop/resynchronize on errors, not scan arbitrary payload for a frame.
/// CRC-valid is not proof of source identity, conformance or electrical safety.
pub fn decode_wire(
    sop: Sop,
    bytes: &[u8],
    cable_extended: bool,
) -> Result<(Frame<'_>, usize), Error> {
    decode_wire_with(sop, bytes, cable_extended, false)
}

/// Explicitly selected extended reception: `cable` keeps the cable bounds
/// above; `partner` admits individual SOP Chunks for policy classification
/// (Table 6.57), never Chunk assembly or a payload beyond one Chunk.
pub fn decode_wire_with(
    sop: Sop,
    bytes: &[u8],
    cable: bool,
    partner: bool,
) -> Result<(Frame<'_>, usize), Error> {
    let (header, consumed) = wire_info(sop, bytes, ExtendedRx { cable, partner })?;
    if bytes.len() < consumed {
        return Err(Error::Truncated);
    }
    let end = consumed - CRC_LEN;
    let expected = u32::from_le_bytes([bytes[end], bytes[end + 1], bytes[end + 2], bytes[end + 3]]);
    if crc32(&bytes[..end]) != expected {
        return Err(Error::Crc);
    }
    let frame = Frame {
        sop,
        header,
        bytes: &bytes[..end],
    };
    frame.validate_extended()?;
    Ok((frame, consumed))
}

/// Receive boundary for transports that strip independently validated CRC bytes.
/// Caller MUST have independently observed successful CRC validation
/// for this exact packet/address before calling. This function checks framing,
/// revision and supported extended layout, not electrical packet integrity.
/// A PHY that delivers the CRC bytes should use [`decode_wire`] instead, which
/// checks the CRC in software.
pub fn decode_verified_message(
    sop: Sop,
    bytes: &[u8],
    cable_extended: bool,
) -> Result<(Frame<'_>, usize), Error> {
    let extended = if cable_extended {
        CABLE_EXTENDED
    } else {
        NO_EXTENDED
    };
    let (header, with_crc) = wire_info(sop, bytes, extended)?;
    let consumed = with_crc - CRC_LEN;
    if bytes.len() < consumed {
        return Err(Error::Truncated);
    }
    let frame = Frame {
        sop,
        header,
        bytes: &bytes[..consumed],
    };
    frame.validate_extended()?;
    Ok((frame, consumed))
}

/// Validated header length only (header, data and CRC), NOT a CRC-checked or
/// complete packet. Lets a receiver reject unsupported headers before reading a
/// body: `prefix` needs the 2 header bytes, plus the 2 extended-header bytes
/// when the header's Extended bit is set (otherwise `Truncated`).
pub fn wire_frame_len(sop: Sop, prefix: &[u8], cable: bool, partner: bool) -> Result<usize, Error> {
    wire_info(sop, prefix, ExtendedRx { cable, partner }).map(|(_, length)| length)
}

/// The whole Data Block is in this frame: no later Chunk and no Chunk request.
fn is_single_chunk(header: ExtendedHeader) -> bool {
    header.chunk_number() == 0
        && !header.request_chunk()
        && header.data_size() <= MAX_EXTENDED_MSG_CHUNK_LEN
}

fn wire_info(sop: Sop, bytes: &[u8], extended_rx: ExtendedRx) -> Result<(Header, usize), Error> {
    let Some((header, rest)) = bytes.split_first_chunk::<HEADER_LEN>() else {
        return Err(Error::Truncated);
    };
    let header = Header::from_bytes(*header);
    let allowed = match sop {
        Sop::Cable | Sop::CableDoublePrime => extended_rx.cable,
        Sop::Partner => extended_rx.partner,
        _ => false,
    };
    if header.extended() && !allowed {
        return Err(Error::UnsupportedExtended);
    }
    // PD R3.3 V1.0 §6.1.3: received GoodCRC revision carries no meaning.
    if header.revision().is_none()
        && header.message_type() != MessageType::Control(ControlType::GoodCrc)
    {
        return Err(Error::ReservedRevision);
    }
    let objects_len = header.object_count() * OBJECT_LEN;
    let body_len = if header.extended() {
        let Some(extended) = rest.first_chunk::<EXTENDED_HEADER_LEN>() else {
            return Err(Error::Truncated);
        };
        let extended = ExtendedHeader::from_bytes(*extended);
        // Table 6.57: a partner's Chunk or Chunk request may belong to a larger
        // Data Block, of which Data Size is the whole length.
        let part_of_block = sop == Sop::Partner
            && extended.chunked()
            && extended.data_size() <= MAX_EXTENDED_MSG_LEN;
        if !part_of_block && !is_single_chunk(extended) {
            return Err(Error::InvalidExtended);
        }
        match (extended.chunked(), objects_len) {
            (true, 0) => return Err(Error::InvalidExtended),
            (true, padded) => padded,
            // Table 6.3: NDO is reserved for unchunked messages.
            (false, _) => EXTENDED_HEADER_LEN + extended.data_size(),
        }
    } else {
        objects_len
    };
    Ok((header, HEADER_LEN + body_len + CRC_LEN)) // Transport prefixes are excluded.
}

impl Frame<'_> {
    /// Cable frames must be complete single-packet messages. Partner frames were
    /// sized by `wire_info`; their Chunk semantics belong to the policy layer.
    fn validate_extended(&self) -> Result<(), Error> {
        if self.header.extended() && self.sop != Sop::Partner {
            self.extended_data()?;
        }
        Ok(())
    }
}

/// Table 6.2: received revision code 0 is interpreted as PD2.
/// GoodCRC ignores revision entirely and must not use this helper.
pub fn revision(header: u16) -> Result<u8, Error> {
    Header(header)
        .revision()
        .map(SpecRevision::bits)
        .ok_or(Error::ReservedRevision)
}

/// USB PD R3.3 V1.0 §5.3.1.1.4: polynomial 04C11DB7, init FFFFFFFF, LSB-first,
/// complemented. Over the header and data bytes; sent little-endian.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { CRC32_POLYNOMIAL } else { 0 };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_external_known_vector() {
        // Check value from the CRC-32 catalogue, not this implementation.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn wire_frame_len_needs_the_extended_header_only_for_extended_frames() {
        assert_eq!(
            wire_frame_len(Sop::Partner, &0x11a1u16.to_le_bytes(), false, false),
            Ok(10)
        );
        assert_eq!(
            wire_frame_len(Sop::Partner, &[0xa1], false, false),
            Err(Error::Truncated)
        );
        let extended = 0x918cu16.to_le_bytes();
        assert_eq!(
            wire_frame_len(Sop::Partner, &extended, false, true),
            Err(Error::Truncated)
        );
        assert_eq!(
            wire_frame_len(
                Sop::Partner,
                &[extended[0], extended[1], 4, 0x80],
                false,
                true
            ),
            Ok(10)
        );
        assert_eq!(
            wire_frame_len(
                Sop::Partner,
                &[extended[0], extended[1], 4, 0x80],
                false,
                false
            ),
            Err(Error::UnsupportedExtended)
        );
    }

    // The display must show what was sent: fixed values only for fixed supplies,
    // and nothing at all for other messages.
    #[test]
    fn advertisements_come_from_partner_source_capabilities_only() {
        let wire = |header: u16, objects: [u32; 2]| {
            let mut bytes = header.to_le_bytes().to_vec();
            for raw in objects {
                bytes.extend(raw.to_le_bytes());
            }
            bytes.extend(crc32(&bytes).to_le_bytes());
            bytes
        };
        let pdos = [0x0801_912c, 0xc0dc_2164];
        let bytes = wire(0x21a1, pdos);
        let (frame, _) = decode_wire(Sop::Partner, &bytes, false).unwrap();
        let offer = frame.advertisements().unwrap();
        assert_eq!(offer.count, 2);
        assert_eq!(offer.objects[0].fixed, Some((5_000, 3_000)));
        assert_eq!(
            (offer.objects[1].raw, offer.objects[1].fixed),
            (pdos[1], None)
        );
        assert_eq!(frame.message().unwrap().objects(), pdos);
        // Sink_Capabilities, and Source_Capabilities_Extended with the same type number.
        let (sink, extended) = (wire(0x20a4, pdos), wire(0xa1a1, [0x8019, 0]));
        for (sop, bytes) in [
            (Sop::Cable, &bytes),
            (Sop::Partner, &sink),
            (Sop::Partner, &extended),
        ] {
            let (frame, _) = decode_wire_with(sop, bytes, false, true).unwrap();
            assert_eq!(frame.advertisements(), Err(Error::NotSourceCapabilities));
        }
    }
}
