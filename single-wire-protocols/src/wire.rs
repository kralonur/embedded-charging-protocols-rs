//! Appendix B physical and logical layer for SCP/FCP register transactions:
//! pings, ¼-UI syncs, MSB-first bytes with odd parity, and CRC-8. AFC only
//! shares the bounded physical timing helpers and retry policy.

use crate::{DiscoveryError, Error, Transport, UI_US};
use crc::{Algorithm, Crc, NoTable};

/// Appendix B.3.7.2 polynomial; zero-initialized, MSB-first CRC profile.
/// `check` is the independently calculated remainder for ASCII "123456789".
const ALGORITHM: Algorithm<u8> = Algorithm {
    width: 8,
    poly: 0x39,
    init: 0,
    refin: false,
    refout: false,
    xorout: 0,
    check: 0x8f,
    residue: 0,
};
pub(super) const CRC: Crc<u8, NoTable> = Crc::<u8, NoTable>::new(&ALGORITHM);
/// Single-byte register read command (`SBRRD`, Figure B.18).
pub(super) const READ: u8 = 0x0c;
/// Single/multiple-byte register write commands (Figures B.20–B.23).
pub(super) const WRITE: u8 = 0x0b;
pub(super) const MULTI_WRITE: u8 = 0x1b;
/// Acknowledgement codes in the low nibble, `0bxxxx_1000` and `0bxxxx_0011`.
/// Bit 7 is an adapter status flag, so 0x88 and 0x83 are valid too
/// (B.9.1, Table B.15). The whole byte is part of the CRC.
pub(super) const ACK: u8 = 0x08;
pub(super) const NACK: u8 = 0x03;
pub(super) const ACK_MASK: u8 = 0x0f;
/// Reply lengths in bytes: ACK, value and CRC (Figure B.19, and
/// `SC8545_SCP_ACK_AND_CRC_LEN` plus one data byte in `sc8545_protocol.h`);
/// a NACK is assumed to carry only its CRC.
const ACK_LEN: usize = 3;
const NACK_LEN: usize = 2;
/// Ping length in UI: Table B.4 `Tp-MT/16/Tb-MT`.
pub(super) const PING_UI: u32 = 16;
/// Accepted bit and ping lengths in µs (Tables B.3/B.4, Tb-ST, Tp-MR).
/// The separate TUI-R clock tolerance does not widen these absolute limits.
const UI_MIN_US: u32 = 144;
const UI_MAX_US: u32 = 176;
pub(super) const PING_MIN_US: u32 = PING_UI * UI_MIN_US;
pub(super) const PING_MAX_US: u32 = PING_UI * UI_MAX_US;
/// Figure B.6 and Table B.4 (Twait_f, Tsreq): wait through the end of
/// five UI on the slowest clock, allowing for edge timestamp delay.
const RESPONSE_US: u32 = 5 * UI_MAX_US + EDGE_US;
/// Idle UI after the closing ping exchange, within Table B.4's 1–5 UI
/// transaction interval `Twait`.
const SETTLE_UI: u32 = 4;
/// Transmit timing may run 10% long: Table B.4 `Tb-MT` 144–176 µs,
/// `Tb/4-MT` 36–44 µs and `Tp-MT` 2304–2816 µs around the nominal value.
/// Overhead may stretch a ping, never a sync by more than 4 µs.
const TX_TOLERANCE_DIVISOR: u32 = 10;
/// Longest single sample in µs. Implementation choice: at least four
/// observations within the shortest received sync (Table B.4 `Tb/4-MR`, 36 µs).
const SAMPLE_MAX_US: u32 = 8;
/// Shortest received sync pulse accepted, in µs. Table B.4 `Tb/4-MR` is
/// 36–44 µs, but a tested charger's pulses measured 30 µs. A sync differs
/// from a data bit (at least 144 µs) by length, so the lower bound only
/// rejects glitches: half of the nominal quarter UI.
const SYNC_MIN_US: u32 = UI_US / 8;
/// Polling step in µs. Implementation choice for sub-sync edge timestamps.
const POLL_US: u32 = 1;
/// Worst-case edge timestamp delay in µs: the level can change just
/// after capture, before the old sample returns. Allow its remainder,
/// the polling gap and the new sample. Only one edge can shorten or
/// lengthen a measured width by this much.
const EDGE_US: u32 = 2 * SAMPLE_MAX_US + POLL_US;
/// Attempts per transaction. Huawei's `SC8545_SCP_RETRY_TIME` and Samsung's
/// AFC `AFC_COMM_CNT` both make three attempts in total.
const ATTEMPTS: u32 = 3;
/// Released-bus UI before another attempt. Longer than the most a failed
/// read can leave the charger sending: ping, low UI, three bytes with sync
/// (9¾ UI each), end sync, ping and low UI, about 64 UI at up to 176 µs.
pub(super) const RECOVERY_UI: u32 = 100;

/// Read one register, retrying damaged or unanswered transactions.
/// D− is released after every attempt.
pub(super) fn read_address<T: Transport>(phy: &mut T, register: u8) -> Result<u8, Error<T::Error>> {
    read(phy, register, None)
}

/// Reuse the measured opening ping only for the first attempt. After
/// recovery, every retry needs its own fresh ping exchange.
pub(super) fn read<T: Transport>(
    phy: &mut T,
    register: u8,
    mut opening: Option<u32>,
) -> Result<u8, Error<T::Error>> {
    retried(phy, Report::First, |phy| {
        attempt(phy, &[READ, register], true, opening.take())
    })
}

/// Run the first read in the same timing window as the discovery ping.
/// An unanswered or malformed ping consumes just one discovery attempt.
pub(super) fn discover<T: Transport, D>(
    phy: &mut T,
    first_read: impl FnOnce(&mut T, u32) -> Result<D, Error<T::Error>>,
) -> Result<D, DiscoveryError<T::Error>> {
    match exchange_ping(phy) {
        Ok(ui) => first_read(phy, ui).map_err(DiscoveryError::Read),
        Err(error) => {
            phy.drive(None)
                .map_err(|e| DiscoveryError::Ping(Error::Transport(e)))?;
            Err(DiscoveryError::Ping(error))
        }
    }
}

pub(super) enum Report {
    First,
    Last,
}

pub(super) fn retried<T: Transport, R>(
    phy: &mut T,
    report: Report,
    mut attempt: impl FnMut(&mut T) -> Result<R, Error<T::Error>>,
) -> Result<R, Error<T::Error>> {
    // A silent retry must not hide a local timing failure. For register
    // reads also keep the first communication fault; success, NACK and
    // transport errors always win.
    let mut first = None;
    for _ in 1..ATTEMPTS {
        match attempt(phy) {
            Err(error) if error.is_retryable() => {
                if error.is_timing() || (matches!(report, Report::First) && first.is_none()) {
                    first = Some(error);
                }
                phy.delay_us(RECOVERY_UI * UI_US);
            }
            result => return result,
        }
    }
    match attempt(phy) {
        Err(Error::Timeout) => Err(first.unwrap_or(Error::Timeout)),
        Err(error)
            if matches!(report, Report::First) && error.is_retryable() && !error.is_timing() =>
        {
            Err(first.unwrap_or(error))
        }
        result => result,
    }
}

/// Write one or two registers, retrying damaged or unanswered transactions
/// like Huawei's `sc8545_scp_adapter_reg_write` (`SC8545_SCP_RETRY_TIME`).
/// Every value written is absolute, so repeating an applied write is
/// harmless; a NACK is an answer and is not retried. Two-byte values use
/// one packet, avoiding partially updated setpoints.
pub(super) fn write<T: Transport>(
    phy: &mut T,
    register: u8,
    value: &[u8],
) -> Result<(), Error<T::Error>> {
    match value {
        [byte] => retried(phy, Report::Last, |phy| {
            attempt(phy, &[WRITE, register, *byte], false, None)
        })
        .map(|_| ()),
        [high, low] => retried(phy, Report::Last, |phy| {
            attempt(phy, &[MULTI_WRITE, register, 2, *high, *low], false, None)
        })
        .map(|_| ()),
        // All callers are internal and use one- or two-byte control registers.
        _ => Err(Error::Framing),
    }
}

fn attempt<T: Transport>(
    phy: &mut T,
    command: &[u8],
    read: bool,
    opening: Option<u32>,
) -> Result<u8, Error<T::Error>> {
    let packet = command
        .iter()
        .copied()
        .chain(core::iter::once(CRC.checksum(command)));
    let result = transaction(phy, packet, read, opening).and_then(|reply| reply.value());
    phy.drive(None).map_err(Error::Transport)?;
    result
}

/// Figures B.18 and B.19: ping exchange, command, ping exchange, reply,
/// ping exchange. A complete reply is checked only after the closing
/// exchange, so a parity or CRC failure still leaves the bus idle.
fn transaction<T: Transport>(
    phy: &mut T,
    packet: impl IntoIterator<Item = u8>,
    read: bool,
    opening: Option<u32>,
) -> Result<Reply, Error<T::Error>> {
    let ui = match opening {
        Some(ui) => ui,
        None => exchange_ping(phy)?,
    };
    // Use the middle of the 1–2 UI terminal request window (Figure
    // B.12), clear of the charger's driven-low UI even with edge jitter.
    phy.delay_us(ui + ui / 2);
    send(phy, packet)?;
    let ui = finish_ping(phy).map_err(timeout_at(Error::ReplyPingTimeout))?;
    let reply = receive(phy, ui, read).map_err(timeout_at(Error::DataTimeout))?;
    phy.delay_us(ui + ui / 2);
    let ui = exchange_ping(phy).map_err(timeout_at(Error::FinalPingTimeout))?;
    // Respect the charger's final active-low interval and idle settle.
    phy.delay_us(SETTLE_UI * ui);
    Ok(reply)
}

fn timeout_at<E>(stage: Error<E>) -> impl FnOnce(Error<E>) -> Error<E> {
    |error| match error {
        Error::Timeout => stage,
        other => other,
    }
}

/// Send the packet through the high part of the terminal ping. Its leading
/// edge completes the last sync (Figures B.8–B.10).
fn send<T: Transport>(
    phy: &mut T,
    packet: impl IntoIterator<Item = u8>,
) -> Result<(), Error<T::Error>> {
    // The bus is low after the charger's active-low interval.
    let mut previous = false;
    for byte in packet {
        sync_then_hold(phy, previous, byte & 0x80 != 0, UI_US)?;
        for bit in (0..7).rev() {
            hold(phy, byte & (1 << bit) != 0, UI_US)?;
        }
        previous = parity_bit(byte);
        hold(phy, previous, UI_US)?;
    }
    sync_then_hold(phy, previous, true, PING_UI * UI_US)
}

/// A complete charger reply, checked once the bus is idle again.
struct Reply {
    bytes: [u8; ACK_LEN],
    len: usize,
    parity_ok: bool,
}

impl Reply {
    /// B.3.7.2 puts every data byte of the packet under the CRC, so it is
    /// checked over the acknowledgement as well. Not yet confirmed by a
    /// capture from real hardware.
    fn value<E>(&self) -> Result<u8, Error<E>> {
        let (payload, crc) = self.bytes[..self.len].split_at(self.len - 1);
        if !self.parity_ok {
            Err(Error::Parity)
        } else if CRC.checksum(payload) != crc[0] {
            Err(Error::Crc)
        } else if self.bytes[0] & ACK_MASK == NACK {
            Err(Error::Nack)
        } else {
            // Write acknowledgements have no data byte; their caller only
            // consumes success after parity/CRC and the closing ping pass.
            Ok(payload.get(1).copied().unwrap_or_default())
        }
    }
}

/// Receive the reply bytes and the charger ping that ends the transfer.
/// The acknowledgement byte decides how many bytes follow it.
fn receive<T: Transport>(phy: &mut T, ui: u32, read: bool) -> Result<Reply, Error<T::Error>> {
    let (ack, mut previous) = receive_byte(phy, false, ui)?;
    let len = match ack & ACK_MASK {
        ACK if read => ACK_LEN,
        ACK => NACK_LEN,
        NACK => NACK_LEN,
        _ => return Err(Error::Ack),
    };
    let mut reply = Reply {
        bytes: [ack, 0, 0],
        len,
        parity_ok: previous == parity_bit(ack),
    };
    for slot in &mut reply.bytes[1..len] {
        let (byte, parity) = receive_byte(phy, previous, ui)?;
        reply.parity_ok &= parity == parity_bit(byte);
        *slot = byte;
        previous = parity;
    }
    let (start, high) = receive_sync(phy, previous, ui)?;
    if !high {
        return Err(Error::Framing);
    }
    ping_end(phy, start)?;
    Ok(reply)
}

/// The odd-parity bit that follows `byte` (Appendix B.3.7.1).
pub(super) fn parity_bit(byte: u8) -> bool {
    byte.count_ones().is_multiple_of(2)
}

/// One SCP/FCP link discovery attempt (B.3.2). Send no command and leave
/// D− released. The caller spaces attempts and checks the lines between
/// them. A valid ping establishes presence, not protocol support.
pub fn discovery_ping<T: Transport>(phy: &mut T) -> Result<(), Error<T::Error>> {
    let result = exchange_ping(phy);
    phy.drive(None).map_err(Error::Transport)?;
    let ui = result?;
    phy.delay_us(SETTLE_UI * ui);
    Ok(())
}

/// Reset an unresponsive SCP/FCP link (B.3.4, Figure B.11), not the
/// connection. The caller must check default VBUS and idle lines first,
/// then verify them again before starting a fresh detector. This does not
/// establish a link or confirm the output. Never use during output control.
pub fn reset_bus<T: Transport>(phy: &mut T) -> Result<(), Error<T::Error>> {
    // Table B.4: Treset in UI, followed by one actively low UI (Tfc_low).
    const RESET_UI: u32 = 100;
    phy.drive(None).map_err(Error::Transport)?;
    // Allow even an interrupted response to finish before driving D−.
    phy.delay_us(RECOVERY_UI * UI_US);
    if sample(phy)? {
        return Err(Error::Framing);
    }
    let result = hold(phy, true, RESET_UI * UI_US).and_then(|()| hold(phy, false, UI_US));
    phy.drive(None).map_err(Error::Transport)?;
    result
}

/// Send the terminal ping and return the UI measured from the charger's.
fn exchange_ping<T: Transport>(phy: &mut T) -> Result<u32, Error<T::Error>> {
    hold(phy, true, PING_UI * UI_US)?;
    finish_ping(phy)
}

fn finish_ping<T: Transport>(phy: &mut T) -> Result<u32, Error<T::Error>> {
    let end = phy.now_us();
    // Appendix B requires one UI actively low before releasing the bus.
    hold(phy, false, UI_US)?;
    phy.drive(None).map_err(Error::Transport)?;
    let start = wait_level(phy, true, end + RESPONSE_US)?;
    ping_end(phy, start)
}

/// Wait for a charger ping that began at `start` to end, check its width
/// and derive the receive UI from it.
fn ping_end<T: Transport>(phy: &mut T, start: u32) -> Result<u32, Error<T::Error>> {
    let end = match wait_level(phy, false, start + PING_MAX_US + EDGE_US) {
        // The pulse began but never fell in time. It was not silence.
        Err(Error::Timeout) => return Err(Error::Framing),
        result => result?,
    };
    let width = end - start;
    if width < PING_MIN_US - EDGE_US {
        return Err(Error::Framing);
    }
    // Round to the nearest UI and keep observation jitter out of the clock.
    Ok(((width + PING_UI / 2) / PING_UI).clamp(UI_MIN_US, UI_MAX_US))
}

/// Appendix B.3.3: drive at least three edges between `previous` (the bus
/// level, or the last parity bit) and the `next` level.
fn sync_then_hold<T: Transport>(
    phy: &mut T,
    previous: bool,
    next: bool,
    us: u32,
) -> Result<(), Error<T::Error>> {
    let (before, driven) = phy.with_tx_sync(|phy| {
        hold(phy, !previous, UI_US / 4)?;
        hold(phy, previous, UI_US / 4)?;
        if previous == next {
            hold(phy, !previous, UI_US / 4)?;
        }
        // A pending interrupt must not lengthen the last quarter UI.
        let before = phy.now_us();
        phy.drive(Some(next)).map_err(Error::Transport)?;
        let driven = phy.now_us();
        if driven.saturating_sub(before) > UI_US / 4 / TX_TOLERANCE_DIVISOR {
            return Err(Error::LongSync);
        }
        Ok((before, driven))
    })?;
    // Service deferred work inside the following bit or ping, not on top
    // of it. This interval starts only once the GPIO drive has completed.
    let deferred = phy.now_us().saturating_sub(driven);
    phy.delay_us(us.saturating_sub(deferred));
    if phy.now_us().saturating_sub(before) > us + us / TX_TOLERANCE_DIVISOR {
        return Err(Error::LongPulse);
    }
    Ok(())
}

/// Decode a two or three ¼-UI sync and return where the next bit starts
/// and its level. The level half a UI after the third edge tells a long
/// first bit apart from a third sync pulse; a third pulse is assumed as
/// long as the measured first, which has the same level: slow edges make
/// the high and the low pulses differ. Any pulse under half a UI is a sync.
fn receive_sync<T: Transport>(
    phy: &mut T,
    previous: bool,
    ui: u32,
) -> Result<(u32, bool), Error<T::Error>> {
    let first = wait_level(phy, !previous, phy.now_us() + RESPONSE_US)?;
    let second = wait_level(phy, previous, first + ui / 2)?;
    if second - first < SYNC_MIN_US {
        return Err(Error::Framing);
    }
    let third = wait_level(phy, !previous, second + ui / 2)?;
    if third - second < SYNC_MIN_US {
        return Err(Error::Framing);
    }
    wait_until(phy, third + ui / 2)?;
    let level = sample(phy)?;
    let start = if level == previous {
        third + (second - first)
    } else {
        third
    };
    Ok((start, level))
}

/// Receive a sync, eight MSB-first data bits and the parity bit, each
/// sampled at its centre. Returns the byte and its received parity bit.
fn receive_byte<T: Transport>(
    phy: &mut T,
    previous: bool,
    ui: u32,
) -> Result<(u8, bool), Error<T::Error>> {
    let (start, level) = receive_sync(phy, previous, ui)?;
    // After two pulses the sync discriminator already sampled the MSB
    // at its centre. After three it sampled early, so wait for bit zero.
    let (mut byte, next) = if level != previous {
        (u8::from(level), 1)
    } else {
        (0, 0)
    };
    for index in next..8 {
        wait_until(phy, start + ui * index + ui / 2)?;
        byte = (byte << 1) | u8::from(sample(phy)?);
    }
    wait_until(phy, start + 8 * ui + ui / 2)?;
    let parity = sample(phy)?;
    // Return at the parity bit's centre: the next sync's first edge is
    // half a UI away, so a charger whose bits run short is not missed.
    Ok((byte, parity))
}

pub(super) fn sample<T: Transport>(phy: &mut T) -> Result<bool, Error<T::Error>> {
    let before = phy.now_us();
    let high = phy.sample().map_err(Error::Transport)?;
    if phy.now_us().saturating_sub(before) > SAMPLE_MAX_US {
        return Err(Error::SlowSample);
    }
    Ok(high)
}

/// Wait for `deadline`. Arriving more than one sample late is a timing
/// failure, never a silently shifted sample point.
pub(super) fn wait_until<T: Transport>(phy: &mut T, deadline: u32) -> Result<(), Error<T::Error>> {
    while phy.now_us() < deadline {
        phy.delay_us(POLL_US);
    }
    // A pause can occur inside the wait, not only before it starts.
    if phy.now_us() > deadline + SAMPLE_MAX_US {
        return Err(Error::LateSample);
    }
    Ok(())
}

/// Poll until the bus reads `high`, returning when it was seen.
fn wait_level<T: Transport>(
    phy: &mut T,
    high: bool,
    deadline: u32,
) -> Result<u32, Error<T::Error>> {
    loop {
        let level = sample(phy)?;
        let now = phy.now_us();
        if now > deadline {
            return Err(Error::Timeout);
        }
        if level == high {
            return Ok(now);
        }
        phy.delay_us(POLL_US);
    }
}

pub(super) fn hold<T: Transport>(phy: &mut T, high: bool, us: u32) -> Result<(), Error<T::Error>> {
    let before = phy.now_us();
    phy.drive(Some(high)).map_err(Error::Transport)?;
    let slack = us / TX_TOLERANCE_DIVISOR;
    let sync = us == UI_US / 4;
    // Time a short sync from the drive call, not its return. With fixed
    // GPIO latency this avoids adding that latency to every pulse. Never
    // spend more than the 4 µs slack, even if the edge was at the very
    // end of drive(). Bits, pings and resets keep their full hold time.
    let setup = if sync {
        phy.now_us().saturating_sub(before)
    } else {
        0
    };
    phy.delay_us(us - setup.min(slack));
    if setup > slack || phy.now_us().saturating_sub(before) > us + slack {
        return Err(if sync {
            Error::LongSync
        } else {
            Error::LongPulse
        });
    }
    Ok(())
}
