//! Boundary tests exercise the complete wire exchange against a scheduled
//! source, including all sync/parity/CRC checks and legacy type fallback.
use single_wire_protocols::scp::{Capabilities, Modes, Step, detect};
use single_wire_protocols::{Error, Transport};
use std::collections::VecDeque;

const UI: u64 = 160;
const Q: u64 = 40;

#[derive(Clone, Copy)]
enum Reply {
    Ack(u8),
    Nack,
    BadCrc,
    BadParity,
    WriteAck,
}

struct Source {
    now: u64,
    level: Option<bool>,
    edges: Vec<(u64, bool)>,
    replies: VecDeque<Reply>,
    pings: usize,
    pending: bool,
    silent: bool,
    silent_on_retry: bool,
    /// Ignore the opening, post-command or closing ping of every attempt.
    skip_ping: Option<usize>,
    skip_data: bool,
    command_gap: Option<u64>,
    /// Time from releasing D− or sampling its level until the call returns.
    release_us: u64,
    sample_us: u64,
    poll_overhead_us: u64,
    read_bits: Vec<bool>,
    contention: bool,
    stretch_sync: bool,
    drive_us: u64,
    command_edges: Vec<u64>,
    /// Edge range and time of return from each protected sync.
    sync_edges: Vec<(usize, usize, u64)>,
    registers: Option<[u8; 256]>,
    commands: Vec<Vec<u8>>,
    command_start: usize,
    reject_write: bool,
    corrupt_readback: bool,
    damaged_write_acks: usize,
    /// Its sync pulses, high and low.
    sync_us: (u64, u64),
    /// Its own bit time, and the time from the released bus to its ping.
    ui: u64,
    delay: u64,
}

impl Source {
    fn new(replies: impl IntoIterator<Item = Reply>) -> Self {
        Self {
            now: 0,
            level: None,
            edges: vec![],
            replies: replies.into_iter().collect(),
            pings: 0,
            pending: false,
            silent: false,
            silent_on_retry: false,
            skip_ping: None,
            skip_data: false,
            command_gap: None,
            release_us: 0,
            sample_us: 0,
            poll_overhead_us: 0,
            read_bits: vec![],
            contention: false,
            stretch_sync: false,
            drive_us: 0,
            command_edges: vec![],
            sync_edges: vec![],
            registers: None,
            commands: vec![],
            command_start: 0,
            reject_write: false,
            corrupt_readback: false,
            damaged_write_acks: 0,
            sync_us: (Q, Q),
            ui: UI,
            delay: UI,
        }
    }

    fn response(&mut self) {
        self.edges.clear();
        if self.silent || self.skip_ping == Some(self.pings % 3) {
            return;
        }
        let ui = self.ui;
        let mut at = self.now + self.delay;
        self.edges.push((at, true));
        at += 16 * ui;
        self.edges.push((at, false));
        if self.pings % 3 != 2 || self.skip_data {
            return;
        }
        at += 3 * ui;
        let reply = if let Some(registers) = &mut self.registers {
            let packet: Vec<u8> = self.read_bits[self.command_start + 1..]
                .as_chunks::<9>()
                .0
                .iter()
                .map(|bits| {
                    bits[..8]
                        .iter()
                        .fold(0, |value, bit| (value << 1) | u8::from(*bit))
                })
                .collect();
            self.command_start = self.read_bits.len();
            let (crc, command) = packet.split_last().unwrap();
            assert_eq!(*crc, checksum(command));
            self.commands.push(command.to_vec());
            match command {
                [0x0c, address] => Reply::Ack(registers[usize::from(*address)]),
                [0x0b, address, value] if !self.reject_write => {
                    registers[usize::from(*address)] = value ^ u8::from(self.corrupt_readback);
                    Reply::WriteAck
                }
                [0x1b, address, 2, high, low] if !self.reject_write => {
                    registers[usize::from(*address)] = *high;
                    registers[usize::from(*address) + 1] = low ^ u8::from(self.corrupt_readback);
                    Reply::WriteAck
                }
                _ => Reply::Nack,
            }
        } else {
            self.replies.pop_front().unwrap_or(Reply::Nack)
        };
        let mut packet = match reply {
            Reply::Ack(data) => vec![0x08, data],
            Reply::Nack => vec![0x03],
            Reply::WriteAck => vec![0x08],
            Reply::BadCrc | Reply::BadParity => vec![0x08, 0x98],
        };
        let checksum = checksum(&packet);
        let damaged = matches!(reply, Reply::WriteAck) && self.damaged_write_acks > 0;
        self.damaged_write_acks -= usize::from(damaged);
        packet.push(if matches!(reply, Reply::BadCrc) || damaged {
            checksum ^ 1
        } else {
            checksum
        });
        let mut previous = false;
        for (index, byte) in packet.into_iter().enumerate() {
            let next = byte & 0x80 != 0;
            sync(&mut self.edges, &mut at, previous, next, self.sync_us);
            for bit in (0..8).rev() {
                self.edges.push((at, byte & (1 << bit) != 0));
                at += ui;
            }
            previous = byte.count_ones().is_multiple_of(2);
            if matches!(reply, Reply::BadParity) && index == 0 {
                previous = !previous;
            }
            self.edges.push((at, previous));
            at += ui;
        }
        sync(&mut self.edges, &mut at, previous, true, self.sync_us);
        self.edges.push((at, true));
        at += 16 * ui;
        self.edges.push((at, false));
    }
}

fn sync(
    edges: &mut Vec<(u64, bool)>,
    at: &mut u64,
    previous: bool,
    next: bool,
    (high_us, low_us): (u64, u64),
) {
    let width = |high| if high { high_us } else { low_us };
    for high in [!previous, previous] {
        edges.push((*at, high));
        *at += width(high);
    }
    if previous == next {
        edges.push((*at, !previous));
        *at += width(!previous);
    }
}

// Independent bit-by-bit reference, not the library's CRC implementation.
fn checksum(bytes: &[u8]) -> u8 {
    let mut value = 0u8;
    for byte in bytes {
        value ^= byte;
        for _ in 0..8 {
            value = if value & 0x80 != 0 {
                (value << 1) ^ 0x39
            } else {
                value << 1
            };
        }
    }
    value
}

impl Transport for Source {
    type Error = ();
    fn drive(&mut self, high: Option<bool>) -> Result<(), ()> {
        if high.is_some()
            && self
                .edges
                .last()
                .is_some_and(|(at, _)| self.now >= *at && self.now < *at + self.ui)
        {
            self.contention = true;
        }
        if self.pings == 1
            && high.is_some()
            && self.level.is_none()
            && let Some(&(end, _)) = self.edges.last()
        {
            self.command_gap = Some(self.now - end);
        }
        if high.is_some() {
            self.now += self.drive_us;
            if self.pings == 1 && !self.pending {
                self.command_edges.push(self.now);
            }
        }
        self.level = high;
        if high.is_none() && self.pending {
            self.pending = false;
            self.response();
            self.now += self.release_us;
        }
        Ok(())
    }
    fn with_tx_sync<R>(&mut self, send: impl FnOnce(&mut Self) -> R) -> R {
        let first = self.command_edges.len();
        let result = send(self);
        if self.pings == 1 {
            self.sync_edges
                .push((first, self.command_edges.len(), self.now));
        }
        result
    }
    fn sample(&mut self) -> Result<bool, ()> {
        let captured = self.now;
        self.now += self.sample_us;
        Ok(self
            .edges
            .iter()
            .rev()
            .find(|(at, _)| *at <= captured)
            .is_some_and(|(_, high)| *high))
    }
    fn now_us(&self) -> u32 {
        self.now as u32
    }
    fn delay_us(&mut self, us: u32) {
        // The 100-UI gap before a retry: an aborted attempt starts over at
        // a fresh transaction, with no partial command bits kept.
        if us == 100 * UI as u32 {
            self.silent |= self.silent_on_retry;
            self.pings = self.pings.div_ceil(3) * 3;
            self.pending = false;
            self.read_bits.truncate(self.command_start);
        }
        if self.level == Some(true) && us == 2_560 {
            self.pings += 1;
            self.pending = true;
        }
        if self.pings % 3 == 1
            && us == 160
            && let Some(high) = self.level
        {
            self.read_bits.push(high);
        }
        self.now += u64::from(us);
        if us == 1 {
            self.now += self.poll_overhead_us;
        }
        if self.stretch_sync && us == 40 && self.level.is_some() {
            self.now += 5;
        }
    }
}

#[test]
fn modern_adapter_requires_a_checked_read_and_reports_modes() {
    assert_eq!(checksum(b"123456789"), 0x8f);
    assert_eq!(checksum(&[0x0c, 0x7e]), 0x12);
    assert_eq!(checksum(&[0x08, 0xb8]), 0xef);
    for (data, modes) in [
        (0x90, Modes::LowVoltage),
        (0x9c, Modes::HighVoltage),
        (0xb8, Modes::Both),
    ] {
        let mut source = Source::new([Reply::Ack(data)]);
        let adapter = detect(&mut source).unwrap();
        assert_eq!(adapter.modes, modes);
        assert_eq!(adapter.type0, Some(data));
        assert_eq!(adapter.capabilities, None);
        assert_eq!(source.level, None);
        assert_eq!(source.pings, 6);
        assert_eq!(
            &source.read_bits[1..9],
            &[false, false, false, false, true, true, false, false]
        );
        assert!(source.now < 80_000);
    }
    // Verify Table B.19 specification register decoding, including 0x9c current extension.
    let mut source = Source::new([
        Reply::Ack(0xb8),          // 0x7e Type0: Both
        Reply::Ack((2 << 6) | 55), // 0x92 MinVout: 55 * 10^2 = 5500 mV
        Reply::Ack((3 << 6) | 11), // 0x93 MaxVout: 11 * 10^3 = 11000 mV
        Reply::Ack((2 << 6) | 10), // 0x94 MinIout: 10 * 10^2 = 1000 mA
        Reply::Ack((2 << 6) | 60), // 0x95 MaxIout: 60 * 10^2 = 6000 mA (>= 6A threshold)
        Reply::Ack(60),            // 0x9c MaxIoutExtend: +600 mA -> 6600 mA
        Reply::Ack((1 << 7) | 2),  // 0x96 VStep: 2 * 10^1 = 20 mV
        Reply::Ack((1 << 7) | 5),  // 0x97 IStep: 5 * 10^1 = 50 mA
        Reply::Ack((1 << 7) | 66), // 0x90 MaxPower: 66 * 10^1 = 660 (66.0 W)
    ]);
    let adapter = detect(&mut source).unwrap();
    assert_eq!(
        adapter.capabilities,
        Some(Capabilities {
            min_mv: 5_500,
            max_mv: 11_000,
            min_ma: 1_000,
            max_ma: 6_600,
            vstep_mv: Step::Ack(0x82),
            istep_ma: Step::Ack(0x85),
            max_power_dw: Some(660),
        })
    );
}

// An unusable step is diagnostic evidence, never permission to write.
#[test]
fn step_replies_keep_nacks_distinct_from_both_zero_encodings() {
    use single_wire_protocols::{control::RequestError, scp::control::Output};

    let replies = [
        (Reply::Nack, Step::Nack, None),
        (Reply::Ack(0), Step::Ack(0), None),
        (Reply::Ack(0x80), Step::Ack(0x80), None),
        (Reply::Ack(20), Step::Ack(20), Some(20)),
        (Reply::Ack(0x85), Step::Ack(0x85), Some(50)),
    ];
    for (v, voltage, mv) in replies {
        for (i, current, ma) in replies {
            let mut source = Source::new([
                Reply::Ack(0xb8), // Both modes
                Reply::Ack(0xa1), // 3300 mV
                Reply::Ack(0xcc), // 12000 mV
                Reply::Ack(0x83), // 300 mA
                Reply::Ack(0xa8), // 4000 mA
                v,
                i,
                Reply::Ack(0xa8), // 40 W
            ]);
            let adapter = detect(&mut source).unwrap();
            let cap = adapter.capabilities.unwrap();
            assert_eq!((cap.vstep_mv, cap.istep_ma), (voltage, current));
            assert_eq!((voltage.value(), current.value()), (mv, ma));
            let output = Output::new(adapter, 5_000, 1_000);
            if mv.is_some() && ma.is_some() {
                assert!(output.is_ok());
            } else {
                assert_eq!(output, Err(RequestError::MissingRatings));
            }
        }
    }
}

#[test]
fn legacy_detection_requires_both_type_registers() {
    let mut source = Source::new([Reply::Nack, Reply::Ack(0x90), Reply::Ack(0x10)]);
    let adapter = detect(&mut source).unwrap();
    assert_eq!(adapter.modes, Modes::LowVoltage);
    assert_eq!(adapter.type0, None);
    assert_eq!(adapter.type1, Some(0x90));
    assert_eq!(adapter.capabilities, None);
    assert_eq!(source.pings, 12);
    assert!(!source.contention);
    for (packet, register) in source
        .read_bits
        .as_chunks::<28>()
        .0
        .iter()
        .zip([0x7e, 0x80, 0x81])
    {
        let decode = |bits: &[bool]| {
            bits.iter()
                .fold(0u8, |value, bit| (value << 1) | u8::from(*bit))
        };
        assert_eq!(decode(&packet[1..9]), 0x0c);
        assert_eq!(decode(&packet[10..18]), register);
        assert_eq!(decode(&packet[19..27]), checksum(&[0x0c, register]));
    }
    // A NACK at either legacy register, as from an FCP-only adapter, means
    // no SCP rather than an undetermined result.
    for replies in [
        &[Reply::Ack(0xa0), Reply::Ack(0x80)][..],
        &[Reply::Nack, Reply::Nack],
        &[Reply::Nack, Reply::Ack(0x90), Reply::Nack],
    ] {
        let mut source = Source::new(replies.iter().copied());
        assert_eq!(detect(&mut source), Err(Error::NotScp));
        assert_eq!(source.level, None);
    }
}

#[test]
fn programmable_type_patterns_preserve_all_data_and_parity_combinations() {
    for value in 0..=u8::MAX {
        if value & 0x10 == 0 || (value & 0x04 != 0 && value & 0x08 == 0) {
            continue;
        }
        let mut source = Source::new([Reply::Ack(value)]);
        assert_eq!(detect(&mut source).unwrap().type0, Some(value));
        assert!(!source.contention);
    }
}

#[test]
fn corrupt_packets_do_not_fall_back_or_claim_scp() {
    for (reply, expected) in [
        (Reply::BadCrc, Error::Crc),
        (Reply::BadParity, Error::Parity),
    ] {
        // Three attempts, each closing its ping exchange.
        let mut source = Source::new([reply; 3]);
        assert_eq!(detect(&mut source), Err(expected));
        assert_eq!(source.level, None);
        assert_eq!(source.pings, 9);
        assert!(!source.contention);
        // A retry after one damaged reply recovers the same register.
        let mut source = Source::new([reply, Reply::Ack(0xb8)]);
        assert_eq!(
            detect(&mut source).map(|adapter| adapter.modes),
            Ok(Modes::Both)
        );
        assert!(!source.contention);
    }
}

// The ACK starts with a three-pulse sync and the data with two. A 3 µs
// poll reaches the 80 µs centre 1 µs late; an 8 µs sample is still legal.
// Checking that same deadline again after the sample would reject it.
#[test]
fn two_pulse_sync_samples_the_msb_only_once() {
    let mut source = Source::new([Reply::Ack(0xb8)]);
    source.sample_us = 8;
    source.poll_overhead_us = 2;
    assert_eq!(
        detect(&mut source).map(|adapter| adapter.type0),
        Ok(Some(0xb8))
    );
    assert_eq!(source.pings, 6);
    assert_eq!(source.level, None);
    assert!(!source.contention);
}

// An interrupt between the last sync delay and the next drive stretches
// the last pulse. Guard that edge too, but never the 16-UI ping itself.
#[test]
fn sync_guard_ends_at_first_bit_or_ping_edge() {
    let mut source = Source::new([Reply::Ack(0xb8)]);
    assert!(detect(&mut source).is_ok());
    // READ 0x7e and its CRC 0x12 use both two- and three-pulse syncs.
    assert_eq!(source.sync_edges.len(), 4);
    let mut start = 0;
    for &(first, end, returned) in &source.sync_edges {
        assert_eq!(first, start);
        let edges = &source.command_edges[first..end];
        assert!(matches!(edges.len(), 3 | 4));
        assert_eq!(edges.last(), Some(&returned));
        assert!(edges.windows(2).all(|pair| pair[1] - pair[0] == Q));
        start = end + 8; // Seven remaining data bits and parity.
    }
    assert_eq!(source.sync_edges[3].1, source.command_edges.len());
}

// Fixed GPIO setup must not stretch each 40 µs sync by another setup
// time. The three leading pulses run right up to the command's first bit.
#[test]
fn command_sync_accounts_for_gpio_setup() {
    for setup in 0..=4 {
        let mut source = Source::new([Reply::Ack(0xb8)]);
        source.drive_us = setup;
        assert!(detect(&mut source).is_ok());
        for pair in source.command_edges[..4].windows(2) {
            assert_eq!(pair[1] - pair[0], Q);
        }
    }
    let mut source = Source::new([]);
    source.drive_us = 5;
    assert_eq!(detect(&mut source), Err(Error::LongSync));
    assert_eq!(source.level, None);
}

#[test]
fn absent_or_slow_transport_fails_bounded_and_releases() {
    let mut source = Source::new([]);
    source.silent = true;
    assert_eq!(detect(&mut source), Err(Error::Timeout));
    assert_eq!(source.level, None);
    // Three unanswered pings (about 3.5 ms each) and two 16 ms recovery gaps.
    assert!(source.now < 48_000);
    let mut source = Source::new([]);
    source.sample_us = 9;
    assert_eq!(detect(&mut source), Err(Error::SlowSample));
    assert_eq!(source.level, None);
    let mut source = Source::new([]);
    source.stretch_sync = true;
    assert_eq!(detect(&mut source), Err(Error::LongSync));
    assert_eq!(source.level, None);
}

fn controlled_adapter() -> single_wire_protocols::scp::Adapter {
    single_wire_protocols::scp::Adapter {
        modes: Modes::HighVoltage,
        type0: Some(0x1c),
        type1: None,
        capabilities: Some(Capabilities {
            min_mv: 5_500,
            max_mv: 11_000,
            min_ma: 300,
            max_ma: 3_200,
            vstep_mv: Step::Ack(20),
            istep_ma: Step::Ack(50),
            max_power_dw: Some(350),
        }),
    }
}

fn controlled_source() -> Source {
    let mut source = Source::new([]);
    let mut registers = [0; 256];
    registers[0xa0] = 0x80; // Ordinary mode, output enabled.
    registers[0xa1] = 2; // Default one-second watchdog.
    source.registers = Some(registers);
    source
}

// Output writes must be atomic, acknowledged, read back and ordered so
// changing setpoints cannot briefly exceed the adapter's power rating.
/// Run every queued control transaction, stopping at the first error.
fn run<T: single_wire_protocols::Transport>(
    session: &mut single_wire_protocols::scp::control::Session,
    phy: &mut T,
) -> Result<(), single_wire_protocols::control::ControlError<T::Error>> {
    while session.busy() {
        session.poll(phy)?;
    }
    Ok(())
}

#[test]
fn output_control_checks_writes_preserves_protections_and_stops() {
    use single_wire_protocols::control::RequestError;
    use single_wire_protocols::scp::control::{Output, Session};
    let adapter = controlled_adapter();
    let output = Output::new(adapter, 11_000, 3_150).unwrap();
    let mut source = controlled_source();
    let mut session = Session::start(adapter, output).unwrap();
    // Each poll is exactly one transaction, so callers stay responsive.
    while session.busy() {
        let before = source.commands.len();
        session.poll(&mut source).unwrap();
        assert_eq!(source.commands.len(), before + 1);
        if session.busy() {
            // No second procedure may queue behind a running one.
            assert_eq!(session.set(output), Err(RequestError::Busy));
        }
    }
    assert_eq!(session.output(), output);
    let registers = source.registers.as_ref().unwrap();
    assert_eq!(registers[0xa0], 0xc1); // Mode + output + temperature; D+ protection stays on.
    assert_eq!(registers[0xa1], 4); // Finite two-second watchdog.
    assert_eq!(&registers[0xb8..=0xbb], &[0x2a, 0xf8, 0x0c, 0x4e]);
    let start = source.commands.len();
    session.set(session.request(6_000, 3_200).unwrap()).unwrap();
    run(&mut session, &mut source).unwrap();
    let writes: Vec<_> = source.commands[start..]
        .iter()
        .filter(|command| command[0] != 0x0c)
        .collect();
    assert_eq!(writes[0], &[0x1b, 0xba, 2, 0x0c, 0x4e]); // Keep 3.15 A before voltage falls.
    assert_eq!(writes[writes.len() - 2], &[0x1b, 0xb8, 2, 0x17, 0x70]);
    assert_eq!(writes[writes.len() - 1], &[0x1b, 0xba, 2, 0x0c, 0x80]); // Only then raise to 3.2 A.
    session.refresh();
    run(&mut session, &mut source).unwrap();
    session.stop();
    run(&mut session, &mut source).unwrap();
    assert_eq!(source.registers.as_ref().unwrap()[0xa0], 0x81);
    assert_eq!(source.level, None);
    assert!(!source.contention);
}

#[test]
fn output_control_rejects_bad_requests_and_refused_writes_without_retry() {
    use single_wire_protocols::control::{ControlError, RequestError};
    use single_wire_protocols::scp::control::{Output, Session};
    let adapter = controlled_adapter();
    for (mv, ma, error) in [
        (12_000, 1_000, RequestError::Range),
        (9_001, 1_000, RequestError::Step),
        (9_000, 0, RequestError::Range),
        (11_000, 3_200, RequestError::Power),
    ] {
        assert_eq!(Output::new(adapter, mv, ma), Err(error));
    }
    for corrupt in [false, true] {
        let mut source = controlled_source();
        source.reject_write = !corrupt;
        source.corrupt_readback = corrupt;
        let mut session =
            Session::start(adapter, Output::new(adapter, 9_000, 1_000).unwrap()).unwrap();
        let result = run(&mut session, &mut source);
        assert!(matches!(
            result,
            Err(ControlError::Wire(Error::Nack)) | Err(ControlError::Readback)
        ));
        assert_eq!(
            source
                .commands
                .iter()
                .filter(|command| command[0] != 0x0c)
                .count(),
            1
        );
        assert_eq!(source.level, None);
    }
    let mut source = controlled_source();
    let mut session = Session::start(adapter, Output::new(adapter, 9_000, 1_000).unwrap()).unwrap();
    run(&mut session, &mut source).unwrap();
    source.registers.as_mut().unwrap()[0xa0] &= !0x40; // Adapter left SCP mode.
    session.refresh();
    assert_eq!(
        run(&mut session, &mut source),
        Err(ControlError::Protection)
    );
}

fn fcp_source() -> Source {
    let mut source = Source::new([]);
    let mut registers = [0; 256];
    registers[0x21] = 2; // Three voltages; the first defaults to 5.2 V (Table B.11).
    registers[0x22] = 36; // 18 W.
    registers[0x30..=0x32].copy_from_slice(&[52, 90, 120]);
    source.registers = Some(registers);
    source
}

fn fcp_detect(source: &mut Source) -> Result<single_wire_protocols::fcp::Adapter, Error<()>> {
    let mut detection = single_wire_protocols::fcp::Detection::new();
    loop {
        if let Some(adapter) = detection.poll(source)? {
            return Ok(adapter);
        }
    }
}

// FCP reads the fault latch first, then writes the selected voltage. A
// local write overrun must not turn into a missing adapter on silent retries.
#[test]
fn failed_write_keeps_local_timing_fault_through_silence() {
    use single_wire_protocols::control::ControlError;
    use single_wire_protocols::fcp::{Output, Session};
    let mut source = fcp_source();
    let adapter = fcp_detect(&mut source).unwrap();
    let mut session = Session::start(adapter, Output::new(adapter, 9_000).unwrap()).unwrap();
    session.poll(&mut source).unwrap();
    source.stretch_sync = true;
    source.silent_on_retry = true;
    assert_eq!(
        session.poll(&mut source),
        Err(ControlError::Wire(Error::LongSync))
    );
    assert_eq!(source.level, None);
}

// FCP sets a listed voltage, reads it back and only then applies it;
// anything the adapter does not list is refused before any write.
#[test]
fn fcp_detects_listed_voltages_and_applies_only_checked_writes() {
    use single_wire_protocols::control::{ControlError, RequestError};
    use single_wire_protocols::fcp::{Output, Session};
    let mut source = fcp_source();
    let adapter = fcp_detect(&mut source).unwrap();
    assert_eq!(adapter.levels(), [5_200, 9_000, 12_000]);
    assert_eq!(adapter.max_power_mw, Some(18_000));
    assert_eq!(Output::new(adapter, 10_000), Err(RequestError::Range));
    // A level the one-byte register cannot hold would be written as another.
    for levels in [[5_000, 9_050], [5_000, 25_600]] {
        assert_eq!(
            single_wire_protocols::fcp::Adapter::new(&levels, None),
            None
        );
    }
    // A fault latched before the session is read to clear it, not judged.
    source.registers.as_mut().unwrap()[0x28] = 0x08;
    let start = source.commands.len();
    let mut session = Session::start(adapter, Output::new(adapter, 9_000).unwrap()).unwrap();
    while session.busy() {
        session.poll(&mut source).unwrap();
    }
    assert_eq!(
        source.commands[start..],
        [
            vec![0x0c, 0x28],
            vec![0x0b, 0x2c, 90],
            vec![0x0c, 0x2c],
            vec![0x0b, 0x2b, 1],
        ]
    );
    session.stop();
    while session.busy() {
        session.poll(&mut source).unwrap();
    }
    assert_eq!(source.registers.as_ref().unwrap()[0x2c], 52);
    assert_eq!(source.level, None);
    source.registers.as_mut().unwrap()[0x28] = 0x04; // Overvoltage.
    session.refresh();
    assert_eq!(session.poll(&mut source), Err(ControlError::Protection));

    let mut source = fcp_source();
    source.registers.as_mut().unwrap()[0x21] = 3;
    assert_eq!(fcp_detect(&mut source), Err(Error::NotFcp));
}

// Captured on a tested charger: 0xA0 reads 0x91 (D+ protection disabled by
// the charger itself). The start keeps that bit, as Huawei's mode-only
// write, and tolerates the charger clearing it; every other bit is checked.
#[test]
fn activation_keeps_the_chargers_dp_protection_bit() {
    use single_wire_protocols::control::ControlError;
    use single_wire_protocols::scp::control::{Output, Session};
    let adapter = controlled_adapter();
    let mut source = controlled_source();
    source.registers.as_mut().unwrap()[0xa0] = 0x91;
    let mut session = Session::start(adapter, Output::new(adapter, 9_000, 1_000).unwrap()).unwrap();
    run(&mut session, &mut source).unwrap();
    assert!(source.commands.contains(&vec![0x0b, 0xa0, 0xd1]));
    source.registers.as_mut().unwrap()[0xa0] = 0xc1;
    session.refresh();
    run(&mut session, &mut source).unwrap();
    source.registers.as_mut().unwrap()[0xa0] = 0xc0;
    session.refresh();
    assert_eq!(
        run(&mut session, &mut source),
        Err(ControlError::Protection)
    );
}

// The same charger's reply syncs measured 30 µs, below Table B.4's 36 µs;
// they are still far from a 144 µs bit and must decode.
#[test]
fn short_charger_syncs_decode() {
    use single_wire_protocols::scp::control::{Output, Session};
    let adapter = controlled_adapter();
    // The last two are pulses that slow edges make uneven.
    for sync_us in [(24, 24), (30, 30), (44, 44), (30, 50), (55, 25)] {
        let mut source = controlled_source();
        source.sync_us = sync_us;
        let mut session =
            Session::start(adapter, Output::new(adapter, 9_000, 1_000).unwrap()).unwrap();
        assert_eq!(run(&mut session, &mut source), Ok(()), "{sync_us:?} µs");
    }
}

// A damaged write acknowledgement is retried like a read, as Huawei's
// driver does, instead of releasing D+ and dropping the charger's output.
#[test]
fn damaged_write_acknowledgement_is_retried() {
    use single_wire_protocols::scp::control::{Output, Session};
    let adapter = controlled_adapter();
    let mut source = controlled_source();
    source.damaged_write_acks = 2;
    let mut session = Session::start(adapter, Output::new(adapter, 9_000, 1_000).unwrap()).unwrap();
    run(&mut session, &mut source).unwrap();
    let control_writes = source
        .commands
        .iter()
        .filter(|command| command[..2] == [0x0b, 0xa0])
        .count();
    assert_eq!(control_writes, 3);
    assert_eq!(source.registers.unwrap()[0xa0], 0xc1);
}

// Discovery precedes any register access. Table B.4 gives explicit ping
// widths, not a ±23% allowance on each absolute pulse.
#[test]
fn discovery_requires_a_complete_ping_and_does_not_send_a_command() {
    use single_wire_protocols::discovery_ping;
    for ui in [124, 142, 144, 160, 176, 178, 196] {
        let mut source = Source::new([]);
        source.ui = ui;
        source.delay = UI;
        let result = discovery_ping(&mut source);
        if (144..=176).contains(&ui) {
            assert_eq!(result, Ok(()), "{ui} µs");
        } else {
            assert_eq!(result, Err(Error::Framing), "{ui} µs");
        }
        assert_eq!(source.pings, 1);
        assert_eq!(source.level, None);
        assert_eq!(source.read_bits.len(), 1); // Only the active-low UI.
        assert!(source.commands.is_empty());
    }
    // A sampler can capture at entry and return 8 µs later. Vary the
    // release latency across a whole poll at the latest legal start.
    for release_us in 0..=8 {
        let mut source = Source::new([]);
        source.ui = 176;
        source.delay = 5 * source.ui - UI;
        source.release_us = release_us;
        source.sample_us = 8;
        assert_eq!(discovery_ping(&mut source), Ok(()));
    }
    let mut source = Source::new([]);
    source.silent = true;
    assert_eq!(discovery_ping(&mut source), Err(Error::Timeout));
    assert_eq!(source.level, None);
    assert_eq!(source.pings, 1);
}

// A valid discovery response can open the first read, not identify a
// protocol. Its clock sets the gap, and each retry needs a fresh ping.
#[test]
fn discovery_opens_exactly_one_checked_read() {
    use single_wire_protocols::{DiscoveryError, fcp, scp};
    for ui in [144, 160, 176] {
        let mut source = Source::new([Reply::Ack(0xb8)]);
        source.ui = ui;
        source.sync_us = (ui / 4, ui / 4);
        let mut scp = scp::Detection::discover(&mut source).unwrap();
        assert_eq!(source.command_gap, Some(ui + ui / 2));
        assert_eq!(source.pings, 3);
        assert_eq!(scp.poll(&mut source).unwrap().unwrap().type0, Some(0xb8));
        assert!(!source.contention);
    }
    let mut source = fcp_source();
    let mut fcp = fcp::Detection::discover(&mut source).unwrap();
    assert_eq!(source.commands, [[0x0c, 0x21]]);
    assert_eq!(source.pings, 3);
    loop {
        if let Some(adapter) = fcp.poll(&mut source).unwrap() {
            assert_eq!(adapter.levels(), [5_200, 9_000, 12_000]);
            break;
        }
    }
    let mut source = Source::new([Reply::BadCrc; 3]);
    assert_eq!(
        scp::Detection::discover(&mut source).unwrap_err(),
        DiscoveryError::Read(Error::Crc)
    );
    assert_eq!(source.pings, 9);
    assert!(!source.contention);
    assert_eq!(source.level, None);
}

#[test]
fn discovery_distinguishes_silence_from_a_failed_register_exchange() {
    use single_wire_protocols::{
        DiscoveryError::{Ping, Read},
        fcp::Detection,
    };
    for (skip_ping, skip_data, expected) in [
        (Some(1), false, Ping(Error::Timeout)),
        (Some(2), false, Read(Error::ReplyPingTimeout)),
        (None, true, Read(Error::DataTimeout)),
        (Some(0), false, Read(Error::FinalPingTimeout)),
    ] {
        let mut source = Source::new([Reply::Ack(2); 3]);
        source.skip_ping = skip_ping;
        source.skip_data = skip_data;
        assert_eq!(Detection::discover(&mut source).unwrap_err(), expected);
        assert_eq!(source.level, None);
        if matches!(expected, Ping(_)) {
            assert_eq!(source.pings, 1);
            assert_eq!(source.read_bits.len(), 1);
        }
    }
}

// A charger can go silent after the first command. A retry's unanswered
// opening ping must not erase the original failure or change its address.
#[test]
fn read_fault_survives_silent_retries_but_not_a_valid_reply() {
    use single_wire_protocols::{DiscoveryError, fcp, scp};

    let mut source = Source::new([]);
    source.skip_ping = Some(2);
    source.silent_on_retry = true;
    assert_eq!(
        scp::Detection::discover(&mut source).unwrap_err(),
        DiscoveryError::Read(Error::ReplyPingTimeout)
    );
    assert_eq!(source.level, None);

    let mut source = Source::new([Reply::Ack(2), Reply::BadCrc]);
    source.silent_on_retry = true;
    let mut detector = fcp::Detection::discover(&mut source).unwrap();
    assert_eq!(detector.next_register(), 0x30);
    assert_eq!(detector.poll(&mut source), Err(Error::Crc));
    assert_eq!(detector.next_register(), 0x30);
    assert_eq!(source.level, None);

    let mut source = Source::new([Reply::BadParity, Reply::Nack]);
    let detector = scp::Detection::discover(&mut source).unwrap();
    assert_eq!(detector.next_register(), 0x80);
    assert_eq!(source.pings, 6);
}

// The Table B.3 limits apply even at the end of Figure B.6's five-UI
// response window. One terminal UI has elapsed when the bus is released.
#[test]
fn chargers_with_another_clock_are_detected() {
    for ui in [144, 150, 160, 170, 176] {
        for delay in [ui / 2, 5 * ui - UI] {
            let mut source = Source::new([Reply::Ack(0x10)]);
            (source.ui, source.delay) = (ui, delay);
            source.sync_us = (ui / 4, ui / 4);
            assert!(detect(&mut source).is_ok(), "SCP, UI {ui}, after {delay}");
            assert!(!source.contention);

            let mut source = fcp_source();
            (source.ui, source.delay) = (ui, delay);
            source.sync_us = (ui / 4, ui / 4);
            assert!(
                fcp_detect(&mut source).is_ok(),
                "FCP, UI {ui}, after {delay}"
            );
        }
    }
}
