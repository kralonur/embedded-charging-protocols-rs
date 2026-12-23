//! Cable discovery over a scripted transport, and receive framing.
use pd_protocol::{
    pd_cable::{CableReport, CableStatus},
    pd_cable_modes::{Discovery, Status, Sync},
    pd_discovery::{self, Fault, Phase, Transport},
    pd_rx::{self, Frame, Sop},
    pd_svids::{Progress, Store, Svids},
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::{Future, pending},
    task::{Context, Poll, Waker},
};

fn poll<F: Future>(future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}
fn complete<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match poll(future.as_mut()) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("unexpected pending"),
    }
}
fn wire(header: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = header.to_le_bytes().to_vec();
    bytes.extend(data);
    let mut crc = !0u32;
    for &byte in &bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    bytes.extend((!crc).to_le_bytes());
    bytes
}
fn objects(header: u16, data: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for raw in data {
        bytes.extend(raw.to_le_bytes());
    }
    wire(header, &bytes)
}
struct Raw {
    sop: Sop,
    bytes: Vec<u8>,
}
impl pd_discovery::Packet for Raw {
    fn frame(&self) -> Frame<'_> {
        pd_rx::decode_wire(self.sop, &self.bytes, true).unwrap().0
    }
}
fn raw(sop: Sop, header: u16, data: &[u32]) -> Option<Raw> {
    Some(Raw {
        sop,
        bytes: objects(header, data),
    })
}
const PASSIVE: [u32; 5] = [0xff00a841, 0x1c001234, 0, 0x56780100, 0x000a4643];
const ACTIVE: [u32; 6] = [
    0xff00a841, 0x20001234, 0, 0x56780100, 0x126a464b, 0x503c0e0b,
];
#[derive(Debug, PartialEq, Eq)]
enum Error {
    Peer,
    Request,
    Io,
    NoGoodCrc,
}
struct Set(RefCell<Svids>);
impl Store for Set {
    fn clear(&self) {
        self.0.borrow_mut().clear();
    }
    fn response(&self, objects: &[u32]) -> Option<Progress> {
        self.0.borrow_mut().response(objects)
    }
    fn contains(&self, svid: u16) -> bool {
        self.0.borrow().contains(svid)
    }
    fn at(&self, index: u16) -> Option<u16> {
        self.0.borrow().at(index)
    }
}
struct Link {
    rx: VecDeque<Option<Raw>>,
    tx: Vec<(Sop, Vec<u8>)>,
    result: Discovery,
    set: Set,
    report: Option<CableReport>,
    id: u8,
    phase: Phase,
    extended: bool,
    second: bool,
    unsafe_power: bool,
    checks: usize,
    selected_second: usize,
    fail_send: bool,
    pause_send: bool,
    no_goodcrc: Vec<usize>,
}
impl Link {
    fn new(rx: Vec<Option<Raw>>) -> Self {
        Self {
            rx: rx.into(),
            tx: vec![],
            result: Discovery::default(),
            set: Set(RefCell::new(Svids::default())),
            report: None,
            id: 0,
            phase: Phase::Identity,
            extended: false,
            second: true,
            unsafe_power: false,
            checks: 0,
            selected_second: 0,
            fail_send: false,
            pause_send: false,
            no_goodcrc: vec![],
        }
    }
}
impl Transport for Link {
    // Synthetic regression deadlines in milliseconds, supplied by the scripted peer.
    const RESPONSE_TIMEOUT_MS: u64 = 51;
    const SVID_NO_PROGRESS_TIMEOUT_MS: u64 = 1_000;
    type Error = Error;
    type Packet = Raw;
    fn fault(f: Fault) -> Error {
        match f {
            Fault::Peer => Error::Peer,
            Fault::Request => Error::Request,
        }
    }
    fn is_tx_timeout(error: &Error) -> bool {
        *error == Error::NoGoodCrc
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn supports_second(&self) -> bool {
        self.second
    }
    async fn send(&mut self, bytes: &[u8], sop: Sop) -> Result<(), Error> {
        self.tx.push((sop, bytes.to_vec()));
        if self.pause_send {
            pending::<()>().await;
        }
        if self.fail_send {
            return Err(Error::Io);
        }
        if self.no_goodcrc.contains(&(self.tx.len() - 1)) {
            return Err(Error::NoGoodCrc);
        }
        Ok(())
    }
    async fn wait(&mut self, timeout_ms: u64) -> Result<Option<Raw>, Error> {
        assert_eq!(timeout_ms, 51);
        Ok(self.rx.pop_front().expect("unexpected receive/retry"))
    }
    fn discovery(&mut self) -> &mut Discovery {
        &mut self.result
    }
    fn store(&self) -> Option<&dyn Store> {
        Some(&self.set)
    }
    fn receive_id(&self) -> u8 {
        self.id
    }
    fn set_receive_id(&mut self, id: u8) {
        self.id = id;
    }
    fn phase(&self) -> Phase {
        self.phase
    }
    fn set_phase(&mut self, phase: Phase) {
        self.phase = phase;
    }
    fn allow_extended(&mut self, enabled: bool) {
        self.extended = enabled;
    }
    fn set_report(&mut self, report: Option<CableReport>) {
        self.report = report;
    }
    async fn recheck_power(&mut self) -> Result<(), Error> {
        self.checks += 1;
        if self.unsafe_power {
            Err(Error::Io)
        } else {
            Ok(())
        }
    }
    async fn select_second(&mut self) -> Result<(), Error> {
        assert!(self.checks > 0);
        self.selected_second += 1;
        Ok(())
    }
}
/// SOP' Accept to our Soft_Reset: Cable Plug, MessageID 0, PD3.
fn accept() -> Option<Raw> {
    raw(Sop::Cable, 0x0183, &[])
}
// After its Accept (MessageID 0) the plug numbers its replies from 1.
fn passive() -> Link {
    Link::new(vec![
        accept(),
        raw(Sop::Cable, 0x538f, &PASSIVE),
        raw(Sop::Cable, 0x258f, &[0xff00a842, 0x80870000]),
        raw(Sop::Cable, 0x0790, &[]),
    ])
}
fn active() -> Link {
    Link::new(vec![
        accept(),
        raw(Sop::Cable, 0x638f, &ACTIVE),
        raw(Sop::Cable, 0x0590, &[]),
        Some(Raw {
            sop: Sop::Cable,
            bytes: wire(0x8782, &[2, 0, 50, 1]),
        }),
        raw(Sop::CableDoublePrime, 0x0183, &[]),
        Some(Raw {
            sop: Sop::CableDoublePrime,
            bytes: wire(0x8382, &[2, 0, 55, 2]),
        }),
    ])
}

#[test]
fn neutral_wire_decoder_preserves_address_and_crc() {
    let bytes = objects(0x518f, &PASSIVE);
    let (frame, n) = pd_rx::decode_wire(Sop::Cable, &bytes, false).unwrap();
    assert_eq!(n, bytes.len());
    assert_eq!(frame.sop(), Sop::Cable);
    let stripped = &bytes[..bytes.len() - 4];
    let (verified, used) = pd_rx::decode_verified_message(Sop::Cable, stripped, false).unwrap();
    assert_eq!(used, stripped.len());
    assert_eq!(verified.data(), frame.data());
    assert_eq!(
        pd_rx::decode_verified_message(Sop::Cable, &stripped[..3], false),
        Err(pd_rx::Error::Truncated)
    );
    let mut bad = bytes.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        pd_rx::decode_wire(Sop::Cable, &bad, false),
        Err(pd_rx::Error::Crc)
    );
    assert_eq!(
        pd_rx::decode_wire(Sop::Cable, &bytes[..3], false),
        Err(pd_rx::Error::Truncated)
    );
    assert_eq!(
        pd_rx::decode_wire(Sop::Partner, &wire(0x8382, &[2, 0, 55, 2]), true),
        Err(pd_rx::Error::UnsupportedExtended)
    );
}
#[test]
fn transport_discovers_complete_set() {
    let mut link = passive();
    pd_discovery::begin(&mut link, None, None).unwrap();
    let report = complete(pd_discovery::inspect(&mut link, None, None)).unwrap();
    assert_eq!(link.report, Some(report));
    assert_eq!(link.result.status, Status::Ack);
    assert!(link.set.contains(0x8087));
    assert_eq!(link.result.count, 1);
    assert_eq!(link.tx.len(), 4);
    assert_eq!(link.result.sync, Sync::Accepted);
    assert_eq!(link.tx[0], (Sop::Cable, vec![0x8d, 0]));
    assert_eq!(
        link.tx[1],
        (Sop::Cable, vec![0x8f, 0x12, 0x01, 0xa8, 0x00, 0xff])
    );
    assert_eq!(&link.tx[2].1[..2], &[0x8f, 0x14]);
    assert_eq!(&link.tx[3].1[..2], &[0x86, 0x96]);
    assert!(link.rx.is_empty());
    assert_eq!(link.selected_second, 0);
}
#[test]
fn transport_reads_only_explicit_selected_mode() {
    let mut link = passive();
    let report = complete(pd_discovery::inspect(&mut link, None, None)).unwrap();
    link.rx.extend([
        accept(),
        raw(Sop::Cable, 0x538f, &PASSIVE),
        raw(Sop::Cable, 0x258f, &[0x8087a843, 0xdeadbeef]),
    ]);
    pd_discovery::begin(&mut link, Some(0x8087), Some(report)).unwrap();
    complete(pd_discovery::inspect(&mut link, Some(0x8087), Some(report))).unwrap();
    assert_eq!(link.result.mode.svid, 0x8087);
    assert_eq!(link.result.mode.status, Status::Ack);
    assert_eq!(link.result.mode.objects[1], 0xdeadbeef);
    assert_eq!(link.tx.len(), 7);
    assert_eq!(link.tx[4].1, [0x8d, 0]);
    assert_eq!(&link.tx[6].1[..2], &[0x8f, 0x14]);
    assert!(link.rx.is_empty());
}
#[test]
fn changed_identity_clears_storage_and_halts_without_other_queries() {
    let mut link = passive();
    let report = complete(pd_discovery::inspect(&mut link, None, None)).unwrap();
    let mut changed = PASSIVE;
    changed[3] ^= 1;
    link.rx
        .extend([accept(), raw(Sop::Cable, 0x538f, &changed)]);
    assert_eq!(
        complete(pd_discovery::inspect(&mut link, Some(0x8087), Some(report))).unwrap_err(),
        Error::Peer
    );
    assert!(!link.set.contains(0x8087));
    assert!(link.report.is_none());
    assert_eq!(link.tx.len(), 6);
}
#[test]
fn second_status_obeys_scoped_reset_status_only() {
    let mut link = active();
    complete(pd_discovery::inspect(&mut link, None, None)).unwrap();
    assert_eq!(link.result.second_sync, Status::Ack);
    assert_eq!(link.result.second_status.status, Status::Ack);
    assert_eq!(&link.result.second_status.data[..2], &[55, 2]);
    let second: Vec<_> = link
        .tx
        .iter()
        .filter(|(sop, _)| *sop == Sop::CableDoublePrime)
        .collect();
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].1, [0x8d, 0]);
    assert_eq!(second[1].1, [0x92, 2]);
    assert_eq!(link.checks, 1);
    assert_eq!(link.selected_second, 1);
    assert!(!link.extended);
}
#[test]
fn unavailable_second_transport_does_not_attempt_sync() {
    let mut link = active();
    link.second = false;
    complete(pd_discovery::inspect(&mut link, None, None)).unwrap();
    assert_eq!(link.result.second_status.status, Status::NotSupported);
    assert_eq!(link.tx.len(), 4);
    assert_eq!(link.checks, 0);
    assert_eq!(link.selected_second, 0);
}
#[test]
fn failed_fresh_power_gate_halts_before_second_selection_or_reset() {
    let mut link = active();
    link.unsafe_power = true;
    assert_eq!(
        complete(pd_discovery::inspect(&mut link, None, None)).unwrap_err(),
        Error::Io
    );
    assert_eq!(link.tx.len(), 4);
    assert_eq!(link.selected_second, 0);
    assert!(link.phase == Phase::Identity);
}
#[test]
fn unadvertised_mode_transport_error_and_cancellation_never_retry() {
    let mut link = passive();
    assert_eq!(
        pd_discovery::begin(&mut link, Some(0xffff), None),
        Err(Error::Request)
    );
    assert!(link.tx.is_empty());
    link.fail_send = true;
    assert_eq!(
        complete(pd_discovery::inspect(&mut link, None, None)).unwrap_err(),
        Error::Io
    );
    assert_eq!(link.tx.len(), 1);
    let mut link = passive();
    link.pause_send = true;
    {
        let mut future = std::pin::pin!(pd_discovery::inspect(&mut link, None, None));
        assert!(poll(future.as_mut()).is_pending());
    }
    assert_eq!(link.tx.len(), 1);
    assert_eq!(link.selected_second, 0);
}

/// The SOP' Soft_Reset outcome decides whether identity is asked at all, and
/// at which revision and MessageID (sections 6.1.3.2, 7.32.1).
#[test]
fn cable_sync_reports_why_and_asks_identity_only_after_accept() {
    let run = |rx: Vec<Option<Raw>>, no_goodcrc: &[usize]| {
        let mut link = Link::new(rx);
        link.no_goodcrc = no_goodcrc.to_vec();
        let report = complete(pd_discovery::inspect(&mut link, None, None));
        (report, link)
    };
    // Silent plug: one Soft_Reset, no identity request.
    let (report, link) = run(vec![], &[0]);
    assert_eq!(report.unwrap().status, CableStatus::Timeout);
    assert_eq!((link.result.sync, link.tx.len()), (Sync::NoGoodCrc, 1));
    assert!(link.phase == Phase::Identity && link.report.is_some());
    // GoodCRC but no Accept: still no identity request.
    let (report, link) = run(vec![None], &[]);
    assert_eq!(report.unwrap().status, CableStatus::Timeout);
    assert_eq!((link.result.sync, link.tx.len()), (Sync::NoAccept, 1));
    // PD2 Accept: only a PD2 request, MessageID 1, SVDM 1.0.
    let (report, link) = run(vec![raw(Sop::Cable, 0x0143, &[]), None], &[]);
    assert_eq!(report.unwrap().status, CableStatus::Timeout);
    assert_eq!(link.result.sync, Sync::Accepted);
    assert_eq!(link.tx[1].1, [0x4f, 0x12, 0x01, 0x80, 0x00, 0xff]);
    assert_eq!(link.tx.len(), 2);
    // Unanswered PD3 request: one PD2 request with the next MessageID.
    let (report, link) = run(vec![accept(), None, None], &[]);
    assert_eq!(report.unwrap().status, CableStatus::Timeout);
    assert_eq!(link.tx[2].1, [0x4f, 0x14, 0x01, 0x80, 0x00, 0xff]);
    assert_eq!(link.tx.len(), 3);
    // Unacknowledged PD3 request also counts its MessageID.
    let (_, link) = run(vec![accept(), None], &[1]);
    assert_eq!(link.tx.len(), 3);
    // A PD2 answer after the fallback continues from its MessageID.
    let (report, link) = run(
        vec![
            accept(),
            None,
            raw(
                Sop::Cable,
                0x534f,
                &[0xff008041, 0x18001234, 0, 0x56780100, 0x00000642],
            ),
        ],
        &[],
    );
    let report = report.unwrap();
    assert_eq!((report.status, report.revision), (CableStatus::Identity, 1));
    assert_eq!((link.result.next_id, link.id), (3, 2));
    // A plug that NAKs SVDM 2.1 is asked once more at SVDM 2.0 and read.
    let nak = || raw(Sop::Cable, 0x138f, &[0xff00a081]);
    let (report, link) = run(
        vec![
            accept(),
            nak(),
            raw(
                Sop::Cable,
                0x558f,
                &[0xff00a041, 0x18001234, 0, 0x56780100, 0x000a4643],
            ),
            raw(Sop::Cable, 0x0790, &[]),
        ],
        &[],
    );
    let report = report.unwrap();
    assert_eq!((report.status, report.revision), (CableStatus::Identity, 2));
    assert_eq!(link.tx[2].1, [0x8f, 0x14, 0x01, 0xa0, 0x00, 0xff]);
    // A plug that also NAKs SVDM 2.0 gets the PD2 request, MessageID 3.
    let (report, link) = run(
        vec![
            accept(),
            nak(),
            raw(Sop::Cable, 0x158f, &[0xff00a081]),
            raw(
                Sop::Cable,
                0x574f,
                &[0xff008041, 0x18001234, 0, 0x56780100, 0x00000642],
            ),
        ],
        &[],
    );
    let report = report.unwrap();
    assert_eq!((report.status, report.revision), (CableStatus::Identity, 1));
    assert_eq!(link.tx[3].1, [0x4f, 0x16, 0x01, 0x80, 0x00, 0xff]);
    // Unanswered retries keep the NAK; nothing is asked after the PD2 request.
    let (report, link) = run(vec![accept(), nak(), None, None], &[]);
    assert_eq!(report.unwrap().status, CableStatus::Nak);
    assert_eq!(link.tx.len(), 4);
    // Anything but a Cable Plug's MessageID-0 Accept on SOP' halts.
    for bad in [
        raw(Sop::Cable, 0x0383, &[]),
        raw(Sop::Cable, 0x0083, &[]),
        raw(Sop::Cable, 0x1183, &[0]),
        raw(Sop::Cable, 0x0184, &[]),
        raw(Sop::CableDoublePrime, 0x0183, &[]),
    ] {
        let (report, link) = run(vec![bad], &[]);
        assert_eq!(report.unwrap_err(), Error::Peer);
        assert_eq!(link.tx.len(), 1);
    }
}

#[test]
fn partner_extended_framing_is_opt_in_and_never_assembles() {
    let partner = Sop::Partner;
    // Chunk 0 of a 40-byte Data Block: seven Data Objects, 26 data bytes.
    let mut first = 0x8028u16.to_le_bytes().to_vec();
    first.extend([0x5a; 26]);
    let chunk = wire(0xf19e, &first);
    let request = wire(0x919e, &[0x00, 0x8c, 0, 0]); // Request Chunk 1
    let unchunked = wire(0x9083, &[0x04, 0x00, 1, 2, 3, 4]);
    for bytes in [&chunk, &request, &unchunked] {
        assert_eq!(
            pd_rx::decode_wire(partner, bytes, false),
            Err(pd_rx::Error::UnsupportedExtended)
        );
        assert_eq!(
            pd_rx::decode_wire(partner, bytes, true),
            Err(pd_rx::Error::UnsupportedExtended)
        );
        assert_eq!(
            pd_rx::decode_wire_with(partner, bytes, true, false),
            Err(pd_rx::Error::UnsupportedExtended)
        );
        let (frame, used) = pd_rx::decode_wire_with(partner, bytes, false, true).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(frame.sop(), Sop::Partner);
        assert_eq!(
            pd_rx::wire_frame_len(partner, &bytes[..4], false, true),
            Ok(bytes.len())
        );
    }
    // Only a complete single Chunk exposes data; later Chunks are never assembled.
    assert_eq!(
        pd_rx::decode_wire_with(partner, &chunk, false, true)
            .unwrap()
            .0
            .extended_data(),
        Err(pd_rx::Error::InvalidExtended)
    );
    assert_eq!(
        pd_rx::decode_wire_with(partner, &unchunked, false, true)
            .unwrap()
            .0
            .extended_data(),
        Ok(&[1, 2, 3, 4][..])
    );
    // Size beyond MaxExtendedMsgLen, chunked without objects, or an unchunked
    // payload beyond one Chunk is malformed.
    let mut oversize = 0x8105u16.to_le_bytes().to_vec();
    oversize.extend([0; 26]);
    assert_eq!(
        pd_rx::decode_wire_with(partner, &wire(0xf19e, &oversize), false, true),
        Err(pd_rx::Error::InvalidExtended)
    );
    assert_eq!(
        pd_rx::decode_wire_with(partner, &wire(0x819e, &[]), false, true),
        Err(pd_rx::Error::InvalidExtended)
    );
    let mut long = 0x001bu16.to_le_bytes().to_vec();
    long.extend([0; 27]);
    assert_eq!(
        pd_rx::decode_wire_with(partner, &wire(0x8083, &long), false, true),
        Err(pd_rx::Error::InvalidExtended)
    );
    // Cable bounds are unchanged by partner framing.
    assert_eq!(
        pd_rx::decode_wire_with(Sop::Cable, &wire(0x9182, &[2, 0x88, 0, 0]), true, true),
        Err(pd_rx::Error::InvalidExtended)
    );
}
