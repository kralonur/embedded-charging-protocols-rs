//! Lossless identity inspection. Numeric values are field encodings, not
//! measured properties; unknown layouts are exposed only as raw objects.
//! USB PD R3.3 V1.0 (2026-10-16), Tables 6.34, 6.45–6.52.
use crate::pd_cable::{CableReport, Layout, Response};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Field {
    pub name: &'static str,
    pub value: u32,
}

/// All received words followed by all defined fields of supported layouts.
/// Returns None past the end, or for invalid identity responses.
pub fn field(report: &CableReport, index: usize) -> Option<Field> {
    if report.count > 7 || report.status != crate::pd_cable::CableStatus::Identity {
        return None;
    }
    let Response::Identity(identity) =
        crate::pd_cable::decode(&report.objects[..report.count as usize], report.revision).ok()?
    else {
        return None;
    };
    let raw_names = [
        "VDM RAW",
        "ID RAW",
        "XID RAW",
        "PRODUCT RAW",
        "CABLE1 RAW",
        "CABLE2 RAW",
        "EXTRA RAW",
    ];
    if index < report.count as usize {
        return Some(Field {
            name: raw_names[index],
            value: report.objects[index],
        });
    }
    let index = index - report.count as usize;
    // (caption, object, least significant bit, width).
    type Descriptor = (&'static str, u8, u8, u8);
    const COMMON: &[Descriptor] = &[
        ("PD REV CODE", 0, 0, 0),
        ("CURRENT ASSUMED", 0, 1, 0),
        ("LAYOUT CODE", 0, 2, 0),
        ("SVDM MAJOR", 0, 13, 2),
        ("SVDM MINOR", 0, 11, 2),
        ("USB HOST", 1, 31, 1),
        ("USB DEVICE", 1, 30, 1),
        ("PRODUCT TYPE", 1, 27, 3),
        ("MODAL", 1, 26, 1),
        ("ID CONNECTOR RAW", 1, 21, 2),
        ("VID", 1, 0, 16),
        ("XID", 2, 0, 32),
        ("PID", 3, 16, 16),
        ("BCD DEVICE", 3, 0, 16),
        ("HW VERSION", 4, 28, 4),
        ("FW VERSION", 4, 24, 4),
    ];
    const VERSION: &[Descriptor] = &[("VDO VERSION", 4, 21, 3), ("PLUG CODE", 4, 18, 2)];
    const EPR: &[Descriptor] = &[("EPR BIT", 4, 17, 1)];
    const ELECTRICAL: &[Descriptor] = &[
        ("LATENCY CODE", 4, 13, 4),
        ("TERMINATION", 4, 11, 2),
        ("VOLTAGE CODE", 4, 9, 2),
    ];
    const CURRENT: &[Descriptor] = &[("CURRENT CODE", 4, 5, 2)];
    const SPEED: &[Descriptor] = &[("SPEED CODE", 4, 0, 3)];
    const SBU: &[Descriptor] = &[("SBU UNSUPPORTED", 4, 8, 1), ("SBU ACTIVE", 4, 7, 1)];
    const ACTIVE: &[Descriptor] = &[("VBUS THROUGH", 4, 4, 1), ("SOP2 PRESENT", 4, 3, 1)];
    const OPERATING: &[Descriptor] = &[
        ("MAX TEMP C", 5, 24, 8),
        ("SHUTDOWN TEMP C", 5, 16, 8),
        ("U3 CLD POWER CODE", 5, 12, 3),
        ("U3 VIA U3S", 5, 11, 1),
    ];
    const TECHNOLOGY: &[Descriptor] = &[
        ("OPTICAL", 5, 10, 1),
        ("RETIMER", 5, 9, 1),
        ("USB4 UNSUPPORTED", 5, 8, 1),
    ];
    const USB: &[Descriptor] = &[
        ("USB2 HUB HOPS", 5, 6, 2),
        ("USB2 UNSUPPORTED", 5, 5, 1),
        ("USB3 UNSUPPORTED", 5, 4, 1),
        ("TWO LANES", 5, 3, 1),
    ];
    const SIGNALING_V13: &[Descriptor] = &[
        ("OPTICALLY ISOLATED", 5, 2, 1),
        ("ASYMMETRIC USB4", 5, 1, 1),
        ("GEN2 OR HIGHER", 5, 0, 1),
    ];
    let passive = identity.kind == crate::pd_cable::CableKind::Passive;
    let legacy = [
        ("PLUG CODE", 4, 18, 2),
        (
            if passive {
                "PLUG RECEPTACLE"
            } else {
                "B17 RAW"
            },
            4,
            17,
            1,
        ),
        ("LATENCY CODE", 4, 13, 4),
        ("TERMINATION", 4, 11, 2),
        ("SSTX1 RAW", 4, 10, 1),
        ("SSTX2 RAW", 4, 9, 1),
        ("SSRX1 RAW", 4, 8, 1),
        ("SSRX2 RAW", 4, 7, 1),
        ("CURRENT CODE", 4, 5, 2),
        ("VBUS THROUGH", 4, 4, 1),
        (if passive { "B3 RAW" } else { "SOP2 PRESENT" }, 4, 3, 1),
        ("SPEED CODE", 4, 0, 3),
    ];
    // SVDM 1.0 has a voltage field instead of a version (Tables 6.46, 6.49).
    const SVDM10: &[Descriptor] = &[
        ("VOLTAGE CODE", 4, 21, 3),
        ("PLUG CODE", 4, 18, 2),
        ("PLUG RECEPTACLE", 4, 17, 1),
        ("LATENCY CODE", 4, 13, 4),
        ("TERMINATION", 4, 11, 2),
        ("CURRENT CODE", 4, 5, 2),
        ("SPEED CODE", 4, 0, 3),
    ];
    // SVDM 2.0 active v1.0–1.2 reserve bit 17. Table 6.51 omits 6..5;
    // Table 6.52 uses a two-bit SuperSpeed field, not the USB4 flags.
    const SIGNALING: &[Descriptor] = &[("SIGNALING CODE", 5, 0, 2)];
    let groups: &[&[Descriptor]] = match identity.layout {
        Layout::Unknown => &[],
        Layout::Pd2 => &[&legacy],
        Layout::Svdm10 if passive => &[SVDM10],
        Layout::Svdm10 => &[SVDM10, ACTIVE],
        Layout::PassiveV10 => &[VERSION, EPR, ELECTRICAL, CURRENT, SPEED],
        Layout::ActiveV10 => &[VERSION, ELECTRICAL, CURRENT, SPEED, ACTIVE],
        Layout::ActiveV12 => &[
            VERSION, ELECTRICAL, SPEED, SBU, ACTIVE, OPERATING, USB, SIGNALING,
        ],
        Layout::ActiveV13 => &[
            VERSION,
            EPR,
            ELECTRICAL,
            CURRENT,
            SPEED,
            SBU,
            ACTIVE,
            OPERATING,
            TECHNOLOGY,
            USB,
            SIGNALING_V13,
        ],
    };
    let &(name, object, shift, width) = COMMON
        .iter()
        .chain(groups.iter().flat_map(|group| group.iter()))
        .nth(index)?;
    let value = if width == 0 {
        match shift {
            1 => identity.current_assumed as u32,
            2 => identity.layout as u32,
            _ => report.revision as u32,
        }
    } else if width == 32 {
        report.objects[usize::from(object)]
    } else {
        (report.objects[usize::from(object)] >> shift) & ((1u32 << width) - 1)
    };
    Some(Field { name, value })
}

pub fn field_count(report: &CableReport) -> usize {
    (0..64)
        .take_while(|&index| field(report, index).is_some())
        .count()
}
