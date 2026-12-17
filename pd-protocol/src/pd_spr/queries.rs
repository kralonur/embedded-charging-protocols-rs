//! PPS status, partner information and port scan scheduling.
use super::*;

// USB PD R3.3 V1.0 Table 6.25: independent update flags in the ADO.
const UPDATE_POWER: u32 = 1 << 15;
const UPDATE_INFO: u32 = 1 << 14;
const UPDATE_REVISION: u32 = 1 << 13;
const UPDATE_DISCOVERY: u32 = 1 << 12;
// Table 6.25: this profile tracks only the first fixed battery (0) or slot (4).
const BATTERY_CHANGE: u32 = 1 << 25;
const FIXED_ZERO: u32 = 1 << 20;
const SLOT_FOUR: u32 = 1 << 16;
// Extended Alert Event flag and event code 5: Source Reducing Capabilities.
const EXTENDED_EVENT_MASK: u32 = (1 << 31) | 0xf;
const REDUCING_CAPABILITIES: u32 = (1 << 31) | 5;

impl<L: Limits> Selection<L> {
    /// Reopen only the affected information requests (Table 7.9). Repeated
    /// notifications coalesce in the same Pending answers as initial discovery.
    pub(super) fn source_alert(&self, ado: u32) {
        let mut info = self.partner.get();
        if alert_wants_status(ado) {
            self.status_requested.set(true);
        }
        if ado & UPDATE_POWER != 0 {
            self.request_source_refresh();
            info.source_extended = Answer::Pending;
            info.source_info = Answer::Pending;
            // The refreshed SCEDB may select a different first battery.
            info.battery_capabilities = Answer::Pending;
            info.battery_status = Answer::Pending;
            if matches!(
                self.epr_offer.get(),
                EprOffer::Received(_) | EprOffer::NoAnswer
            ) && self.epr_state.get() != EprState::Active
            {
                self.request_epr_offer();
            }
        } else if ado & EXTENDED_EVENT_MASK == REDUCING_CAPABILITIES {
            info.source_info = Answer::Pending;
        }
        if ado & BATTERY_CHANGE != 0
            && let Answer::Value(source) = info.source_extended
            && let Some(reference) = source.first_battery()
            && ado
                & (if reference == 0 {
                    FIXED_ZERO
                } else {
                    SLOT_FOUR
                })
                != 0
        {
            info.battery_status = Answer::Pending;
        }
        if ado & UPDATE_INFO != 0 {
            info.manufacturer = Answer::Pending;
        }
        if ado & UPDATE_REVISION != 0 {
            info.revision = Answer::Pending;
        }
        // Never initiate a first scan, force 5 V, or change roles for an Alert.
        if let Some(port) = &mut info.port {
            if ado & UPDATE_DISCOVERY != 0 {
                port.identity = Answer::Pending;
            }
            if ado & UPDATE_POWER != 0 && self.dual_role_power.get() {
                port.sink = Answer::Pending;
            }
            if port.next_query().is_some() {
                if self.port_scan_ready() {
                    self.port_requested.set(true);
                } else {
                    port.interrupt();
                    self.port_requested.set(false);
                }
            }
        }
        self.partner.set(info);
        self.delay_query_repeat();
    }

    // Never let an Alert or a new explicit port scan bypass tAMSRepeat.
    pub(super) fn delay_query_repeat(&self) {
        if let Some(at) = self.query_at_ms.get() {
            self.query_at_ms
                .set(Some(at.max(self.query_repeat_at_ms.get())));
        }
    }

    /// Get_PPS_Status is due: an idle PD3 PPS contract, after the caller's settle delay
    /// from establishment, and no user change, refresh or cooldown.
    pub fn pps_status_due(&self) -> bool {
        !self.waiting()
            && !self.request_in_flight.get()
            && !self.has_pending()
            && !self.cable_active.get()
            && self.peer_revision.get() == 2
            && self.epr_state.get() != EprState::Active
            && matches!(self.target.get().supply, Supply::Pps(_))
            && self.established.get() == Some(self.target.get())
            && self
                .pps_status_at_ms
                .get()
                .is_some_and(|at| self.now_ms.get() >= at)
    }
    /// Most recent PPS_Status of this session, if any.
    pub fn pps_status(&self) -> Option<PpsStatus> {
        self.pps_status.get()
    }
    /// The next information request is due: an idle PD3 contract and no user
    /// change, refresh, cooldown or cable inspection.
    pub fn query_due(&self) -> bool {
        !self.waiting()
            && !self.request_in_flight.get()
            && !self.has_pending()
            && !self.cable_active.get()
            && self.peer_revision.get() == 2
            && self.established.get().is_some()
            && self.next_query().is_some()
            && self
                .query_at_ms
                .get()
                .is_some_and(|at| self.now_ms.get() >= at)
    }
    /// Explicit port scan first, then outstanding information, then Get_Status
    /// whenever an Alert asked for it.
    pub fn next_query(&self) -> Option<PartnerQuery> {
        self.port_query()
            .or_else(|| self.listed_query())
            .or(self.status_requested.get().then_some(PartnerQuery::Status))
    }
    /// Initial and invalidated answers in the same order as [`QUERIES`].
    fn listed_query(&self) -> Option<PartnerQuery> {
        let info = self.partner.get();
        if info.source_extended.is_pending() {
            Some(PartnerQuery::SourceCapabilitiesExtended)
        } else if info.revision.is_pending() {
            Some(PartnerQuery::Revision)
        } else if info.manufacturer.is_pending() {
            Some(PartnerQuery::ManufacturerInfo)
        } else if info.source_info.is_pending() {
            Some(PartnerQuery::SourceInfo)
        } else if info.status.is_pending() {
            Some(PartnerQuery::Status)
        } else {
            info.battery_query()
        }
    }
    /// The current request is not an Alert's extra Get_Status.
    pub(super) fn in_list(&self) -> bool {
        self.port_query().is_some() || self.listed_query().is_some()
    }
    /// Start a bounded SOP scan without changing the established fixed 5 V contract.
    /// A non-DRP source is asked only for identity, never for sink capabilities.
    pub fn request_port_scan(&self) -> bool {
        if self.port_requested.get() || !self.port_scan_ready() {
            return false;
        }
        let mut port = pd_partner::PortInfo::PENDING;
        if !self.dual_role_power.get() {
            port.sink = Answer::NotSent;
        }
        let mut partner = self.partner.get();
        partner.port = Some(port);
        self.partner.set(partner);
        self.port_requested.set(true);
        self.query_deferrals.set(0);
        self.query_at_ms.set(Some(
            self.now_ms
                .get()
                .saturating_add(L::SESSION_POLICY.query_settle_ms),
        ));
        self.delay_query_repeat();
        if let Some(waker) = self.waker.borrow().as_ref() {
            waker.wake_by_ref();
        }
        true
    }
    /// Shared precondition, rechecked by the armed wire gate before each request.
    fn port_scan_ready(&self) -> bool {
        self.peer_revision.get() == 2
            && self.in_spr()
            && !self.request_in_flight.get()
            && !self.has_pending()
            && !self.cable_active.get()
            && self.established.get().is_some_and(|target| {
                target.supply == Supply::Fixed && u32::from(target.mv) == VSAFE5V_MV
            })
    }
    pub fn port_query_armed(&self, query: PartnerQuery) -> bool {
        self.port_query() == Some(query)
            && (query != PartnerQuery::SinkCapabilities || self.dual_role_power.get())
    }
    fn port_query(&self) -> Option<PartnerQuery> {
        (self.port_requested.get() && self.port_scan_ready())
            .then(|| self.partner.get().port?.next_query())
            .flatten()
    }
    pub(super) fn cancel_port_scan(&self) {
        self.port_requested.set(false);
        let mut partner = self.partner.get();
        if let Some(port) = &mut partner.port {
            port.interrupt();
        }
        self.partner.set(partner);
    }
    /// What the Source answered so far in this session.
    pub fn partner_info(&self) -> PartnerInfo {
        self.partner.get()
    }
    /// Record a final outcome of the current request and move to the next.
    pub(super) fn finish_query(&self, query: PartnerQuery, outcome: Answer<()>) {
        let mut partner = self.partner.get();
        partner.set(query, outcome);
        self.partner.set(partner);
        self.advance_query(query);
    }
    // Explicit port requests and Battery requests advance by their recorded outcomes.
    pub(super) fn advance_query(&self, query: PartnerQuery) {
        if pd_partner::is_port_query(query)
            && self
                .partner
                .get()
                .port
                .is_none_or(|port| port.next_query().is_none())
        {
            self.port_requested.set(false);
        }
        self.query_deferrals.set(0);
    }
}
