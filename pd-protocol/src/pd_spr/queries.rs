//! PPS status, partner information and port scan scheduling.
use super::*;

impl<L: Limits> Selection<L> {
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
    /// Explicit port scan first, then the once-per-session list, then Get_Status
    /// whenever an Alert asked for it.
    pub fn next_query(&self) -> Option<PartnerQuery> {
        self.port_query()
            .or_else(|| self.listed_query())
            .or(self.status_requested.get().then_some(PartnerQuery::Status))
    }
    /// The once-per-session request asked next: [`QUERIES`] in order, then the
    /// Battery requests the SCEDB answer calls for.
    fn listed_query(&self) -> Option<PartnerQuery> {
        QUERIES
            .get(self.query_index.get() as usize)
            .copied()
            .or_else(|| self.partner.get().battery_query())
    }
    /// The current request is one of the once-per-session list (not an Alert's Get_Status).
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
        if let Some(waker) = self.waker.borrow().as_ref() {
            waker.wake_by_ref();
        }
        true
    }
    /// Shared precondition, rechecked by the armed wire gate before each request.
    fn port_scan_ready(&self) -> bool {
        self.peer_revision.get() == 2
            && self.epr_state.get() == EprState::Spr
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
        if pd_partner::is_port_query(query) {
            if self
                .partner
                .get()
                .port
                .is_none_or(|port| port.next_query().is_none())
            {
                self.port_requested.set(false);
            }
        } else if (self.query_index.get() as usize) < QUERIES.len() {
            self.query_index.set(self.query_index.get() + 1);
        }
        self.query_deferrals.set(0);
    }
}
