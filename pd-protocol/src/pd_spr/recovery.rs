//! Reset progress, interrupted exchanges and recovery gates for a sink session.
use super::*;

/// SOP Soft Reset progress (sections 7.7, 9.2.5.2). Each phase admits exactly
/// one next step; anything else needs a Hard Reset and is blocked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Reset {
    Idle,
    /// A Protocol Error was seen: the next transmission is our Soft_Reset.
    Send,
    /// Our Soft_Reset was sent: only Accept (or the partner's Soft_Reset).
    AwaitAccept,
    /// A partner Soft_Reset was received: the next transmission is our Accept.
    Accept,
    /// Either reset completed: only fresh Source_Capabilities may follow.
    Capabilities,
    /// BIST Carrier Mode ended in PE_SNK_Transition_to_default without Hard
    /// Reset (section 9.2.28.1.1): only fresh Source_Capabilities may follow.
    /// Nothing else is a Shall Hard Reset case here, so anything else fails closed.
    Default,
}

impl<L: Limits> State<'_, L> {
    pub(super) fn fail(&mut self, error: Error) {
        if matches!(error, Error::HardResetReceived | Error::HardResetSent) {
            self.epr_active = false;
            self.epr_wire = EprWire::new();
            if let Some(selection) = self.selection {
                selection.epr_state.set(EprState::Spr);
            }
        }
        if self.outcome.is_none() {
            self.outcome = Some(Err(error));
        }
    }
    /// Abandon the AMS in progress and queued work for a Soft Reset. Power and
    /// the established contract are unchanged (section 7.1.1); the renegotiation
    /// requests the established target again, or the initial target before one.
    pub(super) fn begin_reset(&mut self, reset: Reset) {
        self.reset = reset;
        self.epr_wire.soft_reset();
        self.request_in_flight = false;
        self.transitioning = false;
        self.caps_reply = false;
        self.pps_status_query = false;
        self.unsupported_reply = None;
        self.vdm_nak_reply = None;
        self.revision_reply = false;
        self.sink_caps_reply = false;
        self.skedb_reply = false;
        self.status_reply = None;
        self.sink_alert = None;
        self.sink_alert_pending = false;
        if let Some(selection) = self.selection {
            selection.source_refresh.set(SourceRefresh::Idle);
            // Do not blindly resend an interrupted Alert after reset.
            if selection.sink_alert_armed.take().is_some() {
                selection.sink_alert_deferred.set(true);
            }
        }
        self.selected = self.established.clone();
        let interrupted_epr =
            core::mem::take(&mut self.epr_query) | core::mem::take(&mut self.epr_pending);
        self.epr_chunk = 0;
        let interrupted_query = core::mem::take(&mut self.pps_status_pending);
        self.query = None;
        let interrupted_request = self.query_pending.take();
        if let Some(selection) = self.selection {
            if interrupted_query {
                // The interrupted query is not repeated for this contract.
                selection.pps_status_at_ms.set(None);
            }
            if let Some(query) = interrupted_request {
                // Nor an interrupted information request.
                selection.finish_query(query, Answer::Interrupted);
            }
            if interrupted_epr {
                selection.epr_offer.set(EprOffer::NoAnswer);
            }
            selection.cancel_port_scan();
            selection.pending.set(None);
            selection.cable_pending.set(false);
            selection.cable_mode.set(None);
            if selection.request_in_flight.get() {
                selection.restore_established();
            } else if let Some(established) = selection.established.get() {
                selection.target.set(established);
            }
            selection.begin_request();
        }
    }
    /// A Protocol Error (Table 7.1, section 9.2.5.2.1): permit one Soft_Reset in
    /// a maintained session after the first Request fixed the revision. While
    /// recovering it means the Soft Reset did not correct the error: Hard Reset
    /// (section 7.1.1).
    pub(super) fn protocol_error(&mut self) -> bool {
        if self.mode != Mode::Maintained || !self.sent {
            self.fail(Error::RecoveryBlocked);
            return false;
        }
        if self.recovering || self.reset != Reset::Idle {
            return self.require_hard_reset();
        }
        self.begin_reset(Reset::Send);
        true
    }
    /// A mandatory Hard Reset case (`docs/PD-HARD-RESET.md` B1) in a maintained
    /// session after the first Request or a validated startup reset exchange:
    /// the upstream engine must ask for it next (sections 7.7, 9.2.5.2.2).
    pub(super) fn require_hard_reset(&mut self) -> bool {
        if self.mode != Mode::Maintained || (!self.sent && self.reset != Reset::Capabilities) {
            self.fail(Error::RecoveryBlocked);
            return false;
        }
        self.hard_reset_armed = true;
        true
    }
    /// The renegotiated Request ended normally: the reset corrected the error.
    pub(super) fn request_ended(&mut self) {
        self.request_in_flight = false;
        self.transitioning = false;
        self.recovering = false;
    }
}
