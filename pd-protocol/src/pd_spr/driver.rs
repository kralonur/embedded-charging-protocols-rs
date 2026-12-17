//! Borrowed transport adapter enforcing the sink policy on each transmission and reception.
use super::*;
use usbpd::protocol_layer::message::{Message, Payload, data::Data, header::ExtendedMessageType};
use usbpd_traits::DriverRxError;

pub(super) struct Borrowed<'a, 'b, D, L: Limits> {
    pub(super) driver: &'a mut D,
    pub(super) shared: &'a RefCell<State<'b, L>>,
}
impl<D: Driver, L: Limits> Driver for Borrowed<'_, '_, D, L> {
    const HAS_AUTO_GOOD_CRC: bool = D::HAS_AUTO_GOOD_CRC;
    const HAS_AUTO_RETRY: bool = D::HAS_AUTO_RETRY;
    fn sender_response_elapsed_ms(&self) -> u64 {
        self.driver.sender_response_elapsed_ms()
    }
    async fn wait_for_vbus(&mut self) {
        self.driver.wait_for_vbus().await;
    }
    async fn transmit_bist_carrier(&mut self) -> Result<(), DriverTxError> {
        // Only once per received BIST Carrier Mode at vSafe5V, in idle Ready.
        let allowed = {
            let mut state = self.shared.borrow_mut();
            let allowed = core::mem::take(&mut state.bist_carrier)
                && state.mode == Mode::Maintained
                && state.outcome.is_none()
                && state.reset == Reset::Idle
                && !state.request_in_flight
                && !state.hard_reset_armed
                && !state.bist_test_data;
            if !allowed {
                state.fail(Error::TransmissionBlocked);
            }
            allowed
        };
        if !allowed {
            return pending().await;
        }
        match self.driver.transmit_bist_carrier().await {
            Ok(()) => {
                let mut state = self.shared.borrow_mut();
                state.begin_reset(Reset::Default);
                if let Some(trace) = state.trace {
                    trace.borrow_mut().bist_carriers_sent += 1;
                }
                Ok(())
            }
            Err(DriverTxError::HardReset) => {
                self.shared.borrow_mut().fail(Error::HardResetReceived);
                pending().await
            }
            // Not supported or not sent: the policy stays in Ready. A PHY that
            // failed stays stopped, so its next operation fails closed.
            Err(DriverTxError::Discarded) => Err(DriverTxError::Discarded),
            Err(error) => {
                self.shared.borrow_mut().fail(Error::Transmit(error));
                pending().await
            }
        }
    }
    async fn discover_cable(
        &mut self,
        next_tx_id: u8,
        last_rx_id: Option<u8>,
    ) -> Result<usbpd_traits::CableReport, DriverRxError> {
        if !self.shared.borrow().selection.is_some_and(|s| {
            s.cable_active()
                && u32::from(s.target_mv()) == VSAFE5V_MV
                && s.target_supply() == Supply::Fixed
        }) {
            self.shared.borrow_mut().fail(Error::TransmissionBlocked);
            return pending().await;
        }
        match self.driver.discover_cable(next_tx_id, last_rx_id).await {
            Ok(report) => {
                use usbpd_traits::CableStatus;
                let bounds = report.next_tx_id <= 7
                    && report.last_rx_id.is_none_or(|id| id <= 7)
                    && report.count <= 7;
                let valid = bounds
                    && match report.status {
                        CableStatus::Timeout | CableStatus::Deferred => report.count == 0,
                        status => matches!(
                            (
                                status,
                                crate::pd_cable::decode(
                                    &report.objects[..report.count as usize],
                                    report.revision
                                )
                            ),
                            (
                                CableStatus::Identity,
                                Ok(crate::pd_cable::Response::Identity(_))
                            ) | (CableStatus::Nak, Ok(crate::pd_cable::Response::Nak))
                                | (CableStatus::Busy, Ok(crate::pd_cable::Response::Busy))
                        ),
                    };
                if valid {
                    Ok(report)
                } else {
                    self.shared.borrow_mut().fail(Error::Peer);
                    pending().await
                }
            }
            Err(_) => {
                self.shared.borrow_mut().fail(Error::ReceiveDiscarded);
                pending().await
            }
        }
    }
    /// Hard Reset only in a mandatory case (`docs/PD-HARD-RESET.md` B1): one
    /// armed by a Protocol Error, or a response timer that runs only in these
    /// states (SenderResponseTimer for our Request or Soft_Reset, PSTransitionTimer).
    /// Never the optional SinkWaitCapTimer one (waiting for capabilities). The
    /// PHY separately checks the elapsed time. The session ends after it.
    async fn transmit_hard_reset(&mut self) -> Result<(), DriverTxError> {
        let allowed = {
            let state = self.shared.borrow();
            state.mode == Mode::Maintained
                && state.outcome.is_none()
                && (state.sent || state.reset == Reset::Capabilities && state.hard_reset_armed)
                && (state.hard_reset_armed
                    || (state.reset == Reset::Idle && state.request_in_flight)
                    || state.reset == Reset::AwaitAccept
                    || state.epr_wire.awaiting_keep_alive()
                    || state.epr_wire.awaiting_capabilities()
                    || state.epr_wire.awaiting_exit())
        };
        if !allowed {
            self.shared.borrow_mut().fail(Error::RecoveryBlocked);
            return pending().await;
        }
        let result = self.driver.transmit_hard_reset().await;
        {
            let mut state = self.shared.borrow_mut();
            match result {
                Ok(()) => {
                    if let Some(trace) = state.trace {
                        trace.borrow_mut().hard_resets_sent += 1;
                    }
                    state.fail(Error::HardResetSent);
                }
                Err(DriverTxError::HardReset) => state.fail(Error::HardResetReceived),
                Err(error) => state.fail(Error::Transmit(error)),
            }
        }
        pending().await
    }
    async fn transmit(&mut self, bytes: &[u8]) -> Result<(), DriverTxError> {
        if bytes.len() == HEADER_BYTES
            && u16::from_le_bytes([bytes[0], bytes[1]]) & HEADER_KIND_COUNT_MASK
                == ControlMessageType::SoftReset as u16
            && self.shared.borrow().epr_wire.awaiting_sink_chunk()
        {
            self.shared.borrow_mut().protocol_error();
        }
        let is_epr_power = bytes.len() == 10 && {
            let state = self.shared.borrow();
            state.epr_active
                && state.epr_wire.ready()
                && state.selection.is_some_and(|selection| {
                    review_epr_request::<L>(state.epr_wire.objects(), bytes, selection.target.get())
                })
                && state
                    .selected
                    .as_ref()
                    .is_some_and(|selected| bytes[2..6] == selected.request.0.to_le_bytes())
        };
        let is_request = is_epr_power
            || !self.shared.borrow().epr_active
                && bytes.len() == 6
                && bytes[1] & 0x80 == 0
                && Message::from_bytes(bytes).ok().is_some_and(|m| {
                    if !matches!(
                        m.header.message_type(),
                        MessageType::Data(DataMessageType::Request)
                    ) || !matches!(m.header.port_power_role(), usbpd::PowerRole::Sink)
                    {
                        return false;
                    }
                    let state = self.shared.borrow();
                    let Some(selected) = &state.selected else {
                        return false;
                    };
                    let parsed = Data::parse_message(
                        Message::new(m.header),
                        DataMessageType::Request,
                        &bytes[2..],
                        &selected.capabilities,
                    )
                    .ok();
                    matches!(parsed.and_then(|m| m.payload),
                    Some(Payload::Data(Data::Request(request)))
                    if request_raw(&request) == Some(selected.request.0))
                });
        let is_unsupported_reply = self.shared.borrow().mode == Mode::Maintained
            && bytes.len() == 2
            && Message::from_bytes(bytes).ok().is_some_and(|m| {
                let state = self.shared.borrow();
                !state.request_in_flight
                    && state.reset == Reset::Idle
                    && state
                        .unsupported_reply
                        .is_some_and(|kind| m.header.message_type() == MessageType::Control(kind))
                    && ((m.header.0 >> 6) & 3) as u8 == state.partner_revision
                    && matches!(m.header.port_power_role(), usbpd::PowerRole::Sink)
            });
        // Sink_Capabilities only once per received Get_Sink_Cap, in idle Ready:
        // Data, the exact objects for the negotiated revision, Sink/UFP.
        let is_sink_caps = self.shared.borrow().mode == Mode::Maintained && bytes.len() >= 6 && {
            let state = self.shared.borrow();
            let header = u16::from_le_bytes([bytes[0], bytes[1]]);
            state.sink_caps_reply
                && !state.request_in_flight
                && state.reset == Reset::Idle
                && sink_capabilities::<L>(state.partner_revision == 2).is_some_and(
                    |(objects, count)| {
                        bytes.len() == 2 + 4 * count
                            && header & HEADER_WITHOUT_ID_MASK
                                == (count as u16) << 12 | u16::from(state.partner_revision) << 6 | 4
                            && bytes[2..]
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .zip(&objects[..count])
                                .all(|(raw, object)| *raw == object.to_le_bytes())
                    },
                )
        };
        // The NAK owed to a Structured VDM request: one Data Object,
        // Vendor_Defined, Sink/UFP, at the negotiated revision (Table 7.2).
        let is_vdm_nak = self.shared.borrow().mode == Mode::Maintained && bytes.len() == 6 && {
            let state = self.shared.borrow();
            let header = u16::from_le_bytes([bytes[0], bytes[1]]);
            !state.request_in_flight
                && state.reset == Reset::Idle
                && header & HEADER_WITHOUT_ID_MASK
                    == 1 << 12 | u16::from(state.partner_revision) << 6 | 15
                && state.vdm_nak_reply
                    == Some(u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]))
        };
        let is_revision_reply =
            self.shared.borrow().mode == Mode::Maintained && bytes.len() == 6 && {
                let state = self.shared.borrow();
                let header = u16::from_le_bytes([bytes[0], bytes[1]]);
                // One Data Object, Revision, Sink/UFP, at the negotiated revision.
                state.revision_reply
                    && !state.request_in_flight
                    && state.reset == Reset::Idle
                    && header & (HEADER_WITHOUT_ID_MASK & !HEADER_REVISION_MASK)
                        == REVISION_RESPONSE_HEADER
                    && ((header >> 6) & 3) as u8 == state.partner_revision
                    && u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]])
                        == REVISION_DATA_OBJECT
            };
        let is_skedb_reply =
            self.shared.borrow().mode == Mode::Maintained && bytes.len() == 30 && {
                let state = self.shared.borrow();
                let header = u16::from_le_bytes([bytes[0], bytes[1]]);
                // Extended, 7 Data Objects, Sink_Capabilities_Extended, Sink/UFP,
                // PD3; Chunked Chunk 0 of 24 bytes, exact SKEDB, 00h padding.
                state.skedb_reply
                    && !state.request_in_flight
                    && state.reset == Reset::Idle
                    && state.partner_revision == 2
                    && header & HEADER_WITHOUT_ID_MASK == SKEDB_RESPONSE_HEADER
                    && bytes[2..4] == SKEDB_CHUNK_HEADER
                    && sink_capabilities_extended::<L>().is_some_and(|block| bytes[4..28] == block)
                    && bytes[28..] == [0, 0]
            };
        let is_status_reply = bytes.len() == 14 && {
            let state = self.shared.borrow();
            let header = u16::from_le_bytes([bytes[0], bytes[1]]);
            state.mode == Mode::Maintained
                && !state.request_in_flight
                && state.reset == Reset::Idle
                && state.partner_revision == 2
                && state.established.is_some()
                && header & HEADER_WITHOUT_ID_MASK == STATUS_RESPONSE_HEADER
                && bytes[2..4] == [7, 0x80]
                && bytes[11..] == [0, 0, 0]
                && state
                    .status_reply
                    .is_some_and(|block| bytes[4..11] == block && sink_status_valid(block))
        };
        let is_sink_alert = bytes.len() == 6 && {
            let state = self.shared.borrow();
            let header = u16::from_le_bytes([bytes[0], bytes[1]]);
            let ado = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
            state.mode == Mode::Maintained
                && !state.request_in_flight
                && state.reset == Reset::Idle
                && state.partner_revision == 2
                && state.established.is_some()
                && !state.caps_reply
                && !state.pps_status_pending
                && state.query_pending.is_none()
                && !state.sink_alert_pending
                && header & HEADER_WITHOUT_ID_MASK == ALERT_RESPONSE_HEADER
                && state.sink_alert == Some(ado)
                && state
                    .selection
                    .is_some_and(|s| s.armed_sink_alert() == Some(ado))
                && ado != 0
                && ado & !SINK_ALERT_EVENTS == 0
                && L::status().is_some_and(sink_status_valid)
        };
        // Get_PPS_Status only when policy armed it for an idle PD3 PPS contract.
        let is_pps_status_query =
            self.shared.borrow().mode == Mode::Maintained && bytes.len() == 2 && {
                let state = self.shared.borrow();
                let header = u16::from_le_bytes([bytes[0], bytes[1]]);
                state.pps_status_query
                    && !state.pps_status_pending
                    && !state.request_in_flight
                    && state.reset == Reset::Idle
                    && !state.caps_reply
                    && state.partner_revision == 2
                    && state.established.is_some()
                    && header & HEADER_WITHOUT_ID_MASK == GET_PPS_STATUS_HEADER
                    && state.selection.is_some_and(|s| {
                        s.target_pps_object() != 0 && s.established_target() == Some(s.target.get())
                    })
            };
        // An information request only as armed by policy, once, from an idle
        // PD3 contract: exactly the request's bytes (`pd_partner::query_request`).
        let query_request = (self.shared.borrow().mode == Mode::Maintained)
            .then(|| pd_partner::query_request(bytes))
            .flatten()
            .filter(|&query| {
                let state = self.shared.borrow();
                state.query == Some(query)
                    && state.query_pending.is_none()
                    && !state.pps_status_pending
                    && !state.request_in_flight
                    && state.reset == Reset::Idle
                    && !state.caps_reply
                    && state.partner_revision == 2
                    && state.established.is_some()
                    && (!pd_partner::is_port_query(query)
                        || state.selection.is_some_and(|s| s.port_query_armed(query)))
            });
        // PE_SNK_Get_Source_Cap: one policy-armed request from idle PD3.
        let caps_ready = {
            let state = self.shared.borrow();
            state.mode == Mode::Maintained
                && state.query_pending.is_none()
                && !state.pps_status_pending
                && !state.request_in_flight
                && state.reset == Reset::Idle
                && !state.caps_reply
                && state.partner_revision == 2
                && state.established.is_some()
        };
        let spr_request = self.shared.borrow().selection.filter(|selection| {
            caps_ready
                && bytes.len() == HEADER_BYTES
                && u16::from_le_bytes([bytes[0], bytes[1]]) & HEADER_WITHOUT_ID_MASK
                    == GET_SOURCE_CAP_HEADER
                && selection.source_refresh_armed()
                && !self.shared.borrow().epr_wire.busy()
                && !self.shared.borrow().epr_wire.active()
        });
        let is_epr_request = caps_ready
            && self.shared.borrow().epr_query
            && bytes.len() == 6
            && u16::from_le_bytes([bytes[0], bytes[1]]) & HEADER_WITHOUT_ID_MASK
                == EPR_GET_SOURCE_CAP_HEADER
            && bytes[2..] == EPR_GET_SOURCE_CAP_BODY;
        // The chunking layer's request for the next Chunk of that answer.
        let is_epr_chunk_request = bytes.len() == 6 && {
            let state = self.shared.borrow();
            let header = u16::from_le_bytes([bytes[0], bytes[1]]);
            state.epr_pending
                && state.epr_chunk > 0
                && header & HEADER_WITHOUT_ID_MASK == EPR_CHUNK_REQUEST_HEADER
                && bytes[2..] == epr_chunk_request(state.epr_chunk)
        };
        let is_reset_accept = self.shared.borrow().reset == Reset::Accept
            && bytes.len() == 2
            && u16::from_le_bytes([bytes[0], bytes[1]])
                == (3 | (u16::from(self.shared.borrow().partner_revision) << 6));
        // PE_SNK_Send_Soft_Reset: Control, MessageID 0 after the protocol reset,
        // Sink/UFP, negotiated revision, only once a Protocol Error armed it.
        // Not subject to SinkTxOK (section 7.1.1).
        let is_soft_reset = self.shared.borrow().reset == Reset::Send
            && bytes.len() == 2
            && u16::from_le_bytes([bytes[0], bytes[1]])
                == (13 | (u16::from(self.shared.borrow().partner_revision) << 6));
        let recovery = !is_soft_reset
            && bytes.len() >= 2
            && Message::from_bytes(bytes).ok().is_some_and(|m| {
                matches!(
                    m.header.message_type(),
                    MessageType::Control(ControlMessageType::SoftReset)
                )
            });
        let is_epr_signal = {
            let mut state = self.shared.borrow_mut();
            let enter = state.selection.is_some_and(Selection::epr_enter_armed);
            let exit = state.selection.is_some_and(Selection::epr_exit_armed)
                && state
                    .established
                    .as_ref()
                    .is_some_and(|contract| contract.request.0 >> 28 <= MAX_OBJECTS as u32);
            state.mode == Mode::Maintained
                && state.reset == Reset::Idle
                && state.epr_wire.transmit::<L>(bytes, enter, exit)
        };
        let mode = self.shared.borrow().mode;
        // Only a Ready-originated Request or Get_PPS_Status (the first Message
        // of a Sink-initiated AMS) may come back Deferred (section 7.2).
        let ams_start = is_epr_signal
            && bytes.len() == 6
            && matches!(
                u16::from_le_bytes([bytes[0], bytes[1]]) & HEADER_WITHOUT_ID_MASK,
                0x108a | 0x9090
            )
            || is_sink_alert
            || is_pps_status_query
            || query_request.is_some()
            || is_epr_request
            || is_request && mode == Mode::Maintained && {
                let state = self.shared.borrow();
                state.established.is_some() && !state.caps_reply && state.reset == Reset::Idle
            };
        {
            let mut state = self.shared.borrow_mut();
            if state.bist_test_data {
                // Section 6.4.3.1: no Message but GoodCRC until Hard Reset.
                state.fail(Error::TransmissionBlocked);
            } else if recovery || state.hard_reset_armed {
                state.fail(Error::RecoveryBlocked);
            } else if state.sent && (bytes[0] >> 6) & 3 != state.partner_revision {
                state.fail(Error::TransmissionBlocked);
            } else if is_request {
                if mode == Mode::Once && state.sent {
                    state.fail(Error::TransmissionBlocked);
                } else {
                    if let Some(trace) = state.trace
                        && mode == Mode::Maintained
                        && state.sent
                    {
                        trace.borrow_mut().re_requests_sent += 1;
                    }
                    state.sent = true;
                    state.request_in_flight = true;
                    state.caps_reply = false;
                    state.partner_revision = (bytes[0] >> 6) & 3;
                }
            } else if is_sink_alert {
                state.sink_alert_pending = true;
            } else if is_status_reply {
                state.status_reply = None;
            } else if is_pps_status_query {
                state.pps_status_pending = true;
            } else if let Some(query) = query_request {
                state.query_pending = Some(query);
            } else if is_epr_request {
                state.epr_query = false;
                state.epr_pending = true;
            } else if spr_request.is_some() || is_epr_chunk_request || is_epr_signal {
            } else if is_reset_accept {
                state.reset = Reset::Capabilities;
                state.recovering = true;
                if let Some(trace) = state.trace {
                    trace.borrow_mut().soft_resets_accepted += 1;
                }
            } else if is_soft_reset {
                state.reset = Reset::AwaitAccept;
                state.recovering = true;
                if let Some(trace) = state.trace {
                    trace.borrow_mut().soft_resets_sent += 1;
                }
            } else if is_unsupported_reply {
                if state.unsupported_reply == Some(ControlMessageType::NotSupported)
                    && let Some(trace) = state.trace
                {
                    trace.borrow_mut().not_supported_sent += 1;
                }
                state.unsupported_reply = None;
            } else if is_vdm_nak {
                state.vdm_nak_reply = None;
            } else if is_sink_caps {
                state.sink_caps_reply = false;
                if let Some(trace) = state.trace {
                    trace.borrow_mut().sink_caps_sent += 1;
                }
            } else if is_revision_reply {
                state.revision_reply = false;
                if let Some(trace) = state.trace {
                    trace.borrow_mut().revisions_sent += 1;
                }
            } else if is_skedb_reply {
                state.skedb_reply = false;
                if let Some(trace) = state.trace {
                    trace.borrow_mut().sink_caps_extended_sent += 1;
                }
            } else {
                state.fail(Error::TransmissionBlocked);
            }
        }
        if self.shared.borrow().outcome.is_some() {
            return pending().await;
        }
        match self.driver.transmit(bytes).await {
            Ok(()) => {
                if let Some(selection) = spr_request {
                    selection.source_refresh.set(SourceRefresh::Sent);
                }
                Ok(())
            }
            Err(DriverTxError::Deferred) if let Some(selection) = spr_request => {
                if let SourceRefresh::Armed(attempts) = selection.source_refresh.get() {
                    if attempts + 1 < L::SESSION_POLICY.query_max_deferrals {
                        selection
                            .source_refresh
                            .set(SourceRefresh::Due(attempts + 1));
                        selection.cool_down();
                    } else {
                        selection.source_refresh.set(SourceRefresh::Idle);
                    }
                }
                Err(DriverTxError::Deferred)
            }
            // Unsent: the engine is back in Ready. Asked again after the
            // caller's cooldown, up to its unsent-attempt limit.
            Err(DriverTxError::Deferred) if is_epr_request => {
                let mut state = self.shared.borrow_mut();
                state.epr_pending = false;
                if let Some(selection) = state.selection {
                    let deferrals = selection.epr_deferrals.get() + 1;
                    if deferrals < L::SESSION_POLICY.query_max_deferrals {
                        selection.epr_deferrals.set(deferrals);
                        selection.cool_down();
                    } else {
                        selection.epr_offer.set(EprOffer::NotSent);
                    }
                }
                Err(DriverTxError::Deferred)
            }
            Err(DriverTxError::Deferred) if is_epr_signal => {
                self.shared.borrow_mut().epr_wire.transmit_deferred();
                Err(DriverTxError::Deferred)
            }
            Err(DriverTxError::Deferred) if ams_start => {
                let state = self.shared.borrow();
                if is_sink_alert || is_pps_status_query || query_request.is_some() {
                    return Err(DriverTxError::Deferred);
                }
                if let Some(trace) = state.trace {
                    let mut trace = trace.borrow_mut();
                    trace.re_requests_sent = trace.re_requests_sent.saturating_sub(1);
                }
                Err(DriverTxError::Deferred)
            }
            // This engine ends a failed Chunk request as a timeout, back in Ready.
            Err(DriverTxError::NotAcknowledged) if is_epr_chunk_request => {
                Err(DriverTxError::NotAcknowledged)
            }
            // No GoodCRC after the PHY's retries: a Protocol Error, except for the
            // reset Messages themselves, whose failure needs Hard Reset (section 7.1.1).
            Err(DriverTxError::NotAcknowledged) if !is_soft_reset && !is_reset_accept => {
                if self.shared.borrow_mut().protocol_error() {
                    Err(DriverTxError::NotAcknowledged)
                } else {
                    pending().await
                }
            }
            // Sections 7.1.1, 9.2.5.2: our Soft_Reset or reset Accept failed.
            Err(DriverTxError::NotAcknowledged) => {
                if self.shared.borrow_mut().require_hard_reset() {
                    Err(DriverTxError::NotAcknowledged)
                } else {
                    pending().await
                }
            }
            Err(DriverTxError::HardReset) => {
                self.shared.borrow_mut().fail(Error::HardResetReceived);
                pending().await
            }
            Err(error) => {
                self.shared.borrow_mut().fail(Error::Transmit(error));
                pending().await
            }
        }
    }
    async fn receive(&mut self, buffer: &mut [u8]) -> Result<usize, DriverRxError> {
        // A due Hard Reset is the only next step; the engine never waits first.
        if self.shared.borrow().hard_reset_armed {
            self.shared.borrow_mut().fail(Error::RecoveryBlocked);
            return pending().await;
        }
        let received = loop {
            let received = self.driver.receive(buffer).await;
            // BIST Test Data Mode: the PHY sent GoodCRC; the Message is not
            // acted on (section 6.4.3.1). Only Hard Reset ends the mode.
            if !(received.is_ok() && self.shared.borrow().bist_test_data) {
                break received;
            }
        };
        let length = match received {
            Ok(length) if length >= 2 && length <= buffer.len() => length,
            Err(DriverRxError::HardReset) => {
                self.shared.borrow_mut().fail(Error::HardResetReceived);
                return pending().await;
            }
            Err(DriverRxError::Discarded) => {
                self.shared.borrow_mut().fail(Error::ReceiveDiscarded);
                return pending().await;
            }
            _ => {
                self.shared.borrow_mut().fail(Error::Peer);
                return pending().await;
            }
        };
        // Enforce the session's allowlist independently of the message parser.
        // Native PHY still owns SOP identity, framing and CRC validation.
        // Deprecated wire code0 means PD2, including for portable drivers.
        if buffer[0] & HEADER_REVISION_MASK as u8 == 0 {
            buffer[0] |= HEADER_PD2_REVISION as u8;
        }
        let header = u16::from_le_bytes([buffer[0], buffer[1]]);
        // Table 6.2: incoming SOP power role is not verified. The native PHY
        // separately validates SOP addressing and cable sender classification.
        let objects = ((header >> 12) & 7) as usize;
        let (ready, revision, pps_status_pending, maintained, query_pending) = {
            let mut state = self.shared.borrow_mut();
            state.unsupported_reply = None;
            state.vdm_nak_reply = None;
            state.revision_reply = false;
            state.sink_caps_reply = false;
            state.skedb_reply = false;
            state.status_reply = None;
            state.bist_carrier = false;
            (
                state.mode == Mode::Maintained
                    && state.established.is_some()
                    && !state.request_in_flight
                    && state.reset == Reset::Idle,
                state.partner_revision,
                state.pps_status_pending,
                state.mode == Mode::Maintained,
                state.query_pending,
            )
        };
        let extended = (header & HEADER_EXTENDED != 0
            && length >= HEADER_BYTES + EXTENDED_HEADER_BYTES)
            .then(|| u16::from_le_bytes([buffer[2], buffer[3]]));
        // Table 6.57 framing only for Extended Messages: they are answered or
        // classified, never assembled. Ordinary Messages must parse.
        let framed = if header & HEADER_EXTENDED != 0 {
            extended.is_some_and(|extended| {
                if extended & EXTENDED_CHUNKED != 0 {
                    objects > 0 && length == HEADER_BYTES + objects * OBJECT_BYTES
                } else {
                    extended & EXTENDED_INCOMPLETE_MASK == 0
                        && extended & EXTENDED_SIZE_MASK <= MAX_CHUNK_BYTES
                        && length
                            == HEADER_BYTES
                                + EXTENDED_HEADER_BYTES
                                + (extended & EXTENDED_SIZE_MASK) as usize
                }
            })
        } else {
            length == 2 + objects * 4 && Message::from_bytes(&buffer[..length]).is_ok()
        };
        let same_revision = ((header >> 6) & 3) as u8 == revision;
        if L::EPR && framed {
            let mut state = self.shared.borrow_mut();
            if state.epr_wire.duplicate(&buffer[..length]) && (!state.sent || same_revision) {
                return Ok(length);
            }
        }
        if maintained && header & HEADER_KIND_COUNT_MASK == ControlMessageType::SoftReset as u16 {
            // PE_SNK_Soft_Reset from any state (section 9.2.5.2.2): Control,
            // MessageID 0 (section 7.7). Before the first Request, use the reset's
            // revision for Accept without locking it (section 6.1.3.1).
            let accepted = {
                let mut state = self.shared.borrow_mut();
                let reset_revision = ((header >> 6) & 3) as u8;
                let valid = length == HEADER_BYTES
                    && header & MESSAGE_ID_FIELD_MASK == 0
                    && matches!(reset_revision, 1 | 2)
                    && (!state.sent || same_revision)
                    && matches!(
                        state.reset,
                        Reset::Idle | Reset::AwaitAccept | Reset::Capabilities | Reset::Default
                    );
                if valid {
                    if !state.sent {
                        state.partner_revision = reset_revision;
                    }
                    state.begin_reset(Reset::Accept);
                    if let Some(trace) = state.trace {
                        trace.borrow_mut().packets_serviced += 1;
                    }
                } else {
                    state.fail(Error::RecoveryBlocked);
                }
                valid
            };
            return if accepted {
                Ok(length)
            } else {
                pending().await
            };
        }
        if L::EPR && framed && same_revision && !self.shared.borrow().request_in_flight {
            let mut state = self.shared.borrow_mut();
            let was_active = state.epr_wire.active();
            let exit = header & HEADER_KIND_COUNT_MASK == 0x100a && length == 6 && buffer[5] == 5;
            if exit
                && was_active
                && state
                    .established
                    .as_ref()
                    .is_some_and(|contract| contract.request.0 >> 28 > MAX_OBJECTS as u32)
            {
                state.require_hard_reset();
                return Ok(length);
            }
            if state.epr_wire.receive(&buffer[..length]) {
                if header & HEADER_KIND_MASK == EPR_SOURCE_CAPABILITIES_KIND {
                    // The first valid capability Chunk completes reset framing;
                    // subsequent Chunk requests are part of this Source AMS.
                    if state.reset == Reset::Capabilities {
                        state.reset = Reset::Idle;
                    }
                    if state.epr_wire.ready() {
                        let objects = state.epr_wire.objects();
                        let caps = source_capabilities::SourceCapabilities::new_with_pdos(
                            objects
                                .into_iter()
                                .map(source_capabilities::parse_raw_pdo)
                                .collect(),
                        );
                        if caps.has_epr_pdo_in_spr_positions() {
                            state.require_hard_reset();
                        } else {
                            state.caps_reply = true;
                        }
                    }
                } else if header & HEADER_KIND_MASK == DataMessageType::SourceCapabilities as u16 {
                    state.caps_reply = true;
                }
                return Ok(length);
            }
            if state.epr_wire.busy()
                && (header & HEADER_KIND_MASK != EPR_SOURCE_CAPABILITIES_KIND || !state.epr_pending)
            {
                state.protocol_error();
                return Ok(length);
            }
            if was_active && header & HEADER_KIND_MASK == DataMessageType::SourceCapabilities as u16
            {
                state.require_hard_reset();
                return Ok(length);
            }
        }
        if self.shared.borrow().sink_alert_pending {
            // PE_SNK_Wait_for_Get_Status: exactly Get_Status at PD3, or a
            // well-formed unexpected Message answered with Soft_Reset.
            let get_status = length == HEADER_BYTES
                && header & HEADER_KIND_COUNT_MASK == ControlMessageType::GetStatus as u16
                && same_revision;
            let serviced = {
                let mut state = self.shared.borrow_mut();
                if get_status {
                    state.status_reply = L::status().filter(|&block| sink_status_valid(block));
                    if state.status_reply.is_none() {
                        state.fail(Error::Peer);
                    }
                    state.status_reply.is_some()
                } else if framed && same_revision {
                    state.protocol_error()
                } else {
                    state.fail(Error::Peer);
                    false
                }
            };
            return if serviced {
                Ok(length)
            } else {
                pending().await
            };
        }
        if pps_status_pending {
            // PE_SNK_Get_PPS_Status: only PD3 PPS_Status as one Chunk (Chunked,
            // Chunk 0, no Chunk request, Data Size 4, two Data Objects; Tables
            // 6.57, 6.67) or Not_Supported answer it. Any other well-formed
            // Message is a Protocol Error (section 9.2.5.2.1). A malformed one,
            // or a PPS_Status without that exact PPSSDB, fails closed.
            // Extended Header bit 9 is Reserved and ignored.
            let pps_status = header & HEADER_KIND_COUNT_MASK == PPS_STATUS_RESPONSE_HEADER
                && length == 10
                && u16::from_le_bytes([buffer[2], buffer[3]]) & EXTENDED_DEFINED_FIELDS_MASK
                    == PPS_STATUS_CHUNK_HEADER;
            let not_supported = header & HEADER_KIND_COUNT_MASK
                == ControlMessageType::NotSupported as u16
                && length == 2;
            let answered = (pps_status || not_supported) && (header >> 6) & 3 == 2;
            let serviced = {
                let mut state = self.shared.borrow_mut();
                let serviced = if answered {
                    true
                } else if framed
                    && same_revision
                    && header & HEADER_KIND_MASK
                        != HEADER_EXTENDED | ExtendedMessageType::PpsStatus as u16
                {
                    state.protocol_error()
                } else {
                    state.fail(Error::Peer);
                    false
                };
                if serviced && let Some(trace) = state.trace {
                    trace.borrow_mut().packets_serviced += 1;
                }
                serviced
            };
            return if serviced {
                Ok(length)
            } else {
                pending().await
            };
        }
        // Only a matching SPR answer may proceed to normal evaluation. Other
        // well-formed messages are Protocol Errors, as for the EPR offer below.
        if self
            .shared
            .borrow()
            .selection
            .is_some_and(|selection| selection.source_refresh.get() == SourceRefresh::Sent)
            && !(framed
                && same_revision
                && objects > 0
                && header & HEADER_KIND_MASK == DataMessageType::SourceCapabilities as u16)
        {
            if framed && same_revision && header & HEADER_KIND_MASK != EPR_SOURCE_CAPABILITIES_KIND
            {
                if self.shared.borrow_mut().protocol_error() {
                    return Ok(length);
                }
            } else {
                self.shared.borrow_mut().fail(Error::Peer);
            }
            return pending().await;
        }
        if self.shared.borrow().epr_pending {
            // PE_SNK_Get_Source_Cap for the EPR offer (section 9.2.4.12): only
            // the expected Chunk of PD3 EPR_Source_Capabilities. Not_Supported or
            // another well-formed Message at this revision is answered with
            // Soft_Reset by this engine, so it is a Protocol Error here. A new
            // Source_Capabilities would end the AMS unanswered and a malformed
            // answer is not trusted: both fail closed.
            let serviced = {
                let mut state = self.shared.borrow_mut();
                let chunk = state.epr_chunk;
                let kind = header & HEADER_KIND_MASK;
                let serviced = match epr_chunk(&buffer[..length], chunk) {
                    Some(EprChunk::Next(next)) => {
                        state.epr_chunk = next;
                        true
                    }
                    Some(EprChunk::Last) => {
                        state.epr_chunk = 0;
                        true
                    }
                    None if framed
                        && same_revision
                        && kind != EPR_SOURCE_CAPABILITIES_KIND
                        && kind != DataMessageType::SourceCapabilities as u16 =>
                    {
                        state.protocol_error()
                    }
                    None => {
                        state.fail(Error::Peer);
                        false
                    }
                };
                if serviced && let Some(trace) = state.trace {
                    trace.borrow_mut().packets_serviced += 1;
                }
                serviced
            };
            return if serviced {
                Ok(length)
            } else {
                pending().await
            };
        }
        if let Some(query) = query_pending {
            // PE_SNK_Get_Source_Cap_Ext / PE_Get_Revision / PE_Get_Manufacturer_Info:
            // only the exact PD3 answer or Not_Supported (`pd_partner::query_answer`).
            // Any other well-formed Message at this revision is a Protocol Error
            // (section 9.2.5.2.1); a malformed answer fails closed.
            let serviced = {
                let mut state = self.shared.borrow_mut();
                let serviced = match pd_partner::query_answer(query, &buffer[..length]) {
                    pd_partner::Reply::Answer
                    | pd_partner::Reply::NotSupported
                    | pd_partner::Reply::Nak
                    | pd_partner::Reply::Busy => true,
                    pd_partner::Reply::Other if framed && same_revision => state.protocol_error(),
                    _ => {
                        state.fail(Error::Peer);
                        false
                    }
                };
                if serviced && let Some(trace) = state.trace {
                    trace.borrow_mut().packets_serviced += 1;
                }
                serviced
            };
            return if serviced {
                Ok(length)
            } else {
                pending().await
            };
        }
        // A reset in progress admits exactly one next Message (sections 7.7,
        // 9.2.5.2); GoodCRC is the PHY's own and is skipped upstream.
        let good_crc =
            header & HEADER_KIND_COUNT_MASK == ControlMessageType::GoodCRC as u16 && length == 2;
        let phase = self.shared.borrow().reset;
        match phase {
            Reset::Idle => {}
            Reset::AwaitAccept => {
                let accepted = {
                    let mut state = self.shared.borrow_mut();
                    let accept = header & HEADER_KIND_COUNT_MASK
                        == ControlMessageType::Accept as u16
                        && length == HEADER_BYTES
                        && header & MESSAGE_ID_FIELD_MASK == 0
                        && same_revision;
                    // Section 7.7: another well-formed Message at this revision
                    // is a Protocol Error during the Soft Reset: Hard Reset. A
                    // malformed Accept fails closed.
                    let protocol_error = !accept
                        && !good_crc
                        && framed
                        && same_revision
                        && header & HEADER_KIND_COUNT_MASK != ControlMessageType::Accept as u16;
                    if accept {
                        state.reset = Reset::Capabilities;
                        if let Some(trace) = state.trace {
                            trace.borrow_mut().packets_serviced += 1;
                        }
                    } else if protocol_error {
                        state.require_hard_reset();
                    } else if !good_crc {
                        state.fail(Error::Peer);
                    }
                    accept || good_crc || protocol_error
                };
                return if accepted {
                    Ok(length)
                } else {
                    pending().await
                };
            }
            Reset::Capabilities => {
                let capabilities = header & HEADER_KIND_MASK
                    == DataMessageType::SourceCapabilities as u16
                    && header & HEADER_OBJECT_COUNT_MASK != 0
                    && framed
                    && (!self.shared.borrow().sent || same_revision);
                if capabilities {
                    self.shared.borrow_mut().reset = Reset::Idle;
                } else if !good_crc {
                    // Section 7.7: any other well-formed Message at this revision
                    // is a Protocol Error during the Soft Reset: Hard Reset.
                    let protocol_error = framed
                        && same_revision
                        && header & HEADER_KIND_MASK != DataMessageType::SourceCapabilities as u16;
                    let mut state = self.shared.borrow_mut();
                    if protocol_error && state.require_hard_reset() {
                        return Ok(length);
                    }
                    state.fail(Error::Peer);
                }
                if !good_crc && !capabilities {
                    return pending().await;
                }
            }
            Reset::Default => {
                let capabilities = header & HEADER_KIND_MASK
                    == DataMessageType::SourceCapabilities as u16
                    && header & HEADER_OBJECT_COUNT_MASK != 0
                    && framed
                    && same_revision;
                if capabilities {
                    self.shared.borrow_mut().reset = Reset::Idle;
                } else if !good_crc {
                    self.shared.borrow_mut().fail(Error::Peer);
                    return pending().await;
                }
            }
            Reset::Send | Reset::Accept => {
                self.shared.borrow_mut().fail(Error::RecoveryBlocked);
                return pending().await;
            }
        }
        if header & HEADER_EXTENDED != 0 {
            let serviced = {
                let mut state = self.shared.borrow_mut();
                let in_ams = maintained && state.request_in_flight && !state.transitioning;
                let serviced = match ready_response(revision, header, &buffer[2..length]) {
                    ReadyResponse::Unsupported | ReadyResponse::UnsupportedAfterChunk
                        if ready && framed =>
                    {
                        state.unsupported_reply = Some(ControlMessageType::NotSupported);
                        true
                    }
                    ReadyResponse::Ignore if ready && framed => true,
                    // Section 9.2.5.2.1: a Protocol Error during the Request AMS.
                    _ if in_ams && framed && same_revision => state.protocol_error(),
                    // Table 7.1: while power transitions, Hard Reset.
                    _ if maintained && state.transitioning && framed && same_revision => {
                        state.require_hard_reset()
                    }
                    _ => false,
                };
                if !serviced {
                    state.fail(Error::Peer);
                } else if let Some(trace) = state.trace {
                    trace.borrow_mut().packets_serviced += 1;
                }
                serviced
            };
            return if serviced {
                Ok(length)
            } else {
                pending().await
            };
        }
        let parsed = framed
            .then(|| Message::from_bytes(&buffer[..length]).ok())
            .flatten();
        let Some(message) = parsed else {
            self.shared.borrow_mut().fail(Error::Peer);
            return pending().await;
        };
        let response = ready_response(revision, header, &buffer[2..length]);
        let unsupported = if revision == 1 {
            ControlMessageType::Reject
        } else {
            ControlMessageType::NotSupported
        };
        if maintained && !good_crc {
            use ControlMessageType::{Accept, PsRdy, Reject, Wait};
            let kind = message.header.message_type();
            let protocol_error = {
                let mut state = self.shared.borrow_mut();
                let outcome = if state.transitioning {
                    // Table 7.1, section 9.2.4.6: power is transitioning; only
                    // PS_RDY may follow, anything else at this revision is a
                    // Protocol Error answered with Hard Reset.
                    (kind != MessageType::Control(PsRdy)).then(|| {
                        if same_revision {
                            state.require_hard_reset()
                        } else {
                            state.fail(Error::Peer);
                            false
                        }
                    })
                } else if state.request_in_flight {
                    // PE_SNK_Select_Capability: anything but Accept/Reject/Wait
                    // is a Protocol Error (section 9.2.5.2.1, Figure 9.18 note 1).
                    if kind == MessageType::Control(Accept) {
                        state.transitioning = true;
                        None
                    } else if matches!(kind, MessageType::Control(Reject | Wait)) {
                        None
                    } else {
                        Some(state.protocol_error())
                    }
                } else if ready && response == ReadyResponse::SoftReset {
                    Some(state.protocol_error()) // Table 7.1, PE_SNK_Ready.
                } else {
                    None
                };
                if outcome == Some(true)
                    && let Some(trace) = state.trace
                {
                    trace.borrow_mut().packets_serviced += 1;
                }
                outcome
            };
            match protocol_error {
                Some(true) => return Ok(length),
                Some(false) => return pending().await,
                None => {}
            }
        }
        if matches!(
            message.header.message_type(),
            MessageType::Data(DataMessageType::SourceCapabilities)
        ) {
            let revision_changed = {
                let state = self.shared.borrow();
                state.sent && ((header >> 6) & 3) as u8 != state.partner_revision
            };
            if revision_changed {
                self.shared.borrow_mut().fail(Error::UnsafeCapabilities);
                return pending().await;
            }
            if let Some(selection) = self.shared.borrow().selection {
                selection.peer_revision.set(((header >> 6) & 3) as u8);
            }
            self.shared.borrow_mut().caps_reply = true;
        }
        let mode = self.shared.borrow().mode;
        match message.header.message_type() {
            MessageType::Data(DataMessageType::SourceCapabilities)
            | MessageType::Control(
                ControlMessageType::GoodCRC
                | ControlMessageType::Accept
                | ControlMessageType::PsRdy,
            ) => {
                if let Some(trace) = self.shared.borrow().trace {
                    trace.borrow_mut().packets_serviced += 1;
                }
                Ok(length)
            }
            MessageType::Control(
                other @ (ControlMessageType::Reject | ControlMessageType::Wait),
            ) => {
                if mode == Mode::Once {
                    self.shared.borrow_mut().fail(Error::Declined(other));
                    pending().await
                } else {
                    if let Some(trace) = self.shared.borrow().trace {
                        trace.borrow_mut().packets_serviced += 1;
                    }
                    Ok(length)
                }
            }
            MessageType::Control(_) if mode == Mode::Maintained => {
                if ready && response == ReadyResponse::Status && !same_revision {
                    self.shared.borrow_mut().fail(Error::Peer);
                    return pending().await;
                }
                let mut state = self.shared.borrow_mut();
                if ready {
                    match response {
                        ReadyResponse::Unsupported => state.unsupported_reply = Some(unsupported),
                        ReadyResponse::Reject => {
                            state.unsupported_reply = Some(ControlMessageType::Reject)
                        }
                        ReadyResponse::Revision => state.revision_reply = true,
                        ReadyResponse::SinkCap => state.sink_caps_reply = true,
                        ReadyResponse::SinkCapExtended => state.skedb_reply = true,
                        ReadyResponse::Status => {
                            state.status_reply =
                                L::status().filter(|&block| sink_status_valid(block));
                            if state.status_reply.is_none() {
                                state.unsupported_reply = Some(ControlMessageType::NotSupported);
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(trace) = state.trace {
                    trace.borrow_mut().packets_serviced += 1;
                }
                Ok(length)
            }
            // PE_BIST_Test_Mode / PE_BIST_Carrier_Mode (section 9.2.28) at vSafe5V only.
            MessageType::Data(DataMessageType::Bist)
                if ready
                    && length >= 6
                    && self
                        .shared
                        .borrow()
                        .established
                        .as_ref()
                        .is_some_and(|contract| {
                            bist_request(
                                header,
                                u32::from_le_bytes([buffer[2], buffer[3], buffer[4], buffer[5]]),
                                (contract.request.0 >> 28) as u8,
                            ) != BistRequest::Ignore
                        }) =>
            {
                let mut state = self.shared.borrow_mut();
                let object = state
                    .established
                    .as_ref()
                    .map_or(0, |contract| (contract.request.0 >> 28) as u8);
                let test_data = bist_request(
                    header,
                    u32::from_le_bytes([buffer[2], buffer[3], buffer[4], buffer[5]]),
                    object,
                ) == BistRequest::TestData;
                if test_data {
                    state.bist_test_data = true;
                } else {
                    state.bist_carrier = true;
                }
                if let Some(trace) = state.trace {
                    let mut trace = trace.borrow_mut();
                    trace.bist_test_data |= test_data;
                    trace.packets_serviced += 1;
                }
                Ok(length)
            }
            // Alert informs policy; BIST/PD2 VDMs are Ignored; others are unsupported.
            MessageType::Data(_)
                if ready
                    && matches!(
                        response,
                        ReadyResponse::Alert
                            | ReadyResponse::Ignore
                            | ReadyResponse::Unsupported
                            | ReadyResponse::SvdmNak(_)
                    ) =>
            {
                let mut state = self.shared.borrow_mut();
                match response {
                    ReadyResponse::Unsupported => state.unsupported_reply = Some(unsupported),
                    ReadyResponse::SvdmNak(nak) => state.vdm_nak_reply = Some(nak),
                    _ => {}
                }
                if let Some(trace) = state.trace {
                    trace.borrow_mut().packets_serviced += 1;
                }
                Ok(length)
            }
            _ => {
                self.shared.borrow_mut().fail(Error::Peer);
                pending().await
            }
        }
    }
}
