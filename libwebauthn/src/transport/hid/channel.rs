use std::convert::TryFrom;
use std::fmt::{Debug, Display, Formatter};
use std::io::{Cursor as IOCursor, Seek, SeekFrom};
use std::ops::DerefMut;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use byteorder::{BigEndian, ReadBytesExt};
use hidapi::HidDevice as HidApiDevice;
use rand::{thread_rng, Rng};
use tokio::sync::broadcast;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::time::sleep;
use tracing::{debug, instrument, trace, warn, Level};

use crate::pin::persistent_token::PersistentTokenStore;
use crate::proto::ctap1::apdu::{ApduRequest, ApduResponse};
use crate::proto::ctap1::{Ctap1, Ctap1RegisterRequest};
use crate::proto::ctap2::cbor::{CborRequest, CborResponse};
#[cfg(feature = "virt")]
use crate::proto::ctap2::Ctap2PinUvAuthProtocol;
use crate::proto::ctap2::{Ctap2, Ctap2MakeCredentialRequest};
use crate::proto::CtapError;
use crate::transport::channel::{
    AuthTokenData, Channel, ChannelSettings, ChannelStatus, Ctap2AuthTokenStore,
};
use crate::transport::device::SupportedProtocols;
#[cfg(feature = "virt")]
use crate::transport::hid::device::HidPipeBackend;
use crate::transport::hid::error::HidError;
use crate::transport::hid::framing::{
    HidCommand, HidMessage, HidMessageParser, HidMessageParserState, BROADCAST_CID,
};
use crate::webauthn::error::WebAuthnError;
use crate::Transport;
use crate::UvUpdate;

use super::device::get_hidapi;
use super::device::HidBackendDevice;
use super::HidDevice;

const INIT_NONCE_LEN: usize = 8;
const INIT_PAYLOAD_LEN: usize = 17;
const INIT_TIMEOUT: Duration = Duration::from_millis(200);

const PACKET_SIZE: usize = 64;
const REPORT_ID: u8 = 0x00;

// Per-iteration cap on hidapi::read_timeout. `read_timeout` returns as soon
// as the device delivers a report, so this does NOT add latency to normal
// responses; it only bounds how quickly the loop wakes up to re-check the
// wall-clock deadline and the cancel signal. 100ms is a small fraction of
// any realistic CTAP timeout and gives ~10 wakeups/sec per active channel.
const HID_READ_POLL_INTERVAL: Duration = Duration::from_millis(100);

// Some devices fail when sending a WINK command followed immediately
// by a CBOR command, so we want to ensure we wait some time after winking.
const WINK_MIN_WAIT: Duration = Duration::from_secs(2);

pub type CancelHidOperation = ();
enum OpenHidDevice {
    HidApiDevice(Arc<Mutex<(HidApiDevice, mpsc::Receiver<CancelHidOperation>)>>),
    #[cfg(feature = "virt")]
    VirtualDevice(Arc<Mutex<dyn HidPipeBackend>>),
}

#[derive(Debug, Clone)]
pub struct HidChannelHandle {
    tx: Sender<CancelHidOperation>,
}

impl HidChannelHandle {
    pub async fn cancel_ongoing_operation(&self) {
        let _ = self.tx.send(()).await;
    }
}

pub struct HidChannel<'d> {
    status: ChannelStatus,
    device: &'d HidDevice,
    open_device: OpenHidDevice,
    init: InitResponse,
    auth_token_data: Option<AuthTokenData>,
    cred_mgmt_preview: bool,
    persistent_token_store: Option<Arc<dyn PersistentTokenStore>>,
    ux_update_sender: broadcast::Sender<UvUpdate>,
    handle: HidChannelHandle,
    #[cfg(feature = "virt")]
    pin_protocol_override: Option<Ctap2PinUvAuthProtocol>,
}

impl<'d> HidChannel<'d> {
    pub async fn new(
        device: &'d HidDevice,
        settings: ChannelSettings,
    ) -> Result<HidChannel<'d>, WebAuthnError<HidError>> {
        let (ux_update_sender, _) = broadcast::channel(16);
        let (handle_tx, handle_rx) = mpsc::channel(1);
        let handle = HidChannelHandle { tx: handle_tx };

        let mut channel = Self {
            status: ChannelStatus::Ready,
            device,
            open_device: match &device.backend {
                HidBackendDevice::HidApiDevice(_) => {
                    let hidapi_device = Self::hid_open(device).map_err(WebAuthnError::Transport)?;
                    OpenHidDevice::HidApiDevice(Arc::new(Mutex::new((hidapi_device, handle_rx))))
                }
                #[cfg(feature = "virt")]
                HidBackendDevice::VirtualDevice(backend) => {
                    OpenHidDevice::VirtualDevice(backend.clone())
                }
            },
            init: InitResponse::default(),
            auth_token_data: None,
            cred_mgmt_preview: false,
            persistent_token_store: settings.persistent_token_store,
            ux_update_sender,
            handle,
            #[cfg(feature = "virt")]
            pin_protocol_override: None,
        };
        channel.init = channel
            .init(INIT_TIMEOUT)
            .await
            .map_err(WebAuthnError::Transport)?;
        Ok(channel)
    }

    pub fn get_handle(&self) -> HidChannelHandle {
        self.handle.clone()
    }

    #[instrument(level = Level::INFO, skip_all)]
    pub async fn wink(&mut self, timeout: Duration) -> Result<bool, HidError> {
        if !self.init.caps.contains(Caps::WINK) {
            warn!(?self.init.caps, "WINK capability is not supported");
            return Ok(false);
        }

        self.hid_send(&HidMessage::new(self.init.cid, HidCommand::Wink, &[]))
            .await?;
        // Solokey does not seem to return an answer for wink and hangs here.
        let _ = self.hid_recv(timeout).await?;

        sleep(WINK_MIN_WAIT).await;
        Ok(true)
    }

    #[instrument(level = Level::INFO, skip_all)]
    pub async fn blink_and_wait_for_user_presence(
        &mut self,
        timeout: Duration,
    ) -> Result<bool, WebAuthnError<HidError>> {
        let supported = self.supported_protocols().await?;
        if supported.fido2 {
            let get_info_response = self.ctap2_get_info().await?;
            if get_info_response.supports_fido_2_1() {
                match self.ctap2_selection(timeout).await {
                    Ok(_) => Ok(true),
                    Err(_) => Ok(false),
                }
            } else {
                debug!("Creating dummy request to make the device blink");
                let ctap2_request = Ctap2MakeCredentialRequest::dummy();
                match self.ctap2_make_credential(&ctap2_request, timeout).await {
                    Ok(_)
                    | Err(WebAuthnError::Ctap(CtapError::PINInvalid))
                    | Err(WebAuthnError::Ctap(CtapError::PINAuthInvalid))
                    | Err(WebAuthnError::Ctap(CtapError::PINNotSet)) => Ok(true),
                    Err(_) => Ok(false),
                }
            }
        } else if supported.u2f {
            debug!("Creating dummy request to make the device blink");
            let register_request = Ctap1RegisterRequest::dummy(timeout);
            match self.ctap1_register(&register_request).await {
                Ok(_)
                | Err(WebAuthnError::Ctap(CtapError::PINInvalid))
                | Err(WebAuthnError::Ctap(CtapError::PINAuthInvalid))
                | Err(WebAuthnError::Ctap(CtapError::PINNotSet)) => Ok(true),
                Err(_) => Ok(false),
            }
        } else {
            // Neither fido2 nor u2f supported, so we just mark it as not selected
            Ok(false)
        }
    }

    #[instrument(level = Level::DEBUG, skip_all)]
    async fn init(&mut self, timeout: Duration) -> Result<InitResponse, HidError> {
        let nonce: [u8; 8] = thread_rng().gen();
        let request = HidMessage::broadcast(HidCommand::Init, &nonce);

        self.hid_send(&request).await?;
        let deadline = Instant::now() + timeout;
        let response = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let response = self.hid_recv_on(BROADCAST_CID, remaining).await?;
            // The broadcast channel is shared: skip replies to other applications.
            if response.cmd == HidCommand::Init
                && response
                    .payload
                    .get(..INIT_NONCE_LEN)
                    .is_some_and(|payload_nonce| payload_nonce != nonce.as_slice())
            {
                debug!("Ignoring INIT response with another nonce");
                continue;
            }
            break response;
        };

        if response.cmd != HidCommand::Init {
            warn!(?response.cmd, "Invalid response to INIT request");
            return Err(HidError::InvalidInit);
        }

        if response.payload.len() < INIT_PAYLOAD_LEN {
            warn!(len = response.payload.len(), "INIT payload is too small");
            return Err(HidError::InvalidInit);
        }

        let mut cursor = IOCursor::new(response.payload);
        cursor
            .seek(SeekFrom::Start(8))
            .map_err(HidError::InitResponseParse)?;

        let init = InitResponse {
            cid: cursor
                .read_u32::<BigEndian>()
                .map_err(HidError::InitResponseParse)?,
            protocol_version: cursor.read_u8().map_err(HidError::InitResponseParse)?,
            version_major: cursor.read_u8().map_err(HidError::InitResponseParse)?,
            version_minor: cursor.read_u8().map_err(HidError::InitResponseParse)?,
            version_build: cursor.read_u8().map_err(HidError::InitResponseParse)?,
            caps: Caps::from_bits_truncate(cursor.read_u8().map_err(HidError::InitResponseParse)?),
        };

        debug!(?init, "Device init complete");
        Ok(init)
    }

    fn hid_open(device: &HidDevice) -> Result<HidApiDevice, HidError> {
        let hidapi = get_hidapi()?;
        match &device.backend {
            HidBackendDevice::HidApiDevice(device) => {
                Ok(device.open_device(&hidapi).map_err(HidError::Open)?)
            }
            #[cfg(feature = "virt")]
            #[allow(clippy::unreachable)]
            // virtual devices never go through hid_open
            HidBackendDevice::VirtualDevice(_) => unreachable!(),
        }
    }

    #[instrument(level = Level::DEBUG, skip_all)]
    pub async fn hid_cancel(&self) -> Result<(), HidError> {
        self.hid_send(&HidMessage::new(self.init.cid, HidCommand::Cancel, &[]))
            .await
    }

    /*
    #[instrument(level = Level::DEBUG, skip_all)]
    async fn hid_transact(
        device: &'d HidDevice,
        msg: &HidMessage,
        timeout: Duration,
    ) -> Result<HidMessage, Error> {
        match device.backend {
            HidBackendDevice::HidApiDevice(_) => {
                Self::hid_transact_hidapi(device, msg, timeout).await
            }
            #[cfg(feature = "virtual-hid-device")]
            HidBackendDevice::VirtualDevice(_) => {
                Self::hid_transact_virtual(device, msg, timeout).await
            }
        }
    }
    */

    /*
    async fn hid_transact_hidapi(
        device: &'d HidDevice,
        msg: &HidMessage,
        timeout: Duration,
    ) -> Result<HidMessage, Error> {
        Self::hid_cancel(device, msg.cid, &hidapi_device)?;
        Self::hid_send(device, msg, &hidapi_device)?;

        let response = loop {
            let response = Self::hid_receive(device, &hidapi_device, timeout)?;
            match response.cmd {
                HidCommand::KeepAlive => {
                    debug!("Ignoring HID keep-alive");
                    continue;
                }
                _ => break response,
            }
        };
        Ok(response)
    }
    */

    #[instrument(level = Level::DEBUG, skip_all, fields(cmd = ?msg.cmd, payload_len = msg.payload.len()))]
    pub async fn hid_send(&self, msg: &HidMessage) -> Result<(), HidError> {
        match &self.open_device {
            OpenHidDevice::HidApiDevice(hidapi_device) => {
                let Ok(mut guard) = hidapi_device.lock() else {
                    warn!("Poisoned lock on HID API device");
                    return Err(HidError::DeviceLockPoisoned);
                };
                let (device, cancel_rx) = guard.deref_mut();
                let response = Self::hid_send_hidapi(device, cancel_rx, msg);
                if matches!(response, Err(HidError::Cancelled)) {
                    // Using hid_send_hidapi directly, instead of hid_cancel, to avoid recursion
                    let _ = Self::hid_send_hidapi(
                        device,
                        cancel_rx,
                        &HidMessage::new(self.init.cid, HidCommand::Cancel, &[]),
                    );
                }
                response
            }
            #[cfg(feature = "virt")]
            #[allow(clippy::panic)]
            // virt test-utility: a poisoned lock is unrecoverable
            OpenHidDevice::VirtualDevice(backend) => {
                let Ok(mut guard) = backend.lock() else {
                    panic!("Poisoned lock on Virtual HID device");
                };
                guard.send(msg);
                Ok(())
            }
        }
    }

    fn hid_send_hidapi(
        device: &hidapi::HidDevice,
        cancel_rx: &mut Receiver<CancelHidOperation>,
        msg: &HidMessage,
    ) -> Result<(), HidError> {
        let packets = msg.packets(PACKET_SIZE).map_err(HidError::PacketEncode)?;
        for (i, packet) in packets.iter().enumerate() {
            if !matches!(cancel_rx.try_recv(), Err(TryRecvError::Empty)) {
                return Err(HidError::Cancelled);
            }

            let mut report: Vec<u8> = vec![REPORT_ID];
            report.extend(packet);
            report.extend(vec![0; PACKET_SIZE - packet.len()]);
            debug!({ packet = i, len = report.len() }, "Sending packet as HID report",);
            trace!(?report);
            device.write(&report).map_err(HidError::Write)?;
        }
        Ok(())
    }

    #[instrument(level = Level::DEBUG, skip_all)]
    pub async fn hid_recv(&self, timeout: Duration) -> Result<HidMessage, HidError> {
        self.hid_recv_on(self.init.cid, timeout).await
    }

    /// Receives the next message on the channel `cid`, except for keep-alives.
    async fn hid_recv_on(&self, cid: u32, timeout: Duration) -> Result<HidMessage, HidError> {
        loop {
            let response = match &self.open_device {
                OpenHidDevice::HidApiDevice(hidapi_device) => {
                    let device = Arc::clone(hidapi_device);
                    // The HID device will block when waiting for a user to
                    // interact with the device, so mark the task as blocking to
                    // allow other tasks to complete.
                    // Note that we're just using spawn_blocking() on hid_recv(), not on hid_send(),
                    // since implementing this on hid_send and would cause unnecessary copies/locking.
                    tokio::task::spawn_blocking(move || {
                        let Ok(mut guard) = device.lock() else {
                            warn!("Poisoned lock on HID API device");
                            return Err(HidError::DeviceLockPoisoned);
                        };
                        let (device, cancel_rx) = guard.deref_mut();
                        let read = |report: &mut [u8], read_for: Duration| {
                            device
                                .read_timeout(report, read_for.as_millis() as i32)
                                .map_err(HidError::Read)
                        };
                        Self::hid_recv_reports(read, cancel_rx, cid, timeout)
                    })
                    .await
                    .map_err(HidError::TaskJoin)?
                }
                #[cfg(feature = "virt")]
                #[allow(clippy::panic)]
                // virt test-utility: a poisoned lock is unrecoverable
                OpenHidDevice::VirtualDevice(backend) => {
                    let Ok(mut guard) = backend.lock() else {
                        panic!("Poisoned lock on Virtual HID device");
                    };
                    Ok(guard.recv())
                }
            };

            match response {
                Ok(HidMessage {
                    cmd: HidCommand::KeepAlive,
                    ..
                }) => {
                    debug!("Ignoring HID keep-alive");
                    continue;
                }
                Err(HidError::Cancelled) | Err(HidError::Timeout) => {
                    // CTAP 2.2 §11.2.9.1.5: send CTAPHID_CANCEL when the
                    // platform gives up (caller cancelled or wall-clock
                    // budget exhausted).
                    let _ = self.hid_cancel().await;
                    break response;
                }
                _ => break response,
            }
        }
    }

    /// Assembles a message from the input reports returned by `read`. Every application that
    /// has the device open sees all of its reports, so those for other channels are skipped.
    fn hid_recv_reports(
        read: impl Fn(&mut [u8], Duration) -> Result<usize, HidError>,
        cancel_rx: &mut Receiver<CancelHidOperation>,
        cid: u32,
        timeout: Duration,
    ) -> Result<HidMessage, HidError> {
        let mut parser = HidMessageParser::new();
        let deadline = Instant::now().checked_add(timeout);
        loop {
            if !matches!(cancel_rx.try_recv(), Err(TryRecvError::Empty)) {
                return Err(HidError::Cancelled);
            }

            // Cap each read at HID_READ_POLL_INTERVAL so we re-check the
            // cancel channel and remaining budget; a stalled device cannot
            // hang the caller past `timeout`.
            let remaining = match deadline {
                Some(d) => d.saturating_duration_since(Instant::now()),
                None => timeout,
            };
            if remaining.is_zero() {
                warn!("HID receive timed out before any data was read");
                return Err(HidError::Timeout);
            }
            let read_for = remaining.min(HID_READ_POLL_INTERVAL);

            let mut report = [0; PACKET_SIZE];
            let bytes_read = read(&mut report, read_for)?;
            if bytes_read == 0 {
                // hidapi signals per-iteration timeout as Ok(0); retry
                // against the remaining budget rather than passing the
                // zero-initialised buffer to the parser.
                trace!("hidapi read_timeout returned 0 bytes, continuing");
                continue;
            }
            debug!(len = bytes_read, "Received HID report");
            trace!(?report);
            if !report.starts_with(&cid.to_be_bytes()) {
                debug!("Ignoring HID report for another channel");
                continue;
            }
            if let HidMessageParserState::Done =
                parser.update(&report).map_err(HidError::FrameParse)?
            {
                break;
            }
        }

        let response = parser.message().map_err(HidError::FrameParse)?;
        debug!({ cmd = ?response.cmd, payload_len = response.payload.len() }, "Received U2F HID response");
        trace!(?response);
        Ok(response)
    }
}

impl Drop for HidChannel<'_> {
    #[instrument(level = Level::DEBUG, skip_all, fields(dev = %self.device))]
    fn drop(&mut self) {
        #[cfg(feature = "virt")]
        if matches!(self.device.backend, HidBackendDevice::VirtualDevice(_)) {
            return;
        }

        if let Err(err) = futures::executor::block_on(self.hid_cancel()) {
            warn!(
                ?err,
                "Failed to send hid_cancel on the channel being dropped"
            )
        }
    }
}

impl Display for HidChannel<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.device, f)
    }
}

#[async_trait]
impl Channel for HidChannel<'_> {
    type UxUpdate = UvUpdate;
    type TransportError = HidError;

    fn transport(&self) -> Transport {
        Transport::Usb
    }

    async fn supported_protocols(&self) -> Result<SupportedProtocols, WebAuthnError<HidError>> {
        let cbor_supported = self.init.caps.contains(Caps::CBOR);
        let apdu_supported = !self.init.caps.contains(Caps::NO_MSG);
        Ok(SupportedProtocols {
            u2f: apdu_supported,
            fido2: cbor_supported,
        })
    }

    async fn status(&self) -> ChannelStatus {
        self.status
    }

    async fn close(&mut self) {}

    async fn apdu_send(
        &mut self,
        request: &ApduRequest,
        _timeout: std::time::Duration,
    ) -> Result<(), HidError> {
        let cid = self.init.cid;
        debug!(cid, "Sending APDU request");
        trace!(?request);
        let apdu_raw = request.raw_long().map_err(HidError::PacketEncode)?;
        self.hid_send(&HidMessage::new(cid, HidCommand::Msg, &apdu_raw))
            .await?;
        Ok(())
    }

    async fn apdu_recv(&mut self, timeout: std::time::Duration) -> Result<ApduResponse, HidError> {
        let hid_response = self.hid_recv(timeout).await?;
        let apdu_response =
            ApduResponse::try_from(&hid_response.payload).map_err(HidError::ResponseDecode)?;
        debug!("Received APDU response");
        trace!(?apdu_response);
        Ok(apdu_response)
    }

    async fn cbor_send(
        &mut self,
        request: &CborRequest,
        _timeout: Duration,
    ) -> Result<(), HidError> {
        let cid = self.init.cid;
        debug!(cid, "Sending CBOR request");
        trace!(?request);
        self.hid_send(&HidMessage::new(
            cid,
            HidCommand::Cbor,
            &request.ctap_hid_data(),
        ))
        .await?;
        Ok(())
    }

    async fn cbor_recv(&mut self, timeout: Duration) -> Result<CborResponse, HidError> {
        let hid_response = self.hid_recv(timeout).await?;
        let cbor_response =
            CborResponse::try_from(&hid_response.payload).map_err(HidError::ResponseDecode)?;
        debug!(status = ?cbor_response.status_code, "Received CBOR response");
        trace!(?cbor_response);
        Ok(cbor_response)
    }

    fn get_ux_update_sender(&self) -> &broadcast::Sender<UvUpdate> {
        &self.ux_update_sender
    }

    #[cfg(feature = "virt")]
    fn set_forced_pin_protocol(&mut self, protocols: Ctap2PinUvAuthProtocol) {
        self.pin_protocol_override = Some(protocols);
    }

    #[cfg(feature = "virt")]
    fn get_forced_pin_protocol(&mut self) -> Option<Ctap2PinUvAuthProtocol> {
        self.pin_protocol_override
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct InitResponse {
    pub cid: u32,
    pub protocol_version: u8,
    pub version_major: u8,
    pub version_minor: u8,
    pub version_build: u8,
    pub caps: Caps,
}

bitflags! {
    #[derive(Default, Copy, Clone, Debug)]
    pub struct Caps: u8 {
        const WINK = 0x01;
        const CBOR = 0x04;
        const NO_MSG = 0x08;
    }
}

impl Ctap2AuthTokenStore for HidChannel<'_> {
    fn store_auth_data(&mut self, auth_token_data: AuthTokenData) {
        self.auth_token_data = Some(auth_token_data);
    }

    fn get_auth_data(&self) -> Option<&AuthTokenData> {
        self.auth_token_data.as_ref()
    }

    fn clear_uv_auth_token_store(&mut self) {
        self.auth_token_data = None;
    }

    fn set_cred_mgmt_preview(&mut self, uses_preview: bool) {
        self.cred_mgmt_preview = uses_preview;
    }

    fn cred_mgmt_preview(&self) -> bool {
        self.cred_mgmt_preview
    }

    fn persistent_token_store(&self) -> Option<Arc<dyn PersistentTokenStore>> {
        self.persistent_token_store.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    const OWN_CID: u32 = 0x0102_0304;
    const OTHER_CID: u32 = 0x0A0B_0C0D;

    fn reports(cid: u32, cmd: HidCommand, payload: &[u8]) -> Vec<Vec<u8>> {
        let mut packets = HidMessage::new(cid, cmd, payload)
            .packets(PACKET_SIZE)
            .unwrap();
        for packet in packets.iter_mut() {
            packet.resize(PACKET_SIZE, 0);
        }
        packets
    }

    fn receive(reports: Vec<Vec<u8>>, timeout: Duration) -> Result<HidMessage, HidError> {
        let reports = RefCell::new(VecDeque::from(reports));
        let read = |buf: &mut [u8], read_for: Duration| {
            let Some(report) = reports.borrow_mut().pop_front() else {
                std::thread::sleep(read_for);
                return Ok(0);
            };
            buf.copy_from_slice(&report);
            Ok(report.len())
        };
        let (_tx, mut cancel_rx) = mpsc::channel(1);
        HidChannel::hid_recv_reports(read, &mut cancel_rx, OWN_CID, timeout)
    }

    #[test]
    fn reports_for_other_channels_are_ignored() {
        let foreign = reports(OTHER_CID, HidCommand::Cbor, &[0xEE; 100]);
        let own = reports(OWN_CID, HidCommand::Cbor, &[0x11; 100]);

        // A complete foreign response first, then one interleaved with our own.
        let sequence = vec![
            foreign[0].clone(),
            foreign[1].clone(),
            own[0].clone(),
            foreign[0].clone(),
            foreign[1].clone(),
            own[1].clone(),
        ];
        let message = receive(sequence, Duration::from_secs(5)).unwrap();
        assert_eq!(message.cid, OWN_CID);
        assert_eq!(message.payload, vec![0x11; 100]);
    }

    #[test]
    fn foreign_response_alone_times_out() {
        let foreign = reports(OTHER_CID, HidCommand::Cbor, &[0xEE; 10]);
        let result = receive(foreign, Duration::from_millis(50));
        assert!(matches!(result, Err(HidError::Timeout)), "{result:?}");
    }
}
