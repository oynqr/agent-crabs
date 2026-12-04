use std::fmt;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use sha2::{Digest as _, Sha256};

use super::fido::{Candidate, DeviceSource, FidoManager};
use super::keys::{LoadedKey, SkKey, StoredKey};
use super::log;
use super::server::{SignRequest, Signer};
use crate::composite;
use crate::ctap::credential::{self, CLIENT_DATA_HASH_LENGTH, GetAssertion, Verification};
use crate::ctap::device::{
    STATUS_NO_CREDENTIALS, STATUS_PIN_AUTH_BLOCKED, STATUS_PIN_BLOCKED, STATUS_PIN_INVALID,
};
use crate::ctap::info::OptionState;
use crate::ctap::pin::{
    self, KeyAgreement, PERMISSION_GET_ASSERTION, Permissions, PinProtocol, PinToken,
};
use crate::ctap::select::{self, PlanError, UvPlan};
use crate::ctap::{CtapError, NoObserver, Observer};
use crate::key::{self, PublicKey, SK_ED25519_ALGORITHM};
use crate::keyfile::{HmacSecretOutput, KeyFile, KeyFileError, RP_ID, SaltSecret};
use crate::prompt::protocol::KeyDescription;
use crate::prompt::{Answer, BrokerRegistry, PendingPrompt, Prompt, PromptKind};
use crate::requester::Requester;
use crate::wire::Writer as _;

pub const SK_USER_PRESENCE_REQUIRED: u8 = 0x01;
pub const SK_USER_VERIFICATION_REQUIRED: u8 = 0x04;
pub const MAXIMUM_PIN_ATTEMPTS: usize = 3;
const WAIT_SLICE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerConfig {
    pub touch_timeout: Duration,
    pub pin_timeout: Duration,
    pub device_wait: Duration,
    pub probe_timeout: Duration,
}

impl Default for SignerConfig {
    fn default() -> Self {
        Self {
            touch_timeout: Duration::from_secs(30),
            pin_timeout: Duration::from_secs(120),
            device_wait: Duration::ZERO,
            probe_timeout: Duration::from_secs(5),
        }
    }
}

impl SignerConfig {
    fn request_timeout(&self) -> Duration {
        self.probe_timeout + self.device_wait + self.pin_timeout + self.touch_timeout
    }
}

#[derive(Debug)]
pub enum SignError {
    NoDevice,
    NotShown,
    Declined,
    PinBlocked,
    PinAttempts,
    NoHmacSecret,
    NotPresent,
    NotVerified,
    BadSignature,
    Ctap(CtapError),
    Plan(PlanError),
    KeyFile(KeyFileError),
}

impl fmt::Display for SignError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDevice => formatter.write_str("no connected security key has this key"),
            Self::NotShown => formatter.write_str("the prompt broker cannot show the request"),
            Self::Declined => formatter.write_str("the user cancelled the request"),
            Self::PinBlocked => formatter.write_str(
                "the PIN of the security key is blocked; remove and insert the security key",
            ),
            Self::PinAttempts => formatter.write_str("the PIN was wrong too many times"),
            Self::NoHmacSecret => formatter.write_str("the security key did not give a secret"),
            Self::NotPresent => formatter.write_str("the security key did not confirm a touch"),
            Self::NotVerified => formatter.write_str("the security key did not verify the user"),
            Self::BadSignature => formatter.write_str("the security key gave a bad signature"),
            Self::Ctap(error) => write!(formatter, "the security key failed: {error}"),
            Self::Plan(error) => error.fmt(formatter),
            Self::KeyFile(error) => error.fmt(formatter),
        }
    }
}

impl From<CtapError> for SignError {
    fn from(error: CtapError) -> Self {
        Self::Ctap(error)
    }
}

impl From<PlanError> for SignError {
    fn from(error: PlanError) -> Self {
        Self::Plan(error)
    }
}

impl From<KeyFileError> for SignError {
    fn from(error: KeyFileError) -> Self {
        Self::KeyFile(error)
    }
}

fn client_gone(client: &OwnedFd) -> bool {
    let mut descriptors = [PollFd::new(client, PollFlags::RDHUP)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    matches!(poll(&mut descriptors, Some(&now)), Ok(count) if count > 0)
        && descriptors[0]
            .revents()
            .intersects(PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR)
}

struct RequestObserver<'a> {
    prompt: Option<&'a mut PendingPrompt>,
    client: Option<&'a OwnedFd>,
    stopped: bool,
}

impl Observer for RequestObserver<'_> {
    fn cancelled(&mut self) -> bool {
        if !self.stopped {
            if let Some(prompt) = self.prompt.as_deref_mut()
                && prompt
                    .try_answer()
                    .is_some_and(|answer| answer != Answer::Approved)
            {
                self.stopped = true;
            }
            if self.client.is_some_and(client_gone) {
                self.stopped = true;
            }
        }
        self.stopped
    }
}

enum Located {
    Probed {
        candidate: Candidate,
        wrap: usize,
    },
    PinProtected {
        candidates: Vec<Candidate>,
        wraps: Vec<usize>,
    },
}

struct Job {
    source: Arc<dyn DeviceSource>,
    registry: Arc<BrokerRegistry>,
    salt_secret: Arc<SaltSecret>,
    config: SignerConfig,
    key: Arc<LoadedKey>,
    data: Vec<u8>,
    template: Prompt,
    client: Option<OwnedFd>,
    deadline: Instant,
}

impl Job {
    fn prompt(&self, kind: PromptKind) -> Prompt {
        Prompt {
            kind,
            ..self.template.clone()
        }
    }

    fn soon(&self, duration: Duration) -> Instant {
        self.deadline.min(Instant::now() + duration)
    }

    fn open_prompt(&self, kind: PromptKind) -> Result<PendingPrompt, SignError> {
        let pending = self.registry.open_prompt(self.prompt(kind));
        if pending.id() == 0 {
            return Err(SignError::NotShown);
        }
        Ok(pending)
    }

    fn observer<'a>(&'a self, prompt: Option<&'a mut PendingPrompt>) -> RequestObserver<'a> {
        RequestObserver {
            prompt,
            client: self.client.as_ref(),
            stopped: false,
        }
    }

    fn locate<T>(
        &self,
        labels: &[String],
        mut locate: impl FnMut(Vec<Candidate>, Instant) -> Option<T>,
    ) -> Result<T, SignError> {
        let hotplug = if self.config.device_wait.is_zero() {
            None
        } else {
            self.source.hotplug()
        };
        let wait_deadline = self.soon(self.config.device_wait);
        let mut waiting: Option<PendingPrompt> = None;
        loop {
            let probe_deadline = self.soon(self.config.probe_timeout);
            if let Some(found) = locate(self.source.open(probe_deadline), probe_deadline) {
                return Ok(found);
            }
            let Some(hotplug) = hotplug.as_ref().filter(|_| Instant::now() < wait_deadline) else {
                let notice = match waiting.take() {
                    Some(pending) => pending,
                    None => self.registry.open_prompt(self.prompt(PromptKind::NoDevice {
                        labels: labels.to_vec(),
                    })),
                };
                notice.detach();
                return Err(SignError::NoDevice);
            };
            let pending = waiting.get_or_insert_with(|| {
                self.registry.open_prompt(self.prompt(PromptKind::NoDevice {
                    labels: labels.to_vec(),
                }))
            });
            if pending
                .try_answer()
                .is_some_and(|answer| answer != Answer::Approved)
            {
                return Err(SignError::Declined);
            }
            if self.client.as_ref().is_some_and(client_gone) {
                return Err(SignError::Declined);
            }
            hotplug
                .wait(wait_deadline.min(Instant::now() + WAIT_SLICE))
                .map_err(CtapError::Io)?;
        }
    }

    fn pin_token(
        &self,
        candidate: &mut Candidate,
        protocol: PinProtocol,
        rp_id: &str,
    ) -> Result<(KeyAgreement, PinToken), SignError> {
        for _ in 0..MAXIMUM_PIN_ATTEMPTS {
            let retries = pin::pin_retries(&mut candidate.device, protocol, self.deadline)
                .ok()
                .map(|retries| retries.retries);
            if retries == Some(0) {
                return Err(SignError::PinBlocked);
            }
            let kind = PromptKind::Pin {
                retries: retries.map(|retries| u32::try_from(retries).unwrap_or(u32::MAX)),
            };
            let answer = self
                .registry
                .prompt(self.prompt(kind), self.soon(self.config.pin_timeout));
            let pin = match answer {
                Answer::Pin(pin) => pin,
                Answer::Unavailable => return Err(SignError::NotShown),
                Answer::Approved | Answer::Denied | Answer::Cancelled => {
                    return Err(SignError::Declined);
                }
            };
            let agreement = pin::key_agreement(&mut candidate.device, protocol, self.deadline)?;
            let permissions = Permissions {
                permissions: PERMISSION_GET_ASSERTION,
                rp_id,
            };
            match pin::pin_token_for(
                &mut candidate.device,
                &candidate.info,
                &agreement,
                &pin,
                permissions,
                self.deadline,
            ) {
                Ok(token) => return Ok((agreement, token)),
                Err(CtapError::Status(STATUS_PIN_INVALID)) => {}
                Err(CtapError::Status(STATUS_PIN_BLOCKED | STATUS_PIN_AUTH_BLOCKED)) => {
                    return Err(SignError::PinBlocked);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(SignError::PinAttempts)
    }

    fn choose(&self, mut candidates: Vec<Candidate>) -> Result<Candidate, SignError> {
        if candidates.len() == 1
            && let Some(candidate) = candidates.pop()
        {
            return Ok(candidate);
        }
        let _selection = self.open_prompt(PromptKind::Touch)?;
        let mut labels = Vec::with_capacity(candidates.len());
        let mut pairs = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            labels.push(candidate.label);
            pairs.push((candidate.device, candidate.info));
        }
        let never = AtomicBool::new(false);
        let index = select::touch_race(&mut pairs, self.soon(self.config.touch_timeout), &never)?;
        let (device, info) = pairs.swap_remove(index);
        Ok(Candidate {
            label: labels.swap_remove(index),
            device,
            info,
        })
    }

    fn unlock(
        &self,
        file: &KeyFile,
        candidate: &mut Candidate,
        wraps: &[usize],
        uv_required: bool,
    ) -> Result<(usize, HmacSecretOutput), SignError> {
        let plan = select::verification_plan(&candidate.info, uv_required)?;
        let (agreement, token) = match plan {
            UvPlan::Pin(protocol) => {
                let (agreement, token) = self.pin_token(candidate, protocol, RP_ID)?;
                (agreement, Some(token))
            }
            UvPlan::Presence | UvPlan::BuiltIn => {
                let protocol = PinProtocol::preferred(&candidate.info.pin_protocols)
                    .unwrap_or(PinProtocol::One);
                let agreement = pin::key_agreement(&mut candidate.device, protocol, self.deadline)?;
                (agreement, None)
            }
        };
        let verification = match (plan, &token) {
            (UvPlan::Pin(_), Some(token)) => Verification::Token(token),
            (UvPlan::BuiltIn, _) => Verification::BuiltIn,
            _ => Verification::Presence,
        };
        let mut touch = self.open_prompt(PromptKind::Touch)?;
        let touch_deadline = self.soon(self.config.touch_timeout);
        for &index in wraps {
            let salt = file.salt(&self.salt_secret, index)?;
            let request = GetAssertion {
                rp_id: RP_ID,
                credential_id: &file.wraps()[index].credential.credential_id,
                client_data_hash: None,
                user_presence: true,
                verification,
                hmac_secret: Some((&agreement, salt.as_bytes())),
            };
            let mut observer = self.observer(Some(&mut touch));
            match credential::get_assertion(
                &mut candidate.device,
                &request,
                touch_deadline,
                &mut observer,
            ) {
                Ok(assertion) => {
                    if !assertion.user_present() {
                        return Err(SignError::NotPresent);
                    }
                    if verification.verifies_user() && !assertion.user_verified() {
                        return Err(SignError::NotVerified);
                    }
                    let output = assertion
                        .hmac_secret_output
                        .ok_or(SignError::NoHmacSecret)?;
                    return Ok((index, HmacSecretOutput::from_bytes(&output)));
                }
                Err(CtapError::Status(STATUS_NO_CREDENTIALS)) => {}
                Err(_) if observer.stopped => return Err(SignError::Declined),
                Err(error) => return Err(error.into()),
            }
        }
        Err(SignError::NoDevice)
    }

    fn locate_composite(
        file: &KeyFile,
        candidates: Vec<Candidate>,
        deadline: Instant,
    ) -> Option<Located> {
        let (pin_wraps, probe_wraps): (Vec<usize>, Vec<usize>) = (0..file.wraps().len())
            .partition(|&index| file.wraps()[index].credential.flags.cred_protect_pin());
        let ids: Vec<&[u8]> = probe_wraps
            .iter()
            .map(|&index| &*file.wraps()[index].credential.credential_id)
            .collect();
        let mut remaining = Vec::new();
        for mut candidate in candidates {
            if !candidate.info.supports_hmac_secret() {
                continue;
            }
            if !ids.is_empty() {
                match select::find_credential(
                    &mut candidate.device,
                    &candidate.info,
                    RP_ID,
                    &ids,
                    deadline,
                    &mut NoObserver,
                ) {
                    Ok(Some(position)) => {
                        return Some(Located::Probed {
                            candidate,
                            wrap: probe_wraps[position],
                        });
                    }
                    Ok(None) => {}
                    Err(error) => {
                        log::info(format_args!(
                            "the security key {} was not searched: {error}",
                            candidate.label
                        ));
                        continue;
                    }
                }
            }
            remaining.push(candidate);
        }
        if pin_wraps.is_empty() {
            return None;
        }
        remaining.retain(|candidate| {
            candidate.info.client_pin == OptionState::Enabled
                || candidate.info.user_verification == OptionState::Enabled
        });
        (!remaining.is_empty()).then_some(Located::PinProtected {
            candidates: remaining,
            wraps: pin_wraps,
        })
    }

    fn sign_composite(&self, file: &KeyFile) -> Result<Vec<u8>, SignError> {
        let mut labels: Vec<String> = Vec::new();
        for wrap in file.wraps() {
            if !labels.iter().any(|label| **label == *wrap.credential.label) {
                labels.push(wrap.credential.label.to_string());
            }
        }
        let located = self.locate(&labels, |candidates, deadline| {
            Self::locate_composite(file, candidates, deadline)
        })?;
        let (index, output) = match located {
            Located::Probed {
                mut candidate,
                wrap,
            } => {
                let uv_required = file.wraps()[wrap].credential.flags.uv_required();
                self.unlock(file, &mut candidate, &[wrap], uv_required)?
            }
            Located::PinProtected { candidates, wraps } => {
                let mut candidate = self.choose(candidates)?;
                self.unlock(file, &mut candidate, &wraps, true)?
            }
        };
        let signing_key = file.decrypt_signing_key(index, &output)?;
        let signature = signing_key
            .sign(&self.data)
            .map_err(|_| SignError::BadSignature)?;
        Ok(key::signature_blob(composite::ALGORITHM, &signature[..]))
    }

    fn sign_sk(&self, sk: &SkKey, public_key: &PublicKey) -> Result<Vec<u8>, SignError> {
        let labels = [self.template.key.comment.clone()];
        let mut candidate = self.locate(&labels, |candidates, deadline| {
            candidates.into_iter().find_map(|mut candidate| {
                let found = select::find_credential(
                    &mut candidate.device,
                    &candidate.info,
                    &sk.application,
                    &[&sk.key_handle],
                    deadline,
                    &mut NoObserver,
                );
                matches!(found, Ok(Some(_))).then_some(candidate)
            })
        })?;
        let presence = sk.flags & SK_USER_PRESENCE_REQUIRED != 0;
        let plan = if sk.flags & SK_USER_VERIFICATION_REQUIRED == 0 {
            UvPlan::Presence
        } else {
            select::verification_plan(&candidate.info, true)?
        };
        let token = match plan {
            UvPlan::Pin(protocol) => {
                Some(self.pin_token(&mut candidate, protocol, &sk.application)?.1)
            }
            UvPlan::Presence | UvPlan::BuiltIn => None,
        };
        let verification = match (plan, &token) {
            (UvPlan::Pin(_), Some(token)) => Verification::Token(token),
            (UvPlan::BuiltIn, _) => Verification::BuiltIn,
            _ => Verification::Presence,
        };
        let client_data_hash: [u8; CLIENT_DATA_HASH_LENGTH] = Sha256::digest(&self.data).into();
        let mut touch = if presence {
            Some(self.open_prompt(PromptKind::Touch)?)
        } else {
            None
        };
        let request = GetAssertion {
            rp_id: &sk.application,
            credential_id: &sk.key_handle,
            client_data_hash: Some(&client_data_hash),
            user_presence: presence,
            verification,
            hmac_secret: None,
        };
        let mut observer = self.observer(touch.as_mut());
        let assertion = match credential::get_assertion(
            &mut candidate.device,
            &request,
            self.soon(self.config.touch_timeout),
            &mut observer,
        ) {
            Ok(assertion) => assertion,
            Err(_) if observer.stopped => return Err(SignError::Declined),
            Err(error) => return Err(error.into()),
        };
        if presence && !assertion.user_present() {
            return Err(SignError::NotPresent);
        }
        if verification.verifies_user() && !assertion.user_verified() {
            return Err(SignError::NotVerified);
        }
        let signature: [u8; key::ED25519_SIGNATURE_LENGTH] = assertion
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| SignError::BadSignature)?;
        let mut blob = Vec::new();
        blob.put_str(SK_ED25519_ALGORITHM);
        blob.put_string(&signature);
        blob.put_u8(assertion.flags);
        blob.put_u32(assertion.sign_count);
        public_key
            .verify(&self.data, &blob)
            .map_err(|_| SignError::BadSignature)?;
        Ok(blob)
    }

    fn sign(&self) -> Result<Vec<u8>, SignError> {
        match &self.key.stored {
            StoredKey::Composite(file) => self.sign_composite(file),
            StoredKey::Sk(sk) => self.sign_sk(sk, &self.key.public_key),
        }
    }
}

pub struct FidoSigner {
    manager: FidoManager,
    source: Arc<dyn DeviceSource>,
    registry: Arc<BrokerRegistry>,
    salt_secret: Arc<SaltSecret>,
    config: SignerConfig,
}

impl FidoSigner {
    pub fn new(
        manager: FidoManager,
        source: Arc<dyn DeviceSource>,
        registry: Arc<BrokerRegistry>,
        salt_secret: Arc<SaltSecret>,
        config: SignerConfig,
    ) -> Self {
        Self {
            manager,
            source,
            registry,
            salt_secret,
            config,
        }
    }
}

const fn needs_prompt(key: &LoadedKey) -> bool {
    match &key.stored {
        StoredKey::Composite(_) => true,
        StoredKey::Sk(sk) => {
            sk.flags & (SK_USER_PRESENCE_REQUIRED | SK_USER_VERIFICATION_REQUIRED) != 0
        }
    }
}

impl Signer for FidoSigner {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>> {
        let fingerprint = request.key.public_key.fingerprint();
        let pid = request.peer.pid;
        if needs_prompt(request.key) && !self.registry.is_registered() {
            log::warning(format_args!(
                "refused to sign with {fingerprint} for process {pid}: no prompt broker is registered"
            ));
            return None;
        }
        let deadline = Instant::now() + self.config.request_timeout();
        let job = Job {
            source: Arc::clone(&self.source),
            registry: Arc::clone(&self.registry),
            salt_secret: Arc::clone(&self.salt_secret),
            config: self.config,
            key: Arc::clone(request.key),
            data: request.data.to_vec(),
            template: Prompt {
                id: 0,
                kind: PromptKind::Touch,
                key: KeyDescription {
                    comment: request.key.comment.clone(),
                    fingerprint: fingerprint.to_string(),
                    algorithm: request.key.public_key.algorithm().into(),
                },
                requester: Requester::basic(pid, request.peer.uid),
                purpose: request.purpose.describe(),
                forwarded_via: Vec::new(),
            },
            client: request
                .client
                .and_then(|client| client.try_clone_to_owned().ok()),
            deadline,
        };
        match self.manager.run(deadline, move || job.sign()) {
            Some(Ok(blob)) => {
                log::info(format_args!("signed with {fingerprint} for process {pid}"));
                Some(blob)
            }
            Some(Err(error)) => {
                log::warning(format_args!(
                    "refused to sign with {fingerprint} for process {pid}: {error}"
                ));
                None
            }
            None => {
                log::warning(format_args!(
                    "refused to sign with {fingerprint} for process {pid}: the security key operation did not end in time"
                ));
                None
            }
        }
    }
}
