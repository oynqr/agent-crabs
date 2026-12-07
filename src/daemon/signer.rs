use std::fmt;
use std::ops::{Deref, DerefMut};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::enroll::{self, AddRequest, Added, CreateRequest, Created, NewSecret, ProveRequest};
use super::fido::{Candidate, DeviceSource, FidoManager, open_deadline};
use super::keys::{LoadedKey, MISSING_SALT_SECRET, SkKey, StoredKey};
use super::log;
use super::manage::ManageError;
use super::salt::SaltCell;
use super::server::{Forget, SignRequest, Signer};
use super::ticket::{Prepared, TicketRequest, Tickets};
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
use crate::key::{self, Fingerprint, PublicKey, SK_ED25519_ALGORITHM};
use crate::keyfile::{
    AnyKeyFile, CompositeAlgorithm, HmacSecretOutput, KeyFileError, KeyFileOf,
    Mldsa44Ed25519Algorithm, Mldsa87P384Algorithm, RP_ID, SaltSecret,
};
use crate::prompt::protocol::{KeyDescription, Purpose, TicketUse};
use crate::prompt::{Answer, BrokerRegistry, PendingPrompt, Prompt, PromptKind};
use crate::requester::Requester;
use crate::storage::sentence;
use crate::wire::Writer as _;

pub(crate) const SK_USER_PRESENCE_REQUIRED: u8 = 0x01;
pub(crate) const SK_USER_VERIFICATION_REQUIRED: u8 = 0x04;
pub(crate) const MAXIMUM_PIN_ATTEMPTS: usize = 3;
const WAIT_SLICE: Duration = Duration::from_millis(250);
const CANCEL_CHECK_INTERVAL: Duration = Duration::from_millis(50);
const REPROBE_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_DEVICE_WAIT: Duration = Duration::from_secs(60);

struct SetOnDrop<'flag>(&'flag AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignerConfig {
    pub(crate) touch_timeout: Duration,
    pub(crate) pin_timeout: Duration,
    pub(crate) device_wait: Duration,
    pub(crate) probe_timeout: Duration,
}

impl Default for SignerConfig {
    fn default() -> Self {
        Self {
            touch_timeout: Duration::from_secs(30),
            pin_timeout: Duration::from_secs(120),
            device_wait: DEFAULT_DEVICE_WAIT,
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
    PinAuthBlocked,
    PinAttempts,
    TimedOut,
    NoHmacSecret,
    NotPresent,
    NotVerified,
    BadSignature,
    Excluded,
    NotFoundWithoutVerification,
    TooFewDevices { found: usize, needed: usize },
    TooManyDevices,
    MissingSaltSecret,
    NoNewDevice,
    NoVerifyingDevice,
    NotEncrypted,
    Ctap(CtapError),
    Plan(PlanError),
    KeyFile(KeyFileError),
}

impl fmt::Display for SignError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDevice => {
                formatter.write_str("None of the connected security keys can decrypt this key.")
            }
            Self::NotShown => formatter.write_str("The prompt service can't display the request."),
            Self::Declined => formatter.write_str("The user canceled the request."),
            Self::PinBlocked => formatter
                .write_str("The PIN of the security key is blocked. Reset the security key."),
            Self::PinAuthBlocked => formatter.write_str(
                "The security key doesn't accept PINs until you remove it and insert it again.",
            ),
            Self::TimedOut => formatter.write_str("The request timed out."),
            Self::PinAttempts => formatter.write_str("The PIN was wrong too many times."),
            Self::NoHmacSecret => formatter.write_str("The security key didn't return a secret."),
            Self::NotPresent => formatter.write_str("The security key didn't confirm a touch."),
            Self::NotVerified => formatter.write_str("The security key didn't verify the user."),
            Self::BadSignature => {
                formatter.write_str("The security key returned an invalid signature.")
            }
            Self::Excluded => formatter.write_str("The key already uses this security key."),
            Self::NotFoundWithoutVerification => formatter.write_str(
                "The security key can't use the new credential without user verification.",
            ),
            Self::TooFewDevices { found, needed } => write!(
                formatter,
                "The request needs at least {needed} usable security {}, but {found} {}.",
                if *needed == 1 { "key" } else { "keys" },
                if *found == 1 {
                    "usable security key is connected"
                } else {
                    "usable security keys are connected"
                }
            ),
            Self::TooManyDevices => write!(
                formatter,
                "More than {} usable security keys are connected.",
                crate::keyfile::MAXIMUM_WRAPS
            ),
            Self::MissingSaltSecret => formatter.write_str(MISSING_SALT_SECRET),
            Self::NoNewDevice => formatter
                .write_str("Connect a usable security key that the key doesn't use."),
            Self::NoVerifyingDevice => formatter.write_str(
                "The new security key must ask for the PIN or the fingerprint. Connect a security key that has a PIN or a fingerprint sensor.",
            ),
            Self::NotEncrypted => {
                formatter.write_str("The key isn't an encrypted key of the agent.")
            }
            Self::Ctap(error) => write!(formatter, "The security key failed: {error}."),
            Self::Plan(error) => formatter.write_str(&sentence(&error.to_string())),
            Self::KeyFile(error) => formatter.write_str(&sentence(&error.to_string())),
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

pub(crate) struct RequestObserver<'a> {
    prompt: Option<&'a mut PendingPrompt>,
    client: Option<&'a OwnedFd>,
    pub(crate) stopped: bool,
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

pub(crate) struct Interaction {
    pub source: Arc<dyn DeviceSource>,
    pub registry: Arc<BrokerRegistry>,
    pub config: SignerConfig,
    pub template: Prompt,
    pub requester: Option<OwnedFd>,
    pub client: Option<OwnedFd>,
    pub deadline: Instant,
}

pub(crate) struct VerifiedPin {
    pub agreement: KeyAgreement,
    pub token: PinToken,
    pub pin: Zeroizing<Vec<u8>>,
}

pub(crate) struct Job {
    interaction: Interaction,
    salt_secret: Option<Arc<SaltSecret>>,
    key: Arc<LoadedKey>,
    data: Vec<u8>,
    ticket: Option<(Arc<Tickets>, Prepared)>,
}

impl Job {
    pub(crate) fn started(mut self, deadline: Instant) -> Self {
        self.interaction.deadline = deadline;
        self
    }
}

impl Deref for Job {
    type Target = Interaction;

    fn deref(&self) -> &Interaction {
        &self.interaction
    }
}

impl DerefMut for Job {
    fn deref_mut(&mut self) -> &mut Interaction {
        &mut self.interaction
    }
}

impl Interaction {
    pub(crate) fn set_operation(&mut self, operation: String) {
        self.template.purpose = Purpose::Management { operation };
    }

    fn prompt(&self, kind: PromptKind) -> Prompt {
        Prompt {
            kind,
            ..self.template.clone()
        }
    }

    pub(crate) fn soon(&self, duration: Duration) -> Instant {
        Instant::now()
            .checked_add(duration)
            .map_or(self.deadline, |soon| soon.min(self.deadline))
    }

    pub(crate) fn client_gone(&self) -> bool {
        self.client.as_ref().is_some_and(client_gone)
    }

    pub fn answer(
        &self,
        pending: &mut PendingPrompt,
        deadline: Instant,
    ) -> Result<Answer, SignError> {
        loop {
            let slice = deadline.min(Instant::now() + WAIT_SLICE);
            if let Some(answer) = pending.answer_before(slice) {
                return Ok(answer);
            }
            if self.client_gone() {
                return Err(SignError::Declined);
            }
            if Instant::now() >= deadline {
                return Err(SignError::TimedOut);
            }
        }
    }

    pub fn show(&self, kind: PromptKind) -> PendingPrompt {
        self.registry
            .open_prompt_for(self.prompt(kind), self.requester.as_ref().map(AsFd::as_fd))
    }

    pub fn open_prompt(&self, kind: PromptKind) -> Result<PendingPrompt, SignError> {
        let pending = self.show(kind);
        if pending.id() == 0 {
            return Err(SignError::NotShown);
        }
        Ok(pending)
    }

    pub(crate) fn observer<'a>(
        &'a self,
        prompt: Option<&'a mut PendingPrompt>,
    ) -> RequestObserver<'a> {
        RequestObserver {
            prompt,
            client: self.client.as_ref(),
            stopped: false,
        }
    }

    pub(crate) fn locate<T>(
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
        let mut changed = true;
        let mut last_probe = Instant::now();
        loop {
            if changed {
                last_probe = Instant::now();
                let probe_deadline = self.soon(self.config.probe_timeout);
                let opened = self
                    .source
                    .open(open_deadline(Instant::now(), probe_deadline));
                if let Some(found) = locate(opened, probe_deadline) {
                    return Ok(found);
                }
            }
            if self.config.device_wait.is_zero() {
                self.registry
                    .device_missing(self.prompt(PromptKind::NoDevice {
                        labels: labels.to_vec(),
                    }));
                return Err(SignError::NoDevice);
            }
            if Instant::now() >= wait_deadline {
                return Err(SignError::NoDevice);
            }
            let pending = waiting.get_or_insert_with(|| {
                self.show(PromptKind::NoDevice {
                    labels: labels.to_vec(),
                })
            });
            if pending.id() == 0 {
                return Err(SignError::NoDevice);
            }
            match pending.try_answer() {
                None | Some(Answer::Approved) => {}
                Some(Answer::Unavailable) => return Err(SignError::NoDevice),
                Some(_) => return Err(SignError::Declined),
            }
            if self.client_gone() {
                return Err(SignError::Declined);
            }
            let slice_end = wait_deadline.min(Instant::now() + WAIT_SLICE);
            let plugged = if let Some(hotplug) = &hotplug {
                hotplug.wait(slice_end).map_err(CtapError::Io)?
            } else {
                if let Some(rest) = slice_end.checked_duration_since(Instant::now()) {
                    thread::sleep(rest);
                }
                false
            };
            changed = plugged || last_probe.elapsed() >= REPROBE_INTERVAL;
        }
    }

    pub fn pin_token(
        &self,
        candidate: &mut Candidate,
        protocol: PinProtocol,
        permissions: Permissions<'_>,
    ) -> Result<(KeyAgreement, PinToken), SignError> {
        self.verify_with_pin(candidate, protocol, permissions)
            .map(|verified| (verified.agreement, verified.token))
    }

    pub(crate) fn verify_with_pin(
        &self,
        candidate: &mut Candidate,
        protocol: PinProtocol,
        permissions: Permissions<'_>,
    ) -> Result<VerifiedPin, SignError> {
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
            let mut pending = self.open_prompt(kind)?;
            let answer = self.answer(&mut pending, self.soon(self.config.pin_timeout))?;
            let pin = match answer {
                Answer::Pin(pin) => pin,
                Answer::Unavailable => return Err(SignError::NotShown),
                Answer::Approved | Answer::Denied | Answer::Cancelled => {
                    return Err(SignError::Declined);
                }
            };
            let agreement = pin::key_agreement(&mut candidate.device, protocol, self.deadline)?;
            match pin::pin_token_for(
                &mut candidate.device,
                &candidate.info,
                &agreement,
                &pin,
                permissions,
                self.deadline,
            ) {
                Ok(token) => {
                    return Ok(VerifiedPin {
                        agreement,
                        token,
                        pin,
                    });
                }
                Err(CtapError::Status(STATUS_PIN_INVALID)) => {}
                Err(CtapError::Status(STATUS_PIN_BLOCKED)) => return Err(SignError::PinBlocked),
                Err(CtapError::Status(STATUS_PIN_AUTH_BLOCKED)) => {
                    return Err(SignError::PinAuthBlocked);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(SignError::PinAttempts)
    }

    pub(crate) fn choose(&self, mut candidates: Vec<Candidate>) -> Result<Candidate, SignError> {
        if candidates.len() == 1
            && let Some(candidate) = candidates.pop()
        {
            return Ok(candidate);
        }
        self.race(candidates, PromptKind::Touch)
            .map(|(chosen, _)| chosen)
    }

    pub fn select(
        &self,
        candidates: Vec<Candidate>,
    ) -> Result<(Candidate, Vec<Candidate>), SignError> {
        self.race(candidates, PromptKind::Select)
    }

    fn race(
        &self,
        candidates: Vec<Candidate>,
        kind: PromptKind,
    ) -> Result<(Candidate, Vec<Candidate>), SignError> {
        let mut selection = self.open_prompt(kind)?;
        let mut labels = Vec::with_capacity(candidates.len());
        let mut pairs = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            labels.push(candidate.label);
            pairs.push((candidate.device, candidate.info));
        }
        let cancelled = AtomicBool::new(false);
        let finished = AtomicBool::new(false);
        let deadline = self.soon(self.config.touch_timeout);
        let raced = thread::scope(|scope| {
            scope.spawn(|| {
                while !finished.load(Ordering::SeqCst) && Instant::now() < deadline {
                    let declined = selection
                        .answer_before(Instant::now() + CANCEL_CHECK_INTERVAL)
                        .is_some_and(|answer| answer != Answer::Approved);
                    if declined || self.client_gone() {
                        cancelled.store(true, Ordering::SeqCst);
                        return;
                    }
                }
            });
            let _finish = SetOnDrop(&finished);
            select::touch_race(&mut pairs, deadline, &cancelled)
        });
        if cancelled.load(Ordering::SeqCst) {
            return Err(SignError::Declined);
        }
        let index = raced?;
        let (device, info) = pairs.remove(index);
        let chosen = Candidate {
            label: labels.remove(index),
            device,
            info,
        };
        let rest = labels
            .into_iter()
            .zip(pairs)
            .map(|(label, (device, info))| Candidate {
                label,
                device,
                info,
            })
            .collect();
        Ok((chosen, rest))
    }
}

impl Job {
    fn unlock<K: CompositeAlgorithm>(
        &self,
        file: &KeyFileOf<K>,
        candidate: &mut Candidate,
        wraps: &[usize],
        uv_required: bool,
    ) -> Result<(usize, HmacSecretOutput), SignError> {
        let salt_secret = self
            .salt_secret
            .as_deref()
            .ok_or(SignError::MissingSaltSecret)?;
        let plan = select::verification_plan(&candidate.info, uv_required)?;
        let (agreement, token) = match plan {
            UvPlan::Pin(protocol) => {
                let permissions = Permissions {
                    permissions: PERMISSION_GET_ASSERTION,
                    rp_id: RP_ID,
                };
                let (agreement, token) = self.pin_token(candidate, protocol, permissions)?;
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
            let salt = file.salt(salt_secret, index)?;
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

    fn locate_composite<K: CompositeAlgorithm>(
        file: &KeyFileOf<K>,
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
                            "the security key {} wasn't searched: {error}",
                            candidate.label
                        ));
                    }
                }
            }
            remaining.push(candidate);
        }
        if pin_wraps.is_empty() {
            return None;
        }
        remaining.retain(can_verify_user);
        (!remaining.is_empty()).then_some(Located::PinProtected {
            candidates: remaining,
            wraps: pin_wraps,
        })
    }

    pub(crate) fn for_key(
        interaction: Interaction,
        salt_secret: Option<Arc<SaltSecret>>,
        key: Arc<LoadedKey>,
    ) -> Self {
        Self {
            interaction,
            salt_secret,
            key,
            data: Vec::new(),
            ticket: None,
        }
    }

    pub fn key(&self) -> &Arc<LoadedKey> {
        &self.key
    }

    pub(crate) fn unlock_any<K: CompositeAlgorithm>(
        &self,
        file: &KeyFileOf<K>,
    ) -> Result<(usize, HmacSecretOutput), SignError> {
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
        Ok((index, output))
    }

    fn sign_composite<K: CompositeAlgorithm>(
        &self,
        file: &KeyFileOf<K>,
    ) -> Result<Vec<u8>, SignError> {
        let (index, output) = self.unlock_any(file)?;
        let signing_key = match &self.ticket {
            Some((tickets, prepared)) => {
                let (secret, signing_key) = file.decrypt_seed_and_key(index, &output)?;
                if tickets.grant_secret(prepared, K::secret_array(&secret).as_ref()) {
                    log::info(format_args!(
                        "keeps a ticket for {} in the terminal of process {}",
                        self.template.key.fingerprint, self.template.requester.pid
                    ));
                }
                signing_key
            }
            None => file.decrypt_signing_key(index, &output)?,
        };
        let signature = K::sign(&signing_key, &self.data).map_err(|_| SignError::BadSignature)?;
        Ok(key::signature_blob(K::ALGORITHM, &signature))
    }

    fn locate_sk(&self, sk: &SkKey, uv_required: bool) -> Result<Candidate, SignError> {
        if uv_required {
            let candidates = self.locate(&[], |candidates, _| {
                let usable: Vec<Candidate> =
                    candidates.into_iter().filter(can_verify_user).collect();
                (!usable.is_empty()).then_some(usable)
            })?;
            return self.choose(candidates);
        }
        self.locate(&[], |candidates, deadline| {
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
        })
    }

    fn sign_sk(&self, sk: &SkKey, public_key: &PublicKey) -> Result<Vec<u8>, SignError> {
        let uv_required = sk.flags & SK_USER_VERIFICATION_REQUIRED != 0;
        let mut candidate = self.locate_sk(sk, uv_required)?;
        let presence = sk.flags & SK_USER_PRESENCE_REQUIRED != 0;
        let plan = if uv_required {
            select::verification_plan(&candidate.info, true)?
        } else {
            UvPlan::Presence
        };
        let token = match plan {
            UvPlan::Pin(protocol) => {
                let permissions = Permissions {
                    permissions: PERMISSION_GET_ASSERTION,
                    rp_id: &sk.application,
                };
                Some(self.pin_token(&mut candidate, protocol, permissions)?.1)
            }
            UvPlan::Presence | UvPlan::BuiltIn => None,
        };
        let verification = match (plan, &token) {
            (UvPlan::Pin(_), Some(token)) => Verification::Token(token),
            (UvPlan::BuiltIn, _) => Verification::BuiltIn,
            _ => Verification::Presence,
        };
        let client_data_hash: [u8; CLIENT_DATA_HASH_LENGTH] = Sha256::digest(&self.data).into();
        let mut touch = if presence || matches!(verification, Verification::BuiltIn) {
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
            Err(CtapError::Status(STATUS_NO_CREDENTIALS)) => return Err(SignError::NoDevice),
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

    fn confirm(&self) -> Result<(), SignError> {
        let mut pending = self.open_prompt(PromptKind::Confirm)?;
        match self.answer(&mut pending, self.soon(self.config.pin_timeout))? {
            Answer::Approved => Ok(()),
            Answer::Unavailable => Err(SignError::NotShown),
            Answer::Pin(_) | Answer::Denied | Answer::Cancelled => Err(SignError::Declined),
        }
    }

    fn sign(&self) -> Result<Vec<u8>, SignError> {
        if self.client_gone() {
            return Err(SignError::Declined);
        }
        if self.key.constraints.confirm {
            self.confirm()?;
        }
        match &self.key.stored {
            StoredKey::MlDsa44Ed25519(file) => self.sign_composite::<Mldsa44Ed25519Algorithm>(file),
            StoredKey::MlDsa87P384(file) => self.sign_composite::<Mldsa87P384Algorithm>(file),
            StoredKey::Sk(sk) => self.sign_sk(sk, &self.key.public_key),
        }
    }
}

pub(crate) struct FidoSigner {
    manager: FidoManager,
    source: Arc<dyn DeviceSource>,
    registry: Arc<BrokerRegistry>,
    salt: Arc<SaltCell>,
    config: SignerConfig,
    tickets: Option<Arc<Tickets>>,
}

impl FidoSigner {
    #[cfg(test)]
    pub fn new(
        manager: FidoManager,
        source: Arc<dyn DeviceSource>,
        registry: Arc<BrokerRegistry>,
        salt_secret: Arc<SaltSecret>,
        config: SignerConfig,
    ) -> Self {
        let salt = Arc::new(SaltCell::shared(salt_secret));
        Self::with_salt(manager, source, registry, salt, config)
    }

    pub(crate) fn with_salt(
        manager: FidoManager,
        source: Arc<dyn DeviceSource>,
        registry: Arc<BrokerRegistry>,
        salt: Arc<SaltCell>,
        config: SignerConfig,
    ) -> Self {
        Self {
            manager,
            source,
            registry,
            salt,
            config,
            tickets: None,
        }
    }

    pub(crate) fn set_tickets(&mut self, tickets: Arc<Tickets>) {
        self.tickets = Some(tickets);
    }

    pub const fn config(&self) -> SignerConfig {
        self.config
    }

    pub(crate) fn is_registered(&self) -> bool {
        self.registry.is_registered()
    }

    pub(crate) fn interaction(
        &self,
        template: Prompt,
        requester: Option<OwnedFd>,
        client: Option<BorrowedFd<'_>>,
    ) -> Interaction {
        Interaction {
            source: Arc::clone(&self.source),
            registry: Arc::clone(&self.registry),
            config: self.config,
            template,
            requester,
            client: client.and_then(|client| client.try_clone_to_owned().ok()),
            deadline: Instant::now(),
        }
    }

    pub fn run<R: Send + 'static>(
        &self,
        budget: Duration,
        waiting: &Prompt,
        work: impl FnOnce(Instant) -> R + Send + 'static,
    ) -> Option<R> {
        self.manager
            .run(budget, || self.registry.queued(waiting.clone()), work)
    }

    fn prepare_ticket(
        &self,
        request: &SignRequest<'_>,
        fingerprint: Fingerprint,
        pidfd: Option<&OwnedFd>,
        deadline: Instant,
    ) -> Option<(Arc<Tickets>, Prepared)> {
        let tickets = self.tickets.as_ref()?;
        let pidfd = pidfd?;
        let ticket_request = TicketRequest {
            key: request.key,
            fingerprint,
            purpose: request.purpose,
            session: request.session,
            pid: request.peer.pid,
            pidfd: pidfd.as_fd(),
        };
        match tickets.prepare(&ticket_request, || {
            self.registry.describe(pidfd.as_fd(), deadline)
        }) {
            Ok(prepared) => Some((Arc::clone(tickets), prepared)),
            Err(refusal) => {
                log::debug(format_args!(
                    "no ticket for {fingerprint} for process {}: {refusal}",
                    request.peer.pid
                ));
                None
            }
        }
    }

    fn sign_with_ticket(
        &self,
        request: &SignRequest<'_>,
        tickets: &Tickets,
        prepared: &Prepared,
        template: &Prompt,
    ) -> Option<Vec<u8>> {
        let blob = match &request.key.stored {
            StoredKey::MlDsa44Ed25519(file) => {
                Self::ticket_signature::<Mldsa44Ed25519Algorithm>(file, request, tickets, prepared)?
            }
            StoredKey::MlDsa87P384(file) => {
                Self::ticket_signature::<Mldsa87P384Algorithm>(file, request, tickets, prepared)?
            }
            StoredKey::Sk(_) => return None,
        };
        self.registry.ticket_used(TicketUse {
            key: template.key.clone(),
            requester: template.requester.clone(),
            purpose: template.purpose.clone(),
        });
        log::notice(format_args!(
            "signed with {} for process {} ({}) with the ticket of the terminal {}",
            template.key.fingerprint,
            request.peer.pid,
            template.requester.comm,
            template.requester.tty.as_deref().unwrap_or("?"),
        ));
        Some(blob)
    }

    fn ticket_signature<K: CompositeAlgorithm>(
        file: &KeyFileOf<K>,
        request: &SignRequest<'_>,
        tickets: &Tickets,
        prepared: &Prepared,
    ) -> Option<Vec<u8>> {
        let mut secret = Zeroizing::new(K::empty_secret());
        if !tickets.take_secret(prepared, AsMut::<[u8]>::as_mut(&mut *secret)) {
            return None;
        }
        let Ok(signing_key) = file.signing_key_from_seed(&secret) else {
            tickets.forget_key(request.key.public_key.fingerprint());
            return None;
        };
        drop(secret);
        let signature = K::sign(&signing_key, request.data).ok()?;
        drop(signing_key);
        Some(key::signature_blob(K::ALGORITHM, &signature))
    }
}

pub(crate) fn can_verify_user(candidate: &Candidate) -> bool {
    candidate.info.client_pin == OptionState::Enabled
        || candidate.info.user_verification == OptionState::Enabled
}

const fn needs_prompt(key: &LoadedKey) -> bool {
    if key.constraints.confirm {
        return true;
    }
    match &key.stored {
        StoredKey::MlDsa44Ed25519(_) | StoredKey::MlDsa87P384(_) => true,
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
                "refused to sign with {fingerprint} for process {pid}: no prompt service is registered"
            ));
            return None;
        }
        let budget = self.config.request_timeout();
        let Some(deadline) = Instant::now().checked_add(budget) else {
            log::error(format_args!("the configured timeouts are too long"));
            return None;
        };
        let (requester, requester_pidfd) =
            Requester::describe_with_pidfd(pid, request.peer.uid, request.client);
        let template = Prompt {
            id: 0,
            kind: PromptKind::Touch,
            key: KeyDescription {
                comment: request.key.comment.clone(),
                fingerprint: fingerprint.to_string(),
                algorithm: request.key.public_key.algorithm().into(),
            },
            requester,
            purpose: request.purpose.describe(),
            forwarded_via: request.forwarded_via.clone(),
        };
        let ticket = self.prepare_ticket(request, fingerprint, requester_pidfd.as_ref(), deadline);
        if let Some((tickets, prepared)) = &ticket
            && let Some(blob) = self.sign_with_ticket(request, tickets, prepared, &template)
        {
            return Some(blob);
        }
        let salt_secret = self.salt.current();
        if salt_secret.is_none() && request.key.stored.is_composite() {
            log::warning(format_args!(
                "refused to sign with {fingerprint} for process {pid}: {MISSING_SALT_SECRET}"
            ));
            return None;
        }
        let job = Job {
            interaction: self.interaction(template.clone(), requester_pidfd, request.client),
            salt_secret,
            key: Arc::clone(request.key),
            data: request.data.to_vec(),
            ticket,
        };
        match self.run(budget, &template, move |deadline| {
            job.started(deadline).sign()
        }) {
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
                    "refused to sign with {fingerprint} for process {pid}: the security key operation didn't end in time"
                ));
                None
            }
        }
    }

    fn forget(&self, scope: Forget) -> usize {
        let Some(tickets) = &self.tickets else {
            return 0;
        };
        match scope {
            Forget::All => tickets.forget_all(),
            Forget::Key(key) => tickets.forget_key(key),
            Forget::Terminal { tty, session } => tickets.forget_terminal(tty, session),
        }
    }

    fn tickets(&self) -> usize {
        self.tickets.as_ref().map_or(0, |tickets| tickets.len())
    }

    fn create(
        &self,
        request: &CreateRequest<'_>,
        secret: NewSecret,
    ) -> Result<Created, ManageError> {
        match secret {
            NewSecret::MlDsa44Ed25519(seed) => {
                enroll::create(self, request, seed).map(Created::any)
            }
            NewSecret::MlDsa87P384(secret) => {
                enroll::create(self, request, secret).map(Created::any)
            }
        }
    }

    fn add(&self, request: &AddRequest<'_>) -> Result<Added, ManageError> {
        match &request.key.stored {
            StoredKey::MlDsa87P384(_) => {
                enroll::add::<Mldsa87P384Algorithm>(self, request).map(Added::any)
            }
            StoredKey::MlDsa44Ed25519(_) | StoredKey::Sk(_) => {
                enroll::add::<Mldsa44Ed25519Algorithm>(self, request).map(Added::any)
            }
        }
    }

    fn prove(&self, request: ProveRequest<'_>) -> Result<(), ManageError> {
        let ProveRequest {
            key,
            file,
            operation,
            salt_secret,
            peer,
            client,
        } = request;
        match file {
            AnyKeyFile::MlDsa44Ed25519(file) => enroll::prove(
                self,
                ProveRequest {
                    key,
                    file,
                    operation,
                    salt_secret,
                    peer,
                    client,
                },
            ),
            AnyKeyFile::MlDsa87P384(file) => enroll::prove(
                self,
                ProveRequest {
                    key,
                    file,
                    operation,
                    salt_secret,
                    peer,
                    client,
                },
            ),
        }
    }
}
