use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::time::Instant;

use zeroize::Zeroizing;

use super::fido::{Candidate, open_deadline};
use super::keys::{LoadedKey, StoredAlgorithm};
use super::log;
use super::manage::ManageError;
use super::peer::Peer;
use super::signer::{FidoSigner, Interaction, Job, SignError, can_verify_user};
use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use crate::composite::mldsa87_p384::Mldsa87P384Secret;
use crate::ctap::credential::{
    self, CRED_PROTECT_UV_OPTIONAL_WITH_LIST, CRED_PROTECT_UV_REQUIRED, GetAssertion,
    MakeCredential, Verification,
};
use crate::ctap::device::STATUS_CREDENTIAL_EXCLUDED;
use crate::ctap::pin::{
    self, KeyAgreement, PERMISSION_GET_ASSERTION, PERMISSION_MAKE_CREDENTIAL, Permissions,
    PinProtocol, PinToken,
};
use crate::ctap::select::{self, UvPlan};
use crate::ctap::{CtapError, Info, NoObserver};
use crate::keyfile::{
    AlgorithmSecret, AnyKeyFile, CompositeAlgorithm, Credential, HmacSecretOutput, KeyFileError,
    KeyFileOf, MAXIMUM_LABEL_LENGTH, MAXIMUM_WRAPS, NewKeyFile, PendingWrap, RP_ID, SaltSecret,
    WrapFlags,
};
use crate::prompt::protocol::{KeyDescription, Purpose};
use crate::prompt::{Prompt, PromptKind};
use crate::requester::Requester;
use crate::text::is_hidden;

pub(crate) const NO_KEY_CREATION: &str = "This agent can't create keys.";
pub(crate) const NO_PROMPT_BROKER: &str =
    "The prompt service isn't running. Log in to the desktop, or run \"agent-crabs prompt\".";
const CREDENTIAL_USER_NAME: &str = "agent-crabs";
const UNNAMED_LABEL: &str = "security key";
const MAKE_OPERATION: &str = "create a new key";
const ADD_OPERATION: &str = "add a security key to the key";

pub struct CreateRequest<'a> {
    pub comment: &'a str,
    pub(crate) minimum_devices: usize,
    pub(crate) user_verification: bool,
    pub salt_secret: Arc<SaltSecret>,
    pub peer: Peer,
    pub client: Option<BorrowedFd<'a>>,
}

pub enum NewSecret {
    MlDsa44Ed25519(Mldsa44Ed25519Seed),
    MlDsa87P384(Mldsa87P384Secret),
}

#[derive(Debug)]
pub struct Created<F = AnyKeyFile> {
    pub file: F,
    pub(crate) skipped: Vec<String>,
}

impl<F: Into<AnyKeyFile>> Created<F> {
    pub(crate) fn any(self) -> Created {
        Created {
            file: self.file.into(),
            skipped: self.skipped,
        }
    }
}

pub fn label(name: &str) -> String {
    let mut label = String::with_capacity(name.len().min(MAXIMUM_LABEL_LENGTH));
    for character in name
        .trim()
        .chars()
        .filter(|character| !is_hidden(*character))
    {
        if label.len() + character.len_utf8() > MAXIMUM_LABEL_LENGTH {
            break;
        }
        label.push(character);
    }
    if label.is_empty() {
        UNNAMED_LABEL.into()
    } else {
        label
    }
}

struct AssertionVerification {
    agreement: KeyAgreement,
    token: Option<PinToken>,
    built_in: bool,
}

impl AssertionVerification {
    fn verification(&self) -> Verification<'_> {
        match (&self.token, self.built_in) {
            (Some(token), _) => Verification::Token(token),
            (None, true) => Verification::BuiltIn,
            (None, false) => Verification::Presence,
        }
    }
}

struct Enrolment<S> {
    interaction: Interaction,
    salt_secret: Arc<SaltSecret>,
    seed: S,
    comment: String,
    minimum_devices: usize,
    user_verification: bool,
}

impl<S: AlgorithmSecret> Enrolment<S> {
    fn started(mut self, deadline: Instant) -> Self {
        self.interaction.deadline = deadline;
        self
    }

    fn usable_devices(&self) -> Result<(Vec<Candidate>, Vec<String>), SignError> {
        let probe_deadline = self.interaction.soon(self.interaction.config.probe_timeout);
        let mut usable = Vec::new();
        let mut skipped = Vec::new();
        for candidate in self.interaction.source.open(probe_deadline) {
            if candidate.info.supports_hmac_secret() {
                usable.push(candidate);
            } else {
                skipped.push(candidate.label);
            }
        }
        if usable.len() < self.minimum_devices {
            return Err(SignError::TooFewDevices {
                found: usable.len(),
                needed: self.minimum_devices,
            });
        }
        if usable.len() > MAXIMUM_WRAPS {
            return Err(SignError::TooManyDevices);
        }
        Ok((usable, skipped))
    }

    fn next_device(
        &mut self,
        remaining: &mut Vec<Candidate>,
        position: usize,
        count: usize,
    ) -> Result<Candidate, SignError> {
        let asks_pin = |candidate: &Candidate| {
            matches!(
                select::enrollment_plan(&candidate.info, self.user_verification),
                Ok(UvPlan::Pin(_))
            )
        };
        if remaining.len() < 2 || !remaining.iter().any(asks_pin) {
            return Ok(remaining.remove(0));
        }
        self.interaction.template.purpose = Purpose::Management {
            operation: format!("{MAKE_OPERATION}: choose security key {position} of {count}"),
        };
        let (chosen, rest) = self.interaction.select(std::mem::take(remaining))?;
        *remaining = rest;
        Ok(chosen)
    }

    fn run(mut self) -> Result<Created<KeyFileOf<S::Algorithm>>, SignError> {
        if self.interaction.client_gone() {
            return Err(SignError::Declined);
        }
        let (candidates, skipped) = self.usable_devices()?;
        let new = NewKeyFile::new(&self.salt_secret)?;
        let count = candidates.len();
        let mut wraps = Vec::with_capacity(count);
        let mut remaining = candidates;
        while !remaining.is_empty() {
            let position = wraps.len() + 1;
            let mut candidate = self.next_device(&mut remaining, position, count)?;
            self.interaction.template.purpose = Purpose::Management {
                operation: format!(
                    "{MAKE_OPERATION}: security key {position} of {count}, {}",
                    label(&candidate.label)
                ),
            };
            let pending = new.prepare_wrap(&self.salt_secret)?;
            wraps.push(enroll_device(
                &self.interaction,
                self.user_verification,
                false,
                &mut candidate,
                pending,
                &[],
            )?);
        }
        let outputs: Vec<HmacSecretOutput> =
            wraps.iter().map(|(_, _, output)| output.clone()).collect();
        let file = new.finish(&self.seed, &self.comment, wraps)?;
        for (index, output) in outputs.iter().enumerate() {
            file.check_wrap(index, output)?;
        }
        Ok(Created { file, skipped })
    }
}

fn assertion_verification(
    interaction: &Interaction,
    candidate: &mut Candidate,
    plan: UvPlan,
    uv_required: bool,
    pin: Option<&[u8]>,
) -> Result<AssertionVerification, SignError> {
    let deadline = interaction.deadline;
    let protocol = match plan {
        UvPlan::Pin(protocol) => protocol,
        UvPlan::Presence | UvPlan::BuiltIn => {
            PinProtocol::preferred(&candidate.info.pin_protocols).unwrap_or(PinProtocol::One)
        }
    };
    let agreement = pin::key_agreement(&mut candidate.device, protocol, deadline)?;
    let token = match (uv_required, plan, pin) {
        (true, UvPlan::Pin(_), Some(pin)) => Some(pin::pin_token_for(
            &mut candidate.device,
            &candidate.info,
            &agreement,
            pin,
            Permissions {
                permissions: PERMISSION_GET_ASSERTION,
                rp_id: RP_ID,
            },
            deadline,
        )?),
        _ => None,
    };
    Ok(AssertionVerification {
        agreement,
        token,
        built_in: uv_required && plan == UvPlan::BuiltIn,
    })
}

fn enroll_device(
    interaction: &Interaction,
    user_verification: bool,
    force_verification: bool,
    candidate: &mut Candidate,
    pending: PendingWrap,
    exclude: &[&[u8]],
) -> Result<(Credential, PendingWrap, HmacSecretOutput), SignError> {
    let uv_required = select::enrollment_uv_required(&candidate.info, user_verification);
    let plan = select::enrollment_plan(&candidate.info, user_verification || force_verification)?;
    let mut verified = match plan {
        UvPlan::Pin(protocol) => Some(interaction.verify_with_pin(
            candidate,
            protocol,
            Permissions {
                permissions: PERMISSION_MAKE_CREDENTIAL | PERMISSION_GET_ASSERTION,
                rp_id: RP_ID,
            },
        )?),
        UvPlan::Presence | UvPlan::BuiltIn => None,
    };
    if !uv_required && let Some(verified) = verified.as_mut() {
        verified.pin = Zeroizing::new(Vec::new());
    }
    let creation = match (plan, &verified) {
        (UvPlan::Pin(_), Some(verified)) => Verification::Token(&verified.token),
        (UvPlan::BuiltIn, _) => Verification::BuiltIn,
        _ => Verification::Presence,
    };
    let cred_protect = candidate.info.credential_protect.then_some(if uv_required {
        CRED_PROTECT_UV_REQUIRED
    } else {
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST
    });
    let request = MakeCredential {
        rp_id: RP_ID,
        user_name: CREDENTIAL_USER_NAME,
        exclude,
        cred_protect,
        verification: creation,
        hmac_secret_mc: None,
    };
    let mut touch = interaction.open_prompt(PromptKind::Touch)?;
    let mut observer = interaction.observer(Some(&mut touch));
    let created = match credential::make_credential(
        &mut candidate.device,
        &request,
        interaction.soon(interaction.config.touch_timeout),
        &mut observer,
    ) {
        Ok(created) => created,
        Err(_) if observer.stopped => return Err(SignError::Declined),
        Err(CtapError::Status(STATUS_CREDENTIAL_EXCLUDED)) => return Err(SignError::Excluded),
        Err(error) => return Err(error.into()),
    };
    drop(touch);
    if creation.verifies_user() && !created.user_verified {
        return Err(SignError::NotVerified);
    }
    let pin: Option<Zeroizing<Vec<u8>>> = verified.map(|verified| verified.pin);
    let assertion = assertion_verification(
        interaction,
        candidate,
        plan,
        uv_required,
        pin.as_deref().map(|pin| &pin[..]),
    )?;
    drop(pin);
    let verification = assertion.verification();
    let request = GetAssertion {
        rp_id: RP_ID,
        credential_id: &created.credential_id,
        client_data_hash: None,
        user_presence: true,
        verification,
        hmac_secret: Some((&assertion.agreement, pending.salt.as_bytes())),
    };
    let mut touch = interaction.open_prompt(PromptKind::Touch)?;
    let mut observer = interaction.observer(Some(&mut touch));
    let answer = match credential::get_assertion(
        &mut candidate.device,
        &request,
        interaction.soon(interaction.config.touch_timeout),
        &mut observer,
    ) {
        Ok(answer) => answer,
        Err(_) if observer.stopped => return Err(SignError::Declined),
        Err(error) => return Err(error.into()),
    };
    if !answer.user_present() {
        return Err(SignError::NotPresent);
    }
    if verification.verifies_user() && !answer.user_verified() {
        return Err(SignError::NotVerified);
    }
    let output = answer.hmac_secret_output.ok_or(SignError::NoHmacSecret)?;
    let cred_protect_pin = cred_protect == Some(CRED_PROTECT_UV_REQUIRED);
    if !cred_protect_pin {
        find_without_verification(interaction, candidate, &created.credential_id)?;
    }
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: created.credential_id.into(),
        flags: WrapFlags::new(uv_required, cred_protect_pin),
        aaguid: created.aaguid,
        label: label(&candidate.label).into(),
    };
    Ok((credential, pending, HmacSecretOutput::from_bytes(&output)))
}

fn find_without_verification(
    interaction: &Interaction,
    candidate: &mut Candidate,
    credential_id: &[u8],
) -> Result<(), SignError> {
    select::find_credential(
        &mut candidate.device,
        &candidate.info,
        RP_ID,
        &[credential_id],
        interaction.deadline,
        &mut NoObserver,
    )?
    .map(|_| ())
    .ok_or(SignError::NotFoundWithoutVerification)
}

pub fn create<S>(
    signer: &FidoSigner,
    request: &CreateRequest<'_>,
    seed: S,
) -> Result<Created<KeyFileOf<S::Algorithm>>, ManageError>
where
    S: AlgorithmSecret + Send + 'static,
    Created<KeyFileOf<S::Algorithm>>: Send,
{
    if !signer.is_registered() {
        return Err(NO_PROMPT_BROKER.into());
    }
    let config = signer.config();
    let devices = u32::try_from(MAXIMUM_WRAPS).unwrap_or(u32::MAX);
    let Some(budget) = (config.pin_timeout + 2 * config.touch_timeout)
        .checked_mul(devices)
        .and_then(|steps| steps.checked_add(config.probe_timeout))
    else {
        return Err("The configured timeouts are too long.".into());
    };
    let public_key = S::Algorithm::ssh_public_key(&seed.secret_public_key());
    let fingerprint = public_key.fingerprint();
    let (requester, requester_pidfd) =
        Requester::describe_with_pidfd(request.peer.pid, request.peer.uid, request.client);
    let template = Prompt {
        id: 0,
        kind: PromptKind::Touch,
        key: KeyDescription {
            comment: request.comment.to_owned(),
            fingerprint: fingerprint.to_string(),
            algorithm: S::Algorithm::ALGORITHM.into(),
        },
        requester,
        purpose: Purpose::Management {
            operation: MAKE_OPERATION.into(),
        },
        forwarded_via: Vec::new(),
    };
    let job = Enrolment {
        interaction: signer.interaction(template.clone(), requester_pidfd, request.client),
        salt_secret: Arc::clone(&request.salt_secret),
        seed,
        comment: request.comment.to_owned(),
        minimum_devices: request.minimum_devices.max(1),
        user_verification: request.user_verification,
    };
    let pid = request.peer.pid;
    match signer.run(budget, &template, move |deadline| {
        job.started(deadline).run()
    }) {
        Some(Ok(created)) => {
            log::notice(format_args!(
                "created the key {fingerprint} with {} security keys for process {pid}",
                created.file.wraps().len()
            ));
            Ok(created)
        }
        Some(Err(error)) => {
            log::warning(format_args!(
                "didn't create a key for process {pid}: {error}"
            ));
            Err(ManageError::Sign(error))
        }
        None => Err("The security key operation timed out.".into()),
    }
}

pub struct AddRequest<'a> {
    pub key: Arc<LoadedKey>,
    pub(crate) user_verification: bool,
    pub salt_secret: Arc<SaltSecret>,
    pub peer: Peer,
    pub client: Option<BorrowedFd<'a>>,
}

#[derive(Debug)]
pub struct Added<F = AnyKeyFile> {
    pub file: F,
    pub label: String,
}

impl<F: Into<AnyKeyFile>> Added<F> {
    pub(crate) fn any(self) -> Added {
        Added {
            file: self.file.into(),
            label: self.label,
        }
    }
}

fn probe_ids<K: CompositeAlgorithm>(file: &KeyFileOf<K>) -> Vec<&[u8]> {
    file.wraps()
        .iter()
        .filter(|wrap| !wrap.credential.flags.cred_protect_pin())
        .map(|wrap| &*wrap.credential.credential_id)
        .collect()
}

fn exclude_ids<'a, K: CompositeAlgorithm>(file: &'a KeyFileOf<K>, info: &Info) -> Vec<&'a [u8]> {
    let fits = |id: &&[u8]| {
        info.maximum_credential_id_length
            .is_none_or(|maximum| u64::try_from(id.len()).is_ok_and(|length| length <= maximum))
    };
    let (mut ids, probed): (Vec<&[u8]>, Vec<&[u8]>) = file
        .wraps()
        .iter()
        .map(|wrap| &*wrap.credential.credential_id)
        .filter(fits)
        .partition(|id| {
            file.wraps().iter().any(|wrap| {
                *wrap.credential.credential_id == **id && wrap.credential.flags.cred_protect_pin()
            })
        });
    ids.extend(probed);
    if let Some(maximum) = info
        .maximum_credential_count
        .and_then(|maximum| usize::try_from(maximum).ok())
    {
        ids.truncate(maximum.max(1));
    }
    ids
}

fn wrap_verification<K: CompositeAlgorithm>(file: &KeyFileOf<K>, requested: bool) -> bool {
    requested
        || file
            .wraps()
            .iter()
            .all(|wrap| wrap.credential.flags.uv_required())
}

struct Addition {
    job: Job,
    user_verification: bool,
    salt_secret: Arc<SaltSecret>,
}

impl Addition {
    fn new_devices<K: CompositeAlgorithm>(&self, file: &KeyFileOf<K>) -> (Vec<Candidate>, bool) {
        let interaction: &Interaction = &self.job;
        let deadline = interaction.soon(interaction.config.probe_timeout);
        let ids = probe_ids(file);
        let mut holder_found = false;
        let candidates = interaction
            .source
            .open(open_deadline(Instant::now(), deadline))
            .into_iter()
            .filter(|candidate| candidate.info.supports_hmac_secret())
            .filter_map(|mut candidate| {
                if ids.is_empty() {
                    return Some(candidate);
                }
                match select::find_credential(
                    &mut candidate.device,
                    &candidate.info,
                    RP_ID,
                    &ids,
                    deadline,
                    &mut NoObserver,
                ) {
                    Ok(None) => Some(candidate),
                    Ok(Some(_)) => {
                        holder_found = true;
                        None
                    }
                    Err(error) => {
                        log::info(format_args!(
                            "the security key {} wasn't searched: {error}",
                            candidate.label
                        ));
                        can_verify_user(&candidate).then_some(candidate)
                    }
                }
            })
            .collect();
        (candidates, holder_found)
    }

    fn usable_new_devices<K: CompositeAlgorithm>(
        &self,
        file: &KeyFileOf<K>,
        user_verification: bool,
    ) -> Result<(Vec<Candidate>, bool, bool), SignError> {
        let (candidates, holder_found) = self.new_devices(file);
        if candidates.is_empty() {
            return Err(SignError::NoNewDevice);
        }
        let (candidates, unverified): (Vec<Candidate>, Vec<Candidate>) = candidates
            .into_iter()
            .partition(|candidate| !user_verification || can_verify_user(candidate));
        Ok((candidates, !unverified.is_empty(), holder_found))
    }

    fn run<K: StoredAlgorithm>(mut self) -> Result<Added<KeyFileOf<K>>, SignError> {
        if self.job.client_gone() {
            return Err(SignError::Declined);
        }
        let Some(stored) = K::stored_file(&self.job.key().stored) else {
            return Err(SignError::NotEncrypted);
        };
        let mut file = stored.clone();
        if file.wraps().len() >= MAXIMUM_WRAPS {
            return Err(SignError::KeyFile(KeyFileError::TooManyWraps));
        }
        let user_verification = wrap_verification(&file, self.user_verification);
        let (candidates, _, holder_found) = self.usable_new_devices(&file, user_verification)?;
        if candidates.is_empty() && holder_found {
            return Err(SignError::NoVerifyingDevice);
        }
        drop(candidates);
        self.job.set_operation(format!(
            "{ADD_OPERATION}: touch a security key that the key already uses"
        ));
        let (index, output) = self.job.unlock_any(&file)?;
        let dek = file.unwrap_dek(index, &output)?;
        drop(output);
        self.job
            .set_operation(format!("{ADD_OPERATION}: touch the new security key"));
        let (candidates, skipped_unverified, _) =
            self.usable_new_devices(&file, user_verification)?;
        if candidates.is_empty() {
            return Err(SignError::NoVerifyingDevice);
        }
        let mut candidate = self.job.choose(candidates)?;
        let protected = file
            .wraps()
            .iter()
            .any(|wrap| wrap.credential.flags.cred_protect_pin());
        let force = can_verify_user(&candidate) && protected;
        let pending = file.prepare_wrap(&self.salt_secret)?;
        let (credential, pending, output) = {
            let exclude = exclude_ids(&file, &candidate.info);
            enroll_device(
                &self.job,
                user_verification,
                force,
                &mut candidate,
                pending,
                &exclude,
            )
            .map_err(|error| match error {
                SignError::Excluded if skipped_unverified => SignError::NoVerifyingDevice,
                other => other,
            })?
        };
        let label = credential.label.to_string();
        file.add_wrap(&dek, credential, pending, &output)?;
        file.check_wrap(file.wraps().len() - 1, &output)?;
        Ok(Added { file, label })
    }
}

fn key_interaction(
    signer: &FidoSigner,
    key: &LoadedKey,
    operation: String,
    peer: Peer,
    client: Option<BorrowedFd<'_>>,
) -> Interaction {
    let (requester, requester_pidfd) = Requester::describe_with_pidfd(peer.pid, peer.uid, client);
    let template = Prompt {
        id: 0,
        kind: PromptKind::Touch,
        key: KeyDescription {
            comment: key.comment.clone(),
            fingerprint: key.public_key.fingerprint().to_string(),
            algorithm: key.public_key.algorithm().into(),
        },
        requester,
        purpose: Purpose::Management { operation },
        forwarded_via: Vec::new(),
    };
    signer.interaction(template, requester_pidfd, client)
}

pub struct ProveRequest<'a, F = AnyKeyFile> {
    pub key: Arc<LoadedKey>,
    pub file: F,
    pub(crate) operation: String,
    pub salt_secret: Arc<SaltSecret>,
    pub peer: Peer,
    pub client: Option<BorrowedFd<'a>>,
}

pub(crate) fn prove<K>(
    signer: &FidoSigner,
    request: ProveRequest<'_, KeyFileOf<K>>,
) -> Result<(), ManageError>
where
    K: CompositeAlgorithm + 'static,
    KeyFileOf<K>: Send,
{
    if !signer.is_registered() {
        return Err(NO_PROMPT_BROKER.into());
    }
    let config = signer.config();
    let Some(budget) = (2 * config.probe_timeout + config.pin_timeout)
        .checked_add(config.touch_timeout)
        .and_then(|steps| steps.checked_add(config.device_wait))
    else {
        return Err("The configured timeouts are too long.".into());
    };
    let fingerprint = request.key.public_key.fingerprint();
    let interaction = key_interaction(
        signer,
        &request.key,
        request.operation.clone(),
        request.peer,
        request.client,
    );
    let waiting = interaction.template.clone();
    let job = Job::for_key(
        interaction,
        Some(Arc::clone(&request.salt_secret)),
        Arc::clone(&request.key),
    );
    let file = request.file;
    let pid = request.peer.pid;
    let operation = request.operation;
    let result = signer.run(budget, &waiting, move |deadline| {
        let job = job.started(deadline);
        if job.client_gone() {
            return Err(SignError::Declined);
        }
        let (index, output) = job.unlock_any(&file)?;
        file.check_wrap(index, &output)?;
        Ok(())
    });
    match result {
        Some(Ok(())) => Ok(()),
        Some(Err(error)) => {
            log::warning(format_args!(
                "didn't {operation} for {fingerprint} and process {pid}: {error}"
            ));
            Err(ManageError::Sign(error))
        }
        None => Err("The security key operation timed out.".into()),
    }
}

pub fn add<K>(
    signer: &FidoSigner,
    request: &AddRequest<'_>,
) -> Result<Added<KeyFileOf<K>>, ManageError>
where
    K: StoredAlgorithm + 'static,
    Added<KeyFileOf<K>>: Send,
{
    if !signer.is_registered() {
        return Err(NO_PROMPT_BROKER.into());
    }
    let config = signer.config();
    let Some(budget) = (3 * config.probe_timeout + 2 * config.pin_timeout)
        .checked_add(4 * config.touch_timeout)
        .and_then(|steps| steps.checked_add(config.device_wait))
    else {
        return Err("The configured timeouts are too long.".into());
    };
    let fingerprint = request.key.public_key.fingerprint();
    let interaction = key_interaction(
        signer,
        &request.key,
        ADD_OPERATION.into(),
        request.peer,
        request.client,
    );
    let waiting = interaction.template.clone();
    let job = Addition {
        job: Job::for_key(
            interaction,
            Some(Arc::clone(&request.salt_secret)),
            Arc::clone(&request.key),
        ),
        user_verification: request.user_verification,
        salt_secret: Arc::clone(&request.salt_secret),
    };
    let pid = request.peer.pid;
    match signer.run(budget, &waiting, move |deadline| {
        Addition {
            job: job.job.started(deadline),
            ..job
        }
        .run::<K>()
    }) {
        Some(Ok(added)) => {
            log::notice(format_args!(
                "added the security key {} to the key {fingerprint} for process {pid}",
                added.label
            ));
            Ok(added)
        }
        Some(Err(error)) => {
            log::warning(format_args!(
                "didn't add a security key to {fingerprint} for process {pid}: {error}"
            ));
            Err(ManageError::Sign(error))
        }
        None => Err("The security key operation timed out.".into()),
    }
}

#[cfg(test)]
mod tests;
