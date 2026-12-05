use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::time::Instant;

use zeroize::Zeroizing;

use super::fido::Candidate;
use super::log;
use super::peer::Peer;
use super::signer::{FidoSigner, Interaction, SignError};
use crate::composite::{self, CompositeSeed};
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
use crate::ctap::{CtapError, NoObserver};
use crate::key::PublicKey;
use crate::keyfile::{
    Credential, HmacSecretOutput, KeyFile, MAXIMUM_LABEL_LENGTH, MAXIMUM_WRAPS, NewKeyFile,
    PendingWrap, RP_ID, SaltSecret, WrapFlags, is_hidden,
};
use crate::prompt::protocol::{KeyDescription, Purpose};
use crate::prompt::{Prompt, PromptKind};
use crate::requester::Requester;

pub const NO_KEY_CREATION: &str = "this agent cannot make keys";
pub const NO_PROMPT_BROKER: &str =
    "no prompt program is running; log in to the desktop or start \"agent-crabs prompt\"";
const CREDENTIAL_USER_NAME: &str = "agent-crabs";
const UNNAMED_LABEL: &str = "security key";
const MAKE_OPERATION: &str = "make a new key";

pub struct CreateRequest<'a> {
    pub comment: &'a str,
    pub minimum_devices: usize,
    pub user_verification: bool,
    pub salt_secret: Arc<SaltSecret>,
    pub peer: Peer,
    pub client: Option<BorrowedFd<'a>>,
}

#[derive(Debug)]
pub struct Created {
    pub file: KeyFile,
    pub skipped: Vec<String>,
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

struct Enrolment {
    interaction: Interaction,
    salt_secret: Arc<SaltSecret>,
    seed: CompositeSeed,
    comment: String,
    minimum_devices: usize,
    user_verification: bool,
}

impl Enrolment {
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

    fn run(mut self) -> Result<Created, SignError> {
        if self.interaction.client_gone() {
            return Err(SignError::Declined);
        }
        let (candidates, skipped) = self.usable_devices()?;
        let new = NewKeyFile::new(&self.salt_secret)?;
        let count = candidates.len();
        let mut wraps = Vec::with_capacity(count);
        for (index, mut candidate) in candidates.into_iter().enumerate() {
            let position = index + 1;
            self.interaction.template.purpose = Purpose::Management {
                operation: format!(
                    "{MAKE_OPERATION}: security key {position} of {count}, {}",
                    label(&candidate.label)
                ),
            };
            let pending = new.prepare_wrap(&self.salt_secret)?;
            wraps.push(self.enroll(&mut candidate, pending, &[])?);
        }
        let outputs: Vec<HmacSecretOutput> =
            wraps.iter().map(|(_, _, output)| output.clone()).collect();
        let file = new.finish(&self.seed, &self.comment, wraps)?;
        for (index, output) in outputs.iter().enumerate() {
            file.decrypt(index, output)?;
        }
        Ok(Created { file, skipped })
    }

    fn assertion_verification(
        &self,
        candidate: &mut Candidate,
        plan: UvPlan,
        uv_required: bool,
        pin: Option<&[u8]>,
    ) -> Result<AssertionVerification, SignError> {
        let deadline = self.interaction.deadline;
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

    fn enroll(
        &self,
        candidate: &mut Candidate,
        pending: PendingWrap,
        exclude: &[&[u8]],
    ) -> Result<(Credential, PendingWrap, HmacSecretOutput), SignError> {
        let interaction = &self.interaction;
        let uv_required = select::enrollment_uv_required(&candidate.info, self.user_verification);
        let plan = select::enrollment_plan(&candidate.info, self.user_verification)?;
        let verified = match plan {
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
        let assertion = self.assertion_verification(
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

pub fn create(
    signer: &FidoSigner,
    request: &CreateRequest<'_>,
    seed: CompositeSeed,
) -> Result<Created, String> {
    if !signer.is_registered() {
        return Err(NO_PROMPT_BROKER.into());
    }
    let config = signer.config();
    let devices = u32::try_from(MAXIMUM_WRAPS).unwrap_or(u32::MAX);
    let Some(deadline) = (config.pin_timeout + 2 * config.touch_timeout)
        .checked_mul(devices)
        .and_then(|steps| steps.checked_add(config.probe_timeout))
        .and_then(|duration| Instant::now().checked_add(duration))
    else {
        return Err("the configured timeouts are too long".into());
    };
    let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
    let fingerprint = public_key.fingerprint();
    let (requester, requester_pidfd) =
        Requester::describe_with_pidfd(request.peer.pid, request.peer.uid, request.client);
    let template = Prompt {
        id: 0,
        kind: PromptKind::Touch,
        key: KeyDescription {
            comment: request.comment.to_owned(),
            fingerprint: fingerprint.to_string(),
            algorithm: composite::ALGORITHM.into(),
        },
        requester,
        purpose: Purpose::Management {
            operation: MAKE_OPERATION.into(),
        },
        forwarded_via: Vec::new(),
    };
    let job = Enrolment {
        interaction: signer.interaction(template, requester_pidfd, request.client, deadline),
        salt_secret: Arc::clone(&request.salt_secret),
        seed,
        comment: request.comment.to_owned(),
        minimum_devices: request.minimum_devices.max(1),
        user_verification: request.user_verification,
    };
    let pid = request.peer.pid;
    match signer.run(deadline, move || job.run()) {
        Some(Ok(created)) => {
            log::notice(format_args!(
                "made the key {fingerprint} with {} security keys for process {pid}",
                created.file.wraps().len()
            ));
            Ok(created)
        }
        Some(Err(error)) => {
            log::warning(format_args!(
                "did not make a key for process {pid}: {error}"
            ));
            Err(error.to_string())
        }
        None => Err("the security key operation did not end in time".into()),
    }
}

#[cfg(test)]
mod tests;
