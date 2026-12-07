use std::time::{SystemTime, UNIX_EPOCH};

use super::session::{Session, SessionBind};
use crate::agent::SignPurpose;
use crate::agent::destination::{Destination, Hop, MAXIMUM_USER_PATTERN_LENGTH};
use crate::pattern;

const ORIGIN: &str = "(ORIGIN)";

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn matches_hop(bind: &SessionBind, hop: &Hop, now: u64) -> bool {
    let host_key = bind.host_key();
    match bind.certificate() {
        None => hop
            .keys
            .iter()
            .any(|key| !key.authority && *key.blob == *host_key),
        Some(certificate) => {
            let hostname = hop.hostname.as_deref().unwrap_or(ORIGIN);
            hop.keys.iter().any(|key| {
                key.authority
                    && *key.blob == *certificate.authority(host_key)
                    && certificate.permits_host(host_key, hostname, now)
            })
        }
    }
}

fn permitted_by(
    destinations: &[Destination],
    from: Option<&SessionBind>,
    to: Option<&SessionBind>,
    user: Option<&str>,
    now: u64,
) -> bool {
    destinations.iter().any(|destination| {
        let from_matches = match from {
            None => destination.from.hostname.is_none() && destination.from.keys.is_empty(),
            Some(bind) => matches_hop(bind, &destination.from, now),
        };
        from_matches
            && to.is_none_or(|bind| matches_hop(bind, &destination.to, now))
            && match (destination.to.user.as_deref(), user) {
                (Some(wanted), Some(user)) => pattern::is_match(user, wanted),
                _ => true,
            }
    })
}

pub fn identity_permitted(
    destinations: &[Destination],
    session: &Session,
    user: Option<&str>,
    now: u64,
) -> bool {
    if session.bind_failed() {
        return false;
    }
    let binds = session.binds();
    let Some(last) = binds.last() else {
        return true;
    };
    let mut from = None;
    for (index, bind) in binds.iter().enumerate() {
        let test_user = if index + 1 == binds.len() {
            if bind.forwarded() && user.is_some() {
                return false;
            }
            user
        } else {
            if !bind.forwarded() {
                return false;
            }
            None
        };
        if !permitted_by(destinations, from, Some(bind), test_user, now) {
            return false;
        }
        from = Some(bind);
    }
    !(last.forwarded()
        && user.is_none()
        && !permitted_by(destinations, Some(last), None, None, now))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Unbound,
    NotUserAuthentication,
    BadUser,
    UserTooLong,
    NotPermitted,
    OtherSession,
    NoHostKey,
    OtherHostKey,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unbound => "the connection has no session bind",
            Self::NotUserAuthentication => "the data isn't a user authentication request",
            Self::BadUser => "the user name isn't valid text",
            Self::UserTooLong => "the user name is too long",
            Self::NotPermitted => "the destination constraints don't allow this host or user",
            Self::OtherSession => "the session isn't the last bound session",
            Self::NoHostKey => "the request of a forwarded connection has no host key",
            Self::OtherHostKey => "the host key isn't the last bound host key",
        })
    }
}

pub(crate) fn check_sign(
    destinations: &[Destination],
    session: &Session,
    purpose: &SignPurpose<'_>,
    now: u64,
) -> Result<(), Refusal> {
    let binds = session.binds();
    let Some(last) = binds.last() else {
        return Err(Refusal::Unbound);
    };
    let SignPurpose::UserAuthentication(request) = purpose else {
        return Err(Refusal::NotUserAuthentication);
    };
    let user = std::str::from_utf8(request.user).map_err(|_| Refusal::BadUser)?;
    if user.len() > MAXIMUM_USER_PATTERN_LENGTH {
        return Err(Refusal::UserTooLong);
    }
    if !identity_permitted(destinations, session, Some(user), now) {
        return Err(Refusal::NotPermitted);
    }
    if request.session_id != last.session_id() {
        return Err(Refusal::OtherSession);
    }
    match request.host_key {
        None if binds.len() > 1 => Err(Refusal::NoHostKey),
        Some(host_key) if host_key != last.host_key() => Err(Refusal::OtherHostKey),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
