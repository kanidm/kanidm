//! Refresh tokens that still work after they were replaced.
//!
//! A refresh replaces the refresh token, and using the replaced one normally ends the session, as
//! somebody may have stolen it (RFC 9700 §2.2.2 and §4.14). But some applications refresh from several
//! processes, which don't always tell each other about the new token. An administrator can give a client
//! some time in which a replaced token gets the current tokens again, so that these processes get back
//! in step. This changes nothing in the session, so it doesn't keep it alive.
//!
//! The limit is in time of use, because a laptop can sleep for days between two refreshes. The time from
//! one refresh to the next counts as [`LONGEST_GAP`] at most. The session has a clock that runs like
//! this, and each refresh token has the time of that clock when it was issued. The server doesn't know
//! when an old token was replaced, only that this was at the next refresh, so at most one such gap after
//! its issue. A replaced token therefore works for at least the limit, and for less than one
//! [`LONGEST_GAP`] more.
//!
//! The clock starts at the real time, and is never ahead of it. So if it has to start again, tokens from
//! before that can only seem older than they are.
//!
//! Two replicas can each refresh a session before they replicate. Then the later refresh counts with its
//! clock, which doesn't have the use on the other one. So a token can work for longer, or for less time,
//! by the time for which the replicas were apart. It never seems older than it really is.

use super::{adfs, Oauth2Error, Oauth2RS, ResourceSet};
use crate::prelude::*;
use crate::value::{OAuth2CurrentRefresh, OAuth2RefreshTime, OAuth2Session, SessionState};
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// How much the time between two refreshes counts at most, in seconds.
const LONGEST_GAP: i64 = 3600;

/// What a request does with the refresh token of its grant.
pub(super) enum RefreshStep {
    /// Issue the first one. A dynamic grant has its own record of the steps, and always has this.
    First,
    /// Replace the current one.
    Rotate {
        /// The issue time of the presented token.
        iat: i64,
        /// The same, or the one of a later token that is recorded.
        replaces: OffsetDateTime,
        /// The time of the refresh that issued the presented token.
        time: Option<OAuth2RefreshTime>,
    },
    /// Another request has already replaced the presented one, so give this one the current one.
    Repeat {
        issued_at: OffsetDateTime,
        /// When the stored session expires.
        expires: Option<OffsetDateTime>,
        time: Option<OAuth2RefreshTime>,
        /// How long ago the presented token was issued, in seconds of use. None in the grace period of
        /// the ADFS endpoints, which is so short that the access token of that refresh is still valid.
        age: Option<i64>,
    },
}

impl RefreshStep {
    /// The time for the refresh token that this step issues.
    pub(super) fn time(&self, o2rs: &Oauth2RS, now: i64) -> Option<OAuth2RefreshTime> {
        match self {
            RefreshStep::Repeat { time, .. } => *time,
            // Once it runs, it also does without the setting, so that it never misses any use.
            RefreshStep::Rotate {
                time: Some(time), ..
            } => Some(time.later(now)),
            RefreshStep::First | RefreshStep::Rotate { .. } => {
                o2rs.refresh_token_reuse.map(|_| OAuth2RefreshTime {
                    real: now,
                    in_use: now,
                })
            }
        }
    }
}

impl OAuth2RefreshTime {
    /// The time at `real`, if there was no refresh in between.
    fn later(self, real: i64) -> Self {
        let gap = real.saturating_sub(self.real).clamp(0, LONGEST_GAP);
        OAuth2RefreshTime {
            // The clock of this replica can be behind the one before.
            real: real.max(self.real),
            in_use: self.in_use.saturating_add(gap),
        }
    }
}

impl Oauth2RS {
    /// The step for a refresh token that was replaced, if the client can still use it. None means that
    /// this can be a stolen token.
    pub(super) fn repeat_step(
        &self,
        person: &EntrySealedCommitted,
        session: &OAuth2Session,
        (iat, time): (i64, Option<OAuth2RefreshTime>),
        is_adfs: bool,
        ct: Duration,
    ) -> Option<RefreshStep> {
        let now = ct.as_secs() as i64;
        let current_iat = session.issued_at.unix_timestamp();
        let current = session.current_refresh.as_ref();
        let repeat = |age| RefreshStep::Repeat {
            issued_at: session.issued_at,
            expires: session.state.expires(),
            time: current.map(|current| current.time),
            age,
        };

        if let (Some(limit), Some(time), Some(current)) = (self.refresh_token_reuse, time, current)
        {
            let in_use = current.time.later(now).in_use.saturating_sub(time.in_use);
            // The token can be from a replica that didn't know about all of the use.
            let age = in_use.min(now.saturating_sub(time.real));
            if age < i64::from(limit) + LONGEST_GAP && self.has_end(person, session, ct) {
                return Some(repeat(Some(age.max(0))));
            }
        }

        let in_grace_period =
            is_adfs && session.rotated_from == Some(iat) && now < current_iat + adfs::REFRESH_GRACE;
        in_grace_period.then(|| repeat(None))
    }

    /// Whether the person has to sign in again at some time, however often the application refreshes.
    /// Without that, somebody could use a stolen token for ever. Only a login of a person counts, so
    /// this is false for a service account that exchanged its API token.
    fn has_end(
        &self,
        person: &EntrySealedCommitted,
        session: &OAuth2Session,
        ct: Duration,
    ) -> bool {
        let login = session.parent.and_then(|id| {
            person
                .get_ava_as_session_map(Attribute::UserAuthTokenSession)
                .and_then(|logins| logins.get(&id))
        });
        match login.map(|login| &login.state) {
            // The end of a grant that can outlive its login is checked for every refresh.
            Some(SessionState::ExpiresAt(_)) if session.authorised_at.is_some() => true,
            // A repeat doesn't change the person, which is what ends this session with its login.
            Some(SessionState::ExpiresAt(end)) => *end > OffsetDateTime::UNIX_EPOCH + ct,
            // Without a record, the login can be from a replica that hasn't sent it yet.
            Some(SessionState::NeverExpires) | None => {
                session.authorised_at.is_some() && self.grant_lifetime.is_some()
            }
            Some(SessionState::RevokedAt(_)) => false,
        }
    }

    /// Limit a refresh token to the resources that the current one is for. The client can have lost one
    /// since, and must not get that back.
    pub(super) fn limit_to_current_resource(
        &self,
        current: &OAuth2CurrentRefresh,
        resource: Option<&ResourceSet>,
        is_adfs: bool,
    ) -> Result<Option<ResourceSet>, Oauth2Error> {
        // An administrator can have changed how a resource is written.
        let as_registered = |resource: Option<&ResourceSet>| {
            if is_adfs {
                self.current_adfs_resource(resource)
            } else {
                self.current_resource(resource)
            }
        };
        let current = ResourceSet::new(current.resources.iter().cloned());
        match (as_registered(resource)?, as_registered(current.as_ref())?) {
            (None, None) => Ok(None),
            (Some(resource), Some(current)) => resource
                .intersection(current.as_ref())
                .map(Some)
                .ok_or(Oauth2Error::InvalidTarget),
            // Without a resource, the tokens are for the client itself, which isn't less.
            _ => Err(Oauth2Error::InvalidTarget),
        }
    }
}

/// The scopes of a refresh token that the grant still has. The client can have asked for less since, or
/// the person can have lost a group, and an old token must not bring that back.
pub(super) fn common_scopes(
    scopes: &BTreeSet<String>,
    granted: &BTreeSet<String>,
) -> Result<BTreeSet<String>, Oauth2Error> {
    let common: BTreeSet<_> = scopes.intersection(granted).cloned().collect();
    if common.is_empty() && scopes != granted {
        return Err(Oauth2Error::InvalidScope);
    }
    Ok(common)
}
