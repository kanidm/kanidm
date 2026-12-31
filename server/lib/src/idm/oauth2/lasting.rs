//! Grants that can outlive the session that approved them.
//!
//! A grant normally ends with the session of the person that approved it. An administrator can give a
//! client a lifetime for its grants. Such a grant ends at the earliest of
//!
//! * the approval and the lifetime of the client,
//! * the end of the session, or later if the account policy of the person allows it.
//!
//! The approval is the time of the code. That can be without a question, if the consent is remembered
//! or the client doesn't ask for it.
//!
//! Both settings count as they are at each refresh. [`SessionConsistency`] keeps the expired session
//! for as long as the grant needs it, so a revoked session always means that somebody ended it.
//!
//! [`SessionConsistency`]: crate::plugins::session::SessionConsistency

use super::{adfs, IdmServerProxyWriteTransaction, Oauth2Error, Oauth2RS};
use crate::idm::group::load_account_policy;
use crate::prelude::*;
use crate::value::{OAuth2Session, SessionState};
use std::collections::BTreeSet;
use time::OffsetDateTime;

pub(super) struct LastingGrant {
    pub authorised_at: OffsetDateTime,
    /// No token may be valid after this. None if the session isn't recorded here yet and nothing
    /// else limits the grant, which the next refresh checks again.
    pub end: Option<OffsetDateTime>,
    /// The issue time of the refresh token that is used. Only present for a refresh.
    pub replaces: Option<OffsetDateTime>,
}

impl Oauth2RS {
    /// Keep the scopes that the person can still have, as a lasting grant can outlive the membership
    /// of a group by months.
    pub(super) fn lasting_scopes(
        &self,
        person: &EntrySealedCommitted,
        granted: BTreeSet<String>,
        is_adfs: bool,
    ) -> Result<BTreeSet<String>, Oauth2Error> {
        let available = |maps: &std::collections::BTreeMap<Uuid, BTreeSet<String>>| {
            maps.iter()
                .filter(|(group, _)| {
                    person.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(**group))
                })
                .flat_map(|(_, scopes)| scopes.iter().cloned())
                .collect::<BTreeSet<_>>()
        };
        let mapped = available(&self.scope_maps);
        let supplementary = available(&self.sup_scope_maps);
        let has_any = !mapped.is_empty()
            && granted
                .iter()
                .any(|scope| mapped.contains(scope) || supplementary.contains(scope));
        if !has_any {
            security_info!(
                client = %self.name,
                "The scope maps don't give the person any scope of this grant now, refusing to refresh"
            );
            return Err(Oauth2Error::InvalidGrant);
        }
        Ok(granted
            .into_iter()
            .filter(|scope| {
                mapped.contains(scope)
                    || supplementary.contains(scope)
                    || (is_adfs && adfs::REQUIRED_SCOPES.contains(&scope.as_str()))
            })
            .collect())
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    /// The grant that a code gives, if the client has a lifetime for grants.
    pub(super) fn new_lasting_grant(
        &mut self,
        o2rs: &Oauth2RS,
        account_uuid: Uuid,
        parent_session_id: Uuid,
        authorised_at: OffsetDateTime,
        ct: Duration,
    ) -> Result<Option<LastingGrant>, Oauth2Error> {
        if o2rs.grant_lifetime.is_none() {
            return Ok(None);
        }
        let person = self
            .qs_write
            .internal_search_uuid(account_uuid)
            .map_err(Oauth2Error::ServerError)?;
        let end =
            self.lasting_grant_end(o2rs, &person, Some(parent_session_id), authorised_at, ct)?;
        Ok(Some(LastingGrant {
            authorised_at,
            end,
            replaces: None,
        }))
    }

    /// The grant that a refresh continues, if it is a lasting one.
    pub(super) fn current_lasting_grant(
        &mut self,
        o2rs: &Oauth2RS,
        person: &EntrySealedCommitted,
        session: &OAuth2Session,
        ct: Duration,
    ) -> Result<Option<LastingGrant>, Oauth2Error> {
        let Some(authorised_at) = session.authorised_at else {
            return Ok(None);
        };
        let end = self.lasting_grant_end(o2rs, person, session.parent, authorised_at, ct)?;
        Ok(Some(LastingGrant {
            authorised_at,
            end,
            replaces: Some(session.issued_at),
        }))
    }

    fn lasting_grant_end(
        &mut self,
        o2rs: &Oauth2RS,
        person: &EntrySealedCommitted,
        parent_session_id: Option<Uuid>,
        authorised_at: OffsetDateTime,
        ct: Duration,
    ) -> Result<Option<OffsetDateTime>, Oauth2Error> {
        let after_approval = |seconds: u32| authorised_at + Duration::from_secs(seconds.into());

        let parent = parent_session_id.and_then(|id| {
            person
                .get_ava_as_session_map(Attribute::UserAuthTokenSession)
                .and_then(|sessions| sessions.get(&id))
        });
        let person_end = match parent.map(|session| &session.state) {
            Some(SessionState::RevokedAt(_)) => {
                security_info!("The session that approved this grant was ended");
                return Err(Oauth2Error::InvalidGrant);
            }
            Some(SessionState::ExpiresAt(expires)) => {
                // Without a lifetime the client is bound to the session again.
                let limit = if o2rs.grant_lifetime.is_some() {
                    load_account_policy(person, &mut self.qs_write)
                        .map_err(Oauth2Error::ServerError)?
                        .oauth2_grant_lifetime_limit()
                } else {
                    0
                };
                Some((*expires).max(after_approval(limit)))
            }
            Some(SessionState::NeverExpires) => None,
            // Sessions are recorded with a delay. The check of the session allows that for a short
            // time after each refresh, but this limit must not depend on how often a client does so.
            None if authorised_at + AUTH_TOKEN_GRACE_WINDOW <= OffsetDateTime::UNIX_EPOCH + ct => {
                security_info!("The session that approved this grant doesn't exist");
                return Err(Oauth2Error::InvalidGrant);
            }
            None => None,
        };
        let client_end = o2rs.grant_lifetime.map(after_approval);

        let end = client_end.into_iter().chain(person_end).min();
        // The tokens have times in seconds.
        if end.is_some_and(|end| end.unix_timestamp() <= ct.as_secs() as i64) {
            security_info!(
                client = %o2rs.name,
                ?client_end,
                ?person_end,
                "This grant has reached its end. The first limit is from the client, the second from the session and account policy of the person"
            );
            return Err(Oauth2Error::InvalidGrant);
        }
        Ok(end)
    }
}

#[cfg(test)]
mod tests;
