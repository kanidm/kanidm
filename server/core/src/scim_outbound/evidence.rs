//! What the client observed, as the evidence that the storage keeps.
//!
//! Local times are whole seconds. A read counts from when it started, rounded down. An outcome
//! counts from when it was known, rounded up. A read can then never seem to be newer than an
//! outcome that it may have missed.

use super::{
    CreateOutcome, EntityTag, ErrorResponse, Lookup, ObservedUser, Snapshot, UpdateOutcome,
};
use kanidmd_lib::idm::scim_outbound::storage::{
    AddressPolicy, Evidence, Lookup as StoredLookup, Outcome, User,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PRECONDITION_FAILED: u16 = 412;
const TOO_MANY_REQUESTS: u16 = 429;
/// How long to wait after a rate limit without a usable `Retry-After`, in seconds.
const RATE_LIMIT_DELAY: u64 = 60;

pub(super) fn round_up(time: Duration) -> u64 {
    time.as_secs()
        .saturating_add(u64::from(time.subsec_nanos() > 0))
}

fn user(policy: &AddressPolicy, observed: &ObservedUser, etag: Option<&EntityTag>) -> User {
    User {
        id: observed.id.as_str().to_string(),
        external_id: observed.external_id.clone(),
        login: observed.user_name.clone(),
        display_name: observed.display_name.clone(),
        active: observed.active,
        // Managed-alias destinations derive their primary from userName and can echo it in
        // emails. Every other value in that mode is a routing claim.
        aliases: if policy.manages_aliases() {
            observed
                .emails
                .iter()
                .filter(|email| !super::response::same_ignoring_case(email, &observed.user_name))
                .cloned()
                .collect()
        } else {
            Default::default()
        },
        created: observed.created,
        // Only the `ETag` header is a validator, not `meta.version`.
        version: None,
        etag: etag.map(|etag| etag.as_str().to_string()),
    }
}

pub(super) fn snapshot(policy: &AddressPolicy, snapshot: &Snapshot) -> User {
    user(policy, &snapshot.user, snapshot.etag.as_ref())
}

/// Every User of a complete lookup.
pub(super) fn users(policy: &AddressPolicy, lookup: &Lookup) -> Option<Vec<User>> {
    let users = lookup.users.as_ref().ok()?;
    Some(
        users
            .iter()
            .map(|found| user(policy, found, None))
            .collect(),
    )
}

fn lookup(policy: &AddressPolicy, lookup: &Lookup) -> StoredLookup {
    let users = users(policy, lookup);
    StoredLookup {
        complete: users.is_some(),
        provider_time: lookup.provider_time,
        matches: users.unwrap_or_default(),
    }
}

pub(super) fn evidence(
    policy: &AddressPolicy,
    login: String,
    by_external_id: &Lookup,
    by_login: &Lookup,
) -> Evidence {
    let started = by_external_id.started_at.min(by_login.started_at);
    Evidence {
        observed_at: seconds(started),
        login,
        by_external_id: lookup(policy, by_external_id),
        by_login: lookup(policy, by_login),
    }
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .unwrap_or_default()
}

fn rejected(error: ErrorResponse, ended: u64) -> Outcome {
    let delay = error
        .retry_after
        .or((error.status == TOO_MANY_REQUESTS).then_some(RATE_LIMIT_DELAY));
    Outcome::Rejected {
        status: error.status,
        scim_type: error.scim_type,
        retry_at: delay.map(|delay| ended.saturating_add(delay)),
    }
}

pub(super) fn created(policy: &AddressPolicy, outcome: CreateOutcome, ended: u64) -> Outcome {
    match outcome {
        CreateOutcome::NotSent => Outcome::NotSent,
        CreateOutcome::Rejected(error) => rejected(error, ended),
        CreateOutcome::Uncertain(_) => Outcome::Uncertain,
        CreateOutcome::Unverified { location } => Outcome::Unverified { location },
        CreateOutcome::Created(created) => Outcome::Confirmed(snapshot(policy, &created)),
    }
}

pub(super) fn updated(policy: &AddressPolicy, outcome: UpdateOutcome, ended: u64) -> Outcome {
    match outcome {
        UpdateOutcome::NotSent => Outcome::NotSent,
        UpdateOutcome::Stale => Outcome::Rejected {
            status: PRECONDITION_FAILED,
            scim_type: None,
            retry_at: None,
        },
        UpdateOutcome::Rejected(error) => rejected(error, ended),
        // Reading the User settles both of these if the change was applied.
        UpdateOutcome::Uncertain(_)
        | UpdateOutcome::Unconfirmed
        | UpdateOutcome::IncompleteAddresses => Outcome::Uncertain,
        UpdateOutcome::Confirmed(updated) => Outcome::Confirmed(snapshot(policy, &updated)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ProviderId, ReadError, Uncertainty};
    use super::*;
    use kanidm_proto::scim_outbound::EmailMode;

    fn observed() -> ObservedUser {
        ObservedUser {
            id: ProviderId::new("fixture:1").unwrap(),
            external_id: Some("external".into()),
            user_name: "sam@example.org".into(),
            display_name: None,
            active: None,
            emails: vec![
                "SAM@example.org".into(),
                "alias@example.org".into(),
                "Alias@example.org".into(),
            ],
            created: Some(7),
        }
    }

    #[test]
    fn missing_evidence_stays_missing() {
        let policy = AddressPolicy {
            email_mode: EmailMode::ManagedAliases,
            ..Default::default()
        };
        let found = user(&policy, &observed(), None);
        assert_eq!(
            (found.active, found.etag, found.version),
            (None, None, None)
        );
        // Preserve spellings that can collide, excluding the echoed primary.
        assert_eq!(
            found.aliases,
            [
                "Alias@example.org".to_string(),
                "alias@example.org".to_string()
            ]
            .into()
        );

        let at = |seconds, users| Lookup {
            started_at: UNIX_EPOCH + Duration::from_millis(seconds),
            provider_time: Some(5),
            users,
            incomplete_addresses: false,
        };
        let complete = at(20_900, Ok(vec![observed()]));
        let failed = at(19_900, Err(ReadError::Interrupted));
        let evidence = evidence(
            &AddressPolicy::default(),
            "sam@example.org".into(),
            &complete,
            &failed,
        );
        assert_eq!(evidence.observed_at, 19);
        assert!(evidence.by_external_id.complete);
        assert!(
            matches!(evidence.by_external_id.matches.as_slice(), [user] if user.aliases.is_empty())
        );
        assert!(!evidence.by_login.complete);
        assert!(evidence.by_login.matches.is_empty());
    }

    #[test]
    fn outcomes_keep_their_meaning() {
        let policy = &AddressPolicy::default();
        let error = |status, retry_after| ErrorResponse {
            status,
            scim_type: None,
            retry_after,
        };
        let rejected = |status, retry_at| Outcome::Rejected {
            status,
            scim_type: None,
            retry_at,
        };
        let ended = round_up(Duration::from_millis(99_001));
        assert_eq!(ended, 100);
        for (status, retry_after, expected) in [
            (409, None, None),
            (429, Some(5), Some(105)),
            (429, None, Some(160)),
            (429, Some(u64::MAX), Some(u64::MAX)),
        ] {
            assert_eq!(
                created(
                    policy,
                    CreateOutcome::Rejected(error(status, retry_after)),
                    ended
                ),
                rejected(status, expected)
            );
        }
        assert_eq!(
            created(
                policy,
                CreateOutcome::Uncertain(Uncertainty::Mismatch { id: observed().id }),
                ended
            ),
            Outcome::Uncertain
        );
        assert_eq!(
            updated(policy, UpdateOutcome::Unconfirmed, ended),
            Outcome::Uncertain
        );
        assert_eq!(
            updated(policy, UpdateOutcome::Stale, ended),
            rejected(412, None)
        );
        assert_eq!(
            updated(policy, UpdateOutcome::NotSent, ended),
            Outcome::NotSent
        );
    }
}
