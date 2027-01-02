//! Contract tests for outbound SCIM providers.
//!
//! These establish what a writer can know after a failure, and what it must do. They run against
//! a local HTTPS fixture. The ignored tests in [`live`] repeat them against a real provider. The
//! decisions and measured live results are in `README.md`.

mod ca;
mod client;
mod decision;
mod fixture;
mod golden;
mod live;
mod proxy;
mod suite;
mod tls;
mod transport;

use client::{CreateOutcome, Credential, NewUser, Query, ScimClient};
use decision::{decide, Decision, HoldReason};
use fixture::{Behaviour, Etags, FilterSupport, Fixture, ListFault};
use hyper::StatusCode;
use kanidm_proto::scim_outbound::EmailMode;
use proxy::{Fault, Phase};
use std::{
    path::Path,
    time::{Duration, SystemTime},
};
use suite::{AddressUse, Conflict, Harness, Reassignment, Snapshot};
use tls::TestCa;
use uuid::Uuid;

const STAFF_DOMAIN: &str = "example.org";
const CONSULTING_DOMAIN: &str = "consulting.example.org";

// Frozen K1 vectors. The fixture accepts opaque strings, just like a provider.
const STAFF_EXTERNAL_ID: &str = "0a4550af-9b12-5cc1-841f-60ba20c50cfd";
const CONSULTING_EXTERNAL_ID: &str = "60d7df29-56a5-58ef-815c-dc27c6bd6563";

/// The fixture's clock. The writer's tests in `kanidmd_lib` have another one.
fn now() -> SystemTime {
    SystemTime::now()
}

struct Local {
    fixture: Fixture,
    harness: Harness,
}

/// A destination that uses addresses as logins, and only permits some domains.
async fn local(behaviour: Behaviour) -> Local {
    let domains = vec![STAFF_DOMAIN.to_string(), CONSULTING_DOMAIN.to_string()];
    let suffixes = [STAFF_DOMAIN, CONSULTING_DOMAIN].map(|domain| format!("@{domain}"));
    start(
        Behaviour {
            domains,
            emails_are_aliases: true,
            ..behaviour
        },
        suffixes,
    )
    .await
}

/// A destination that isn't for mail and has no ETags. It is also at the root of its origin, uses
/// lower case attribute names and only returns the location of a new User. Of the features that
/// SCIM makes optional, recovery only needs `externalId` and filters, and suspension only needs
/// PATCH.
async fn local_minimal() -> Local {
    start(
        Behaviour {
            base_path: "",
            etags: Etags::None,
            return_created_user: false,
            lower_case_names: true,
            ..Behaviour::default()
        },
        [".staff".to_string(), ".consulting".to_string()],
    )
    .await
}

async fn start(behaviour: Behaviour, login_suffixes: [String; 2]) -> Local {
    let ca = TestCa::generate();
    let fixture = Fixture::start(&ca, behaviour).await;
    let harness = Harness::new(
        &ca,
        fixture.credential(),
        Some(&ca.certificate_path()),
        login_suffixes,
    )
    .await;
    Local { fixture, harness }
}

fn hold(reason: HoldReason) -> Decision {
    Decision::Hold(reason)
}

fn not_unique() -> Conflict {
    Conflict::Refused {
        status: 409,
        scim_type: Some("uniqueness".to_string()),
    }
}

/// Create a User with a fault, then restart.
async fn restart_after(harness: &Harness, user: &NewUser, fault: Fault) -> decision::Runner {
    let mut runner = harness.runner(user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    harness.proxy.inject(fault);
    assert_eq!(runner.dispatch().await, CreateOutcome::Uncertain);
    harness.restart(user)
}

// The four failures.

#[tokio::test]
async fn connection_refused_permits_retry() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let report = suite::case_connection_refused(&harness, STAFF_EXTERNAL_ID).await;
    let refused = report
        .proxy_log
        .iter()
        .filter(|event| event.phase == Phase::ConnectionRefused);
    assert_eq!(refused.count(), 1);
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

#[tokio::test]
async fn lost_request_is_held() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    suite::case_request_lost(&harness, STAFF_EXTERNAL_ID).await;
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 0);
}

#[tokio::test]
async fn lost_response_links_original() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    suite::case_response_lost(&harness, STAFF_EXTERNAL_ID).await;
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

#[tokio::test]
async fn delayed_commit_is_held_then_linked() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    suite::case_delayed_commit(&harness, STAFF_EXTERNAL_ID).await;
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

#[tokio::test]
async fn process_stop_links_original() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    suite::case_process_stopped(&harness, STAFF_EXTERNAL_ID).await;
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

/// A slow provider delays recovery, but doesn't prevent it.
#[tokio::test]
async fn lost_response_links_original_when_visible() {
    let Local { fixture, harness } = local(Behaviour {
        hidden_lists: 4,
        ..Behaviour::default()
    })
    .await;
    let report = suite::case_response_lost(&harness, STAFF_EXTERNAL_ID).await;
    assert_eq!(report.decisions[0], hold(HoldReason::AttemptOutstanding));
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

/// The two lookups can disagree while a User becomes visible. That isn't a conflict.
#[tokio::test]
async fn inconsistent_lookups_are_repeated() {
    let Local { fixture, harness } = local(Behaviour {
        hidden_lists: 1,
        ..Behaviour::default()
    })
    .await;
    let report = suite::case_response_lost(&harness, STAFF_EXTERNAL_ID).await;
    assert_eq!(report.decisions[0], hold(HoldReason::InconsistentLookups));
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

/// The suite must fail if a provider can't support recovery, rather than accept the hold.
#[tokio::test]
#[should_panic(expected = "Recovery was not demonstrated")]
async fn suite_rejects_unrecoverable_provider() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour {
        report_created: false,
        ..Behaviour::default()
    })
    .await;
    suite::case_response_lost(&harness, STAFF_EXTERNAL_ID).await;
}

// Providers that aren't for mail, or that omit something optional.

/// Recovery and suspension must not depend on addresses or ETags.
#[tokio::test]
async fn minimal_provider_supports_contract() {
    async fn check(case: usize) {
        let Local { fixture, harness } = local_minimal().await;
        assert!(!harness.staff(STAFF_EXTERNAL_ID).login.contains('@'));
        let users = match case {
            0 => suite::case_connection_refused(&harness, STAFF_EXTERNAL_ID).await,
            1 => suite::case_request_lost(&harness, STAFF_EXTERNAL_ID).await,
            2 => suite::case_response_lost(&harness, STAFF_EXTERNAL_ID).await,
            3 => suite::case_delayed_commit(&harness, STAFF_EXTERNAL_ID).await,
            _ => suite::case_process_stopped(&harness, STAFF_EXTERNAL_ID).await,
        }
        .users_at_provider;
        assert_eq!(users.last(), Some(&Some(fixture.count(STAFF_EXTERNAL_ID))));
    }
    tokio::join!(check(0), check(1), check(2), check(3), check(4));

    let Local {
        fixture: _fixture,
        harness,
    } = local_minimal().await;
    suite::check_suspension(&harness).await;
    let report = suite::probe_provider(&harness, EmailMode::Contacts).await;
    assert!(!report.create_returns_etag);
    assert!(!report.create_returns_user);
    assert!(report.create_returns_location);
    assert!(report.stores_external_id);
    assert!(report.inventory_complete);
    assert_eq!(report.duplicate_login, not_unique());
    assert_eq!(report.login_used_as_alias, None);
}

/// Without filters a writer can't look up an assignment, so it must not create anything. This
/// includes a provider that ignores the filter and returns other Users.
#[tokio::test]
async fn missing_filter_support_is_held() {
    for filters in [FilterSupport::Refused, FilterSupport::Ignored] {
        let Local { fixture, harness } = local(Behaviour {
            filters,
            ..Behaviour::default()
        })
        .await;
        fixture.add_local_user("other@example.org", None);
        let user = harness.staff(STAFF_EXTERNAL_ID);
        let (_, decision) = harness.runner(&user).reconcile(true).await;
        assert_eq!(decision, hold(HoldReason::IncompleteLookup), "{filters:?}");
    }
}

/// Nothing reveals an ignored filter while the provider has no Users. The first create is safe
/// anyway, because the whole inventory is empty. The next assignment is held.
#[tokio::test]
async fn ignored_filter_is_found_after_first_user() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour {
        filters: FilterSupport::Ignored,
        ..Behaviour::default()
    })
    .await;
    let mut runner = harness.runner(&harness.staff(STAFF_EXTERNAL_ID));
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    assert!(matches!(
        runner.dispatch().await,
        CreateOutcome::Created { .. }
    ));
    let consulting = harness.consulting(CONSULTING_EXTERNAL_ID);
    let (_, decision) = harness.runner(&consulting).reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::IncompleteLookup));
}

/// `externalId` is optional too. Without it a login alone must not become a link, even after an
/// ordinary response.
#[tokio::test]
async fn missing_external_id_support_is_held() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour {
        store_external_id: false,
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = harness.runner(&user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    assert_eq!(runner.dispatch().await, CreateOutcome::Uncertain);
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::LoginConflict));

    // The probe reports this instead of failing.
    let report = suite::probe_provider(&harness, EmailMode::ManagedAliases).await;
    assert!(!report.stores_external_id);
    assert_eq!(report.external_id_case_sensitive, None);
    assert!(matches!(
        report.duplicate_external_id,
        Conflict::Unknown {
            status: Some(201),
            ..
        }
    ));
}

// Evidence that must not be enough.

/// The hold in the delayed case matters. This is what happens if a writer retries instead, after
/// the login changed. Only the login has to be unique.
#[tokio::test]
async fn retry_during_delay_creates_duplicate() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::DelayRequest).await;

    // Ignore the hold.
    let renamed = harness.staff(STAFF_EXTERNAL_ID);
    let retried = harness.writer.create(&renamed, Uuid::new_v4()).await;
    assert!(matches!(retried, CreateOutcome::Created { .. }));
    assert_eq!(harness.proxy.release_delayed().await, StatusCode::CREATED);

    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 2);
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::MultipleMatches));
}

/// A provider that is slow to show new Users looks the same as an outstanding request.
#[tokio::test]
async fn invisible_user_is_held_then_linked() {
    let Local { fixture, harness } = local(Behaviour {
        // One lookup by `externalId` and one by login.
        hidden_lists: 2,
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;

    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::AttemptOutstanding));
    let (_, decision) = runner.reconcile(true).await;
    assert!(matches!(decision, Decision::Link { .. }));
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

/// A User must be linked after eligibility ends, so that it can be suspended.
#[tokio::test]
async fn lost_response_links_without_eligibility() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;
    let (_, decision) = runner.reconcile(false).await;
    assert!(matches!(decision, Decision::Link { .. }));
}

#[tokio::test]
async fn unproven_ownership_is_held() {
    let Local { fixture, harness } = local(Behaviour {
        report_created: false,
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;

    // The provider doesn't show when it created the User.
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::OwnershipUnproven));
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
    assert_eq!(harness.proxy.forwarded_creates().len(), 1);

    // It is sufficient when it does.
    fixture.set_behaviour(|behaviour| behaviour.report_created = true);
    let (mut evidence, decision) = runner.reconcile(true).await;
    assert!(matches!(decision, Decision::Link { .. }));

    // A User from before the first lookup isn't from this intent. Rounding can make it seem up
    // to a second newer.
    let absent_at = runner.intent().absent_at.expect("No lookup was recorded");
    for created in [absent_at - 1, absent_at, absent_at + 1] {
        evidence.by_external_id.matches[0].created = Some(created);
        assert_eq!(
            decide(runner.intent(), &evidence),
            hold(HoldReason::OwnershipUnproven)
        );
    }
}

/// The first lookup can miss a User that already exists. Its age must reveal it later.
#[tokio::test]
async fn hidden_existing_user_is_held() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let id = fixture.add_local_user(&user.login, Some(STAFF_EXTERNAL_ID));
    fixture.hide(&id, 2);
    let mut runner = restart_after(&harness, &user, Fault::LoseRequest).await;
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::OwnershipUnproven));
}

/// The writer's own User must be recognised, although rounding makes the lookup seem later.
#[tokio::test]
async fn rounded_date_permits_recovery() {
    let Local { fixture, harness } = local(Behaviour {
        round_date_up: true,
        ..Behaviour::default()
    })
    .await;
    suite::case_response_lost(&harness, STAFF_EXTERNAL_ID).await;
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
}

/// The desired login can change while an attempt is uncertain. The User still has the old one.
#[tokio::test]
async fn changed_login_links_original() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;
    let renamed = harness.staff(STAFF_EXTERNAL_ID);
    // This must not matter until the original is linked.
    fixture.add_local_user(&renamed.login, None);
    runner.revise(renamed);
    let (_, decision) = harness.restart(&user).reconcile(true).await;
    assert!(matches!(decision, Decision::Link { .. }));
}

/// A User can change between the two lookups. The first one must not decide alone.
#[tokio::test]
async fn changed_user_is_held() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;
    let (evidence, decision) = runner.reconcile(true).await;
    assert!(matches!(decision, Decision::Link { .. }));

    let mut changed = evidence.clone();
    changed.by_login.matches[0].external_id = Some("other".to_string());
    let mut renamed = evidence;
    renamed.by_external_id.matches[0].user_name = "other@example.org".to_string();
    for evidence in [changed, renamed] {
        assert_eq!(
            decide(runner.intent(), &evidence),
            hold(HoldReason::InconsistentLookups)
        );
    }
}

/// A provider may only return the location of a new User. If that can't be read yet, then a later
/// read still confirms it, even without a creation time.
#[tokio::test]
async fn unverified_create_is_confirmed_later() {
    let Local { fixture, harness } = local(Behaviour {
        return_created_user: false,
        report_created: false,
        fail_reads: true,
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = harness.runner(&user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    assert!(matches!(
        runner.dispatch().await,
        CreateOutcome::Unverified { .. }
    ));
    let mut runner = harness.restart(&user);
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::OwnershipUnproven));

    fixture.set_behaviour(|behaviour| behaviour.fail_reads = false);
    let (_, decision) = runner.reconcile(true).await;
    assert!(matches!(decision, Decision::Link { .. }));
}

/// The proxy must not hide that the provider has no `Date`.
#[tokio::test]
async fn missing_date_is_held() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour {
        report_date: false,
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;
    assert_eq!(runner.intent().absent_at, None);
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::OwnershipUnproven));
}

/// This is an accepted limit and not a requirement. No SCIM attribute identifies the attempt, so
/// a client that shares this one's provisioning domain can create a User that looks the same.
#[tokio::test]
async fn independent_create_is_indistinguishable() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseRequest).await;
    let id = fixture.add_local_user(&user.login, Some(STAFF_EXTERNAL_ID));
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, Decision::Link { id });
}

/// A refused request must not be repeated until its cause is corrected. The lookups can't show
/// that.
#[tokio::test]
async fn refused_request_is_held() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let mut user = harness.staff(STAFF_EXTERNAL_ID);
    user.aliases = vec!["taken@example.org".to_string()];
    fixture.add_local_user("taken@example.org", Some("other"));
    let mut runner = harness.runner(&user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    let refused = CreateOutcome::Rejected {
        status: 409,
        scim_type: Some("uniqueness".to_string()),
        retry_after: None,
    };
    assert_eq!(runner.dispatch().await, refused);
    fixture.remove("other");
    let mut runner = harness.restart(&user);
    assert_eq!(runner.reconcile(true).await.1, hold(HoldReason::Refused));

    runner.revise(user.clone());
    let mut runner = harness.restart(&user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    let CreateOutcome::Created { id } = runner.dispatch().await else {
        panic!("Failed to create user");
    };
    assert_eq!(runner.reconcile(true).await.1, Decision::Link { id });
}

/// A rate limit is temporary, but the provider decides for how long. A restart must not forget it.
#[tokio::test]
async fn rate_limit_is_held_until_it_ends() {
    let Local { fixture, harness } = local(Behaviour {
        rate_limit: Some(120),
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = harness.runner(&user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    let limited = CreateOutcome::Rejected {
        status: 429,
        scim_type: None,
        retry_after: Some(120),
    };
    assert_eq!(runner.dispatch().await, limited);
    fixture.set_behaviour(|behaviour| behaviour.rate_limit = None);

    let mut runner = harness.restart(&user);
    let (mut evidence, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::RateLimited));
    let retry_at = runner.intent().attempts[0].retry_at.expect("No limit");
    evidence.now = retry_at - 1;
    assert_eq!(
        decide(runner.intent(), &evidence),
        hold(HoldReason::RateLimited)
    );
    evidence.now = retry_at;
    assert_eq!(decide(runner.intent(), &evidence), Decision::Retry);
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 0);
}

/// A matching `externalId` without an intent isn't ownership. This is a handover that lost both.
#[tokio::test]
async fn matching_external_id_without_intent_is_held() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    fixture.add_local_user(&user.login, Some(STAFF_EXTERNAL_ID));
    let (_, decision) = harness.runner(&user).reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::OwnershipUnproven));
}

#[tokio::test]
async fn existing_login_is_held() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    fixture.add_local_user(&user.login, None);
    let (_, decision) = harness.runner(&user).reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::LoginConflict));

    // The provider's own refusal is definite.
    let outcome = harness.writer.create(&user, Uuid::new_v4()).await;
    assert!(matches!(
        outcome,
        CreateOutcome::Rejected { status: 409, .. }
    ));
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 0);
}

#[tokio::test]
async fn duplicate_external_id_is_held() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;
    fixture.add_local_user("other@example.org", Some(STAFF_EXTERNAL_ID));
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::MultipleMatches));
}

/// An incomplete lookup must not look like absence, or like a single match.
#[tokio::test]
async fn incomplete_lookup_is_held() {
    for (fault, limit) in [
        (ListFault::ShortAfter(0), 0),
        (ListFault::ErrorAfter(0), 0),
        (ListFault::ShortAfter(1), 1),
        (ListFault::ErrorAfter(1), 1),
    ] {
        let Local { fixture, harness } = local(Behaviour::default()).await;
        let user = harness.staff(STAFF_EXTERNAL_ID);
        let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;
        fixture.add_local_user("other@example.org", Some(STAFF_EXTERNAL_ID));
        fixture.set_behaviour(|behaviour| behaviour.list_fault = Some(fault));

        let (evidence, decision) = runner.reconcile(true).await;
        assert_eq!(evidence.by_external_id.matches.len(), limit, "{fault:?}");
        assert!(!evidence.by_external_id.complete, "{fault:?}");
        assert_eq!(decision, hold(HoldReason::IncompleteLookup), "{fault:?}");

        // The same applies to an inventory.
        let inventory = harness.direct.lookup(Query::All, 1).await;
        assert!(!inventory.complete, "{fault:?}");
    }
}

/// A response that isn't a valid empty list must not permit a create.
#[tokio::test]
async fn malformed_lookup_is_held() {
    for fault in [
        ListFault::Malformed,
        ListFault::NoSchema,
        ListFault::WrongSchema,
        ListFault::AlwaysCached,
    ] {
        let Local { harness, fixture } = local(Behaviour {
            list_fault: Some(fault),
            ..Behaviour::default()
        })
        .await;
        let user = harness.staff(STAFF_EXTERNAL_ID);
        let mut runner = harness.runner(&user);
        let (_, decision) = runner.reconcile(true).await;
        assert_eq!(decision, hold(HoldReason::IncompleteLookup), "{fault:?}");
        fixture.set_behaviour(|behaviour| behaviour.list_fault = None);
        assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    }
}

/// Names that only differ in case are the same one, so a list with both is ambiguous. It must not
/// hide a User.
#[tokio::test]
async fn repeated_names_are_held() {
    let Local { fixture, harness } = local(Behaviour {
        list_fault: Some(ListFault::RepeatedNames),
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    fixture.add_local_user(&user.login, None);
    let (_, decision) = harness.runner(&user).reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::IncompleteLookup));
}

/// A cached lookup can hide a User that already exists, so the client must avoid caches.
#[tokio::test]
async fn lookups_avoid_caches() {
    let Local { fixture, harness } = local(Behaviour {
        list_fault: Some(ListFault::Cached),
        ..Behaviour::default()
    })
    .await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    fixture.add_local_user(&user.login, None);
    let (_, decision) = harness.runner(&user).reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::LoginConflict));
}

/// SCIM ignores the case of logins, and not only for ASCII letters.
#[tokio::test]
async fn logins_ignore_unicode_case() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let id = fixture.add_local_user("élodie@example.org", None);
    let query = Query::UserName("ÉLODIE@example.org");
    let lookup = harness.writer.lookup(query, 10).await;
    assert!(lookup.complete);
    assert_eq!(lookup.matches[0].id, id);
}

/// A stalled connection never sent anything. A stalled response could follow a commit.
#[tokio::test]
async fn timeouts_have_different_outcomes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to listen");
    let port = listener.local_addr().expect("Invalid address").port();
    let endpoint = format!("https://localhost:{port}/scim/v2");
    let credential = Credential::bind(endpoint.parse().expect("Invalid URL"), "token".to_string());
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    harness.proxy.inject(Fault::StallResponse);
    let stalled = ScimClient::new(credential, None);
    let outcomes = tokio::join!(
        stalled.create(&user, Uuid::new_v4()),
        harness.writer.create(&user, Uuid::new_v4())
    );
    assert_eq!(outcomes, (CreateOutcome::NotSent, CreateOutcome::Uncertain));
}

/// `Retry-After` can be a date. Neither that nor the saved deadline has fractions.
#[test]
fn retry_after_never_ends_early() {
    let now = time::OffsetDateTime::from_unix_timestamp(1_750_000_000).expect("Invalid time")
        + Duration::from_millis(750);
    let date = "Sun, 15 Jun 2025 15:06:42 GMT";
    assert_eq!(client::parse_retry_after(date, now), Some(2));
    assert_eq!(client::parse_retry_after("120", now), Some(120));
    let past = "Sun, 15 Jun 2025 15:06:00 GMT";
    assert_eq!(client::parse_retry_after(past, now), Some(0));

    assert_eq!(decision::retry_deadline(Duration::from_millis(900), 1), 2);
    assert_eq!(decision::retry_deadline(Duration::from_secs(1), 1), 2);
}

/// SCIM defines no order for the results, so a different one isn't a change.
#[tokio::test]
async fn reordered_inventory_is_complete() {
    let Local { fixture, harness } = local(Behaviour {
        list_fault: Some(ListFault::Reordered),
        ..Behaviour::default()
    })
    .await;
    let mut ids: Vec<_> = ["a", "b", "c"]
        .iter()
        .map(|name| fixture.add_local_user(&format!("{name}@example.org"), None))
        .collect();
    let inventory = harness.direct.lookup(Query::All, 1).await;
    assert!(suite::shows_all(&inventory, &ids));

    // A consistent inventory can still miss a User that is known to exist.
    fixture.hide(&ids[1], usize::MAX);
    let inventory = harness.direct.lookup(Query::All, 1).await;
    assert!(inventory.complete);
    assert!(!suite::shows_all(&inventory, &ids));
    ids.remove(1);
    assert!(suite::shows_all(&inventory, &ids));
}

/// Attribute names and operators ignore case in a filter, but an `externalId` doesn't.
#[tokio::test]
async fn filters_ignore_case_of_names() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    fixture.add_local_user("sam@example.org", Some("Exact"));
    for (filter, count) in [
        ("Username Eq \"SAM@example.org\"", 1),
        ("EXTERNALID eq \"Exact\"", 1),
        ("externalId eq \"exact\"", 0),
    ] {
        assert_eq!(harness.direct.count_matches(filter).await, Some(count));
    }
}

/// Changes between pages can hide a User without changing the total.
#[tokio::test]
async fn inconsistent_inventory_is_incomplete() {
    for fault in [ListFault::ReplaceFirst, ListFault::WrongStart] {
        let Local { fixture, harness } = local(Behaviour::default()).await;
        for name in ["a", "b", "c"] {
            fixture.add_local_user(&format!("{name}@example.org"), None);
        }
        assert!(harness.direct.lookup(Query::All, 1).await.complete);
        fixture.set_behaviour(|behaviour| behaviour.list_fault = Some(fault));
        let inventory = harness.direct.lookup(Query::All, 1).await;
        assert!(!inventory.complete, "{fault:?}");
    }
}

/// A confirmed User that disappears must not be created again.
#[tokio::test]
async fn missing_linked_user_is_held() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = harness.runner(&user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    assert!(matches!(
        runner.dispatch().await,
        CreateOutcome::Created { .. }
    ));
    fixture.remove(STAFF_EXTERNAL_ID);
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::LinkedUserMissing));

    // Another User with the same identifiers isn't a substitute.
    fixture.add_local_user(&user.login, Some(STAFF_EXTERNAL_ID));
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::LinkedUserMissing));
}

/// A gateway error doesn't show whether the provider applied the request.
#[tokio::test]
async fn gateway_error_is_uncertain() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = harness.runner(&user);
    assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
    fixture.stop().await;
    let reply = harness
        .writer
        .post_user(&user, Uuid::new_v4())
        .await
        .expect("Failed to reach the proxy");
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert_eq!(runner.dispatch().await, CreateOutcome::Uncertain);
    let (_, decision) = runner.reconcile(true).await;
    assert_eq!(decision, hold(HoldReason::IncompleteLookup));
}

// The provider's behaviour.

#[tokio::test]
async fn sam_has_two_independent_users() {
    use kanidmd_lib::idm::scim_outbound::assignment_id;
    use uuid::uuid;

    let destination = uuid!("20b251c4-f496-4b05-9429-71296e73ce05");
    let sam = uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d");
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let mut ids = Vec::new();
    for (rule, user) in [
        (
            uuid!("67c8ce9e-3668-4a84-9f9e-7164b0c877db"),
            harness.staff(STAFF_EXTERNAL_ID),
        ),
        (
            uuid!("aeeb55b3-9dee-4222-8103-1acaf381a4fd"),
            harness.consulting(CONSULTING_EXTERNAL_ID),
        ),
    ] {
        let expected = assignment_id(destination, sam, rule).to_string();
        assert_eq!(user.external_id, expected);
        let mut runner = harness.runner(&user);
        assert_eq!(runner.reconcile(true).await.1, Decision::Retry);
        let CreateOutcome::Created { id } = runner.dispatch().await else {
            panic!("Failed to create user");
        };
        let (_, decision) = harness.restart(&user).reconcile(true).await;
        assert_eq!(decision, Decision::Link { id: id.clone() });
        let observed = harness.writer.get(&id).await.user.expect("Missing User");
        assert_eq!(observed.external_id.as_deref(), Some(expected.as_str()));
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1]);
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 1);
    assert_eq!(fixture.count(CONSULTING_EXTERNAL_ID), 1);
}

/// The probe must report differences between providers, as this is its purpose in live runs.
#[tokio::test]
async fn probe_reports_provider_behaviour() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour::default()).await;
    let report = suite::probe_provider(&harness, EmailMode::ManagedAliases).await;
    assert_eq!(
        report,
        suite::ProviderReport {
            create_returns_user: true,
            stores_external_id: true,
            create_returns_etag: true,
            create_returns_location: true,
            reports_created: true,
            reports_date: true,
            read_after_write: true,
            external_id_case_sensitive: Some(true),
            external_id_prefix_matches: Some(false),
            duplicate_login: not_unique(),
            duplicate_external_id: Conflict::Accepted,
            login_used_as_alias: Some(not_unique()),
            alias_used_as_login: Some(not_unique()),
            unsupported_filter_status: 400,
            inventory_complete: true,
            inventory_pages: 2,
        }
    );

    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour {
        unique_aliases: false,
        unique_external_id: true,
        hidden_lists: 1,
        report_created: false,
        ..Behaviour::default()
    })
    .await;
    let report = suite::probe_provider(&harness, EmailMode::ManagedAliases).await;
    assert!(!report.read_after_write);
    assert!(!report.reports_created);
    assert_eq!(report.external_id_case_sensitive, Some(true));
    assert_eq!(report.duplicate_login, not_unique());
    assert_eq!(report.duplicate_external_id, not_unique());
    assert_eq!(report.login_used_as_alias, Some(Conflict::Accepted));
    assert_eq!(report.alias_used_as_login, Some(Conflict::Accepted));

    // A successful response doesn't show that the provider accepted a conflict, if it ignored the
    // alias.
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour {
        store_aliases: false,
        ..Behaviour::default()
    })
    .await;
    let report = suite::probe_provider(&harness, EmailMode::ManagedAliases).await;
    for conflict in [report.login_used_as_alias, report.alias_used_as_login] {
        assert!(matches!(
            conflict,
            Some(Conflict::Unknown {
                status: Some(201),
                ..
            })
        ));
    }
}

#[tokio::test]
async fn provider_probe_leaves_contacts_unmanaged_for_email_logins() {
    let domains = [STAFF_DOMAIN, CONSULTING_DOMAIN];
    let Local {
        fixture: _fixture,
        harness,
    } = start(
        Behaviour {
            domains: domains.map(str::to_owned).into(),
            ..Behaviour::default()
        },
        domains.map(|domain| format!("@{domain}")),
    )
    .await;

    let report = suite::probe_provider(&harness, EmailMode::Contacts).await;
    assert!(report.stores_external_id && report.inventory_complete);
    assert_eq!(report.duplicate_login, not_unique());
    assert_eq!(report.login_used_as_alias, None);
    assert_eq!(report.alias_used_as_login, None);

    let inventory = harness.direct.lookup(Query::All, 100).await;
    assert!(inventory.complete && !inventory.matches.is_empty());
    assert!(inventory.matches.iter().all(|user| {
        user.user_name.contains('@') && user.aliases.is_empty() && !user.lists_primary
    }));
}

#[tokio::test]
async fn managed_alias_probe_refuses_invalid_login_before_create() {
    for suffix in ["-staff", "@invalid_domain", ".@example.org"] {
        let Local {
            fixture: _fixture,
            harness,
        } = start(
            Behaviour::default(),
            [suffix.to_string(), "@example.org".to_string()],
        )
        .await;
        let observer = harness.direct.clone();
        let result = tokio::spawn(async move {
            suite::probe_provider(&harness, EmailMode::ManagedAliases).await
        })
        .await;
        let panic = result
            .expect_err("The managed alias probe accepted an invalid login")
            .try_into_panic()
            .expect("The managed alias probe stopped without reporting invalid configuration");
        assert!(panic
            .downcast_ref::<&str>()
            .is_some_and(|message| message.contains("SCIM_LIVE_STAFF_SUFFIX")));
        let inventory = observer.lookup(Query::All, 100).await;
        assert!(inventory.complete && inventory.matches.is_empty());
    }
}

/// An inventory includes accounts that SCIM didn't create. They have no `externalId`.
#[tokio::test]
async fn inventory_includes_local_accounts() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let local_id = fixture.add_local_user("finance@example.org", None);
    for user in [
        harness.staff(STAFF_EXTERNAL_ID),
        harness.consulting(CONSULTING_EXTERNAL_ID),
    ] {
        harness.writer.create(&user, Uuid::new_v4()).await;
    }
    let inventory = harness.writer.lookup(Query::All, 1).await;
    assert!(inventory.complete);
    assert_eq!(inventory.pages, 3);
    let unmanaged: Vec<_> = inventory
        .matches
        .iter()
        .filter(|user| user.external_id.is_none())
        .map(|user| &user.id)
        .collect();
    assert_eq!(unmanaged, [&local_id]);
}

#[tokio::test]
async fn alias_removal_preserves_concurrent_edit() {
    // The version in the body is optional. The header is what protects the update.
    for (report_meta_version, etags) in [
        (true, Etags::Strong),
        (false, Etags::Strong),
        (true, Etags::Weak),
    ] {
        let Local { fixture, harness } = local(Behaviour {
            report_meta_version,
            etags,
            ..Behaviour::default()
        })
        .await;
        suite::check_alias_removal(&harness, |id, alias| {
            fixture.add_local_alias(&id, &alias);
            std::future::ready(())
        })
        .await;
    }
}

/// In `If-Match`, `*` would match any version.
#[test]
fn only_entity_tags_are_validators() {
    for (value, valid) in [
        ("\"1\"", true),
        ("W/\"1\"", true),
        ("*", false),
        ("\"1\", \"2\"", false),
        ("1", false),
        ("\"", false),
        ("", false),
    ] {
        assert_eq!(client::is_entity_tag(value), valid, "{value}");
    }
}

/// Returning ETags doesn't mean that updates can use them.
#[tokio::test]
#[should_panic(expected = "A fresh ETag was refused")]
async fn suite_rejects_etags_only_for_reads() {
    let Local { fixture, harness } = local(Behaviour {
        etags: Etags::WeakReadOnly,
        ..Behaviour::default()
    })
    .await;
    suite::check_alias_removal(&harness, |id, alias| {
        fixture.add_local_alias(&id, &alias);
        std::future::ready(())
    })
    .await;
}

/// SCIM compares addresses without regard to case.
#[tokio::test]
async fn alias_removal_ignores_case() {
    let Local {
        fixture: _fixture,
        harness,
    } = local(Behaviour::default()).await;
    let mut user = harness.staff(STAFF_EXTERNAL_ID);
    user.aliases = vec![
        "S.Smith@example.org".to_string(),
        "sam2@example.org".to_string(),
    ];
    let created = harness.create(&user).await;
    let reply = harness
        .writer
        .patch(
            &created.id,
            None,
            suite::remove_alias("s.smith@example.org"),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let after = harness.read(&created.id).await;
    assert_eq!(after.aliases, ["sam2@example.org".to_string()].into());
    assert!(after.lists_primary);
}

#[tokio::test]
async fn suspended_primary_cannot_be_an_alias() {
    let local = local(Behaviour::default()).await;
    suite::check_suspended_primary(&local.harness).await;
}

#[tokio::test]
#[should_panic(expected = "Expected a conflict with the suspended primary")]
async fn suite_rejects_reuse_of_suspended_primary() {
    let local = local(Behaviour {
        unique_aliases: false,
        ..Behaviour::default()
    })
    .await;
    suite::check_suspended_primary(&local.harness).await;
}

#[tokio::test]
async fn former_primary_after_admin_rename() {
    for usage in [AddressUse::Alias, AddressUse::Primary] {
        for expected in [
            Reassignment::Denied,
            Reassignment::Reused,
            Reassignment::Inconclusive,
        ] {
            let Local { fixture, harness } = local(Behaviour::default()).await;
            let observed = suite::probe_former_primary(&harness, usage, |staff, replacement| {
                fixture.rename(&staff.id, &replacement, staff.external_id.as_deref());
                match expected {
                    Reassignment::Denied => fixture.reserve_login(&staff.user_name),
                    Reassignment::Reused => {}
                    Reassignment::Inconclusive => harness.proxy.inject(Fault::FailUpdate),
                }
                std::future::ready(())
            })
            .await;
            assert_eq!(observed, expected, "Former primary as {usage:?}");
        }
    }
}

#[tokio::test]
#[should_panic(expected = "administrator edit did not release")]
async fn former_primary_retained_as_alias_is_inconclusive() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    suite::probe_former_primary(&harness, AddressUse::Alias, |staff, replacement| {
        fixture.rename(&staff.id, &replacement, staff.external_id.as_deref());
        fixture.add_local_alias(&staff.id, &staff.user_name);
        std::future::ready(())
    })
    .await;
}

#[tokio::test]
#[should_panic(expected = "cannot establish that the former address has left")]
async fn former_primary_claimed_by_a_third_user_is_inconclusive() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    suite::probe_former_primary(&harness, AddressUse::Primary, |staff, replacement| {
        fixture.rename(&staff.id, &replacement, staff.external_id.as_deref());
        let third = fixture.add_local_user("third@example.org", None);
        fixture.add_local_alias(&third, &staff.user_name);
        std::future::ready(())
    })
    .await;
}

/// If a hold is invisible then reactivating the User would lift it.
#[tokio::test]
async fn independent_hold_may_be_invisible() {
    for hold_changes_version in [false, true] {
        let Local { fixture, harness } = local(Behaviour {
            hold_changes_version,
            ..Behaviour::default()
        })
        .await;
        let (staff, _) = suite::check_suspension(&harness).await;
        let id = staff.id;
        let suspended = Snapshot::read(&harness.writer, &id).await;
        fixture.hold(&id);
        let held = Snapshot::read(&harness.writer, &id).await;
        let changes = suspended.changes(&held);
        if hold_changes_version {
            assert_eq!(changes, ["ETag".to_string(), "meta".to_string()].into());
        } else {
            assert!(changes.is_empty());
        }

        // The version from the writer's own suspension protects a hold only if it changed.
        let reply = harness
            .writer
            .patch(&id, suspended.etag.as_deref(), suite::set_active(true))
            .await;
        let (status, active) = if hold_changes_version {
            (StatusCode::PRECONDITION_FAILED, false)
        } else {
            (StatusCode::OK, true)
        };
        assert_eq!(reply.status, status);
        assert_eq!(harness.read(&id).await.active, Some(active));
    }
}

// The harness itself.

#[tokio::test]
async fn credentials_stay_with_their_endpoint() {
    let secret = "synthetic-secret";
    let endpoint = "https://localhost:8443/scim/v2";
    let credential = Credential::bind(endpoint.parse().expect("Invalid URL"), secret.to_string());
    for (url, approved) in [
        ("https://localhost:8443/scim/v2/Users?count=1", true),
        ("https://localhost:8443/scim/v2/../v1/Users", false),
        ("https://localhost:8443/scim/v2/Users/a%2Fb", true),
        (
            "https://localhost:8443/scim/v2/Users/..%2F..%2F..%2Fv1",
            false,
        ),
        (
            "https://localhost:8443/scim/v2/Users/%2e%2E%5c..%5cv1",
            false,
        ),
        ("https://localhost:8443/scim/v20/Users", false),
        ("https://localhost:8444/scim/v2/Users", false),
        ("https://localhost/scim/v2/Users", false),
        ("http://localhost:8443/scim/v2/Users", false),
        ("https://localhost.example.org:8443/scim/v2/Users", false),
    ] {
        let url = url.parse().expect("Invalid URL");
        assert_eq!(
            credential.authorization_for(&url).is_some(),
            approved,
            "{url}"
        );
    }
    assert!(!format!("{credential:?}").contains(secret));

    // An endpoint can also be a whole origin.
    let root = Credential::bind(
        "https://localhost:8443".parse().expect("Invalid URL"),
        secret.to_string(),
    );
    assert_eq!(root.url("/Users").as_str(), "https://localhost:8443/Users");
    for (url, approved) in [
        ("https://localhost:8443/Users", true),
        ("https://localhost:8444/Users", false),
    ] {
        let url = url.parse().expect("Invalid URL");
        assert_eq!(root.authorization_for(&url).is_some(), approved, "{url}");
    }

    // The proxy and provider don't accept each other's credential.
    let ca = TestCa::generate();
    let ca_path = ca.certificate_path();
    let fixture = Fixture::start(&ca, Behaviour::default()).await;
    let proxy = proxy::FaultProxy::start(&ca, fixture.credential(), Some(&ca_path)).await;
    let user = NewUser {
        external_id: STAFF_EXTERNAL_ID.to_string(),
        login: "sam@example.org".to_string(),
        display_name: "Sam Smith".to_string(),
        aliases: Vec::new(),
    };
    for (endpoint, token) in [
        (proxy.credential(), fixture.credential()),
        (fixture.credential(), proxy.credential()),
    ] {
        let swapped = Credential::bind(endpoint.endpoint().clone(), token.expose().to_string());
        let client = ScimClient::new(swapped, Some(&ca_path));
        assert_eq!(
            client.create(&user, Uuid::new_v4()).await,
            CreateOutcome::Rejected {
                status: 401,
                scim_type: None,
                retry_after: None,
            }
        );
    }
    assert_eq!(fixture.count(STAFF_EXTERNAL_ID), 0);

    // The certificate must be trusted.
    let other_ca = TestCa::generate();
    assert_untrusted(
        fixture.credential(),
        Some(&other_ca.certificate_path()),
        &user,
    )
    .await;
    assert_untrusted(fixture.credential(), None, &user).await;
}

async fn assert_untrusted(credential: Credential, ca: Option<&Path>, user: &NewUser) {
    let outcome = ScimClient::new(credential, ca)
        .create(user, Uuid::new_v4())
        .await;
    assert_eq!(outcome, CreateOutcome::NotSent);
}

/// The log identifies requests and resources, without what they contain.
#[tokio::test]
async fn proxy_log_has_no_contents() {
    let Local { fixture, harness } = local(Behaviour::default()).await;
    let user = harness.staff(STAFF_EXTERNAL_ID);
    let mut runner = restart_after(&harness, &user, Fault::LoseResponse).await;
    runner.reconcile(true).await;

    let events = harness.proxy.events();
    let correlation_id = runner.intent().attempts[0].correlation_id;
    let phases: Vec<_> = events
        .iter()
        .filter(|event| event.correlation_id == Some(correlation_id))
        .map(|event| (event.phase, event.status))
        .collect();
    assert_eq!(
        phases,
        [
            (Phase::Forwarded, Some(201)),
            (Phase::ResponseLost, Some(201))
        ]
    );

    let log = serde_json::to_string(&events).expect("Failed to encode log");
    for private in [
        user.login.as_str(),
        user.display_name.as_str(),
        user.external_id.as_str(),
        "Bearer",
        fixture.credential().expose(),
        harness.proxy.credential().expose(),
    ] {
        assert!(!log.contains(private));
    }
}
