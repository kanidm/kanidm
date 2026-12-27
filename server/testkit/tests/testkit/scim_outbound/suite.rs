//! Contract checks that run unchanged against the fixture and a live provider.
//!
//! Every check prints what it observed before it asserts anything, so that a provider which can't
//! support recovery still leaves a result. Output has statuses, counts and resource IDs. It must
//! not contain credentials, addresses or names.

use super::{
    client::{
        same_ignoring_case, CreateOutcome, Credential, Lookup, NewUser, ObservedUser, Query, Reply,
        ScimClient,
    },
    decision::{Decision, HoldReason, Runner},
    proxy::{Event, Fault, FaultProxy},
    tls::TestCa,
};
use hyper::StatusCode;
use kanidm_proto::scim_outbound::EmailMode;
use kanidmd_lib::value::VALIDATE_EMAIL_RE;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::TempDir;
use tokio::time::Instant;
use url::Url;
use uuid::Uuid;

/// Small enough that the probe's inventory has several pages.
const SMALL_PAGE_SIZE: usize = 2;
const PAGE_SIZE: usize = 100;
const STALL_TIMEOUT: Duration = Duration::from_secs(20);
/// How long to wait for a provider to show a User that it has created.
const VISIBILITY_TIMEOUT: Duration = Duration::from_secs(10);
const VISIBILITY_INTERVAL: Duration = Duration::from_millis(200);

/// A provider behind the fault proxy.
pub struct Harness {
    pub proxy: FaultProxy,
    /// What a writer uses.
    pub writer: ScimClient,
    /// Bypasses the proxy, to establish what really happened.
    pub direct: ScimClient,
    /// How logins end for the Staff and Consulting rules. These are domains, such as
    /// `@example.org`, only if the destination uses addresses as logins.
    pub login_suffixes: [String; 2],
    state: TempDir,
}

/// What a failure case showed. The two sides are recorded separately on purpose.
#[derive(Debug, Serialize)]
pub struct CaseReport {
    pub case: &'static str,
    /// Known only to the test. The number of Users, or nothing if it couldn't be established.
    pub users_at_provider: Vec<Option<usize>>,
    /// What the writer learnt from its own create requests.
    pub writer_outcomes: Vec<CreateOutcome>,
    /// The writer's decisions, without repetitions.
    pub decisions: Vec<Decision>,
    pub proxy_log: Vec<Event>,
}

impl CaseReport {
    fn assert_users(&self, expected: &[usize]) {
        let expected: Vec<_> = expected.iter().copied().map(Some).collect();
        assert_eq!(self.users_at_provider, expected, "Unexpected Users");
    }
}

impl Harness {
    pub async fn new(
        ca: &TestCa,
        provider: Credential,
        provider_ca: Option<&Path>,
        login_suffixes: [String; 2],
    ) -> Self {
        let proxy = FaultProxy::start(ca, provider.clone(), provider_ca).await;
        Harness {
            writer: ScimClient::new(proxy.credential(), Some(&ca.certificate_path())),
            direct: ScimClient::new(provider, provider_ca),
            proxy,
            login_suffixes,
            state: tempfile::tempdir().expect("Failed to create directory"),
        }
    }

    /// Sam's Staff account. Logins are unique so that a live provider can be used again.
    pub fn staff(&self, external_id: &str) -> NewUser {
        self.sam(external_id, 0)
    }

    /// Sam's Consulting account.
    pub fn consulting(&self, external_id: &str) -> NewUser {
        self.sam(external_id, 1)
    }

    fn sam(&self, external_id: &str, rule: usize) -> NewUser {
        NewUser {
            external_id: external_id.to_string(),
            login: format!(
                "sam-{}{}",
                Uuid::new_v4().simple(),
                self.login_suffixes[rule]
            ),
            display_name: "Sam Smith".to_string(),
            aliases: Vec::new(),
        }
    }

    fn intent_path(&self, user: &NewUser) -> PathBuf {
        self.state.path().join(format!("{}.json", user.login))
    }

    pub fn runner(&self, user: &NewUser) -> Runner {
        Runner::new(self.writer.clone(), self.intent_path(user), user.clone())
    }

    /// Continue with only what the previous runner saved.
    pub fn restart(&self, user: &NewUser) -> Runner {
        Runner::restart(self.writer.clone(), self.intent_path(user))
    }

    /// How many Users the provider really has for an assignment.
    ///
    /// The writer relies on filtered lookups, so this doesn't. It reads the whole inventory. If
    /// that never shows a User that the provider created through the proxy, then it can't be
    /// trusted to count the others.
    pub async fn users_at_provider(&self, external_id: &str) -> Option<usize> {
        let created = self.created_ids();
        let deadline = Instant::now() + VISIBILITY_TIMEOUT;
        loop {
            let inventory = self.direct.lookup(Query::All, PAGE_SIZE).await;
            if shows_all(&inventory, &created) {
                let users = inventory.matches.iter();
                return Some(
                    users
                        .filter(|user| user.external_id.as_deref() == Some(external_id))
                        .count(),
                );
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(VISIBILITY_INTERVAL).await;
        }
    }

    /// The Users that the provider returned to the proxy.
    fn created_ids(&self) -> Vec<String> {
        self.proxy
            .forwarded_creates()
            .into_iter()
            .filter(|event| event.status == Some(StatusCode::CREATED.as_u16()))
            .filter_map(|event| event.resource_id)
            .collect()
    }

    /// The decision to link the only User that was created through the proxy.
    fn link_to_original(&self) -> Decision {
        assert_eq!(
            self.proxy.forwarded_creates().len(),
            1,
            "Expected one create request"
        );
        let id = self.created_ids().pop().expect("No User was created");
        Decision::Link { id }
    }

    pub async fn create(&self, user: &NewUser) -> ObservedUser {
        let reply = self
            .direct
            .post_user(user, Uuid::new_v4())
            .await
            .expect("Failed to create user");
        assert_eq!(reply.status, StatusCode::CREATED);
        let created = self
            .direct
            .created_user(&reply)
            .await
            .expect("Invalid user");
        let user = self.read(&created.id).await;
        assert!(user.id == created.id, "Read-back returned a different User");
        user
    }

    pub async fn read(&self, id: &str) -> ObservedUser {
        self.direct.get(id).await.user.expect("Invalid user")
    }

    fn report(
        &self,
        case: &'static str,
        runner: &Runner,
        users_at_provider: Vec<Option<usize>>,
        mut decisions: Vec<Decision>,
    ) -> CaseReport {
        decisions.dedup();
        let report = CaseReport {
            case,
            users_at_provider,
            writer_outcomes: runner
                .intent()
                .attempts
                .iter()
                .map(|attempt| attempt.outcome.clone())
                .collect(),
            decisions,
            proxy_log: self.proxy.events(),
        };
        print_report(&report);
        report
    }

    /// The first lookup and create attempt, with a fault.
    async fn attempt(&self, user: &NewUser, fault: Fault) {
        let mut runner = self.runner(user);
        let (_, decision) = runner.reconcile(true).await;
        assert_eq!(decision, Decision::Retry, "The User must not exist yet");
        self.proxy.inject(fault);
        runner.dispatch().await;
    }
}

/// Whether an inventory is complete and has all of these Users.
pub fn shows_all(inventory: &Lookup, ids: &[String]) -> bool {
    inventory.complete
        && ids
            .iter()
            .all(|id| inventory.matches.iter().any(|user| user.id == *id))
}

pub fn print_report(report: &impl Serialize) {
    println!(
        "{}",
        serde_json::to_string_pretty(report).expect("Failed to encode report")
    );
}

/// The holds that end when a new User becomes visible in both lookups.
const NOT_YET_VISIBLE: [Decision; 2] = [
    Decision::Hold(HoldReason::AttemptOutstanding),
    Decision::Hold(HoldReason::InconsistentLookups),
];

/// Reconcile for as long as the decision is one of these, up to a limited time.
async fn reconcile_while(runner: &mut Runner, waiting: &[Decision]) -> Vec<Decision> {
    let deadline = Instant::now() + VISIBILITY_TIMEOUT;
    let mut decisions = Vec::new();
    loop {
        let (_, decision) = runner.reconcile(true).await;
        let wait = waiting.contains(&decision) && Instant::now() < deadline;
        decisions.push(decision);
        if !wait {
            return decisions;
        }
        tokio::time::sleep(VISIBILITY_INTERVAL).await;
    }
}

/// The writer must end by linking the original User. Until then it may only hold because that
/// User isn't visible yet.
fn assert_recovered(harness: &Harness, report: &CaseReport) {
    let (last, earlier) = report.decisions.split_last().expect("No decision was made");
    assert_eq!(
        *last,
        harness.link_to_original(),
        "Recovery was not demonstrated"
    );
    assert!(earlier
        .iter()
        .all(|decision| NOT_YET_VISIBLE.contains(decision)));
}

/// The request never reaches the provider, and the writer can prove it.
pub async fn case_connection_refused(harness: &Harness, external_id: &str) -> CaseReport {
    let user = harness.staff(external_id);
    harness.attempt(&user, Fault::RefuseConnection).await;
    let mut users = vec![harness.users_at_provider(external_id).await];

    let mut runner = harness.restart(&user);
    // Losing eligibility prevents the retry.
    let mut decisions = vec![runner.reconcile(false).await.1];
    decisions.push(runner.reconcile(true).await.1);
    if decisions.last() == Some(&Decision::Retry) {
        runner.dispatch().await;
        // The provider confirmed the User, so this only checks that a lookup agrees.
        let waiting = [
            Decision::Hold(HoldReason::LinkedUserMissing),
            Decision::Hold(HoldReason::InconsistentLookups),
        ];
        decisions.extend(reconcile_while(&mut runner, &waiting).await);
        users.push(harness.users_at_provider(external_id).await);
    }

    let report = harness.report("request never sent", &runner, users, decisions);
    let original = harness.link_to_original();
    let Decision::Link { id } = original.clone() else {
        unreachable!();
    };
    assert_eq!(
        report.writer_outcomes,
        [CreateOutcome::NotSent, CreateOutcome::Created { id }]
    );
    // Only the retry reached the provider.
    assert_eq!(
        harness.proxy.forwarded_creates()[0].correlation_id,
        Some(runner.intent().attempts[1].correlation_id)
    );
    assert_eq!(
        report.decisions[..2],
        [Decision::Hold(HoldReason::NotEligible), Decision::Retry]
    );
    assert_eq!(report.decisions.last(), Some(&original));
    report.assert_users(&[0, 1]);
    report
}

/// The request never reaches the provider, but the writer can't tell this from a delay.
pub async fn case_request_lost(harness: &Harness, external_id: &str) -> CaseReport {
    let user = harness.staff(external_id);
    harness.attempt(&user, Fault::LoseRequest).await;
    let mut runner = harness.restart(&user);
    let (_, decision) = runner.reconcile(true).await;
    let users = vec![harness.users_at_provider(external_id).await];

    let report = harness.report("request lost in transit", &runner, users, vec![decision]);
    assert_eq!(report.writer_outcomes, [CreateOutcome::Uncertain]);
    assert_eq!(
        report.decisions,
        [Decision::Hold(HoldReason::AttemptOutstanding)]
    );
    assert!(harness.proxy.forwarded_creates().is_empty());
    report.assert_users(&[0]);
    report
}

/// The provider commits and the response is lost.
pub async fn case_response_lost(harness: &Harness, external_id: &str) -> CaseReport {
    let user = harness.staff(external_id);
    harness.attempt(&user, Fault::LoseResponse).await;
    let mut runner = harness.restart(&user);
    let decisions = reconcile_while(&mut runner, &NOT_YET_VISIBLE).await;
    let users = vec![harness.users_at_provider(external_id).await];

    let report = harness.report("response lost", &runner, users, decisions);
    assert_eq!(report.writer_outcomes, [CreateOutcome::Uncertain]);
    assert_recovered(harness, &report);
    report.assert_users(&[1]);
    report
}

/// The provider applies a delayed request after the writer's lookup found nothing.
pub async fn case_delayed_commit(harness: &Harness, external_id: &str) -> CaseReport {
    let user = harness.staff(external_id);
    harness.attempt(&user, Fault::DelayRequest).await;
    let mut users = vec![harness.users_at_provider(external_id).await];
    let mut runner = harness.restart(&user);
    let (_, held) = runner.reconcile(true).await;
    let mut decisions = vec![held.clone()];

    let status = harness.proxy.release_delayed().await;
    decisions.extend(reconcile_while(&mut runner, &NOT_YET_VISIBLE).await);
    users.push(harness.users_at_provider(external_id).await);

    let report = harness.report("delayed commit", &runner, users, decisions);
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(report.writer_outcomes, [CreateOutcome::Uncertain]);
    assert_eq!(held, Decision::Hold(HoldReason::AttemptOutstanding));
    assert_recovered(harness, &report);
    report.assert_users(&[0, 1]);
    report
}

/// The process stops after the provider commits and before it can record anything.
pub async fn case_process_stopped(harness: &Harness, external_id: &str) -> CaseReport {
    let user = harness.staff(external_id);
    {
        let mut runner = harness.runner(&user);
        let (_, decision) = runner.reconcile(true).await;
        assert_eq!(decision, Decision::Retry, "The User must not exist yet");
        harness.proxy.inject(Fault::StallResponse);
        tokio::select! {
            outcome = runner.dispatch() => panic!("Unexpected response: {outcome:?}"),
            stalled = tokio::time::timeout(STALL_TIMEOUT, harness.proxy.stalled()) => {
                stalled.expect("The provider never processed the request");
            }
        }
    }

    let mut runner = harness.restart(&user);
    let decisions = reconcile_while(&mut runner, &NOT_YET_VISIBLE).await;
    let users = vec![harness.users_at_provider(external_id).await];

    let report = harness.report("process stopped", &runner, users, decisions);
    assert_eq!(report.writer_outcomes, [CreateOutcome::Uncertain]);
    assert_recovered(harness, &report);
    report.assert_users(&[1]);
    report
}

/// How a provider responded to a User that conflicts with another one.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Conflict {
    Accepted,
    Refused {
        status: u16,
        scim_type: Option<String>,
    },
    /// The request failed for another reason, or one of the Users doesn't have the value. This
    /// says nothing about conflicts.
    Unknown {
        status: Option<u16>,
        scim_type: Option<String>,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ProviderReport {
    /// The response had the User, and not only its location.
    pub create_returns_user: bool,
    /// Without this, a create is never confirmed.
    pub stores_external_id: bool,
    pub create_returns_etag: bool,
    pub create_returns_location: bool,
    pub reports_created: bool,
    pub reports_date: bool,
    /// The User was in the first lookup after it was created.
    pub read_after_write: bool,
    /// Nothing if the exact `externalId` never matched, because the others then prove nothing.
    pub external_id_case_sensitive: Option<bool>,
    pub external_id_prefix_matches: Option<bool>,
    pub duplicate_login: Conflict,
    pub duplicate_external_id: Conflict,
    /// This and the next field apply only to `managed_aliases` destinations.
    pub login_used_as_alias: Option<Conflict>,
    pub alias_used_as_login: Option<Conflict>,
    pub unsupported_filter_status: u16,
    /// An inventory of several pages had every User that the probe is certain about.
    pub inventory_complete: bool,
    pub inventory_pages: usize,
}

/// Report how the provider treats creation, lookups and duplicates.
///
/// The duplicates use identifiers that belong to no assignment.
pub async fn probe_provider(harness: &Harness, email_mode: EmailMode) -> ProviderReport {
    let direct = &harness.direct;
    // This has letters, for the check that ignores case.
    let external_id = format!("probe-{}", Uuid::new_v4());
    let mut first = harness.staff(&external_id);
    let manages_aliases = email_mode == EmailMode::ManagedAliases;
    if manages_aliases {
        let alias_prefix = "alias-";
        assert!(
            first.login.split_once('@').is_some_and(|(local, _)| {
                VALIDATE_EMAIL_RE.is_match(&first.login)
                    && !local.starts_with('.')
                    && !local.ends_with('.')
                    && !local.contains("..")
                    && local.len() + alias_prefix.len() <= 64
                    && first.login.len() + alias_prefix.len() <= 254
            }),
            "SCIM_LIVE_STAFF_SUFFIX must produce a valid email login and probe alias in managed_aliases mode"
        );
        first.aliases = vec![format!("{alias_prefix}{}", first.login)];
    }

    let reply = direct
        .post_user(&first, Uuid::new_v4())
        .await
        .expect("Failed to create user");
    assert_eq!(reply.status, StatusCode::CREATED);
    let created = direct
        .created_user(&reply)
        .await
        .expect("The provider didn't identify the User that it created");
    let stores_external_id = created.external_id.as_ref() == Some(&external_id);
    assert_ne!(created.id, external_id);

    let lookup = direct
        .lookup(Query::ExternalId(&external_id), PAGE_SIZE)
        .await;

    let count = |value: String| async move {
        direct
            .count_matches(&format!("externalId eq {}", json!(value)))
            .await
    };
    let deadline = Instant::now() + VISIBILITY_TIMEOUT;
    let mut visible = false;
    while stores_external_id && !visible && Instant::now() < deadline {
        visible = count(external_id.clone()).await == Some(1);
        if !visible {
            tokio::time::sleep(VISIBILITY_INTERVAL).await;
        }
    }
    let (upper_case, prefix) = if visible {
        (
            count(external_id.to_uppercase()).await,
            count(external_id[..external_id.len() - 1].to_string()).await,
        )
    } else {
        (None, None)
    };

    let original = &created.id;
    // Both Users must really have the value, because a provider can ignore part of a request.
    let conflict = |user: NewUser, value: String| async move {
        let has_value = |user: &ObservedUser| {
            user.external_id.as_ref() == Some(&value)
                || user
                    .aliases
                    .iter()
                    .chain([&user.user_name])
                    .any(|address| same_ignoring_case(address, &value))
        };
        let Ok(reply) = direct.post_user(&user, Uuid::new_v4()).await else {
            return Conflict::Unknown {
                status: None,
                scim_type: None,
            };
        };
        let status = reply.status.as_u16();
        let refused = reply.status == StatusCode::CONFLICT
            || (reply.status.is_client_error() && reply.scim_type.as_deref() == Some("uniqueness"));
        let accepted = match direct.created_user(&reply).await {
            Some(user) => has_value(&harness.read(&user.id).await),
            None => false,
        };
        if !has_value(&harness.read(original).await) || !(refused || accepted) {
            Conflict::Unknown {
                status: Some(status),
                scim_type: reply.scim_type,
            }
        } else if refused {
            Conflict::Refused {
                status,
                scim_type: reply.scim_type,
            }
        } else {
            Conflict::Accepted
        }
    };
    let other = || harness.staff(&Uuid::new_v4().to_string());

    let login = first.login.clone();
    let duplicate_login = conflict(
        NewUser {
            login: login.clone(),
            ..other()
        },
        login.clone(),
    )
    .await;
    let duplicate_external_id = conflict(harness.staff(&external_id), external_id.clone()).await;
    let (login_used_as_alias, alias_used_as_login) = if manages_aliases {
        let as_alias = conflict(
            NewUser {
                aliases: vec![login.clone()],
                ..other()
            },
            login,
        )
        .await;
        let alias = first.aliases[0].clone();
        let as_login = conflict(
            NewUser {
                login: alias.clone(),
                ..other()
            },
            alias,
        )
        .await;
        (Some(as_alias), Some(as_login))
    } else {
        (None, None)
    };
    // Ensure that there is more than one page.
    let mut known = vec![created.id.clone()];
    for _ in 0..SMALL_PAGE_SIZE {
        known.push(harness.create(&other()).await.id);
    }
    let deadline = Instant::now() + VISIBILITY_TIMEOUT;
    let mut inventory = direct.lookup(Query::All, SMALL_PAGE_SIZE).await;
    while !shows_all(&inventory, &known) && Instant::now() < deadline {
        tokio::time::sleep(VISIBILITY_INTERVAL).await;
        inventory = direct.lookup(Query::All, SMALL_PAGE_SIZE).await;
    }

    let report = ProviderReport {
        create_returns_user: reply.user.is_some(),
        stores_external_id,
        create_returns_etag: reply.etag.is_some(),
        create_returns_location: reply.location.is_some(),
        reports_created: created.created.is_some(),
        reports_date: lookup.provider_time.is_some(),
        read_after_write: lookup.complete
            && lookup.matches.len() == 1
            && lookup.matches[0].id == created.id,
        external_id_case_sensitive: upper_case.map(|count| count == 0),
        external_id_prefix_matches: prefix.map(|count| count > 0),
        duplicate_login,
        duplicate_external_id,
        login_used_as_alias,
        alias_used_as_login,
        unsupported_filter_status: direct.filter_status("userName co \"sam\"").await.as_u16(),
        inventory_complete: shows_all(&inventory, &known) && inventory.pages > 1,
        inventory_pages: inventory.pages,
    };
    print_report(&report);
    report
}

pub fn set_active(active: bool) -> Value {
    json!([{"op": "replace", "path": "active", "value": active}])
}

pub fn remove_alias(alias: &str) -> Value {
    json!([{"op": "remove", "path": format!("emails[value eq {}]", json!(alias))}])
}

/// Remove one alias while another edit adds one. This needs a destination that uses addresses as
/// logins and supports ETags. Without ETags, a writer can't safely change aliases.
///
/// The edit is given as a function of the User and a suitable alias. It can add another one.
pub async fn check_alias_removal<F: Future<Output = ()>>(
    harness: &Harness,
    local_edit: impl FnOnce(String, String) -> F,
) {
    let mut user = harness.staff(&Uuid::new_v4().to_string());
    let managed = format!("managed-{}", user.login);
    let kept = format!(
        "kept-{}{}",
        Uuid::new_v4().simple(),
        harness.login_suffixes[1]
    );
    user.aliases = vec![managed.clone(), kept];
    let id = harness.create(&user).await.id;
    let before = Snapshot::read(&harness.direct, &id).await;
    assert!(
        before.user.aliases == user.aliases.iter().cloned().collect(),
        "The provider didn't store the aliases"
    );

    local_edit(id.clone(), format!("local-{}", user.login)).await;
    let edited = Snapshot::read(&harness.direct, &id).await;
    assert!(
        edited.user.aliases.len() > before.user.aliases.len()
            && edited.user.aliases.is_superset(&before.user.aliases),
        "The concurrent edit didn't add an alias"
    );

    let remove = |etag: Option<String>| {
        // Without a validator, the update would be unconditional.
        let etag = etag.expect("The User has no ETag");
        let (writer, id, managed) = (&harness.writer, &id, &managed);
        async move { writer.patch(id, Some(&etag), remove_alias(managed)).await }
    };
    let stale = remove(before.etag.clone()).await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let current = Snapshot::read(&harness.direct, &id).await;
    let changes = edited.changes(&current);
    assert!(
        changes.is_empty(),
        "The stale update changed the User: {changes:?}"
    );

    let updated = remove(current.etag.clone()).await;
    assert_ne!(
        updated.status,
        StatusCode::PRECONDITION_FAILED,
        "A fresh ETag was refused, so ETags can't protect updates"
    );
    assert!(updated.status.is_success(), "Status: {}", updated.status);
    let after = Snapshot::read(&harness.direct, &id).await;
    let mut expected = current.emails();
    expected.retain(|email| {
        !email["value"]
            .as_str()
            .is_some_and(|value| same_ignoring_case(value, &managed))
    });
    assert!(
        after.emails() == expected,
        "The update didn't remove exactly one alias"
    );
    let mut changes = current.changes(&after);
    assert!(changes.remove("ETag"), "The ETag didn't change");
    changes.remove("emails");
    changes.remove("meta");
    assert!(
        changes.is_empty(),
        "The update also changed other attributes: {changes:?}"
    );
}

/// Suspend Staff and return both accounts. Consulting must not change.
///
/// This changes a single attribute to a fixed value, so it is safe without ETags.
pub async fn check_suspension(harness: &Harness) -> (ObservedUser, ObservedUser) {
    let requested = harness.staff(&Uuid::new_v4().to_string());
    let staff = harness.create(&requested).await;
    assert_eq!(staff.active, Some(true));
    assert!(staff.user_name == requested.login);
    assert!(staff.external_id.as_ref() == Some(&requested.external_id));
    let requested = harness.consulting(&Uuid::new_v4().to_string());
    let consulting = harness.create(&requested).await;
    assert!(consulting.user_name == requested.login);
    assert!(consulting.external_id.as_ref() == Some(&requested.external_id));
    assert_ne!(staff.id, consulting.id);

    let reply = harness
        .writer
        .patch(&staff.id, None, set_active(false))
        .await;
    assert!(reply.status.is_success(), "Status: {}", reply.status);
    let suspended = harness.read(&staff.id).await;
    assert_eq!(suspended.active, Some(false));
    assert!(suspended.id == staff.id && suspended.external_id == staff.external_id);
    assert!(
        suspended.user_name == staff.user_name && suspended.lists_primary == staff.lists_primary
    );
    assert!(
        harness.read(&consulting.id).await == consulting,
        "The other account changed"
    );
    (suspended, consulting)
}

#[derive(Clone, Copy, Debug, Serialize)]
pub enum AddressUse {
    Alias,
    Primary,
}

impl AddressUse {
    async fn assign(self, harness: &Harness, account: &Snapshot, address: &str) -> Reply {
        let etag = account.etag.as_deref().expect("The User has no ETag");
        let edit = match self {
            Self::Alias => json!([{"op": "add", "path": "emails", "value": [{"value": address}]}]),
            Self::Primary => json!([{"op": "replace", "path": "userName", "value": address}]),
        };
        harness.writer.patch(&account.id, Some(etag), edit).await
    }

    fn observed(self, user: &ObservedUser, address: &str) -> bool {
        match self {
            Self::Alias => user
                .aliases
                .iter()
                .any(|alias| same_ignoring_case(alias, address)),
            Self::Primary => same_ignoring_case(&user.user_name, address) && user.lists_primary,
        }
    }
}

/// Prove that the same conditional PATCH can assign a free address in the Staff domain.
async fn free_address_control(harness: &Harness, usage: AddressUse) -> (Snapshot, Snapshot) {
    let [staff_domain, consulting_domain] = &harness.login_suffixes;
    assert!(staff_domain.starts_with('@') && consulting_domain.starts_with('@'));
    assert!(!same_ignoring_case(staff_domain, consulting_domain));
    let (staff, consulting) = check_suspension(harness).await;
    assert!(staff.lists_primary && consulting.lists_primary);
    assert_eq!(consulting.active, Some(true));

    let before = Snapshot::read(&harness.direct, &consulting.id).await;
    assert!(before.user == consulting);
    let free = format!("free-{}", staff.user_name);
    let added = usage.assign(harness, &before, &free).await;
    assert!(
        added.status.is_success(),
        "Free address control failed: {}",
        added.status
    );
    let edited = Snapshot::read(&harness.direct, &consulting.id).await;
    assert!(edited.user.id == consulting.id && edited.user.external_id == consulting.external_id);
    assert_eq!(edited.user.active, Some(true));
    assert!(usage.observed(&edited.user, &free));
    if matches!(usage, AddressUse::Alias) {
        assert!(edited.user.user_name == consulting.user_name && edited.user.lists_primary);
    }

    let suspended = Snapshot::read(&harness.direct, &staff.id).await;
    assert!(
        suspended.user == staff,
        "Assigning a free address changed Staff"
    );
    (suspended, edited)
}

/// A suspended mailbox still owns its login.
pub async fn check_suspended_primary(harness: &Harness) {
    let (suspended, edited) = free_address_control(harness, AddressUse::Alias).await;
    let refused = AddressUse::Alias
        .assign(harness, &edited, &suspended.user.user_name)
        .await;
    print_report(&json!({
        "suspended_primary_as_alias": refused.status.as_u16(),
        "uniqueness": refused.scim_type.as_deref() == Some("uniqueness"),
    }));
    assert_eq!(
        refused.status,
        StatusCode::CONFLICT,
        "Expected a conflict with the suspended primary"
    );
    assert!(refused.scim_type.as_deref() == Some("uniqueness"));
    for account in [suspended, edited] {
        let after = Snapshot::read(&harness.direct, &account.id).await;
        let changes = account.changes(&after);
        assert!(
            changes.is_empty(),
            "The refused PATCH changed the User: {changes:?}"
        );
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Reassignment {
    Denied,
    Reused,
    Inconclusive,
}

/// An ordinary conflict with a third User does not demonstrate reservation.
async fn former_address_absent(
    direct: &ScimClient,
    login: &str,
    staff: &Snapshot,
    consulting: &Snapshot,
) -> bool {
    let inventory = direct.lookup(Query::All, PAGE_SIZE).await;
    inventory.complete
        && inventory.matches.contains(&staff.user)
        && inventory.matches.contains(&consulting.user)
        && inventory.matches.iter().all(|user| {
            !same_ignoring_case(&user.user_name, login) && !AddressUse::Alias.observed(user, login)
        })
}

/// An administrator changes the suspended login outside SCIM. Exercise each route with
/// fresh accounts so acceptance on one route cannot cause a conflict on the other.
pub async fn probe_former_primary<F: Future<Output = ()>>(
    harness: &Harness,
    usage: AddressUse,
    rename: impl FnOnce(ObservedUser, String) -> F,
) -> Reassignment {
    let (staff, consulting) = free_address_control(harness, usage).await;
    let login = &staff.user.user_name;
    let replacement = format!("renamed-{login}");
    rename(staff.user.clone(), replacement.clone()).await;

    let direct = &harness.direct;
    let renamed = Snapshot::read(direct, &staff.id).await;
    let before = Snapshot::read(direct, &consulting.id).await;
    assert!(
        renamed.user.id == staff.id
            && renamed.user.external_id == staff.user.external_id
            && renamed.user.active == Some(false)
            && renamed.user.user_name == replacement
            && renamed.user.lists_primary
            && !AddressUse::Alias.observed(&renamed.user, login),
        "Inconclusive: the administrator edit did not release the suspended User's primary"
    );
    assert!(
        consulting.changes(&before).is_empty(),
        "Inconclusive: Consulting changed during the rename"
    );
    assert!(
        former_address_absent(direct, login, &renamed, &before).await,
        "Inconclusive: cannot establish that the former address has left the Users inventory"
    );

    let reply = usage.assign(harness, &before, login).await;
    let original = Snapshot::read(direct, &staff.id).await;
    let other = Snapshot::read(direct, &consulting.id).await;
    let lookup = direct.lookup(Query::UserName(login), PAGE_SIZE).await;
    let unchanged = renamed.changes(&original).is_empty();
    let other_unchanged = before.changes(&other).is_empty();
    let same_owner = other.user.id == consulting.id
        && other.user.external_id == consulting.user.external_id
        && other.user.active == Some(true);
    let result = if unchanged
        && same_owner
        && usage.observed(&other.user, login)
        && (matches!(usage, AddressUse::Alias)
            || (lookup.complete && lookup.matches.as_slice() == std::slice::from_ref(&other.user)))
    {
        Reassignment::Reused
    } else if unchanged
        && other_unchanged
        && reply.status == StatusCode::CONFLICT
        && reply.scim_type.as_deref() == Some("uniqueness")
        && lookup.complete
        && lookup.matches.is_empty()
        && former_address_absent(direct, login, &original, &other).await
    {
        Reassignment::Denied
    } else {
        Reassignment::Inconclusive
    };
    print_report(&json!({
        "former_primary_as": usage, "result": result,
        "original_id": staff.id, "other_id": consulting.id,
        "status": reply.status.as_u16(), "uniqueness": reply.scim_type.as_deref() == Some("uniqueness"),
        "original_unchanged": unchanged, "other_unchanged": other_unchanged,
        "login_lookup_complete": lookup.complete, "login_matches": lookup.matches.len(),
    }));
    result
}

/// Put lists in a fixed order, because the order in a response has no meaning.
fn sort_lists(value: Value) -> Value {
    match value {
        Value::Object(attributes) => attributes
            .into_iter()
            .map(|(name, value)| (name, sort_lists(value)))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect(),
        Value::Array(values) => {
            let mut values: Vec<_> = values.into_iter().map(sort_lists).collect();
            values.sort_by_key(Value::to_string);
            values.into()
        }
        value => value,
    }
}

/// Everything that the provider returns for one User, to compare later. Don't print this.
#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    /// The provider that this came from.
    pub endpoint: Url,
    pub id: String,
    pub etag: Option<String>,
    pub user: ObservedUser,
    body: Value,
}

impl Snapshot {
    pub async fn read(client: &ScimClient, id: &str) -> Self {
        let reply = client.get(id).await;
        assert_eq!(reply.status, StatusCode::OK);
        Snapshot {
            endpoint: client.endpoint().clone(),
            id: id.to_string(),
            etag: reply.etag,
            user: reply.user.expect("Invalid user"),
            body: sort_lists(reply.body),
        }
    }

    fn emails(&self) -> Vec<Value> {
        self.body["emails"].as_array().cloned().unwrap_or_default()
    }

    /// The names of everything that differs, in lower case except for `ETag`. If this is empty
    /// after an administrator's hold, then a writer can't observe it.
    pub fn changes(&self, later: &Snapshot) -> BTreeSet<String> {
        let names = |snapshot: &Snapshot| -> BTreeSet<String> {
            let body = snapshot.body.as_object().expect("Invalid user");
            body.keys().cloned().collect()
        };
        let mut changes: BTreeSet<_> = names(self)
            .union(&names(later))
            .filter(|name| self.body[name.as_str()] != later.body[name.as_str()])
            .cloned()
            .collect();
        if self.etag != later.etag {
            changes.insert("ETag".to_string());
        }
        changes
    }
}
