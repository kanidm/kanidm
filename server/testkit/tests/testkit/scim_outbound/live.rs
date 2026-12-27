//! The same contract checks against a disposable instance of a real provider.
//!
//! These are ignored by default, and fail when they aren't configured. See `README.md` for the
//! variables. They create synthetic Users and never delete them, so discard the instance
//! afterwards.

use super::{
    client::{same_ignoring_case, Credential, Query},
    suite::{self, print_report, AddressUse, Harness, Reassignment, Snapshot},
    tls::TestCa,
};
use kanidm_proto::scim_outbound::EmailMode;
use serde_json::json;
use std::{env, path::PathBuf, time::Duration};
use uuid::Uuid;

/// How long to wait for an administrator.
const ADMIN_TIMEOUT: Duration = Duration::from_secs(600);

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} must be set for live tests"))
}

async fn harness() -> Harness {
    harness_with_ca(&TestCa::generate()).await
}

pub(super) async fn harness_with_ca(ca: &TestCa) -> Harness {
    let endpoint = required("SCIM_LIVE_ENDPOINT")
        .parse()
        .expect("Invalid SCIM_LIVE_ENDPOINT");
    let token = std::fs::read_to_string(required("SCIM_LIVE_TOKEN_FILE"))
        .expect("Failed to read SCIM_LIVE_TOKEN_FILE");
    let provider_ca = env::var_os("SCIM_LIVE_CA_FILE").map(PathBuf::from);
    let login_suffixes = [
        required("SCIM_LIVE_STAFF_SUFFIX"),
        required("SCIM_LIVE_CONSULTING_SUFFIX"),
    ];
    // SCIM doesn't report the product or version, so the operator must.
    print_report(&json!({
        "provider": required("SCIM_LIVE_PROVIDER"),
        "login_suffixes": login_suffixes,
    }));
    Harness::new(
        ca,
        Credential::bind(endpoint, token.trim().to_string()),
        provider_ca.as_deref(),
        login_suffixes,
    )
    .await
}

fn external_id() -> String {
    Uuid::new_v4().to_string()
}

#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_provider() {
    let email_mode = match env::var("SCIM_LIVE_EMAIL_MODE") {
        Ok(mode) if mode == "contacts" => EmailMode::Contacts,
        Ok(mode) if mode == "managed_aliases" => EmailMode::ManagedAliases,
        Err(env::VarError::NotPresent) => EmailMode::Contacts,
        _ => panic!("SCIM_LIVE_EMAIL_MODE must be contacts or managed_aliases"),
    };
    print_report(&json!({ "email_mode": email_mode }));
    suite::probe_provider(&harness().await, email_mode).await;
}

#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_connection_refused() {
    suite::case_connection_refused(&harness().await, &external_id()).await;
}

#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_request_lost() {
    suite::case_request_lost(&harness().await, &external_id()).await;
}

#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_response_lost() {
    suite::case_response_lost(&harness().await, &external_id()).await;
}

#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_delayed_commit() {
    suite::case_delayed_commit(&harness().await, &external_id()).await;
}

#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_process_stopped() {
    suite::case_process_stopped(&harness().await, &external_id()).await;
}

/// The concurrent edit uses SCIM here.
#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_alias_removal() {
    let harness = harness().await;
    let direct = &harness.direct;
    suite::check_alias_removal(&harness, |id, alias| async move {
        let edit = json!([{"op": "add", "path": "emails", "value": [{"value": alias}]}]);
        let reply = direct.patch(&id, None, edit).await;
        assert!(reply.status.is_success(), "Status: {}", reply.status);
    })
    .await;
}

/// The same, but an administrator adds any alias to the reported User while this waits.
#[tokio::test]
#[ignore = "requires an administrator's edit while it runs"]
async fn live_alias_admin_edit() {
    let harness = harness().await;
    let direct = &harness.direct;
    suite::check_alias_removal(&harness, |id, _| async move {
        let before = Snapshot::read(direct, &id).await;
        print_report(&json!({ "add_an_alias_to": id }));
        let edited = async {
            while Snapshot::read(direct, &id).await.user.aliases == before.user.aliases {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        tokio::time::timeout(ADMIN_TIMEOUT, edited)
            .await
            .expect("No alias was added");
    })
    .await;
}

#[tokio::test]
#[ignore = "requires a disposable SCIM mail provider with two domains"]
async fn live_suspended_primary_cannot_be_an_alias() {
    suite::check_suspended_primary(&harness().await).await;
}

async fn former_primary(usage: AddressUse) {
    assert!(
        required("SCIM_LIVE_ADMIN_RENAME") == "disposable",
        "Set SCIM_LIVE_ADMIN_RENAME=disposable only on an isolated test instance"
    );
    let harness = harness().await;
    let direct = &harness.direct;
    let result = suite::probe_former_primary(&harness, usage, |staff, replacement| async move {
        print_report(&json!({
            "prefix_suspended_login_with": "renamed-",
            "user_id": staff.id,
            "former_primary_as": usage,
        }));
        let edited = async {
            while Snapshot::read(direct, &staff.id).await.user.user_name != replacement {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        tokio::time::timeout(ADMIN_TIMEOUT, edited)
            .await
            .expect("Inconclusive: the expected administrative rename was not observed");
    })
    .await;
    assert_eq!(
        result,
        Reassignment::Denied,
        "Former login reservation was not demonstrated"
    );
}

#[tokio::test]
#[ignore = "requires an administrator to rename a suspended User on a disposable mail provider"]
async fn live_former_primary_as_alias() {
    former_primary(AddressUse::Alias).await;
}

#[tokio::test]
#[ignore = "requires an administrator to rename a suspended User on a disposable mail provider"]
async fn live_former_primary_as_login() {
    former_primary(AddressUse::Primary).await;
}

/// The first half of the check for independent holds. This suspends a User through SCIM and saves
/// it in `SCIM_LIVE_HOLD_FILE`. Then suspend the same User in the provider's own administration.
#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_suspension() {
    let harness = harness().await;
    let path = required("SCIM_LIVE_HOLD_FILE");
    let (staff, _) = suite::check_suspension(&harness).await;
    let id = staff.id;
    let snapshot = Snapshot::read(&harness.direct, &id).await;
    let saved = serde_json::to_vec(&snapshot).expect("Failed to encode user");
    std::fs::write(path, saved).expect("Failed to write SCIM_LIVE_HOLD_FILE");
    print_report(&json!({ "suspended": id }));
}

/// The second half, after an administrator has suspended the User again.
#[tokio::test]
#[ignore = "requires an administrator's hold after live_suspension"]
async fn live_independent_hold() {
    let harness = harness().await;
    let saved =
        std::fs::read(required("SCIM_LIVE_HOLD_FILE")).expect("Failed to read SCIM_LIVE_HOLD_FILE");
    let before: Snapshot = serde_json::from_slice(&saved).expect("Invalid SCIM_LIVE_HOLD_FILE");
    assert_eq!(
        before.endpoint,
        *harness.direct.endpoint(),
        "SCIM_LIVE_HOLD_FILE is from another provider"
    );
    let after = Snapshot::read(&harness.direct, &before.id).await;
    // Whether these identify a hold depends on the provider, so only report them.
    print_report(&json!({
        "held": before.id,
        "changes": before.changes(&after),
    }));
}

/// Whether an inventory shows an account that was created in the provider itself, and how it differs
/// from one that SCIM created.
#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_local_account() {
    let harness = harness().await;
    let login = required("SCIM_LIVE_LOCAL_LOGIN");
    let inventory = harness.direct.lookup(Query::All, 100).await;
    let account = inventory
        .matches
        .iter()
        .find(|user| same_ignoring_case(&user.user_name, &login));
    // An incomplete inventory can't show that the account is missing.
    let in_inventory = (account.is_some() || inventory.complete).then_some(account.is_some());
    print_report(&json!({
        "inventory_complete": inventory.complete,
        "in_inventory": in_inventory,
        "has_external_id": account.map(|account| account.external_id.is_some()),
        "reports_created": account.map(|account| account.created.is_some()),
    }));
}
