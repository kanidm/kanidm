//! OAuth2 dynamic client registration, and the experimental administration of it and of
//! authenticated introspection.
use serde::{Deserialize, Serialize};
use serde_with::{formats::SpaceSeparator, serde_as, skip_serializing_none, StringWithSeparator};
use std::collections::BTreeSet;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

/// The metadata of <https://www.rfc-editor.org/rfc/rfc7591.html#section-2> that affects
/// registration. Anything else that a client sends is ignored, as the RFC requires.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistrationRequest {
    pub dpop_bound_access_tokens: Option<bool>,
    pub redirect_uris: Vec<String>,
    pub client_name: Option<String>,
    /// Space separated.
    pub scope: Option<String>,
    pub grant_types: Option<Vec<String>>,
    pub response_types: Option<Vec<String>>,
    pub token_endpoint_auth_method: Option<String>,
    pub application_type: Option<String>,
}

/// The effective registration. The server doesn't store it, so only the client can keep it.
#[serde_as]
#[skip_serializing_none]
#[derive(Debug, Serialize, Deserialize)]
pub struct RegistrationResponse {
    pub dpop_bound_access_tokens: bool,
    pub client_id: String,
    pub client_id_issued_at: u64,
    pub redirect_uris: Vec<Url>,
    pub client_name: Option<String>,
    #[serde_as(as = "StringWithSeparator::<SpaceSeparator, String>")]
    pub scope: BTreeSet<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub application_type: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    Status,
    Grants {
        registration: Option<Uuid>,
        person: Option<Uuid>,
        /// Also list grants that have ended or can't be used, while they are retained.
        include_inactive: bool,
        after: Option<Cursor>,
        limit: usize,
    },
}

/// The position of the last grant of a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub registration: Uuid,
    pub person: Uuid,
    pub grant: Uuid,
}

/// Trusted capabilities allowed by one immutable policy generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DynamicProfile {
    Interactive,
    BackgroundDpop,
}

impl DynamicProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::BackgroundDpop => "background_dpop",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "interactive" => Some(Self::Interactive),
            "background_dpop" => Some(Self::BackgroundDpop),
            _ => None,
        }
    }
}

pub fn default_allowed_profiles() -> BTreeSet<DynamicProfile> {
    BTreeSet::from([DynamicProfile::Interactive])
}

/// Every command on an enabled policy names the generation that the caller has seen.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    /// Nobody is eligible until `eligible` lists a person or group.
    Enable {
        #[serde(default = "default_allowed_profiles")]
        allowed_profiles: BTreeSet<DynamicProfile>,
        scopes: BTreeSet<String>,
        eligible: BTreeSet<Uuid>,
    },
    SetScopes {
        generation: Uuid,
        /// The settings that the caller reviewed. Without this, only the generation is compared.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<Uuid>,
        scopes: BTreeSet<String>,
    },
    UpdateEligible {
        generation: Uuid,
        /// The settings that the caller reviewed. Without this, only the generation is compared.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<Uuid>,
        add: BTreeSet<Uuid>,
        remove: BTreeSet<Uuid>,
    },
    /// Schedule a successor key. `at` is in seconds since the epoch.
    RotateKey {
        generation: Uuid,
        at: u64,
    },
    /// Discard the private half of every key that the current one replaced. Only do this after
    /// each replica has loaded the current key.
    RetireReplacedKeys {
        generation: Uuid,
    },
    /// End everything that depends on a compromised key.
    RevokeKey {
        generation: Uuid,
        key: String,
    },
    /// End all dynamic access. Enabling again starts a new generation.
    Disable {
        generation: Uuid,
    },
    /// End the grants of a registration, if they are exactly those that the caller reviewed.
    /// The registration itself remains usable for a new authorisation.
    RevokeRegistration {
        registration: Uuid,
        reviewed: BTreeSet<Uuid>,
    },
    RevokeGrant {
        person: Uuid,
        grant: Uuid,
    },
    /// Require authentication for introspection, and issue a new credential for it. An earlier
    /// credential stops working.
    IssueIntrospectionCredential,
    /// Remove the credential. Introspection still requires one.
    RevokeIntrospectionCredential,
    /// Permit introspection without authentication again.
    AllowAnonymousIntrospection,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Applied {
        generation: Option<Uuid>,
    },
    Revoked {
        grants: usize,
        /// Seconds since the epoch.
        observed_at: u64,
    },
    /// This is the only time that the credential can be read.
    IntrospectionCredential {
        client_id: String,
        secret: String,
    },
    Status(Status),
    Grants(GrantPage),
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Status {
    pub policy: Option<PolicyStatus>,
    /// Several replicas each enabled registration before they converged, so none of these is in
    /// use. Disable each one, and then enable registration again.
    pub conflicting_generations: BTreeSet<Uuid>,
    pub introspection_requires_authentication: bool,
    pub introspection_credential_configured: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PolicyStatus {
    /// Absence identifies a historical prototype policy, not a default permission.
    pub allowed_profiles: Option<BTreeSet<DynamicProfile>>,
    pub generation: Uuid,
    /// Differs whenever anything else here differs, apart from the keys. It has no other meaning,
    /// and depends on what the caller can see. An earlier server doesn't have it.
    #[serde(default)]
    pub revision: Option<Uuid>,
    pub scopes: BTreeSet<String>,
    /// The persons and groups that the caller can see.
    pub eligible: BTreeSet<Uuid>,
    /// There are others that the caller can't see.
    pub eligible_hidden: bool,
    pub keys: Vec<Key>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Key {
    pub id: String,
    pub status: String,
    /// Seconds since the epoch.
    pub valid_from: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    /// Approved, but the application hasn't collected its tokens yet.
    Pending,
    Active,
    /// The current policy, key, eligibility or allowed resources block this grant.
    Blocked,
    Expired,
    Revoked,
}

/// Times are in seconds since the epoch.
#[skip_serializing_none]
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct Grant {
    pub grant: Uuid,
    pub registration: Uuid,
    pub person: Uuid,
    pub person_name: Option<String>,
    /// The name that the application chose for itself.
    pub unverified_label: Option<String>,
    pub scopes: BTreeSet<String>,
    /// The resource URI authorised for this grant. Absent for the default audience.
    pub resource: Option<String>,
    pub state: GrantState,
    pub authorised_at: i64,
    /// When tokens were last issued. This doesn't show when they were used.
    pub issued_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RegistrationSummary {
    pub registration: Uuid,
    pub people: usize,
    pub grants: usize,
    /// The caller can revoke every still-open grant of this registration. The command checks this
    /// again at write time, along with the complete reviewed grant set.
    #[serde(default)]
    #[schema(required = true)]
    pub can_revoke: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct GrantPage {
    /// The replica that answered. Others may not have the same grants yet.
    pub replica: Uuid,
    pub observed_at: u64,
    /// The caller can't see everyone with access to this resource server. An empty or short list
    /// then doesn't show that there are no other grants.
    pub partial: bool,
    /// For everything that matches, and not only this page.
    pub registrations: Vec<RegistrationSummary>,
    pub grants: Vec<Grant>,
    pub next: Option<Cursor>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_enable_defaults_are_explicit_and_unknown_profiles_are_rejected() {
        let command: Command =
            serde_json::from_str(r#"{"enable":{"scopes":["read"],"eligible":[]}}"#).unwrap();
        let Command::Enable {
            allowed_profiles, ..
        } = command
        else {
            panic!("enable expected")
        };
        assert_eq!(
            allowed_profiles,
            BTreeSet::from([DynamicProfile::Interactive])
        );
        assert!(serde_json::from_str::<Command>(
            r#"{"enable":{"scopes":["read"],"eligible":[],"allowed_profiles":["unbound_refresh"]}}"#
        )
        .is_err());
        let command: Command = serde_json::from_str(r#"{"enable":{"scopes":["read"],"eligible":[],"allowed_profiles":["background_dpop"]}}"#).unwrap();
        assert!(
            matches!(command, Command::Enable { allowed_profiles, .. } if allowed_profiles == BTreeSet::from([DynamicProfile::BackgroundDpop]))
        );
    }

    #[test]
    fn revisions_are_optional_for_earlier_clients_and_servers() {
        use serde_json::json;

        let generation = Uuid::from_u128(1);
        let earlier = [
            json!({"set_scopes": {"generation": generation, "scopes": ["read"]}}),
            json!({"update_eligible": {"generation": generation, "add": [], "remove": []}}),
        ];
        for json in earlier {
            let command: Command = serde_json::from_value(json.clone()).unwrap();
            assert!(matches!(
                command,
                Command::SetScopes { revision: None, .. }
                    | Command::UpdateEligible { revision: None, .. }
            ));
            assert_eq!(serde_json::to_value(command).unwrap(), json);
        }
        let policy: PolicyStatus = serde_json::from_value(json!({
            "allowed_profiles": null,
            "generation": generation,
            "scopes": [],
            "eligible": [],
            "eligible_hidden": false,
            "keys": []
        }))
        .unwrap();
        assert_eq!(policy.revision, None);
    }

    #[test]
    fn administration_metadata_defaults_to_false_in_earlier_responses() {
        use crate::internal::AdministrationAccess;
        use serde_json::json;

        let access: AdministrationAccess = serde_json::from_value(json!({
            "person": { "view": true, "create": false },
            "group": { "view": false, "create": false },
            "oauth2_client": { "view": true, "create": true },
            "service_account": { "view": false, "create": false },
            "custom_field": { "view": false, "create": false }
        }))
        .unwrap();
        assert!(access.oauth2_client.create);
        assert!(!access.dynamic_registration_available);
        assert_eq!(
            serde_json::to_value(access).unwrap()["dynamic_registration_available"],
            false
        );

        let summary: RegistrationSummary = serde_json::from_value(json!({
            "registration": Uuid::nil(),
            "people": 1,
            "grants": 2
        }))
        .unwrap();
        assert_eq!(summary.grants, 2);
        assert!(!summary.can_revoke);
        assert_eq!(serde_json::to_value(summary).unwrap()["can_revoke"], false);
    }

    #[test]
    fn profile_registration_metadata_preserves_explicit_dpop_requirement() {
        let absent: RegistrationRequest =
            serde_json::from_str(r#"{"redirect_uris":["com.example:/cb"]}"#).unwrap();
        assert_eq!(absent.dpop_bound_access_tokens, None);
        for (json, expected) in [
            (r#"{"dpop_bound_access_tokens":true}"#, true),
            (r#"{"dpop_bound_access_tokens":false}"#, false),
        ] {
            assert_eq!(
                serde_json::from_str::<RegistrationRequest>(json)
                    .unwrap()
                    .dpop_bound_access_tokens,
                Some(expected)
            );
        }
        assert!(serde_json::from_str::<RegistrationRequest>(
            r#"{"dpop_bound_access_tokens":"true"}"#
        )
        .is_err());
    }
}
