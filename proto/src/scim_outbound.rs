//! Experimental administration of outbound SCIM Users. Responses report local
//! provisioning state and may include unlinked provider account IDs and active status.
use serde::{de, de::IntoDeserializer, Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use url::Url;
use uuid::Uuid;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Source {
    Person(Uuid),
    Group(Uuid),
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Eligibility {
    Assigned,
    ConfirmedRemoval,
    Unknown,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Action {
    Create,
    UpdateDisplayName,
    UpdateAliases,
    Suspend,
    PendingReinstatement,
    NoChange,
    Hold,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Issue {
    UnknownPerson,
    UnknownScope,
    UnapprovedPrimary,
    MissingName,
    MissingDisplayName,
    MissingExtension,
    UnapprovedDisplayName,
    InvalidPrimary,
    DomainNotAllowed,
    DomainConflict,
    LoginConflict,
    AliasConflict,
    ReservedLogin,
    UnknownClaims,
    IncompleteProvider,
    UnverifiedOwnership,
    MissingLinkedUser,
    DisputedLogin,
    InvalidMapping,
    InvalidAlias,
    MissingRequiredAlias,
    MissingOptionalAlias,
    UnapprovedRouting,
    UnmanagedAlias,
    DisplayNameDifference,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Mapping {
    Template(String),
    Fixed(String),
    LowercaseName { suffix: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasConfig {
    pub value: Mapping,
    pub required: bool,
    /// None applies to all account holders. An empty list grants nobody.
    pub sources: Option<BTreeSet<Source>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisplayOwnership {
    #[default]
    Authoritative,
    InitialOnly,
    ReportOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub sources: BTreeSet<Source>,
    pub primary: Mapping,
    pub display_name: bool,
    #[serde(default)]
    pub display_mapping: Option<Mapping>,
    #[serde(default)]
    pub display_ownership: DisplayOwnership,
    /// Stable mapping IDs distinguish a missing input from a removed grant.
    #[serde(default)]
    pub aliases: BTreeMap<Uuid, AliasConfig>,
    /// Retain the rule for suspension and recovery. Retirement is irreversible.
    pub retired: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsernameFormat {
    #[default]
    Unrestricted,
    Email,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailMode {
    #[default]
    Contacts,
    ManagedAliases,
}

/// Address constraints and email management capabilities for an outbound destination.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AddressPolicy {
    pub username_format: UsernameFormat,
    pub allowed_domains: BTreeSet<String>,
    pub email_mode: EmailMode,
    pub one_per_person_per_domain: bool,
}

impl AddressPolicy {
    pub fn manages_aliases(&self) -> bool {
        self.email_mode == EmailMode::ManagedAliases
    }
}

impl<'de> Deserialize<'de> for AddressPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        fn decode_enum_name<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
            deserializer: D,
        ) -> Result<T, D::Error> {
            T::deserialize(String::deserialize(deserializer)?.into_deserializer())
        }

        // Untagged struct variants require maps, while keeping field and duplicate checks.
        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum WirePolicy {
            Current {
                #[serde(deserialize_with = "decode_enum_name")]
                username_format: UsernameFormat,
                allowed_domains: BTreeSet<String>,
                #[serde(deserialize_with = "decode_enum_name")]
                email_mode: EmailMode,
                one_per_person_per_domain: bool,
            },
            LegacyMail {
                #[serde(rename = "Stalwart")]
                settings: LegacyMailSettings,
            },
            LegacyName(String),
        }

        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum LegacyMailSettings {
            WithDomains { domains: BTreeSet<String> },
        }

        match WirePolicy::deserialize(deserializer)? {
            WirePolicy::Current {
                username_format,
                allowed_domains,
                email_mode,
                one_per_person_per_domain,
            } => Ok(Self {
                username_format,
                allowed_domains,
                email_mode,
                one_per_person_per_domain,
            }),
            WirePolicy::LegacyMail {
                settings: LegacyMailSettings::WithDomains { domains },
            } => Ok(Self {
                username_format: UsernameFormat::Email,
                allowed_domains: domains,
                email_mode: EmailMode::ManagedAliases,
                one_per_person_per_domain: true,
            }),
            WirePolicy::LegacyName(name) if name == "Generic" => Ok(Self::default()),
            WirePolicy::LegacyName(_) => Err(de::Error::custom("unknown legacy address policy")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Designation {
    pub replica: Uuid,
    pub generation: Uuid,
}

/// One replacement per rule. A direct-assignment delegate can only change
/// Person sources on an existing rule. Omitted rules are left untouched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub revision: Uuid,
    pub rules: BTreeMap<Uuid, RuleConfig>,
    pub loss_threshold: Option<u32>,
}

/// The client explicitly acknowledges this exact set. It is never a capability.
/// Recompute the entire review under current authority in the write transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub actor: Uuid,
    pub destination: Uuid,
    pub proposal: Proposal,
    pub losses: BTreeSet<Loss>,
    #[serde(default)]
    pub additions: BTreeSet<AssignmentRef>,
    pub previous_threshold: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AssignmentRef {
    pub assignment: Uuid,
    pub person: Uuid,
    pub rule: Uuid,
}

pub type Loss = AssignmentRef;

impl Review {
    pub fn requires_confirmation(&self) -> bool {
        self.losses.len() > self.previous_threshold as usize
    }
}

/// Replace only the allowed domains of an existing destination's address policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedDomainsChange {
    pub revision: Uuid,
    pub allowed_domains: BTreeSet<String>,
}

/// Local routing impact. The writer verifies provider state before taking action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedDomainsImpact {
    pub assignment: Uuid,
    pub person: Uuid,
    pub rule: Uuid,
    pub before_issues: Vec<Issue>,
    pub after_issues: Vec<Issue>,
    pub before_alias_additions: usize,
    pub after_alias_additions: usize,
    /// Writer-managed addresses absent from the proposed desired set. The provider still needs
    /// to confirm the current account and aliases before any removal.
    pub possible_alias_removals: usize,
}

/// Why the server can't tell what removing a domain, or a first list of domains, would do. Each of
/// these follows from the status or from the rules, which the caller can see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AllowedDomainsBlock {
    /// No server is designated to send the changes.
    NotDesignated,
    /// Another server sends the changes, so its records can be newer.
    DesignatedElsewhere,
    /// An earlier writer may have sent something that the records don't show.
    RecoveryRequired,
    /// The provider has this many Users that no assignment is linked to.
    UnlinkedAccounts(usize),
    /// The provider doesn't say which addresses each User has.
    IncompleteAddresses,
    /// A first list can't include every domain that these rules can make from a person's values.
    DynamicDomains(BTreeSet<Uuid>),
}

/// Explicit acknowledgement of the local impact, bound to the caller and destination.
/// The write transaction recomputes this review under current authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedDomainsReview {
    pub actor: Uuid,
    pub destination: Uuid,
    pub change: AllowedDomainsChange,
    pub previous_domains: BTreeSet<String>,
    /// The domains that have to stay allowed, each with the live rules that can make an address in
    /// it. Without such a rule, an account has or had one. Addresses of deleted people never count.
    pub blocked_removals: BTreeMap<String, BTreeSet<Uuid>>,
    pub assignments: Vec<AllowedDomainsImpact>,
    /// Binds the participating local inputs even when the visible counts match.
    pub evidence: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    Status,
    Details,
    Explain { person: Uuid },
    Preview(Proposal),
    PreviewAllowedDomains(AllowedDomainsChange),
    PreviewEnable,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mutation {
    /// Omitted only when creating a new destination.
    pub destination: Option<Uuid>,
    pub command: Command,
}

/// An exact, destination-bound review of a complete provider inventory. The opaque evidence
/// binds the inventory and current recovery records without exposing provider resources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryReview {
    pub destination: Uuid,
    pub revision: Uuid,
    pub generation: Uuid,
    pub evidence: String,
    /// These resources remain held; accepting a review does not establish ownership.
    pub unresolved: usize,
}

/// Do not implement Debug. Never return or log credentials or decoder errors.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Create {
        #[serde(default)]
        name: Option<String>,
        endpoint: Url,
        policy: AddressPolicy,
    },
    RenameDestination {
        revision: Uuid,
        /// An empty name clears the saved name.
        name: String,
    },
    Apply {
        proposal: Proposal,
        confirmation: Option<Review>,
    },
    ApplyAllowedDomains {
        review: AllowedDomainsReview,
    },
    /// Renew all approvals for this exact saved rule under current authority.
    /// Qualification paths and provider assignment identities stay unchanged.
    Reapprove {
        revision: Uuid,
        rule: Uuid,
    },
    Endpoint {
        revision: Uuid,
        endpoint: Url,
    },
    Designate {
        revision: Uuid,
        replica: Uuid,
    },
    SetCredential {
        revision: Uuid,
        token: String,
    },
    ClearCredential {
        revision: Uuid,
    },
    /// Confirm this exact configuration on its already activated writer.
    Enable {
        revision: Uuid,
        generation: Uuid,
    },
    Activate {
        revision: Uuid,
        generation: Uuid,
        previous_writer_isolated: bool,
    },
    Deactivate {
        revision: Uuid,
        generation: Uuid,
    },
    /// Permanently stop this active generation for planned handover.
    Drain {
        revision: Uuid,
        generation: Uuid,
    },
    ReviewRecovery {
        revision: Uuid,
        generation: Uuid,
    },
    FinishRecovery {
        review: RecoveryReview,
        previous_writer_isolated: bool,
        inflight_work_accounted_for: bool,
    },
    Pause {
        revision: Uuid,
    },
    Resume {
        revision: Uuid,
    },
    TestCredential {
        revision: Uuid,
    },
    Retry {
        revision: Uuid,
        person: Uuid,
        rule: Uuid,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EffectiveAccess {
    pub configure: bool,
    #[serde(default)]
    pub allowed_domains: bool,
    /// The saved-rule visibility/evidence needed for enable and recovery review.
    pub enable: bool,
    pub endpoint: bool,
    pub group: bool,
    pub routing: bool,
    pub display: bool,
    pub designate: bool,
    pub credential: bool,
    pub rules: bool,
    pub assign: bool,
    pub retry: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalActivation {
    Active,
    Inactive,
    NotDesignated,
    Unavailable,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriterBlock {
    Disabled,
    Paused,
    Inactive,
    NotDesignated,
    /// This server was stopped for good or restored since it was designated, so it needs a new
    /// designation.
    Retired,
    Unavailable,
    CredentialRejected,
    Held,
    Changed,
    Busy,
}

/// Why a whole destination fails, rather than one assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    CredentialRejected,
    /// No connection was established.
    Unreachable,
    /// The provider or a gateway answers nothing usefully.
    Unavailable,
    IncompleteAddresses,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub reason: FailureReason,
    /// The first of these failures. Retries don't change it.
    pub since: u64,
    /// The writer sends nothing until it checks the destination at this time. A changed
    /// configuration, such as a new credential, is checked immediately.
    pub quarantined_until: Option<u64>,
}

/// The writer's last known progress, from its replicated records. Times are Unix seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// An active writer updates this at least every hour, even without work. If it is much older
    /// then the writer has stopped, or its changes don't reach this server.
    pub seen_at: Option<u64>,
    /// When every assignment was last compared with the provider.
    pub completed_at: Option<u64>,
    /// Assignments that need something other than another request.
    pub held: usize,
    /// Users at the provider that carry an assignment's identifier, but that nothing links to it.
    /// Some may belong to people who should have been suspended.
    pub unresolved: usize,
    /// The earliest time from which a User should have been suspended, but isn't.
    pub suspension_due_since: Option<u64>,
    pub failure: Option<Failure>,
    /// An earlier writer may have sent requests that are missing here. No Users are created until
    /// an operator completes the recovery.
    pub recovery_required: bool,
    /// The designated writer stopped for good. The destination needs a new designation.
    pub drained: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialTest {
    /// Unix seconds.
    pub at: u64,
    /// Whether the provider answered and accepted the credential.
    pub verified: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Status {
    pub destination: Uuid,
    #[serde(default)]
    pub name: Option<String>,
    pub revision: Uuid,
    pub enabled: bool,
    pub paused: bool,
    /// The responding writer host, visible only to a caller who can designate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_replica: Option<Uuid>,
    pub local_activation: LocalActivation,
    /// Last completed credential probe on this process at this revision.
    pub last_credential_test: Option<CredentialTest>,
    pub configured: bool,
    /// Where changes are sent. It never has user information, a query or a fragment.
    pub endpoint: Url,
    pub policy: Option<AddressPolicy>,
    pub designation: Option<Designation>,
    pub loss_threshold: u32,
    pub pending_suspensions: usize,
    pub outstanding: usize,
    /// People with an active account, as far as the provider has confirmed.
    pub active_people: usize,
    /// The active accounts of each rule. Omitted unless the caller sees every source and mapping.
    pub active_accounts: Option<BTreeMap<Uuid, usize>>,
    pub health: Health,
    pub access: EffectiveAccess,
    /// Omitted if any source or mapping is not visible.
    pub rules: Option<BTreeMap<Uuid, RuleConfig>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destinations {
    pub destinations: Vec<DestinationSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationSummary {
    pub destination: Uuid,
    pub name: Option<String>,
    pub revision: Uuid,
    pub enabled: bool,
    pub paused: bool,
    pub endpoint: Url,
    pub designation: Option<Designation>,
    pub local_activation: LocalActivation,
    pub health: Health,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnablePreview {
    pub revision: Uuid,
    pub accounts: Vec<EnableAccount>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableAccount {
    pub assignment: Uuid,
    pub person: Uuid,
    pub rule: Uuid,
    pub issues: Vec<Issue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Details {
    pub revision: Uuid,
    /// This and `pending_suspensions` are omitted unless the caller sees everybody in them.
    pub outstanding: Option<Vec<AssignmentRef>>,
    pub pending_suspensions: Option<Vec<PendingSuspension>>,
    pub held: HeldAccounts,
    pub unresolved: Option<Vec<UnlinkedAccount>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSuspension {
    pub assignment: Uuid,
    pub person: Uuid,
    pub rule: Uuid,
    /// Unix seconds.
    pub due_since: Option<u64>,
}

/// Who the number of held accounts in [`Health`] is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldAccounts {
    Listed {
        accounts: Vec<HeldAccount>,
        /// The other accounts, about which the caller may only know that they are held.
        hidden: usize,
    },
    /// The writer has not reported since the configuration changed.
    NotReported,
    /// The writer only recorded how many there are.
    TooMany,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldAccount {
    /// If nobody has the account, this is only there after a confirmed removal.
    pub assignment: Option<Uuid>,
    /// This and `rule` are omitted if the directory has nobody with this account.
    pub person: Option<Uuid>,
    pub rule: Option<Uuid>,
    /// Omitted unless the caller sees everything that it can disclose.
    pub reason: Option<HeldReason>,
}

/// Why an account is held, from the directory, the saved records and the writer's report. All of this
/// can be empty, because the provider isn't read again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldReason {
    pub issues: Vec<Issue>,
    /// The person qualifies, but the account is suspended at the provider. This is false until the
    /// writer has reported whether the account still exists.
    pub pending_reinstatement: bool,
    pub failed_attempt: Option<FailedAttempt>,
}

/// What became of the last request for an account, if that keeps it from being updated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailedAttempt {
    /// The provider answered with this HTTP status.
    Refused(u16),
    /// The request may have been applied.
    Unknown,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlinkedAccount {
    pub provider_id: String,
    pub external_id: Uuid,
    pub active: Option<bool>,
}

impl fmt::Debug for UnlinkedAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlinkedAccount")
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Explanation {
    pub rule: Uuid,
    pub assignment: Uuid,
    pub eligibility: Eligibility,
    pub paths: BTreeSet<Source>,
    /// What the last confirmed state of the account asks for. This isn't read from the provider
    /// now, so every assigned account has the issue `UnknownClaims`. The writer checks again.
    pub action: Action,
    pub issues: Vec<Issue>,
    pub warnings: Vec<Issue>,
    pub desired_aliases: BTreeSet<String>,
    pub primary_difference: Option<String>,
    pub observed_at: Option<u64>,
    pub outstanding: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Applied {
        destination: Uuid,
        revision: Uuid,
    },
    Impact {
        review: Review,
        confirmation_required: bool,
    },
    AllowedDomainsPreview(AllowedDomainsReview),
    AllowedDomainsBlocked(AllowedDomainsBlock),
    Status(Box<Status>),
    /// Absence means the caller lacks sufficient visibility for a decision.
    Explanation(Option<Vec<Explanation>>),
    EnablePreview(Option<EnablePreview>),
    /// Absence means that the rules, or something they use, aren't visible to the caller.
    Details(Option<Details>),
    Activated,
    Deactivated,
    Drained,
    RecoveryReview(Option<RecoveryReview>),
    RecoveryFinished,
    CredentialVerified,
    Reconciled,
    WriterBlocked(WriterBlock),
    /// No writer is registered on this host.
    WriterUnavailable,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn blocked_domain_previews_have_a_typed_reason() {
        let rule = Uuid::from_u128(1);
        for (block, reason) in [
            (AllowedDomainsBlock::NotDesignated, json!("not_designated")),
            (
                AllowedDomainsBlock::DesignatedElsewhere,
                json!("designated_elsewhere"),
            ),
            (
                AllowedDomainsBlock::RecoveryRequired,
                json!("recovery_required"),
            ),
            (
                AllowedDomainsBlock::UnlinkedAccounts(2),
                json!({"unlinked_accounts": 2}),
            ),
            (
                AllowedDomainsBlock::IncompleteAddresses,
                json!("incomplete_addresses"),
            ),
            (
                AllowedDomainsBlock::DynamicDomains([rule].into()),
                json!({"dynamic_domains": [rule]}),
            ),
        ] {
            assert_eq!(
                serde_json::to_value(Reply::AllowedDomainsBlocked(block)).unwrap(),
                json!({"allowed_domains_blocked": reason})
            );
        }
    }

    #[test]
    fn rule_names_and_review_additions_accept_legacy_payloads() {
        let revision = Uuid::from_u128(1);
        let rule = Uuid::from_u128(2);
        let legacy_rule = json!({
            "sources": [],
            "primary": {"Fixed": "test@example.test"},
            "display_name": false,
            "retired": false,
        });
        let mut config: RuleConfig = serde_json::from_value(legacy_rule.clone()).unwrap();
        assert_eq!(config.name, None);
        assert!(serde_json::to_value(&config).unwrap().get("name").is_none());
        config.name = Some("Test rule".to_string());

        let mut review: Review = serde_json::from_value(json!({
            "actor": Uuid::from_u128(3),
            "destination": Uuid::from_u128(4),
            "proposal": {
                "revision": revision,
                "rules": { (rule.to_string()): legacy_rule },
                "loss_threshold": null,
            },
            "losses": [],
            "previous_threshold": 0,
        }))
        .unwrap();
        assert!(review.additions.is_empty());
        review.proposal.rules.insert(rule, config);
        review.additions.insert(AssignmentRef {
            assignment: Uuid::from_u128(5),
            person: Uuid::from_u128(6),
            rule,
        });
        assert!(!review.requires_confirmation());
        let wire = serde_json::to_value(&review).unwrap();
        assert_eq!(
            wire["proposal"]["rules"][rule.to_string()]["name"],
            "Test rule"
        );
        assert_eq!(wire["additions"][0]["rule"], json!(rule));
        assert_eq!(serde_json::from_value::<Review>(wire).unwrap(), review);
    }

    #[test]
    fn destination_names_round_trip_and_legacy_create_can_omit_name() {
        let destination = Uuid::from_u128(1);
        let revision = Uuid::from_u128(2);
        let legacy_create = json!({
            "create": { "endpoint": "https://provider.example.test/scim/", "policy": "Generic" },
        });
        let creatable = serde_json::from_value::<Command>(legacy_create.clone()).unwrap();
        assert!(matches!(creatable, Command::Create { name: None, .. }));

        let mut named_create = legacy_create;
        named_create["create"]["name"] = json!("Test destination");
        let command: Command = serde_json::from_value(named_create).unwrap();
        assert_eq!(
            serde_json::to_value(command).unwrap()["create"]["name"],
            "Test destination"
        );

        let clear_name = json!({"rename_destination": {"revision": revision, "name": ""}});
        let command: Command = serde_json::from_value(clear_name.clone()).unwrap();
        assert_eq!(serde_json::to_value(command).unwrap(), clear_name);

        let destinations = Destinations {
            destinations: vec![DestinationSummary {
                destination,
                name: Some("Test destination".to_string()),
                revision,
                enabled: false,
                paused: true,
                endpoint: Url::parse("https://provider.example.test/scim").unwrap(),
                designation: None,
                local_activation: LocalActivation::NotDesignated,
                health: Health::default(),
            }],
        };
        let wire = json!({ "destinations": [{
            "destination": destination,
            "name": "Test destination",
            "revision": revision,
            "enabled": false,
            "paused": true,
            "endpoint": "https://provider.example.test/scim",
            "designation": null,
            "local_activation": "not_designated",
            "health": {
                "seen_at": null,
                "completed_at": null,
                "held": 0,
                "unresolved": 0,
                "suspension_due_since": null,
                "failure": null,
                "recovery_required": false,
                "drained": false,
            },
        }] });
        assert_eq!(serde_json::to_value(&destinations).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<Destinations>(wire).unwrap(),
            destinations
        );
    }

    #[test]
    fn read_only_reviews_round_trip_with_nullable_visibility() {
        let revision = Uuid::from_u128(1);
        let assignment = Uuid::from_u128(2);
        let person = Uuid::from_u128(3);
        let rule = Uuid::from_u128(4);
        let provider_id = "provider-test-account";
        let external_id = Uuid::from_u128(5);
        for (query, query_wire, reply, reply_wire) in [
            (
                Query::PreviewEnable,
                json!("preview_enable"),
                Reply::EnablePreview(None),
                json!({"enable_preview": null}),
            ),
            (
                Query::Details,
                json!("details"),
                Reply::Details(None),
                json!({"details": null}),
            ),
        ] {
            assert_eq!(serde_json::to_value(query).unwrap(), query_wire);
            assert!(serde_json::from_value::<Query>(query_wire).is_ok());
            assert_eq!(serde_json::to_value(reply).unwrap(), reply_wire);
            assert!(serde_json::from_value::<Reply>(reply_wire).is_ok());
        }

        let preview = json!({ "enable_preview": {
            "revision": revision,
            "accounts": [{ "assignment": assignment, "person": person, "rule": rule,
                "issues": ["MissingRequiredAlias"] }],
        } });
        let parsed: Reply = serde_json::from_value(preview.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), preview);

        let details = json!({ "details": {
            "revision": revision,
            "outstanding": [{ "assignment": assignment, "person": person, "rule": rule }],
            "pending_suspensions": [{ "assignment": assignment, "person": person, "rule": rule,
                "due_since": 123 }],
            "held": { "listed": {
                "accounts": [
                    { "assignment": assignment, "person": person, "rule": rule, "reason": {
                        "issues": ["LoginConflict"], "pending_reinstatement": false,
                        "failed_attempt": { "refused": 409 } } },
                    { "assignment": assignment, "person": null, "rule": null, "reason": null },
                    { "assignment": null, "person": null, "rule": null, "reason": null },
                ],
                "hidden": 2,
            } },
            "unresolved": [{ "provider_id": provider_id, "external_id": external_id, "active": null }],
        } });
        let parsed: Reply = serde_json::from_value(details.clone()).unwrap();
        let debug = format!("{parsed:?}");
        assert!(!debug.contains(provider_id));
        assert!(!debug.contains(&external_id.to_string()));
        assert_eq!(serde_json::to_value(parsed).unwrap(), details);
        for (held, wire) in [
            (HeldAccounts::NotReported, "not_reported"),
            (HeldAccounts::TooMany, "too_many"),
        ] {
            assert_eq!(serde_json::to_value(held).unwrap(), wire);
        }
        assert_eq!(
            serde_json::to_value(FailedAttempt::Unknown).unwrap(),
            "unknown"
        );

        assert_eq!(
            serde_json::to_value(FailureReason::IncompleteAddresses).unwrap(),
            json!("incomplete_addresses"),
        );
    }

    #[test]
    fn address_policy_round_trips_canonical_json() {
        let contacts = AddressPolicy {
            username_format: UsernameFormat::Email,
            allowed_domains: BTreeSet::from(["example.test".to_string()]),
            ..AddressPolicy::default()
        };
        for (policy, wire) in [
            (
                AddressPolicy::default(),
                json!({
                    "username_format": "unrestricted",
                    "allowed_domains": [],
                    "email_mode": "contacts",
                    "one_per_person_per_domain": false,
                }),
            ),
            (
                contacts,
                json!({
                    "username_format": "email",
                    "allowed_domains": ["example.test"],
                    "email_mode": "contacts",
                    "one_per_person_per_domain": false,
                }),
            ),
        ] {
            assert!(!policy.manages_aliases());
            assert_eq!(serde_json::to_value(&policy).unwrap(), wire);
            assert_eq!(
                serde_json::from_value::<AddressPolicy>(wire).unwrap(),
                policy
            );
        }
    }

    #[test]
    fn address_policy_reads_legacy_json_and_writes_canonical_json() {
        let generic: AddressPolicy = serde_json::from_str(r#""Generic""#).unwrap();
        assert_eq!(generic, AddressPolicy::default());

        for (legacy_domains, canonical_domains) in [
            (
                json!(["second.test", "Example.test"]),
                json!(["Example.test", "second.test"]),
            ),
            (json!([]), json!([])),
        ] {
            let aliases: AddressPolicy = serde_json::from_value(json!({
                "Stalwart": {"domains": legacy_domains},
            }))
            .unwrap();
            assert!(aliases.manages_aliases());
            let canonical = json!({
                "username_format": "email",
                "allowed_domains": canonical_domains,
                "email_mode": "managed_aliases",
                "one_per_person_per_domain": true,
            });
            assert_eq!(serde_json::to_value(&aliases).unwrap(), canonical);
            assert_eq!(
                serde_json::from_value::<AddressPolicy>(canonical).unwrap(),
                aliases
            );
        }
    }

    #[test]
    fn address_policy_rejects_invalid_or_ambiguous_json() {
        let Value::Object(canonical) = serde_json::to_value(AddressPolicy::default()).unwrap()
        else {
            panic!("expected a policy object");
        };
        for field in canonical.keys() {
            let mut missing = canonical.clone();
            missing.remove(field);
            assert!(
                serde_json::from_value::<AddressPolicy>(Value::Object(missing)).is_err(),
                "missing {field}"
            );
        }
        for (key, value) in [
            ("username_format", json!("Email")),
            ("username_format", json!({"unrestricted": null})),
            ("email_mode", json!("aliases")),
            ("email_mode", json!({"contacts": null})),
            ("allowed_domains", json!(null)),
            ("one_per_person_per_domain", json!("false")),
            ("unknown", json!(true)),
            ("Stalwart", json!({"domains": ["example.test"]})),
        ] {
            let mut invalid = canonical.clone();
            invalid.insert(key.to_string(), value);
            assert!(
                serde_json::from_value::<AddressPolicy>(Value::Object(invalid)).is_err(),
                "invalid {key}"
            );
        }
        for invalid in [
            r#"["unrestricted",[],"contacts",false]"#,
            r#"{"username_format":"unrestricted","username_format":"email","allowed_domains":[],"email_mode":"contacts","one_per_person_per_domain":false}"#,
            r#""Stalwart""#,
            r#"{"Generic":null}"#,
            r#"{"Stalwart":{}}"#,
            r#"{"Stalwart":{"domains":[42]}}"#,
            r#"{"Stalwart":[["example.test"]]}"#,
            r#"{"Stalwart":{"domains":["example.test"],"extra":false}}"#,
            r#"{"Stalwart":{"domains":["example.test"],"domains":["other.test"]}}"#,
            r#"{"Stalwart":{"domains":["example.test"]},"Generic":null}"#,
        ] {
            assert!(
                serde_json::from_str::<AddressPolicy>(invalid).is_err(),
                "{invalid}"
            );
        }
    }
}
