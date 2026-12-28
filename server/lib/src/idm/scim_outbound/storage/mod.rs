//! Privileged directory storage installed at domain level 1.14.
//! These operations take the caller's transaction and never commit it.
//! K3 must authorise the caller, sources, attributes and scope changes before
//! using them. C3 must re-evaluate the committed inputs and check local writer
//! activation separately. Neither activation nor dispatch belongs in a backup.
//!
//! Store one versioned value per consistency boundary. In particular an attempt
//! *is* its durable reservation, so replication cannot split it from intent.
//! This relies on a single writer. It does not resolve concurrent replica writes.
use super::Source;
use super::{assignment_id, Action, Claim, Eligibility, Evaluation};
use crate::{
    migration_data::scim_outbound::*,
    prelude::*,
    schema::SchemaTransaction,
    valueset::{ValueSetPrivateBinary, ValueSetSecret},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod domains;
mod health;
mod intent;
pub use health::*;
pub use intent::*;
#[cfg(test)]
pub(crate) mod tests;

type Result<T> = std::result::Result<T, OperationError>;

/// Never infer support from the domain version alone. Even at the target level
/// neither an unmodified replica nor a custom attribute with the same name is
/// sufficient. Existing unit fixtures install the exact definitions in memory
/// on 1.13. No production transaction accepts that fallback.
pub fn check_schema<'a>(tx: &impl QueryServerTransaction<'a>) -> Result<()> {
    let schema = tx.get_schema();
    let level = tx.get_domain_version();
    if !LEVEL_SUPPORTED
        || !(level == DOMAIN_LEVEL_1_14 || (cfg!(test) && level == DOMAIN_LEVEL_1_13))
        || attributes().iter().any(|a| {
            schema.get_attributes().get(&a.name).is_none_or(|current| {
                current.uuid != a.uuid
                    || current.syntax != a.syntax
                    || current.indexed
                    || current.unique
                    || current.phantom
                    || current.multivalue
                    || current.sync_allowed
                    || !bool::from(current.replicated)
            })
        })
        || classes().iter().any(|c| {
            schema.get_classes().get(&c.name).is_none_or(|current| {
                current.uuid != c.uuid
                    || current.systemmust != c.systemmust
                    || current.systemmay != c.systemmay
                    || current.sync_allowed
            })
        })
    {
        return Err(OperationError::InvalidState);
    }
    Ok(())
}

const FORMAT: u8 = 1;

fn encode<T: Serialize>(record: &T) -> Result<Vec<u8>> {
    serde_cbor::to_vec(&(FORMAT, record)).map_err(|_| OperationError::InvalidValueState)
}

fn decode<T: DeserializeOwned>(entry: &EntrySealedCommitted, class: &str, attr: &str) -> Result<T> {
    if !entry.attribute_equality(Attribute::Class, &PartialValue::new_iutf8(class))
        || entry.mask_recycled_ts().is_none()
    {
        return Err(OperationError::InvalidEntryState);
    }
    let bytes = entry
        .get_ava_single_private_binary(Attribute::from(attr))
        .ok_or(OperationError::InvalidEntryState)?;
    let (version, record): (u8, T) =
        serde_cbor::from_slice(bytes).map_err(|_| OperationError::InvalidEntryState)?;
    if version != FORMAT {
        return Err(OperationError::InvalidEntryState);
    }
    Ok(record)
}

fn record_entry(id: Uuid, class: &str, attr: &str, data: Vec<u8>) -> EntryInitNew {
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, Value::new_iutf8n(class)),
        (Attribute::Uuid, Value::Uuid(id))
    );
    entry.add_ava(Attribute::from(attr), Value::PrivateBinary(data));
    entry
}

pub use kanidm_proto::scim_outbound::{AddressPolicy, Designation, Mapping, RuleConfig};

/// Server-owned attribution is replicated atomically with the approved rule.
/// No caller can submit approver identities, and no session material is stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Approvals {
    pub(super) sources: BTreeMap<Source, Uuid>,
    #[serde(default)]
    pub(super) aliases: BTreeMap<Uuid, Uuid>,
    pub(super) primary: Option<Uuid>,
    pub(super) display: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub id: Uuid,
    pub revision: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub endpoint: Url,
    pub policy: AddressPolicy,
    pub rules: BTreeMap<Uuid, RuleConfig>,
    #[serde(default)]
    pub(super) approvals: BTreeMap<Uuid, Approvals>,
    pub designation: Option<Designation>,
    /// Every earlier designation, oldest first. Any of them may have sent requests.
    #[serde(default)]
    pub(super) predecessors: Vec<Designation>,
    pub enabled: bool,
    #[serde(default)]
    pub paused: bool,
    credential_revision: Option<Uuid>,
    #[serde(default)]
    pub(super) loss_threshold: u32,
}

// Kept in the secret attribute only. No Debug, status field or serialisable
// configuration object can disclose its value. Backups must be protected.
#[derive(Serialize, Deserialize)]
struct BoundCredential {
    destination: Uuid,
    endpoint: Url,
    revision: Uuid,
    token: String,
}

/// Validated in the same read as the destination. Deliberately no Debug or Serialize.
pub struct Token(String);

impl Token {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

pub enum Change {
    Rule(Uuid, RuleConfig),
    AllowedDomains(BTreeSet<String>),
    Name(Option<String>),
    Endpoint(Url),
    Designate(Uuid),
    Credential(Option<String>),
    Paused(bool),
}

pub(super) fn validate_name(name: Option<&str>) -> Result<()> {
    if name.is_some_and(|name| {
        name.trim().is_empty() || name.chars().any(char::is_control) || name.chars().count() > 128
    }) {
        return Err(OperationError::InvalidValueState);
    }
    Ok(())
}

fn validate_endpoint(endpoint: &Url) -> Result<()> {
    let path = endpoint.path();
    // Match the runtime client's decoded-segment check, including separators
    // that survive Url parsing. Encoded dots inside a filename remain valid.
    let dot_segments = path
        .to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .split(['/', '\\'])
        .any(|segment| segment == "." || segment == "..");
    if endpoint.scheme() != "https"
        || (path != "/" && path.ends_with('/'))
        || dot_segments
        || endpoint.host().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return Err(OperationError::InvalidValueState);
    }
    Ok(())
}

impl Config {
    fn validate_rule(&self, rule: &RuleConfig) -> Result<()> {
        validate_name(rule.name.as_deref())?;
        super::mapping::validate(rule, &self.policy).map_err(|_| OperationError::InvalidValueState)
    }

    pub fn create(
        tx: &mut QueryServerWriteTransaction,
        id: Uuid,
        endpoint: Url,
        policy: AddressPolicy,
    ) -> Result<Self> {
        Self::create_checked(tx, id, endpoint, policy, None, None)
    }

    pub(super) fn create_checked(
        tx: &mut QueryServerWriteTransaction,
        id: Uuid,
        endpoint: Url,
        policy: AddressPolicy,
        name: Option<String>,
        caller: Option<&Identity>,
    ) -> Result<Self> {
        check_schema(tx)?;
        let (config, entry) = Self::create_entry(id, endpoint, policy, name)?;
        let entries = if let Some(ident) = caller {
            let event = CreateEvent::new_impersonate_identity(ident.clone(), vec![entry]);
            if !tx
                .get_accesscontrols()
                .create_allow_operation(&event, &event.entries)?
            {
                return Err(OperationError::AccessDenied);
            }
            event.entries
        } else {
            vec![entry]
        };
        tx.internal_create(entries)?;
        Ok(config)
    }

    pub(super) fn create_entry(
        id: Uuid,
        endpoint: Url,
        policy: AddressPolicy,
        name: Option<String>,
    ) -> Result<(Self, EntryInitNew)> {
        validate_name(name.as_deref())?;
        validate_endpoint(&endpoint)?;
        if !super::policy::valid_configuration(&policy) {
            return Err(OperationError::InvalidValueState);
        }
        let config = Self {
            id,
            revision: Uuid::new_v4(),
            name,
            endpoint,
            policy,
            rules: BTreeMap::new(),
            approvals: BTreeMap::new(),
            designation: None,
            predecessors: Vec::new(),
            enabled: false,
            paused: false,
            credential_revision: None,
            loss_threshold: 0,
        };
        let entry = record_entry(id, DESTINATION, CONFIG, encode(&config)?);
        Ok((config, entry))
    }

    pub fn configured(&self) -> bool {
        self.credential_revision.is_some()
    }

    pub fn read<'a>(tx: &mut impl QueryServerTransaction<'a>, id: Uuid) -> Result<Self> {
        Self::read_with_credential(tx, id).map(|(config, _)| config)
    }

    pub(super) fn from_entry(entry: &EntrySealedCommitted) -> Result<Self> {
        let config: Self = decode(entry, DESTINATION, CONFIG)?;
        validate_name(config.name.as_deref())?;
        validate_endpoint(&config.endpoint)?;
        for rule in config.rules.values() {
            config.validate_rule(rule)?;
        }
        if config.id != entry.get_uuid() {
            return Err(OperationError::InvalidEntryState);
        }
        Ok(config)
    }

    /// Only the writer needs the token. Never accept a caller-supplied endpoint.
    pub fn read_with_credential<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        id: Uuid,
    ) -> Result<(Self, Option<Token>)> {
        check_schema(tx)?;
        let entry = tx.internal_search_uuid(id)?;
        let config = Self::from_entry(&entry)?;
        // A partial replication/restore or a stale secret must fail closed.
        let token = match (
            config.credential_revision,
            entry.get_ava_single_secret(Attribute::from(CREDENTIAL)),
        ) {
            (None, None) => None,
            (Some(revision), Some(secret)) => {
                let bound: BoundCredential =
                    serde_json::from_str(secret).map_err(|_| OperationError::InvalidEntryState)?;
                if bound.destination != id
                    || bound.endpoint != config.endpoint
                    || bound.revision != revision
                    || bound.token.is_empty()
                {
                    return Err(OperationError::InvalidEntryState);
                }
                Some(Token(bound.token))
            }
            _ => return Err(OperationError::InvalidEntryState),
        };
        Ok((config, token))
    }

    fn check_current(&self, tx: &mut QueryServerWriteTransaction) -> Result<()> {
        if Self::read(tx, self.id)? != *self {
            return Err(OperationError::InvalidState);
        }
        Ok(())
    }

    /// One revision per accepted proposal, including multi-rule edits. The
    /// administrator has checked source authority and compared the full impact.
    pub(super) fn apply_rules(
        &self,
        tx: &mut QueryServerWriteTransaction,
        actor: Uuid,
        changes: BTreeMap<Uuid, RuleConfig>,
        loss_threshold: u32,
    ) -> Result<Self> {
        self.check_current(tx)?;
        let mut next = Self {
            revision: Uuid::new_v4(),
            loss_threshold,
            ..self.clone()
        };
        for (id, rule) in changes {
            self.validate_rule(&rule)?;
            let previous = self.rules.get(&id);
            let approvals = next.approvals.entry(id).or_default();
            // Editing an assignment neither approves a mapping nor renews
            // another delegate's approval of an existing source.
            approvals
                .sources
                .retain(|source, _| rule.sources.contains(source));
            for source in &rule.sources {
                if previous.is_none_or(|old| !old.sources.contains(source)) {
                    approvals.sources.insert(*source, actor);
                }
            }
            if previous.is_none_or(|old| old.primary != rule.primary) {
                approvals.primary = Some(actor);
            }
            approvals
                .aliases
                .retain(|id, _| rule.aliases.contains_key(id));
            for (alias_id, alias) in &rule.aliases {
                if previous.and_then(|old| old.aliases.get(alias_id)) != Some(alias) {
                    approvals.aliases.insert(*alias_id, actor);
                }
            }
            if previous.is_none_or(|old| {
                old.display_name != rule.display_name
                    || old.display_mapping != rule.display_mapping
                    || old.display_ownership != rule.display_ownership
            }) {
                approvals.display = Some(actor);
            }
            next.rules.insert(id, rule);
        }
        next.save_config(tx)
    }

    /// Attribution changes only after explicit full-authority reapproval.
    /// Rules and assignments retain their identities and qualification paths.
    pub(super) fn reapprove(
        &self,
        tx: &mut QueryServerWriteTransaction,
        actor: Uuid,
        id: Uuid,
    ) -> Result<Self> {
        self.check_current(tx)?;
        let rule = self
            .rules
            .get(&id)
            .filter(|rule| !rule.retired)
            .ok_or(OperationError::InvalidState)?;
        let mut next = self.clone();
        next.revision = Uuid::new_v4();
        next.approvals.insert(
            id,
            Approvals {
                sources: rule.sources.iter().map(|source| (*source, actor)).collect(),
                aliases: rule.aliases.keys().map(|id| (*id, actor)).collect(),
                primary: Some(actor),
                display: Some(actor),
            },
        );
        next.save_config(tx)
    }

    fn save_config(self, tx: &mut QueryServerWriteTransaction) -> Result<Self> {
        tx.internal_modify_uuid(
            self.id,
            &ModifyList::new_set(CONFIG.into(), ValueSetPrivateBinary::new(encode(&self)?)),
        )?;
        Ok(self)
    }

    /// Administration has matched the designation to this host's activation.
    pub(super) fn enable(
        mut self,
        tx: &mut QueryServerWriteTransaction,
        generation: Uuid,
    ) -> Result<Self> {
        self.check_current(tx)?;
        let health = Health::read(tx, self.id)?;
        if self.enabled
            || self.paused
            || !self.configured()
            || (health.drained && health.ready == Some(generation))
        {
            return Err(OperationError::InvalidState);
        }
        self.enabled = true;
        self.revision = Uuid::new_v4();
        self.save_config(tx)
    }

    pub fn change(&self, tx: &mut QueryServerWriteTransaction, change: Change) -> Result<Self> {
        self.check_current(tx)?;
        let mut next = self.clone();
        next.revision = Uuid::new_v4();
        let mut mods = ModifyList::new();
        match change {
            Change::Rule(id, rule) => {
                if self.rules.get(&id).is_some_and(|r| r.retired) {
                    return Err(OperationError::InvalidState);
                }
                next.approvals.remove(&id);
                self.validate_rule(&rule)?;
                super::mapping::check_published(&rule, &super::mapping::published(tx))?;
                next.rules.insert(id, rule);
            }
            Change::AllowedDomains(domains) => {
                let (policy, blocked) = self.review_domains(tx, &domains)?;
                if !blocked.is_ok_and(|blocked| blocked.is_empty()) {
                    return Err(OperationError::InvalidState);
                }
                next.policy = policy;
            }
            Change::Name(name) => {
                validate_name(name.as_deref())?;
                next.name = name;
            }
            Change::Designate(replica) => {
                next.predecessors.extend(self.designation);
                next.designation = Some(Designation {
                    replica,
                    generation: Uuid::new_v4(),
                });
            }
            Change::Endpoint(endpoint) => {
                validate_endpoint(&endpoint)?;
                next.endpoint = endpoint;
                next.enabled = false;
                next.paused = false;
                next.predecessors.extend(self.designation);
                next.designation = None;
                next.credential_revision = None;
                mods.push_mod(m_purge(CREDENTIAL.into()));
            }
            Change::Credential(None) => {
                next.enabled = false;
                next.paused = false;
                next.credential_revision = None;
                mods.push_mod(m_purge(CREDENTIAL.into()));
            }
            Change::Paused(paused) => {
                // Resuming never enables a destination, including after a credential clear.
                if !self.enabled || self.paused == paused {
                    return Err(OperationError::InvalidState);
                }
                next.paused = paused;
            }
            Change::Credential(Some(token)) => {
                if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
                    return Err(OperationError::InvalidValueState);
                }
                next.credential_revision = Some(next.revision);
                let secret = serde_json::to_string(&BoundCredential {
                    destination: self.id,
                    endpoint: self.endpoint.clone(),
                    revision: next.revision,
                    token,
                })
                .map_err(|_| OperationError::InvalidValueState)?;
                mods.push_mod(Modify::Set(CREDENTIAL.into(), ValueSetSecret::new(secret)));
            }
        }
        mods.push_mod(Modify::Set(
            CONFIG.into(),
            ValueSetPrivateBinary::new(encode(&next)?),
        ));
        tx.internal_modify_uuid(self.id, &mods)?;
        Ok(next)
    }
}
