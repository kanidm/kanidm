//! Experimental administration of dynamic registration and authenticated introspection.
//!
//! These use the access that administrators already have. Whoever can change the scope maps of a
//! resource server decides who gets access to it, so the same right applies to its policy. Keys
//! need the matching key action. Grants belong to a person, so each one needs the right to view
//! or remove the OAuth2 sessions of that person.

use super::*;
use crate::{
    migration_data::oauth2_dcr::{
        DISABLED, INTROSPECTION, INTROSPECTION_SECRET, KEY_ACTION_RETAIN,
    },
    server::access::{Access, AccessControlsTransaction, AccessEffectivePermission},
    value::KeyStatus,
};
use kanidm_proto::oauth2_registration::{
    Command, Cursor, Grant, GrantPage, GrantState, Key, PolicyStatus, Query, RegistrationSummary,
    Reply, Status,
};

type Result<T> = std::result::Result<T, OperationError>;

const MAX_PAGE: usize = 100;
/// A successor should replace a key within the period that someone plans for.
const MAX_ROTATION_DELAY: u64 = 90 * 24 * 60 * 60;

fn require(permitted: bool) -> Result<()> {
    permitted.then_some(()).ok_or(OperationError::AccessDenied)
}

fn permits(access: &Access, attr: &Attribute) -> bool {
    match access {
        Access::Grant => true,
        Access::Deny => false,
        Access::Allow(attrs) => attrs.contains(attr),
    }
}

fn effective<'a>(
    tx: &impl QueryServerTransaction<'a>,
    ident: &Identity,
    entry: &Arc<EntrySealedCommitted>,
) -> Result<AccessEffectivePermission> {
    tx.get_accesscontrols()
        .effective_permission_check(ident, None, std::slice::from_ref(entry))?
        .pop()
        .filter(|access| access.target == entry.get_uuid())
        .ok_or(OperationError::InvalidState)
}

fn can_view_grants(access: &AccessEffectivePermission) -> bool {
    permits(&access.search, &Attribute::OAuth2Session) && permits(&access.search, &Attribute::Uuid)
}

fn can_revoke_grants(access: &AccessEffectivePermission) -> bool {
    can_view_grants(access) && permits(&access.modify_rem, &Attribute::OAuth2Session)
}

struct Target {
    parent: Uuid,
    name: String,
    access: AccessEffectivePermission,
}

impl Target {
    /// Without the DCR schema there is nothing to administer.
    fn load<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        parent: Uuid,
    ) -> Result<Self> {
        require(matches!(ident.origin, IdentType::User(_)))?;
        if !installed(tx) {
            return Err(OperationError::NoMatchingEntries);
        }
        let entry = tx.impersonate_search_uuid(parent, ident)?;
        if !entry.has_class(&EntryClass::OAuth2ResourceServer) {
            return Err(OperationError::NoMatchingEntries);
        }
        let access = effective(tx, ident, &entry)?;
        require(permits(&access.search, &Attribute::OAuth2RsScopeMap))?;
        Ok(Target {
            parent,
            name: entry
                .get_ava_single_iname(Attribute::Name)
                .ok_or(OperationError::InvalidEntryState)?
                .to_string(),
            access,
        })
    }

    fn can_modify(&self, attr: &Attribute) -> bool {
        permits(&self.access.modify_pres, attr) && permits(&self.access.modify_rem, attr)
    }

    fn require_modify(&self, attr: &Attribute) -> Result<()> {
        require(self.can_modify(attr))
    }

    fn policy<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        generation: Uuid,
    ) -> Result<Policy> {
        Policy::read(tx, self.parent)?
            .filter(|policy| policy.generation == generation)
            .ok_or(OperationError::InvalidState)
    }

    /// Refuse a change that was decided with other settings than the current ones.
    fn require_reviewed<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        generation: Uuid,
        revision: Option<Uuid>,
    ) -> Result<()> {
        let policy = self.policy(tx, generation)?;
        if let Some(revision) = revision {
            let (eligible, _) = visible_eligible(tx, ident, &policy)?;
            if revision != policy_revision(&policy, &eligible)? {
                return Err(OperationError::InvalidState);
            }
        }
        Ok(())
    }
}

/// Who the caller can see of those that are eligible, and whether there are others.
fn visible_eligible<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
    policy: &Policy,
) -> Result<(BTreeSet<Uuid>, bool)> {
    let mut eligible = BTreeSet::new();
    for id in &policy.eligible {
        match tx.impersonate_search_uuid(*id, ident) {
            Ok(_) => {
                eligible.insert(*id);
            }
            Err(OperationError::NoMatchingEntries) => {}
            Err(err) => return Err(err),
        }
    }
    let is_hidden = eligible != policy.eligible;
    Ok((eligible, is_hidden))
}

/// Identifies the settings that a caller reviewed.
///
/// This depends on the content alone, so replicas agree on it once they have converged. The last
/// change of the entry would not do: two concurrent changes merge into the later one, which one of
/// the replicas had before with other content. It must not depend on anyone that the caller can't
/// see, because they could then find out who that is by trying.
fn policy_revision(policy: &Policy, visible: &BTreeSet<Uuid>) -> Result<Uuid> {
    let content = serde_json::to_string(&(
        policy.generation,
        &policy.allowed_profiles,
        &policy.scopes,
        visible,
        *visible != policy.eligible,
    ))
    .map_err(|_| OperationError::SerdeJsonError)?;
    digest(&content)
        .first_chunk()
        .map(|bytes| uuid::Builder::from_custom_bytes(*bytes).into_uuid())
        .ok_or(OperationError::InvalidState)
}

pub(in crate::idm::oauth2) struct IntrospectionPolicy {
    digest: Option<String>,
}

/// If several replicas each created a credential, none of them is accepted until an administrator
/// issues a new one.
pub(in crate::idm::oauth2) fn introspection_policy<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    parent: Uuid,
) -> Result<Option<IntrospectionPolicy>> {
    if !installed(tx) {
        return Ok(None);
    }
    let entries = tx.internal_search(introspection_filter(parent))?;
    Ok(match entries.as_slice() {
        [] => None,
        [entry] => Some(IntrospectionPolicy {
            digest: entry
                .get_ava_single_secret(Attribute::from(INTROSPECTION_SECRET))
                .map(str::to_string),
        }),
        _ => Some(IntrospectionPolicy { digest: None }),
    })
}

fn introspection_filter(parent: Uuid) -> Filter<FilterInvalid> {
    filter!(f_and!([
        f_eq(Attribute::Class, PartialValue::new_iutf8(INTROSPECTION)),
        f_eq(Attribute::Refers, PartialValue::Refer(parent))
    ]))
}

fn encode_digest(secret: &str) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(digest(secret))
}

/// The answer to a service that introspects a token.
#[derive(Debug)]
pub enum Introspection {
    Response(Box<AccessTokenIntrospectResponse>),
    /// Only say that the token isn't active. The service authenticated, but anything more could
    /// describe a token of another resource server.
    Inactive,
    /// This resource server requires a valid credential.
    Unauthenticated,
}

impl IdmServerProxyReadTransaction<'_> {
    /// Introspect for a service that may have a credential. A credential only works for tokens of
    /// its own resource server. Others keep their behaviour, unless they require authentication.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_token_introspect_caller(
        &mut self,
        client_auth_info: &ClientAuthInfo,
        intr_req: &AccessTokenIntrospectRequest,
        ct: Duration,
    ) -> std::result::Result<Introspection, Oauth2Error> {
        let key_id = JwsCompact::from_str(&intr_req.token)
            .ok()
            .and_then(|jws| jws.header().kid.clone())
            .or_else(|| {
                JweCompact::from_str(&intr_req.token)
                    .ok()
                    .and_then(|jwe| jwe.header().kid.clone())
            });
        let token_server = key_id
            .and_then(|key_id| self.oauth2rs.inner.rs_from_kid(&key_id))
            .map(|o2rs| o2rs.uuid);
        let caller = self
            .introspection_caller(client_auth_info)
            .map_err(Oauth2Error::ServerError)?;

        if let Some(caller) = caller {
            if token_server != Some(caller) {
                return Ok(Introspection::Inactive);
            }
            return match self.check_oauth2_token_introspect(intr_req, ct) {
                Ok(response) if response.active => Ok(Introspection::Response(Box::new(response))),
                Err(Oauth2Error::ServerError(err)) => Err(Oauth2Error::ServerError(err)),
                Err(Oauth2Error::TemporarilyUnavailable) => {
                    Err(Oauth2Error::TemporarilyUnavailable)
                }
                Ok(_) | Err(_) => Ok(Introspection::Inactive),
            };
        }

        if let Some(token_server) = token_server {
            let is_required = introspection_policy(&mut self.qs_read, token_server)
                .map_err(Oauth2Error::ServerError)?
                .is_some();
            if is_required {
                security_info!(resource_server = %token_server, "Introspection without a valid credential");
                return Ok(Introspection::Unauthenticated);
            }
        }
        self.check_oauth2_token_introspect(intr_req, ct)
            .map(Box::new)
            .map(Introspection::Response)
    }

    /// The resource server whose introspection credential this is.
    fn introspection_caller(&mut self, client_auth_info: &ClientAuthInfo) -> Result<Option<Uuid>> {
        let Some(client_auth) = client_auth_info
            .basic_authz
            .as_deref()
            .and_then(|authz| parse_basic_authz(authz).ok())
        else {
            return Ok(None);
        };
        let (Some(parent), Some(secret)) = (
            self.oauth2rs
                .inner
                .rs_set_get(&client_auth.client_id)
                .map(|o2rs| o2rs.uuid),
            client_auth.client_secret,
        ) else {
            return Ok(None);
        };
        let expected = introspection_policy(&mut self.qs_read, parent)?
            .and_then(|policy| policy.digest)
            .map(CtSecret::from);
        Ok(expected
            .is_some_and(|expected| expected.ct_eq(&encode_digest(&secret)))
            .then_some(parent))
    }
}

/// One stored grant, with what it depends on.
struct Row {
    person: Arc<EntrySealedCommitted>,
    session_id: Uuid,
    session: OAuth2Session,
    grant: OAuth2DynamicGrant,
}

impl Row {
    fn state<'a>(
        &self,
        tx: &impl QueryServerTransaction<'a>,
        o2rs: &Oauth2RS,
        policy: Option<&Policy>,
        ct: Duration,
    ) -> Result<GrantState> {
        let now = OffsetDateTime::UNIX_EPOCH + ct;
        Ok(match &self.session.state {
            SessionState::RevokedAt(_) => GrantState::Revoked,
            SessionState::ExpiresAt(expires) if *expires <= now => GrantState::Expired,
            SessionState::ExpiresAt(_) | SessionState::NeverExpires => {
                let is_permitted = o2rs.current_resource(self.grant.resource.as_ref()).is_ok()
                    && match policy {
                        Some(policy) => policy.permits(tx, o2rs, &self.person, &self.grant)?,
                        None => false,
                    };
                if !is_permitted {
                    GrantState::Blocked
                } else if self.grant.pending {
                    GrantState::Pending
                } else {
                    GrantState::Active
                }
            }
        })
    }

    /// It hasn't ended, whether or not it can be used now.
    fn is_open(&self, ct: Duration) -> bool {
        match &self.session.state {
            SessionState::RevokedAt(_) => false,
            SessionState::ExpiresAt(expires) => *expires > OffsetDateTime::UNIX_EPOCH + ct,
            SessionState::NeverExpires => true,
        }
    }
}

/// Everyone with an OAuth2 session at this resource server, including manual ones.
fn holders<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    parent: Uuid,
) -> Result<Vec<Arc<EntrySealedCommitted>>> {
    tx.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::Person.into()),
        f_eq(Attribute::OAuth2Session, PartialValue::Refer(parent))
    ])))
}

fn rows(person: &Arc<EntrySealedCommitted>, parent: Uuid) -> Vec<Row> {
    person
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .into_iter()
        .flatten()
        .filter(|(_, session)| session.rs_uuid == parent)
        .filter_map(|(session_id, session)| {
            session.dynamic.as_deref().map(|grant| Row {
                person: person.clone(),
                session_id: *session_id,
                session: session.clone(),
                grant: grant.clone(),
            })
        })
        .collect()
}

/// Read-only operations for whoever administers `parent`.
impl IdmServerProxyReadTransaction<'_> {
    #[instrument(level = "debug", skip_all)]
    pub fn oauth2_registration_query(
        &mut self,
        ident: &Identity,
        parent: Uuid,
        query: &Query,
        ct: Duration,
    ) -> Result<Reply> {
        let target = Target::load(&mut self.qs_read, ident, parent)?;
        match query {
            Query::Status => self.registration_status(ident, &target).map(Reply::Status),
            Query::Grants {
                registration,
                person,
                include_inactive,
                after,
                limit,
            } => {
                if !(1..=MAX_PAGE).contains(limit) {
                    return Err(OperationError::InvalidValueState);
                }
                let o2rs = self
                    .oauth2rs
                    .inner
                    .rs_from_uuid(&parent)
                    .cloned()
                    .ok_or(OperationError::NoMatchingEntries)?;
                // Show the grants even if several policies exist. They are then all blocked.
                let policy = match Policy::read(&mut self.qs_read, parent) {
                    Ok(policy) => policy,
                    Err(OperationError::InvalidState) => None,
                    Err(err) => return Err(err),
                };

                let can_modify_parent = ident.access_scope() == AccessScope::ReadWrite
                    && target.can_modify(&Attribute::OAuth2RsScopeMap);
                let mut revocable_registrations = BTreeMap::new();
                let mut partial = false;
                let mut grants = Vec::new();
                for holder in holders(&mut self.qs_read, parent)? {
                    let access = effective(&self.qs_read, ident, &holder)?;
                    let can_view = can_view_grants(&access);
                    partial |= !can_view;
                    let show_holder = can_view && person.is_none_or(|id| id == holder.get_uuid());
                    if !show_holder && !can_modify_parent {
                        continue;
                    }
                    let can_revoke = can_revoke_grants(&access);
                    let person_name = (show_holder && permits(&access.search, &Attribute::Spn))
                        .then(|| holder.get_ava_single_proto_string(Attribute::Spn))
                        .flatten();
                    for row in rows(&holder, parent) {
                        if registration.is_some_and(|id| id != row.grant.registration) {
                            continue;
                        }
                        // Check every still-open grant, including blocked or hidden ones and
                        // holders excluded by the person filter. Only visible rows make summaries.
                        if can_modify_parent && row.is_open(ct) {
                            revocable_registrations
                                .entry(row.grant.registration)
                                .and_modify(|permitted| *permitted &= can_revoke)
                                .or_insert(can_revoke);
                        }
                        if !show_holder {
                            continue;
                        }
                        let state = row.state(&self.qs_read, &o2rs, policy.as_ref(), ct)?;
                        let is_current = matches!(state, GrantState::Active | GrantState::Pending);
                        if !is_current && !include_inactive {
                            continue;
                        }
                        grants.push(Grant {
                            grant: row.session_id,
                            registration: row.grant.registration,
                            person: holder.get_uuid(),
                            person_name: person_name.clone(),
                            unverified_label: row.grant.label.clone(),
                            scopes: row.grant.scopes.clone(),
                            resources: row
                                .grant
                                .resource
                                .clone()
                                .map(Into::into)
                                .unwrap_or_default(),
                            state,
                            authorised_at: row.grant.authorised_at.unix_timestamp(),
                            issued_at: row.session.issued_at.unix_timestamp(),
                            expires_at: row
                                .session
                                .state
                                .expires()
                                .map(|expires| expires.unix_timestamp()),
                            revoked_at: row
                                .session
                                .state
                                .revoked_odt()
                                .map(|revoked| revoked.unix_timestamp()),
                        });
                    }
                }
                Ok(Reply::Grants(page(
                    grants,
                    after.as_ref(),
                    *limit,
                    partial,
                    &revocable_registrations,
                    self.qs_read.s_uuid,
                    ct,
                )))
            }
        }
    }

    fn registration_status(&mut self, ident: &Identity, target: &Target) -> Result<Status> {
        let introspection = introspection_policy(&mut self.qs_read, target.parent)?;
        let mut policies = Policy::read_all(&mut self.qs_read, target.parent)?;
        let conflicting_generations = if policies.len() > 1 {
            policies.drain(..).map(|policy| policy.generation).collect()
        } else {
            BTreeSet::new()
        };
        let policy = match policies.pop() {
            Some(policy) => {
                let (eligible, eligible_hidden) =
                    visible_eligible(&mut self.qs_read, ident, &policy)?;
                let keys = keys(&mut self.qs_read, policy.generation)?;
                Some(PolicyStatus {
                    allowed_profiles: policy.allowed_profiles.clone(),
                    generation: policy.generation,
                    revision: Some(policy_revision(&policy, &eligible)?),
                    eligible_hidden,
                    scopes: policy.scopes,
                    eligible,
                    keys: keys
                        .into_iter()
                        .map(|(id, status, valid_from)| Key {
                            id,
                            status: status.to_string(),
                            valid_from,
                        })
                        .collect(),
                })
            }
            None => None,
        };
        Ok(Status {
            policy,
            conflicting_generations,
            introspection_requires_authentication: introspection.is_some(),
            introspection_credential_configured: introspection
                .is_some_and(|policy| policy.digest.is_some()),
        })
    }
}

/// Count everything before selecting the page.
fn page(
    mut grants: Vec<Grant>,
    after: Option<&Cursor>,
    limit: usize,
    partial: bool,
    revocable_registrations: &BTreeMap<Uuid, bool>,
    replica: Uuid,
    ct: Duration,
) -> GrantPage {
    let cursor = |grant: &Grant| Cursor {
        registration: grant.registration,
        person: grant.person,
        grant: grant.grant,
    };
    grants.sort_unstable_by_key(cursor);

    let mut counts: BTreeMap<Uuid, (BTreeSet<Uuid>, usize)> = BTreeMap::new();
    for grant in &grants {
        let (people, count) = counts.entry(grant.registration).or_default();
        people.insert(grant.person);
        *count += 1;
    }

    let mut remaining = grants
        .into_iter()
        .filter(|grant| after.is_none_or(|after| cursor(grant) > *after));
    let grants: Vec<Grant> = remaining.by_ref().take(limit).collect();
    let next = remaining.next().and_then(|_| grants.last().map(cursor));

    GrantPage {
        replica,
        observed_at: ct.as_secs(),
        partial,
        registrations: counts
            .into_iter()
            .map(|(registration, (people, grants))| RegistrationSummary {
                registration,
                people: people.len(),
                grants,
                can_revoke: revocable_registrations
                    .get(&registration)
                    .copied()
                    .unwrap_or(false),
            })
            .collect(),
        grants,
        next,
    }
}

fn keys<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    generation: Uuid,
) -> Result<Vec<(String, KeyStatus, u64)>> {
    Ok(tx
        .internal_search_uuid(generation)?
        .get_ava_set(Attribute::KeyInternalData)
        .and_then(|keys| keys.as_key_internal_map())
        .into_iter()
        .flatten()
        .map(|(id, key)| (id.to_string(), key.status, key.valid_from))
        .collect())
}

fn check_scopes(scopes: &BTreeSet<String>) -> Result<()> {
    if scopes.is_empty() || validate_scopes(scopes).is_err() {
        return Err(OperationError::InvalidValueState);
    }
    Ok(())
}

/// Only list someone who exists, who the caller can see, and who could ever qualify.
fn check_eligible(
    tx: &mut QueryServerWriteTransaction,
    ident: &Identity,
    eligible: &BTreeSet<Uuid>,
) -> Result<()> {
    for id in eligible {
        let entry = tx
            .impersonate_search_uuid(*id, ident)
            .map_err(|_| OperationError::AccessDenied)?;
        if !entry.has_class(&EntryClass::Person) && !entry.has_class(&EntryClass::Group) {
            return Err(OperationError::InvalidValueState);
        }
    }
    Ok(())
}

fn eligible_values(eligible: &BTreeSet<Uuid>) -> impl Iterator<Item = Value> + '_ {
    eligible.iter().map(|id| Value::ReferN(*id))
}

/// End these grants, and leave everything else about the person as it is.
fn revoke(
    tx: &mut QueryServerWriteTransaction,
    person: Uuid,
    grants: impl Iterator<Item = Uuid>,
) -> Result<()> {
    let changes = grants
        .map(|grant| Modify::Removed(Attribute::OAuth2Session, PartialValue::Refer(grant)))
        .collect();
    tx.internal_modify_uuid(person, &ModifyList::new_list(changes))
}

impl IdmServerProxyWriteTransaction<'_> {
    /// Nothing is permanent until the caller commits, which it must only do after a success.
    #[instrument(level = "debug", skip_all)]
    pub fn oauth2_registration_mutate(
        &mut self,
        ident: &Identity,
        parent: Uuid,
        command: Command,
        ct: Duration,
    ) -> Result<Reply> {
        require(ident.access_scope() == AccessScope::ReadWrite)?;
        let tx = &mut self.qs_write;

        // People can end their own grants, without access to the resource server.
        if let Command::RevokeGrant { person, grant } = command {
            return revoke_grant(tx, ident, parent, person, grant, ct);
        }

        let target = Target::load(tx, ident, parent)?;
        let applied = |generation| {
            Ok(Reply::Applied {
                generation: Some(generation),
            })
        };
        match command {
            Command::RevokeGrant { .. } => Err(OperationError::InvalidState),
            Command::Enable {
                scopes,
                eligible,
                allowed_profiles,
            } => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                if allowed_profiles.is_empty() {
                    return Err(OperationError::InvalidValueState);
                }
                check_scopes(&scopes)?;
                check_eligible(tx, ident, &eligible)?;
                if Policy::read(tx, parent)?.is_some() {
                    return Err(OperationError::InvalidState);
                }
                // A concurrent change can restore an entry that was disabled.
                tx.internal_delete_if_exists(&policy_filter(parent))?;
                let generation = Uuid::new_v4();
                let mut entry = entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::KeyObject.to_value()),
                    (Attribute::Class, EntryClass::KeyObjectJwtEs256.to_value()),
                    (Attribute::Class, Value::new_iutf8n(REGISTRATION)),
                    (Attribute::Uuid, Value::Uuid(generation)),
                    (Attribute::Refers, Value::Refer(parent))
                );
                for profile in allowed_profiles {
                    entry.add_ava(
                        Attribute::from(PROFILES),
                        Value::new_iutf8n(profile.as_str()),
                    );
                }
                for scope in scopes {
                    entry.add_ava(Attribute::from(SCOPE), Value::OauthScope(scope));
                }
                for id in eligible_values(&eligible) {
                    entry.add_ava(Attribute::from(ELIGIBLE), id);
                }
                tx.internal_create(vec![entry])?;
                applied(generation)
            }
            Command::SetScopes {
                generation,
                revision,
                scopes,
            } => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                target.require_reviewed(tx, ident, generation, revision)?;
                check_scopes(&scopes)?;
                let changes = std::iter::once(Modify::Purged(Attribute::from(SCOPE)))
                    .chain(scopes.into_iter().map(|scope| {
                        Modify::Present(Attribute::from(SCOPE), Value::OauthScope(scope))
                    }))
                    .collect();
                tx.internal_modify_uuid(generation, &ModifyList::new_list(changes))?;
                applied(generation)
            }
            Command::UpdateEligible {
                generation,
                revision,
                add,
                remove,
            } => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                target.require_reviewed(tx, ident, generation, revision)?;
                check_eligible(tx, ident, &add)?;
                if !add.is_disjoint(&remove) || (add.is_empty() && remove.is_empty()) {
                    return Err(OperationError::InvalidValueState);
                }
                let changes = eligible_values(&add)
                    .map(|id| Modify::Present(Attribute::from(ELIGIBLE), id))
                    .chain(remove.iter().map(|id| {
                        Modify::Removed(Attribute::from(ELIGIBLE), PartialValue::Refer(*id))
                    }))
                    .collect();
                tx.internal_modify_uuid(generation, &ModifyList::new_list(changes))?;
                security_info!(actor = %ident.get_uuid(), resource_server = %parent, ?add, ?remove, "Changed who can authorise dynamically registered clients");
                applied(generation)
            }
            Command::RotateKey { generation, at } => {
                target.require_modify(&Attribute::KeyActionRotate)?;
                target.policy(tx, generation)?;
                let now = ct.as_secs();
                // Only one rotation at a time, so that replicas agree on the next signer.
                let is_scheduled = keys(tx, generation)?.iter().any(|(_, status, valid_from)| {
                    *status == KeyStatus::Valid && *valid_from > now
                });
                if is_scheduled {
                    return Err(OperationError::InvalidState);
                }
                if at <= now || at > now + MAX_ROTATION_DELAY {
                    return Err(OperationError::InvalidValueState);
                }
                tx.internal_modify_uuid(
                    generation,
                    &ModifyList::new_append(
                        Attribute::KeyActionRotate,
                        Value::new_datetime_epoch(Duration::from_secs(at)),
                    ),
                )?;
                applied(generation)
            }
            Command::RetireReplacedKeys { generation } => {
                target.require_modify(&Attribute::KeyActionRotate)?;
                target.policy(tx, generation)?;
                tx.internal_modify_uuid(
                    generation,
                    &ModifyList::new_append(Attribute::from(KEY_ACTION_RETAIN), Value::Bool(true)),
                )?;
                applied(generation)
            }
            Command::RevokeKey { generation, key } => {
                target.require_modify(&Attribute::KeyActionRevoke)?;
                target.policy(tx, generation)?;
                if !keys(tx, generation)?.iter().any(|(id, _, _)| *id == key) {
                    return Err(OperationError::NoMatchingEntries);
                }
                tx.internal_modify_uuid(
                    generation,
                    &ModifyList::new_append(
                        Attribute::KeyActionRevoke,
                        Value::HexString(key.clone()),
                    ),
                )?;
                // The key itself blocks any other grants, once this change reaches them.
                let grants = revoke_matching(tx, parent, ct, |grant| {
                    grant.generation == generation && grant.key_id == key
                })?;
                Ok(Reply::Revoked {
                    grants,
                    observed_at: ct.as_secs(),
                })
            }
            Command::Disable { generation } => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                // Several policies can only be cleared by disabling each one.
                let entry = tx
                    .internal_search(policy_filter(parent))?
                    .into_iter()
                    .find(|entry| entry.get_uuid() == generation)
                    .ok_or(OperationError::InvalidState)?;
                tx.internal_modify_uuid(
                    entry.get_uuid(),
                    &ModifyList::new_purge_and_set(Attribute::from(DISABLED), Value::Bool(true)),
                )?;
                tx.internal_delete_uuid(generation)?;
                let grants =
                    revoke_matching(tx, parent, ct, |grant| grant.generation == generation)?;
                Ok(Reply::Revoked {
                    grants,
                    observed_at: ct.as_secs(),
                })
            }
            Command::RevokeRegistration {
                registration,
                reviewed,
            } => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                let mut affected = Vec::new();
                for holder in holders(tx, parent)? {
                    let grants: BTreeSet<Uuid> = rows(&holder, parent)
                        .into_iter()
                        .filter(|row| row.grant.registration == registration && row.is_open(ct))
                        .map(|row| row.session_id)
                        .collect();
                    if !grants.is_empty() {
                        // Without authority over everyone, change nothing and don't say why.
                        let access = effective(tx, ident, &holder)?;
                        require(can_revoke_grants(&access))?;
                        affected.push((holder.get_uuid(), grants));
                    }
                }
                let current: BTreeSet<Uuid> = affected
                    .iter()
                    .flat_map(|(_, grants)| grants.iter().copied())
                    .collect();
                // Nothing remains if this is a repeated request. Any other difference needs
                // another review.
                if !current.is_empty() && current != reviewed {
                    return Err(OperationError::InvalidState);
                }
                for (person, grants) in affected {
                    for grant in &grants {
                        security_info!(actor = %ident.get_uuid(), %person, %grant, %registration, resource_server = %parent, "Revoked a dynamic grant");
                    }
                    revoke(tx, person, grants.into_iter())?;
                }
                Ok(Reply::Revoked {
                    grants: current.len(),
                    observed_at: ct.as_secs(),
                })
            }
            Command::IssueIntrospectionCredential => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                let secret = utils::password_from_random();
                let digest = Value::new_secret_str(&encode_digest(&secret));
                let existing = tx.internal_search(introspection_filter(parent))?;
                if let [entry] = existing.as_slice() {
                    tx.internal_modify_uuid(
                        entry.get_uuid(),
                        &ModifyList::new_purge_and_set(
                            Attribute::from(INTROSPECTION_SECRET),
                            digest,
                        ),
                    )?;
                } else {
                    tx.internal_create(vec![entry_init!(
                        (Attribute::Class, EntryClass::Object.to_value()),
                        (Attribute::Class, Value::new_iutf8n(INTROSPECTION)),
                        (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
                        (Attribute::Refers, Value::Refer(parent)),
                        (Attribute::from(INTROSPECTION_SECRET), digest.clone())
                    )])?;
                    for entry in existing {
                        tx.internal_delete_uuid(entry.get_uuid())?;
                    }
                }
                Ok(Reply::IntrospectionCredential {
                    client_id: target.name,
                    secret,
                })
            }
            Command::RevokeIntrospectionCredential => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                if !tx.internal_exists(&introspection_filter(parent))? {
                    return Err(OperationError::InvalidState);
                }
                tx.internal_modify(
                    &introspection_filter(parent),
                    &ModifyList::new_purge(Attribute::from(INTROSPECTION_SECRET)),
                )?;
                Ok(Reply::Applied { generation: None })
            }
            Command::AllowAnonymousIntrospection => {
                target.require_modify(&Attribute::OAuth2RsScopeMap)?;
                tx.internal_delete_if_exists(&introspection_filter(parent))?;
                Ok(Reply::Applied { generation: None })
            }
        }
    }
}

fn policy_filter(parent: Uuid) -> Filter<FilterInvalid> {
    filter!(f_and!([
        f_eq(Attribute::Class, PartialValue::new_iutf8(REGISTRATION)),
        f_eq(Attribute::Refers, PartialValue::Refer(parent))
    ]))
}

/// For changes that end grants as a consequence, whoever they belong to.
fn revoke_matching(
    tx: &mut QueryServerWriteTransaction,
    parent: Uuid,
    ct: Duration,
    matches: impl Fn(&OAuth2DynamicGrant) -> bool,
) -> Result<usize> {
    let mut count = 0;
    for holder in holders(tx, parent)? {
        let grants: Vec<Uuid> = rows(&holder, parent)
            .into_iter()
            .filter(|row| row.is_open(ct) && matches(&row.grant))
            .map(|row| row.session_id)
            .collect();
        if !grants.is_empty() {
            count += grants.len();
            revoke(tx, holder.get_uuid(), grants.into_iter())?;
        }
    }
    Ok(count)
}

fn revoke_grant(
    tx: &mut QueryServerWriteTransaction,
    ident: &Identity,
    parent: Uuid,
    person: Uuid,
    grant: Uuid,
    ct: Duration,
) -> Result<Reply> {
    require(matches!(ident.origin, IdentType::User(_)))?;
    if !installed(tx) {
        return Err(OperationError::NoMatchingEntries);
    }
    let holder = if ident.get_uuid() == person {
        tx.internal_search_uuid(person)?
    } else {
        let holder = tx.impersonate_search_uuid(person, ident)?;
        let access = effective(tx, ident, &holder)?;
        require(can_revoke_grants(&access))?;
        holder
    };
    let row = rows(&holder, parent)
        .into_iter()
        .find(|row| row.session_id == grant)
        .ok_or(OperationError::NoMatchingEntries)?;
    let is_open = row.is_open(ct);
    if is_open {
        revoke(tx, person, std::iter::once(grant))?;
        security_info!(actor = %ident.get_uuid(), %person, %grant, registration = %row.grant.registration, resource_server = %parent, "Revoked a dynamic grant");
    }
    Ok(Reply::Revoked {
        grants: usize::from(is_open),
        observed_at: ct.as_secs(),
    })
}

impl QueryServerWriteTransaction<'_> {
    /// Reserve DCR policy entries and the transient key action for typed administration.
    /// Check both sides so that removing a policy's class cannot evade the check.
    pub(crate) fn guard_oauth2_policies<'e, V: 'e, S: 'e>(
        &self,
        ident: &Identity,
        mut entries: impl Iterator<Item = &'e Entry<V, S>>,
    ) -> Result<()> {
        if ident.is_internal() {
            return Ok(());
        }

        let retain = Attribute::from(KEY_ACTION_RETAIN);
        if entries.any(|entry| {
            entry.attribute_pres(&retain)
                || entry
                    .get_ava_as_iutf8(Attribute::Class)
                    .is_some_and(|classes| {
                        classes.contains(REGISTRATION) || classes.contains(INTROSPECTION)
                    })
        }) {
            return Err(OperationError::AccessDenied);
        }
        Ok(())
    }
}
