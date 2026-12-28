//! Outbound SCIM evaluation for one destination. Inputs must come from
//! the same committed, authorised view, never a viewer's filtered search.
//! The result is privileged explanation data, not permission to dispatch.

use crate::idm::account::Account;
use crate::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

pub mod admin;
mod aliases;
mod mapping;
mod policy;
pub use aliases::AliasPlan;
use kanidm_proto::scim_outbound::{
    AddressPolicy, AliasConfig, DisplayOwnership, Mapping, RuleConfig,
};
pub use mapping::AliasRestrictions;
pub mod storage;

pub use kanidm_proto::scim_outbound::{Action, Eligibility, Issue, Source};

#[cfg(test)]
mod tests;

/// Permanent externalId encoding. Changing the namespace, order or byte order
/// requires migrating existing links. This identifier is not proof of ownership.
pub fn assignment_id(destination: Uuid, person: Uuid, rule: Uuid) -> Uuid {
    const NAMESPACE: Uuid = uuid!("99858a72-5bb0-46c7-8fb0-aedd398852dc");
    let name = [destination, person, rule].map(Uuid::into_bytes);
    Uuid::new_v5(&NAMESPACE, name.as_flattened())
}

#[derive(Clone, Copy)]
pub enum Person<'a> {
    Committed(&'a EntrySealedCommitted),
    /// Missing, filtered or incomplete reads cannot establish removal.
    Unknown(Uuid),
    /// The writer has a durable confirmation for this particular link from
    /// before the directory entry disappeared. Absence alone is insufficient.
    PreviouslyRemoved(Uuid),
}

/// Initial typed mappings. Routing approval is independent of display approval.
#[derive(Clone, Copy)]
pub enum Primary<'a> {
    Fixed(&'a str),
    Template(&'a str),
    LowercaseName { suffix: &'a str },
}

pub struct Rule<'a> {
    pub id: Uuid,
    /// Only account sources belong here. Alias grants never confer eligibility.
    /// None means incomplete or no longer authorised. An empty list selects nobody.
    pub sources: Option<&'a [Source]>,
    pub approved_primary: Option<Primary<'a>>,
    pub display_name_approved: bool,
    pub display_mapping: Option<&'a Mapping>,
    pub display_ownership: DisplayOwnership,
    pub aliases: Option<&'a BTreeMap<Uuid, AliasConfig>>,
    pub restricted: AliasRestrictions,
}

#[derive(Clone, Copy)]
pub struct Link<'a> {
    pub provider_id: &'a str,
    pub confirmed_login: &'a str,
    pub managed_aliases: Option<&'a BTreeMap<Uuid, String>>,
}

/// Evidence for this assignment, by linked ID or, before linking, by externalId.
#[derive(Clone, Copy)]
pub enum Provider<'a> {
    Incomplete,
    /// Includes ambiguous ownership, multiple matches and outstanding creates.
    Uncertain,
    /// Complete, reliable absence with no request that can still succeed.
    Absent,
    /// The same for a linked User whose suspension was confirmed before. Neither a direct read nor a
    /// complete inventory finds it, or another User with the assignment's externalId.
    AbsentAfterSuspension,
    User {
        id: &'a str,
        login: &'a str,
        display_name: Option<&'a str>,
        active: bool,
        aliases: Option<&'a BTreeSet<String>>,
    },
}

#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub link: Option<Link<'a>>,
    pub provider: Provider<'a>,
}

/// Other claims in this tenant, including proposed aliases and provider-only
/// resources such as shared accounts. Unknown reservations remain exclusive.
#[derive(Clone, Copy)]
pub enum Claim<'a> {
    Alias,
    ProviderAlias(&'a str),
    AliasReservation(Uuid),
    Reservation(Option<Uuid>),
    /// An unconfirmed create still occupies the person's domain. A bare
    /// reservation alone cannot tell us which person owns the claim.
    Attempt {
        assignment: Uuid,
        person: Uuid,
    },
    ProviderLogin(&'a str),
}

pub struct Destination<'a> {
    pub id: Uuid,
    pub policy: AddressPolicy,
    /// Keyed by assignment UUID. Missing evidence never implies a free login.
    pub observations: BTreeMap<Uuid, Observation<'a>>,
    /// None if the competing claims, reservations or inventory are incomplete.
    pub claims: Option<&'a [(&'a str, Claim<'a>)]>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Evaluation<'a> {
    pub destination: Uuid,
    pub person: Uuid,
    pub rule: Uuid,
    pub eligibility: Eligibility,
    pub paths: BTreeSet<Source>,
    pub provider_id: Option<&'a str>,
    /// Initial-only userName. Never include it in an update.
    pub login: Option<String>,
    /// A different template result claims no address. An invalid required
    /// value still holds profile updates.
    pub primary_difference: Option<String>,
    pub display_name: Option<String>,
    pub display_ownership: DisplayOwnership,
    pub aliases: AliasPlan,
    pub warnings: Vec<Issue>,
    pub issues: Vec<Issue>,
    pub action: Action,
}

impl<'a> Evaluation<'a> {
    fn qualify(
        &mut self,
        entry: &'a EntrySealedCommitted,
        rule: &Rule,
        policy: &AddressPolicy,
        now: Duration,
    ) {
        if entry.mask_recycled_ts().is_none() {
            self.eligibility = Eligibility::ConfirmedRemoval;
            return;
        }
        if !entry.attribute_equality(Attribute::Class, &EntryClass::Person.to_partialvalue()) {
            self.issues.push(Issue::UnknownPerson);
            return;
        }
        if !Account::check_within_valid_time(
            now,
            entry
                .get_ava_single_datetime(Attribute::AccountValidFrom)
                .as_ref(),
            entry
                .get_ava_single_datetime(Attribute::AccountExpire)
                .as_ref(),
        ) {
            self.eligibility = Eligibility::ConfirmedRemoval;
            return;
        }
        let Some(sources) = rule.sources else {
            self.issues.push(Issue::UnknownScope);
            return;
        };
        for source in sources {
            if mapping::matches(entry, source) {
                self.paths.insert(*source);
            }
        }
        if self.paths.is_empty() {
            self.eligibility = Eligibility::ConfirmedRemoval;
            return;
        }
        self.eligibility = Eligibility::Assigned;

        let rendered = match rule.approved_primary {
            Some(value) => mapping::render(value, mapping::MappingKind::Primary, |attr| {
                if attr != Attribute::Name && !rule.restricted.routable(&attr) {
                    return Err(Issue::UnapprovedPrimary);
                }
                rule.restricted.input(entry, attr)
            }),
            None => Err(Issue::UnapprovedPrimary),
        };
        match rendered {
            Err(issue) => self.issues.push(issue),
            Ok(value) if self.login.is_none() => self.login = Some(value),
            Ok(value) if self.login.as_ref() != Some(&value) => {
                self.primary_difference = Some(value)
            }
            Ok(_) => {}
        }
        if rule.display_name_approved {
            let display = rule
                .display_mapping
                .map_or(Primary::Template("{displayname}"), Into::into);
            match mapping::render(display, mapping::MappingKind::Display, |attr| {
                rule.restricted.input(entry, attr)
            }) {
                Ok(value) if !value.trim().is_empty() && !value.chars().any(char::is_control) => {
                    self.display_name = Some(value)
                }
                Ok(_) => self.issues.push(Issue::InvalidMapping),
                Err(issue) => self.issues.push(issue),
            }
        } else {
            self.issues.push(Issue::UnapprovedDisplayName);
        }
        if policy.manages_aliases() {
            self.render_aliases(entry, rule);
        } else if rule.aliases.is_some_and(|aliases| !aliases.is_empty()) {
            self.issues.push(Issue::InvalidAlias);
        }
    }

    pub fn create_display_name(&self) -> Option<String> {
        if self.display_ownership == DisplayOwnership::ReportOnly {
            None
        } else {
            self.display_name.clone()
        }
    }

    fn reconcile(&mut self, provider: Provider) {
        use Eligibility::*;
        if self.eligibility == Unknown {
            return;
        }
        let checks_passed = self.issues.is_empty();
        let action = match provider {
            Provider::Incomplete => Err(Issue::IncompleteProvider),
            Provider::Uncertain => Err(Issue::UnverifiedOwnership),
            // This is decided again by every pass. Requalification holds it for review.
            Provider::AbsentAfterSuspension if self.eligibility == ConfirmedRemoval => {
                Ok(Action::NoChange)
            }
            Provider::AbsentAfterSuspension => Err(Issue::MissingLinkedUser),
            Provider::Absent if self.provider_id.is_some() => Err(Issue::MissingLinkedUser),
            Provider::Absent if self.eligibility == ConfirmedRemoval => Ok(Action::NoChange),
            Provider::Absent => Ok(Action::Create),
            Provider::User {
                id,
                login,
                display_name,
                active,
                ..
            } => {
                let disputed = login.is_empty()
                    || self
                        .login
                        .as_ref()
                        .is_none_or(|confirmed| confirmed.to_lowercase() != login.to_lowercase());
                if id.is_empty() || self.provider_id != Some(id) {
                    Err(Issue::UnverifiedOwnership)
                } else if self.eligibility == ConfirmedRemoval {
                    // Suspension targets the verified opaque ID. Report login
                    // drift independently, without adopting the new address.
                    if disputed {
                        self.issues.push(Issue::DisputedLogin);
                    }
                    Ok(if active {
                        Action::Suspend
                    } else {
                        Action::NoChange
                    })
                } else if disputed {
                    Err(Issue::DisputedLogin)
                } else if !active {
                    Ok(Action::PendingReinstatement)
                } else {
                    let differs = display_name != self.display_name.as_deref();
                    if differs && self.display_ownership == DisplayOwnership::ReportOnly {
                        self.warnings.push(Issue::DisplayNameDifference);
                    }
                    if self.aliases.changed() {
                        Ok(Action::UpdateAliases)
                    } else if differs && self.display_ownership == DisplayOwnership::Authoritative {
                        Ok(Action::UpdateDisplayName)
                    } else {
                        Ok(Action::NoChange)
                    }
                }
            }
        };
        match action {
            Err(issue) => self.issues.push(issue),
            Ok(action) if checks_passed => self.action = action,
            Ok(_) => {}
        }
    }
}

impl<'a> Destination<'a> {
    /// Supply all candidate rules (including historical assignments) for
    /// each person once. Include other people's claims even for a preview.
    /// The returned map is keyed by assignment UUID (SCIM externalId).
    pub fn evaluate<'r>(
        &self,
        now: Duration,
        candidates: impl IntoIterator<Item = (Person<'a>, &'r Rule<'r>)>,
    ) -> BTreeMap<Uuid, Evaluation<'a>> {
        let mut results = BTreeMap::new();
        for (person, rule) in candidates {
            let person_id = match person {
                Person::Committed(entry) => entry.get_uuid(),
                Person::Unknown(id) | Person::PreviouslyRemoved(id) => id,
            };
            let id = assignment_id(self.id, person_id, rule.id);
            let link = self.observations.get(&id).and_then(|obs| obs.link);
            let mut result = Evaluation {
                destination: self.id,
                person: person_id,
                rule: rule.id,
                eligibility: Eligibility::Unknown,
                paths: BTreeSet::new(),
                provider_id: link.map(|link| link.provider_id),
                login: link.map(|link| link.confirmed_login.to_owned()),
                primary_difference: None,
                display_name: None,
                display_ownership: rule.display_ownership,
                aliases: AliasPlan::default(),
                warnings: Vec::new(),
                issues: Vec::new(),
                action: Action::Hold,
            };
            match person {
                Person::Unknown(_) => result.issues.push(Issue::UnknownPerson),
                Person::PreviouslyRemoved(_) => result.eligibility = Eligibility::ConfirmedRemoval,
                Person::Committed(entry) => result.qualify(entry, rule, &self.policy, now),
            }
            results.insert(id, result);
        }

        self.check_ownership(&mut results);
        for (id, result) in &mut results {
            let provider = self
                .observations
                .get(id)
                .map_or(Provider::Incomplete, |obs| obs.provider);
            result.reconcile(provider);
            result.issues.sort_unstable();
            result.issues.dedup();
            result.warnings.sort_unstable();
            result.warnings.dedup();
        }
        results
    }

    fn check_ownership(&self, results: &mut BTreeMap<Uuid, Evaluation>) {
        let mut logins = BTreeMap::<String, Vec<Claim>>::new();
        let mut domains = BTreeMap::<(Uuid, String), BTreeSet<Uuid>>::new();
        let mut provider_ids = BTreeMap::<&str, usize>::new();
        for (login, claim) in self.claims.into_iter().flatten() {
            if !self.policy.manages_aliases() && matches!(claim, Claim::ProviderAlias(_)) {
                continue;
            }
            if let Claim::Attempt { assignment, person } = claim {
                if let Some(domain) = policy::capped_domain(&self.policy, login) {
                    domains
                        .entry((*person, domain.to_ascii_lowercase()))
                        .or_default()
                        .insert(*assignment);
                }
                logins
                    .entry(login.to_lowercase())
                    .or_default()
                    .push(Claim::Reservation(Some(*assignment)));
            } else {
                logins.entry(login.to_lowercase()).or_default().push(*claim);
            }
        }
        for (id, observation) in &self.observations {
            if let Some(link) = observation.link {
                *provider_ids.entry(link.provider_id).or_default() += 1;
                logins
                    .entry(link.confirmed_login.to_lowercase())
                    .or_default()
                    .push(Claim::Reservation(Some(*id)));
            }
            if let Provider::User { id, login, .. } = observation.provider {
                logins
                    .entry(login.to_lowercase())
                    .or_default()
                    .push(Claim::ProviderLogin(id));
            }
        }

        // Count attempted, confirmed and proposed primaries across the entire
        // proposal before deciding any action. Scope loss and suspension retain claims.
        let mut primaries = BTreeMap::<String, usize>::new();
        for (assignment, result) in results.iter_mut() {
            if let Some(id) = result.provider_id {
                if provider_ids.get(id) != Some(&1) {
                    result.issues.push(Issue::UnverifiedOwnership);
                }
            }
            if result.eligibility == Eligibility::Assigned {
                if self.claims.is_none() {
                    result.issues.push(Issue::UnknownClaims);
                }
                if let Some(value) = &result.primary_difference {
                    if let Err(issue) = policy::validate_login(&self.policy, value) {
                        result.issues.push(issue);
                    }
                }
                let Some(login) = &result.login else { continue };
                if let Err(issue) = policy::validate_login(&self.policy, login) {
                    result.issues.push(issue);
                    // A retained link can predate the current policy.
                    if result.provider_id.is_none() {
                        continue;
                    }
                }
                *primaries.entry(login.to_lowercase()).or_default() += 1;
            }
            if let Some(domain) = result
                .login
                .as_deref()
                .and_then(|login| policy::capped_domain(&self.policy, login))
            {
                domains
                    .entry((result.person, domain.to_ascii_lowercase()))
                    .or_default()
                    .insert(*assignment);
            }
        }

        self.check_aliases(results, &logins, &primaries);
        for (id, result) in results {
            if result.eligibility != Eligibility::Assigned {
                continue;
            }
            let Some(login) = result.login.as_ref().map(|value| value.to_lowercase()) else {
                continue;
            };
            if primaries.get(&login).is_some_and(|count| *count > 1) {
                result.issues.push(Issue::LoginConflict);
            }
            if let Some(domain) = policy::capped_domain(&self.policy, &login) {
                if domains
                    .get(&(result.person, domain.to_owned()))
                    .is_some_and(|owners| owners.iter().any(|owner| owner != id))
                {
                    result.issues.push(Issue::DomainConflict);
                }
            }
            for claim in logins.get(&login).into_iter().flatten() {
                let issue = match claim {
                    Claim::Alias | Claim::AliasReservation(_) | Claim::ProviderAlias(_) => {
                        Issue::AliasConflict
                    }
                    Claim::Reservation(owner) if *owner != Some(*id) => Issue::ReservedLogin,
                    Claim::ProviderLogin(owner) if Some(*owner) != result.provider_id => {
                        Issue::LoginConflict
                    }
                    _ => continue,
                };
                result.issues.push(issue);
            }
        }
    }
}
