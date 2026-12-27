//! An address can be desired, observed, reserved and managed independently.
//! Only a confirmed, directly attributable write permits a future removal.
use super::*;
use std::cell::OnceCell;

#[derive(Default, Debug, PartialEq, Eq)]
pub struct AliasPlan {
    pub desired: BTreeMap<Uuid, String>,
    pub add: BTreeSet<String>,
    pub remove: BTreeSet<String>,
    missing: BTreeSet<Uuid>,
    reindex: bool,
}

impl AliasPlan {
    pub fn changed(&self) -> bool {
        self.reindex || !self.add.is_empty() || !self.remove.is_empty()
    }

    pub fn metadata_only(&self) -> bool {
        self.reindex && self.add.is_empty() && self.remove.is_empty()
    }

    // A historical value may have been derived under different permissions.
    // Show only values rendered from the currently approved inputs.
    pub(super) fn rendered(&self) -> BTreeSet<String> {
        self.desired
            .iter()
            .filter(|(id, _)| !self.missing.contains(id))
            .map(|(_, value)| value.clone())
            .collect()
    }
}

impl Evaluation<'_> {
    pub(super) fn render_aliases(&mut self, entry: &EntrySealedCommitted, rule: &Rule) {
        let uuid = OnceCell::new();
        for (id, alias) in rule.aliases.into_iter().flatten() {
            if alias.sources.as_ref().is_some_and(|sources| {
                !sources.iter().any(|source| mapping::matches(entry, source))
            }) {
                continue;
            }
            let value = if rule.restricted.permits(&alias.value) {
                mapping::render((&alias.value).into(), mapping::MappingKind::Alias, |attr| {
                    match attr {
                        Attribute::Uuid => Ok(uuid
                            .get_or_init(|| entry.get_uuid().hyphenated().to_string())
                            .as_str()),
                        _ => rule.restricted.input(entry, attr),
                    }
                })
            } else {
                Err(Issue::UnapprovedRouting)
            };
            match value {
                Ok(value) => {
                    self.aliases.desired.insert(*id, value);
                    continue;
                }
                Err(Issue::MissingName | Issue::MissingDisplayName | Issue::MissingExtension) => {
                    if alias.required {
                        self.issues.push(Issue::MissingRequiredAlias);
                    } else {
                        self.warnings.push(Issue::MissingOptionalAlias);
                    }
                }
                Err(issue) => self.issues.push(issue),
            }
            // A missing or denied input never ends a grant, even on hold.
            self.aliases.missing.insert(*id);
        }
    }
}

impl Destination<'_> {
    pub(super) fn check_aliases(
        &self,
        results: &mut BTreeMap<Uuid, Evaluation>,
        claims: &BTreeMap<String, Vec<Claim>>,
        primaries: &BTreeMap<String, usize>,
    ) {
        if !self.policy.manages_aliases() {
            return;
        }
        let mut proposed = BTreeMap::<String, usize>::new();
        for (id, row) in results
            .iter_mut()
            .filter(|(_, row)| row.eligibility == Eligibility::Assigned)
        {
            let observation = self.observations.get(id);
            let managed = observation.and_then(|obs| obs.link?.managed_aliases);
            let observed = observation.and_then(|obs| match obs.provider {
                Provider::User { aliases, .. } => aliases,
                _ => None,
            });
            if row.provider_id.is_some()
                && observed.is_none()
                && (!row.aliases.desired.is_empty() || managed.is_some_and(|m| !m.is_empty()))
            {
                row.issues.push(Issue::IncompleteProvider);
            }

            // An unavailable input must not generate a removal or
            // restore an obsolete value that was already absent remotely.
            for mapping in &row.aliases.missing {
                if let Some(value) = managed.and_then(|m| m.get(mapping)) {
                    row.aliases.desired.insert(*mapping, value.clone());
                }
            }
            // A grant can end after the provider has already dropped the
            // address. Retire the attribution locally before a subsequent
            // independently added value could be mistaken for ours.
            row.aliases.reindex = managed.is_some_and(|m| *m != row.aliases.desired);
            for (mapping, value) in &row.aliases.desired {
                if let Err(issue) = policy::validate_alias(&self.policy, value) {
                    row.issues.push(issue);
                    continue;
                }
                let key = value.to_lowercase();
                *proposed.entry(key).or_default() += 1;
                let present = observed
                    .into_iter()
                    .flatten()
                    .any(|v| v.eq_ignore_ascii_case(value));
                let owned = managed
                    .into_iter()
                    .flat_map(|m| m.values())
                    .any(|v| v.eq_ignore_ascii_case(value));
                if present && !owned {
                    row.issues.push(Issue::UnmanagedAlias);
                } else if !present && !row.aliases.missing.contains(mapping) {
                    row.aliases.add.insert(value.clone());
                }
            }
            for old in managed.into_iter().flat_map(|m| m.values()) {
                if !row
                    .aliases
                    .desired
                    .values()
                    .any(|value| value.eq_ignore_ascii_case(old))
                {
                    let mut matches = observed
                        .into_iter()
                        .flatten()
                        .filter(|value| value.eq_ignore_ascii_case(old));
                    if let Some(actual) = matches.next() {
                        if matches.next().is_some() {
                            row.issues.push(Issue::UnmanagedAlias);
                        } else {
                            row.aliases.remove.insert(actual.clone());
                        }
                    }
                }
            }
        }
        for (id, row) in results
            .iter_mut()
            .filter(|(_, row)| row.eligibility == Eligibility::Assigned)
        {
            if row
                .login
                .as_ref()
                .is_some_and(|login| proposed.contains_key(&login.to_lowercase()))
            {
                row.issues.push(Issue::AliasConflict);
            }
            // Competing claims block removals as well as additions. A
            // conflicting proposal never releases an existing route.
            for value in row.aliases.desired.values().chain(&row.aliases.remove) {
                let key = value.to_lowercase();
                let count = proposed.get(&key).copied().unwrap_or_default();
                if primaries.contains_key(&key)
                    || count > 1
                    || (count != 0 && row.aliases.remove.contains(value))
                {
                    row.issues.push(Issue::AliasConflict);
                }
                for claim in claims.get(&key).into_iter().flatten() {
                    let issue = match claim {
                        Claim::AliasReservation(owner) if owner == id => continue,
                        Claim::ProviderAlias(owner) if Some(*owner) == row.provider_id => continue,
                        Claim::Reservation(_) | Claim::Attempt { .. } => Issue::ReservedLogin,
                        _ => Issue::AliasConflict,
                    };
                    row.issues.push(issue);
                }
            }
        }
    }
}
