use super::*;
use crate::{
    idm::scim_outbound::{storage::Assignment, Evaluation},
    server::scim_outbound::Snapshot,
};
use crypto_glue::{s256::Sha256, traits::Digest};
use kanidm_proto::scim_outbound::{
    Action, AllowedDomainsBlock, AllowedDomainsChange, AllowedDomainsImpact, AllowedDomainsReview,
    Issue, UsernameFormat,
};
use serde::Serialize;

#[derive(Serialize)]
struct RoutingState<'a> {
    action: &'a Action,
    issues: &'a [Issue],
    warnings: &'a [Issue],
    primary: Option<&'a str>,
    aliases: BTreeSet<String>,
    alias_additions: BTreeSet<&'a str>,
}

impl<'a> RoutingState<'a> {
    fn new(row: &'a Evaluation<'_>, confirmed_managed_aliases: &BTreeSet<String>) -> Self {
        Self {
            action: &row.action,
            issues: &row.issues,
            warnings: &row.warnings,
            primary: if row.provider_id.is_some() {
                row.primary_difference.as_deref()
            } else {
                row.login.as_deref()
            },
            aliases: row.aliases.rendered(),
            alias_additions: row
                .aliases
                .add
                .iter()
                .filter(|address| {
                    !confirmed_managed_aliases.contains(&address.to_ascii_lowercase())
                })
                .map(String::as_str)
                .collect(),
        }
    }
}

/// Local evaluation has no fresh provider read. Omit already confirmed managed aliases from its
/// estimate of possible additions. The writer still checks the provider before doing anything.
fn confirmed_managed_aliases(row: Option<&Assignment>) -> BTreeSet<String> {
    let Some(row) = row else {
        return BTreeSet::new();
    };
    let Some(confirmed) = &row.confirmed else {
        return BTreeSet::new();
    };
    let observed: BTreeSet<_> = confirmed
        .aliases
        .iter()
        .map(|address| address.to_ascii_lowercase())
        .collect();
    row.managed_aliases
        .values()
        .map(|address| address.to_ascii_lowercase())
        .filter(|address| observed.contains(address))
        .collect()
}

fn routing_issues(row: &Evaluation<'_>) -> Vec<Issue> {
    row.issues
        .iter()
        .chain(&row.warnings)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn possible_alias_removals(row: Option<&Assignment>, next: &Evaluation<'_>) -> BTreeSet<String> {
    row.into_iter()
        .flat_map(|row| row.managed_aliases.values())
        .filter(|address| {
            !next
                .aliases
                .desired
                .values()
                .any(|desired| desired.eq_ignore_ascii_case(address))
        })
        .map(|address| address.to_ascii_lowercase())
        .collect()
}

impl Target {
    pub(super) fn can_edit_allowed_domains(&self, ident: &Identity) -> bool {
        ident.access_scope() == AccessScope::ReadWrite
            && self.can(CONFIGURE)
            && self.can(ROUTING)
            && self.config.policy.username_format == UsernameFormat::Email
    }

    pub(super) fn review_allowed_domains<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        mut change: AllowedDomainsChange,
        now: Duration,
    ) -> Result<std::result::Result<AllowedDomainsReview, AllowedDomainsBlock>> {
        require(self.can_edit_allowed_domains(ident) && self.visible(RULES))?;
        self.revision(change.revision)?;

        let snapshot = Snapshot::read_at(tx, self.config.id, now)?;
        require(
            self.rule_visibility(tx, ident, Some(&snapshot.assignments))
                .can_enable(),
        )?;
        let (next_policy, blocked_removals) =
            self.config.review_domains(tx, &change.allowed_domains)?;
        let blocked_removals = match blocked_removals {
            Ok(blocked) => blocked,
            Err(block) => return Ok(Err(block)),
        };
        change
            .allowed_domains
            .clone_from(&next_policy.allowed_domains);
        let actor = ident.get_uuid();
        let destination = self.config.id;
        let previous_domains = &self.config.policy.allowed_domains;

        let (assignments, evidence) = snapshot.evaluate_local(|before| {
            snapshot.evaluate_local_with_policy(&next_policy, |after| {
                let mut assignments = Vec::new();
                let mut states = Vec::new();
                let mut visible = BTreeSet::new();
                for (assignment, previous) in &before {
                    if previous.eligibility != Eligibility::Assigned {
                        continue;
                    }
                    let next = after.get(assignment).ok_or(OperationError::InvalidState)?;
                    require(self.preview_subject_visible(
                        tx,
                        ident,
                        previous.person,
                        previous.rule,
                    ))?;
                    visible.insert(*assignment);
                    let stored = snapshot.assignments.get(assignment);
                    let confirmed_managed_aliases = confirmed_managed_aliases(stored);
                    let before_routing = RoutingState::new(previous, &confirmed_managed_aliases);
                    let after_routing = RoutingState::new(next, &confirmed_managed_aliases);
                    let mut alias_removals = BTreeSet::new();
                    if previous != next {
                        alias_removals = possible_alias_removals(stored, next);
                        assignments.push(AllowedDomainsImpact {
                            assignment: *assignment,
                            person: previous.person,
                            rule: previous.rule,
                            before_issues: routing_issues(previous),
                            after_issues: routing_issues(next),
                            before_alias_additions: before_routing.alias_additions.len(),
                            after_alias_additions: after_routing.alias_additions.len(),
                            possible_alias_removals: alias_removals.len(),
                        });
                    }
                    states.push((
                        assignment,
                        stored.map(|row| row.revision),
                        &previous.paths,
                        before_routing,
                        after_routing,
                        alias_removals,
                    ));
                }
                require(!self.has_hidden_claims(
                    tx,
                    ident,
                    &snapshot.assignments,
                    |assignment, _| visible.contains(assignment),
                )?)?;
                let encoded = serde_json::to_vec(&(
                    actor,
                    destination,
                    &change,
                    previous_domains,
                    &blocked_removals,
                    &states,
                ))
                .map_err(|_| OperationError::InvalidState)?;
                Ok::<_, OperationError>((assignments, hex::encode(Sha256::digest(encoded))))
            })
        })?;

        Ok(Ok(AllowedDomainsReview {
            actor,
            destination,
            change,
            previous_domains: previous_domains.clone(),
            blocked_removals,
            assignments,
            evidence,
        }))
    }
}
