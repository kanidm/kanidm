use super::storage::{Assignment, Handover, Health, Outcome};
use super::*;
use kanidm_proto::scim_outbound::{self as proto, Issue};

/// This has no names, logins or provider identifiers, so it needs no more than status access.
pub(super) fn health(
    config: &Config,
    health: &Health,
    records: &BTreeMap<Uuid, Assignment>,
) -> proto::Health {
    let handover = health.handover(config, !records.is_empty());
    proto::Health {
        seen_at: health.seen_at,
        completed_at: health.completed_at,
        held: health.held,
        unresolved: health.unresolved,
        suspension_due_since: records
            .values()
            .filter(|row| row.pending_suspension())
            .filter_map(|row| row.suspension_due_at)
            .min(),
        failure: health
            .failure
            .as_ref()
            .map(|failure| proto::Failure {
                reason: failure.reason,
                since: failure.first_at,
                quarantined_until: failure.quarantine.as_ref().map(|found| found.next_check_at),
            })
            .or_else(|| {
                health
                    .incomplete_addresses_since()
                    .map(|since| proto::Failure {
                        reason: proto::FailureReason::IncompleteAddresses,
                        since,
                        quarantined_until: None,
                    })
            }),
        recovery_required: config.designation.is_some() && handover == Handover::Required,
        drained: handover == Handover::Drained,
    }
}

pub(super) fn observation(row: &Assignment) -> Observation<'_> {
    let provider = match (row.attempts.last().map(|a| &a.outcome), &row.confirmed) {
        (Some(Outcome::Uncertain | Outcome::Unverified { .. }), _)
            if row.inactive_observed_at.is_none() =>
        {
            Provider::Uncertain
        }
        (_, Some(user)) if user.active.is_some() => Provider::User {
            id: &user.id,
            login: &user.login,
            display_name: user.display_name.as_deref(),
            active: user.active == Some(true),
            aliases: Some(&user.aliases),
        },
        _ => Provider::Incomplete,
    };
    Observation {
        link: row.link(),
        provider,
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum RuleVisibility {
    Hidden,
    RepairOnly,
    SavedOnly,
    Visible,
}

impl RuleVisibility {
    pub(super) fn can_enable(&self) -> bool {
        matches!(self, Self::Visible | Self::SavedOnly)
    }
}

impl Target {
    /// Saved UUIDs may be exposed for repair only with authoritative removal
    /// proof and destination authority. They never reveal hidden live inputs.
    /// Enable/recovery retain the narrower confirmed assignment-history proof.
    pub(super) fn rule_visibility<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        records: Option<&BTreeMap<Uuid, Assignment>>,
    ) -> RuleVisibility {
        if !self.visible(RULES) {
            return RuleVisibility::Hidden;
        }
        let mut visibility = RuleVisibility::Visible;
        for (rule, config) in &self.config.rules {
            if !self.permissions.allows_rule(config) {
                return RuleVisibility::Hidden;
            }
            for &source in config.sources.iter().chain(alias_sources(config)) {
                if source_access(tx, ident, source).is_ok() {
                    continue;
                }
                if !source_removed(tx, source).unwrap_or(false) {
                    return RuleVisibility::Hidden;
                }
                let saved = if let Source::Person(person) = source {
                    config.sources.contains(&source)
                        && !alias_sources(config).any(|alias| *alias == source)
                        && records
                            .and_then(|rows| {
                                rows.get(&assignment_id(self.config.id, person, *rule))
                            })
                            .is_some_and(|row| self.saved_removal(tx, row))
                } else {
                    false
                };
                if !self.can_repair_source(source) && !saved {
                    return RuleVisibility::Hidden;
                }
                if !saved {
                    visibility = RuleVisibility::RepairOnly;
                } else if visibility == RuleVisibility::Visible {
                    visibility = RuleVisibility::SavedOnly;
                }
            }
        }
        visibility
    }

    pub(super) fn status<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
    ) -> Result<Reply> {
        let records = Config::assignments(tx, self.config.id)?;
        let visibility = self.rule_visibility(tx, ident, Some(&records));
        let visible = visibility == RuleVisibility::Visible;
        let editable = visibility != RuleVisibility::Hidden;
        let reviewable = visibility != RuleVisibility::Hidden;
        let access = EffectiveAccess {
            configure: self.can(CONFIGURE),
            allowed_domains: self.can_edit_allowed_domains(ident) && visibility.can_enable(),
            enable: self.can(CONFIGURE) && visibility.can_enable(),
            endpoint: self.can(CONFIGURE) && self.can(CREDENTIAL) && self.can(DESIGNATE),
            group: editable && self.can(RULES) && self.can(GROUP),
            routing: editable && self.can(RULES) && self.can(ROUTING),
            display: editable && self.can(RULES) && self.can(DISPLAY),
            designate: self.can(DESIGNATE),
            credential: self.can(CREDENTIAL),
            rules: editable && self.can(RULES),
            assign: editable && self.can(ASSIGN),
            retry: visible && self.can(RETRY),
        };
        Ok(Reply::Status(Box::new(Status {
            destination: self.config.id,
            name: self.config.name.clone(),
            revision: self.config.revision,
            enabled: self.config.enabled,
            paused: self.config.paused,
            local_replica: None,
            local_activation: kanidm_proto::scim_outbound::LocalActivation::Unavailable,
            last_credential_test: None,
            configured: self.config.configured(),
            endpoint: self.config.endpoint.clone(),
            policy: reviewable.then(|| self.config.policy.clone()),
            designation: self.config.designation,
            loss_threshold: self.config.loss_threshold,
            pending_suspensions: records
                .values()
                .filter(|row| row.pending_suspension())
                .count(),
            outstanding: records
                .values()
                .filter(|row| row.completed_revision != Some(row.revision))
                .count(),
            active_people: records
                .values()
                .filter(|row| row.is_active())
                .map(|row| row.person)
                .collect::<BTreeSet<_>>()
                .len(),
            active_accounts: visible.then(|| {
                self.config
                    .rules
                    .keys()
                    .map(|rule| {
                        let active = |row: &&Assignment| row.rule == *rule && row.is_active();
                        (*rule, records.values().filter(active).count())
                    })
                    .collect()
            }),
            health: health(&self.config, &Health::read(tx, self.config.id)?, &records),
            access,
            rules: reviewable.then(|| self.config.rules.clone()),
        })))
    }

    pub(super) fn explain<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        person: Uuid,
        now: Duration,
    ) -> Result<Reply> {
        let Ok(access) = source_access(tx, ident, Source::Person(person)) else {
            return Ok(Reply::Explanation(None));
        };
        // Even a predicted action can disclose a protected value. Suppress the
        // whole derived decision if any participating input is hidden.
        if !review::scope_visible(&access)
            || self.rule_visibility(tx, ident, None) != RuleVisibility::Visible
            || !self
                .config
                .rules
                .values()
                .all(|r| review::mapping_visible(&access, r))
        {
            return Ok(Reply::Explanation(None));
        }
        let records = Config::assignments(tx, self.config.id)?;
        // The check above covers this person's own assignments.
        if self.has_hidden_claims(tx, ident, &records, |_, row| row.person == person)? {
            return Ok(Reply::Explanation(None));
        }
        let person = tx.internal_search_uuid(person)?;
        let claims: Vec<_> = records.values().flat_map(Assignment::claims).collect();
        let dest = Destination {
            id: self.config.id,
            policy: self.config.policy.clone(),
            observations: records
                .iter()
                .map(|(id, row)| (*id, observation(row)))
                .collect(),
            // Local history is not a complete provider inventory, which would hold every
            // account. Report that below, so that the rest still says what each one needs.
            claims: Some(&claims),
        };
        let mut policy = Revalidation::new(&self.config, now);
        let inputs: Vec<_> = self
            .config
            .rules
            .keys()
            .map(|id| policy.inputs(tx, *id, &person))
            .collect();
        let rules: Vec<_> = self
            .config
            .rules
            .iter()
            .zip(&inputs)
            .map(|((id, config), inputs)| inputs.rule(*id, config))
            .collect();
        let results = dest.evaluate(now, rules.iter().map(|r| (Person::Committed(&person), r)));
        let rows = results
            .into_iter()
            .map(|(id, mut result)| {
                if result.eligibility == Eligibility::Assigned {
                    result.issues.push(Issue::UnknownClaims);
                }
                let record = records.get(&id);
                Explanation {
                    rule: result.rule,
                    assignment: id,
                    eligibility: result.eligibility,
                    paths: result.paths,
                    action: result.action,
                    issues: result.issues,
                    warnings: result.warnings,
                    desired_aliases: result.aliases.rendered(),
                    primary_difference: result.primary_difference,
                    observed_at: record.and_then(Assignment::last_observed_at),
                    outstanding: record.is_some_and(|r| r.completed_revision != Some(r.revision)),
                }
            })
            .collect();
        Ok(Reply::Explanation(Some(rows)))
    }
}
