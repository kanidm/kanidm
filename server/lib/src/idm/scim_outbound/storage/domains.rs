use super::*;
use crate::idm::scim_outbound::{admin::source_removed, mapping, mapping::DomainPattern, policy};
use kanidm_proto::scim_outbound::{AllowedDomainsBlock, UsernameFormat};

/// The domains that have to stay, with the rules that use them, or why the records can't tell.
type BlockedRemovals = std::result::Result<BTreeMap<String, BTreeSet<Uuid>>, AllowedDomainsBlock>;

impl Config {
    /// Preview and commit must interpret a replacement list the same way.
    pub(in crate::idm::scim_outbound) fn review_domains<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        domains: &BTreeSet<String>,
    ) -> Result<(AddressPolicy, BlockedRemovals)> {
        let canonical = |values: &BTreeSet<String>| {
            values
                .iter()
                .map(|domain| domain.to_ascii_lowercase())
                .collect::<BTreeSet<_>>()
        };
        let proposed = AddressPolicy {
            allowed_domains: canonical(domains),
            ..self.policy.clone()
        };
        if proposed.username_format != UsernameFormat::Email
            || !policy::valid_configuration(&proposed)
        {
            return Err(OperationError::InvalidValueState);
        }
        if proposed.allowed_domains == canonical(&self.policy.allowed_domains) {
            return Err(OperationError::EmptyRequest);
        }
        let blocked = self.blocked_domain_removals(tx, &proposed)?;
        Ok((proposed, blocked))
    }

    /// Identify live mappings and the addresses of people that the policy would newly exclude.
    fn blocked_domain_removals<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        proposed: &AddressPolicy,
    ) -> Result<BlockedRemovals> {
        // An empty contacts list allows all email domains. A first explicit
        // list needs to check all addresses, including previously implicit ones.
        if proposed.allowed_domains.is_empty() {
            return Ok(Ok(BTreeMap::new()));
        }
        let removed: Option<BTreeSet<_>> =
            (self.policy.manages_aliases() || !self.policy.allowed_domains.is_empty()).then(|| {
                self.policy
                    .allowed_domains
                    .iter()
                    .filter(|domain| !policy::allows_domain(proposed, domain))
                    .map(|domain| domain.to_ascii_lowercase())
                    .collect()
            });
        if removed.as_ref().is_some_and(BTreeSet::is_empty) {
            return Ok(Ok(BTreeMap::new()));
        }
        let newly_excludes = |domain: &str| match &removed {
            Some(removed) => removed.contains(domain),
            None => !policy::allows_domain(proposed, domain),
        };

        let records = Self::assignments(tx, self.id)?;
        if let Some(block) = self.unknown_history(tx, !records.is_empty())? {
            return Ok(Err(block));
        }
        let mut blockers = BTreeMap::<String, BTreeSet<Uuid>>::new();
        let mut dynamic = BTreeSet::new();
        for (id, rule) in self.rules.iter().filter(|(_, rule)| !rule.retired) {
            for pattern in mapping::domain_patterns(rule) {
                let used: Vec<_> = match (pattern?, &removed) {
                    (DomainPattern::Fixed(domain), _) => newly_excludes(&domain)
                        .then_some(domain)
                        .into_iter()
                        .collect(),
                    (DomainPattern::Dynamic(pattern), Some(removed)) => removed
                        .iter()
                        .filter(|domain| pattern.is_match(domain))
                        .cloned()
                        .collect(),
                    // A dynamic domain cannot be confined to the first explicit list.
                    (DomainPattern::Dynamic(_), None) => {
                        dynamic.insert(*id);
                        continue;
                    }
                };
                for domain in used {
                    blockers.entry(domain).or_default().insert(*id);
                }
            }
        }
        if !dynamic.is_empty() {
            return Ok(Err(AllowedDomainsBlock::DynamicDomains(dynamic)));
        }
        for row in records.values() {
            let used: BTreeSet<_> = row
                .address_domains()
                .map(str::to_ascii_lowercase)
                .filter(|domain| newly_excludes(domain))
                .collect();
            // Nobody can see whom a deleted person's reservation is about, so it must not show in
            // the answer. It doesn't need the domain: no list releases an address, and an
            // outstanding suspension is sent whatever the list allows.
            if used.is_empty() || source_removed(tx, Source::Person(row.person))? {
                continue;
            }
            for domain in used {
                blockers.entry(domain).or_default();
            }
        }
        Ok(Ok(blockers))
    }

    /// Why the records can't show every address that the provider may have.
    fn unknown_history<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        history: bool,
    ) -> Result<Option<AllowedDomainsBlock>> {
        // Without a current designation this replica cannot distinguish a new
        // destination from a lagging view of a writer designated elsewhere.
        let Some(designation) = self.designation else {
            return Ok(Some(AllowedDomainsBlock::NotDesignated));
        };
        let health = Health::read(tx, self.id)?;
        let handover = health.handover(self, history);
        Ok(if handover == Handover::Required {
            Some(AllowedDomainsBlock::RecoveryRequired)
        } else if health.unresolved != 0 {
            Some(AllowedDomainsBlock::UnlinkedAccounts(health.unresolved))
        } else if health.incomplete_addresses_since().is_some() {
            Some(AllowedDomainsBlock::IncompleteAddresses)
        } else if handover != Handover::Drained && designation.replica != tx.local_server_uuid() {
            Some(AllowedDomainsBlock::DesignatedElsewhere)
        } else {
            None
        })
    }
}
