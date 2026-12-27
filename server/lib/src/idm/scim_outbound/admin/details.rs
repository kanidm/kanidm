use super::storage::Assignment;
use super::*;
use crate::server::scim_outbound::Snapshot;
use kanidm_proto::scim_outbound::{AssignmentRef, Details, HeldAssignment, PendingSuspension};

impl Target {
    /// Only confirmed history and authoritative absence allow a saved person
    /// UUID to be read without current visibility of that person.
    pub(super) fn saved_removal<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        row: &Assignment,
    ) -> bool {
        self.can(CONFIGURE)
            && row.destination == self.config.id
            && row.confirmed_removal()
            && matches!(
                tx.internal_exists(&filter_all!(f_eq(
                    Attribute::Uuid,
                    PartialValue::Uuid(row.person)
                ))),
                Ok(false)
            )
    }

    /// Derived assignment state can disclose eligibility or mapped values.
    pub(super) fn assignment_subject_visible<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        (person, rule): (Uuid, Uuid),
        row: Option<&Assignment>,
    ) -> bool {
        self.config.rules.contains_key(&rule)
            && match source_access(tx, ident, Source::Person(person)) {
                Ok(access) => {
                    review::scope_visible(&access)
                        && self
                            .config
                            .rules
                            .values()
                            .all(|rule| review::mapping_visible(&access, rule))
                }
                Err(_) => row.is_some_and(|row| {
                    row.person == person && row.rule == rule && self.saved_removal(tx, row)
                }),
            }
    }

    pub(super) fn details<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        now: Duration,
    ) -> Result<Reply> {
        if !self.visible(RULES) {
            return Ok(Reply::Details(None));
        }
        let snapshot = Snapshot::read_at(tx, self.config.id, now)?;
        if !self
            .rule_visibility(tx, ident, Some(&snapshot.assignments))
            .can_enable()
        {
            return Ok(Reply::Details(None));
        }

        let mut outstanding = Vec::new();
        let mut pending_suspensions = Vec::new();
        for (&assignment, row) in &snapshot.assignments {
            if row.completed_revision == Some(row.revision) {
                continue;
            }
            let Assignment { person, rule, .. } = *row;
            if !self.assignment_subject_visible(tx, ident, (person, rule), Some(row)) {
                return Ok(Reply::Details(None));
            }
            outstanding.push(AssignmentRef {
                assignment,
                person,
                rule,
            });
            if row.pending_suspension() {
                pending_suspensions.push(PendingSuspension {
                    assignment,
                    person,
                    rule,
                    due_since: row.suspension_due_at,
                });
            }
        }

        let health = &snapshot.health;
        let current = health.detail_revision == Some(self.config.revision);
        let held_ids = health
            .held_ids
            .as_ref()
            .filter(|ids| current && ids.len() == health.held);
        let configure = self.can(CONFIGURE);
        let unlinked = health
            .unlinked
            .as_ref()
            .filter(|users| configure && current && users.len() == health.unresolved);

        // A resource with no current candidate can still refer to a former
        // assignment. Check those correlations for visibility without filling
        // in person or rule fields from them.
        let mut opaque = BTreeSet::new();
        if configure {
            opaque.extend(
                held_ids
                    .into_iter()
                    .flatten()
                    .copied()
                    .chain(unlinked.into_iter().flatten().map(|user| user.external_id))
                    .filter(|id| snapshot.candidate(id).is_none()),
            );
        }
        let correlated = snapshot.correlate(tx, &opaque)?;
        let mut reported_visible = |assignment: &Uuid| {
            let candidate = snapshot.candidate(assignment);
            if candidate.is_none() && !configure {
                return false;
            }
            candidate
                .or_else(|| correlated.get(assignment).copied())
                .is_none_or(|subject| {
                    self.assignment_subject_visible(
                        tx,
                        ident,
                        subject,
                        snapshot.assignments.get(assignment),
                    )
                })
        };

        let held = held_ids.and_then(|ids| {
            // Collect as an Option so any hidden row withholds the section.
            ids.iter()
                .map(|&assignment| {
                    let (person, rule) = snapshot.candidate(&assignment).unzip();
                    reported_visible(&assignment).then_some(HeldAssignment {
                        assignment,
                        person,
                        rule,
                    })
                })
                .collect()
        });
        let unresolved = unlinked.and_then(|users| {
            // An edited external ID does not break the link by provider ID.
            let mut linked = BTreeMap::<_, Vec<_>>::new();
            if !users.is_empty() {
                for (&assignment, row) in &snapshot.assignments {
                    if let Some(link) = row.link() {
                        linked.entry(link.provider_id).or_default().push(assignment);
                    }
                }
            }
            users
                .iter()
                .all(|user| {
                    reported_visible(&user.external_id)
                        && linked
                            .get(user.provider_id.as_str())
                            .is_none_or(|ids| ids.iter().all(&mut reported_visible))
                })
                .then(|| users.clone())
        });
        Ok(Reply::Details(Some(Details {
            revision: self.config.revision,
            outstanding,
            pending_suspensions,
            held,
            unresolved,
        })))
    }
}
