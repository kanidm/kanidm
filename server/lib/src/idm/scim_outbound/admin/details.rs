use super::storage::{Assignment, Health, Outcome};
use super::view::{observation, RuleVisibility};
use super::*;
use crate::server::scim_outbound::Snapshot;
use kanidm_proto::scim_outbound::{
    Action, AssignmentRef, Details, FailedAttempt, HeldAccount, HeldAccounts, HeldReason, Issue,
    PendingSuspension, UnlinkedAccount,
};

/// How much of a person the caller sees in the directory. Each has all of those before it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sight {
    /// Not enough to say who an account belongs to. Having one can already tell that somebody is in
    /// the group of a rule.
    Hidden,
    /// Which groups the person is in, and so which rules give them an account.
    Scope,
    /// Everything that derived assignment state can disclose, such as eligibility and the values
    /// that the rules use.
    Inputs,
}

/// Remembers what the caller sees, because one person can be in every section.
struct Viewer<'t> {
    target: &'t Target,
    ident: &'t Identity,
    people: BTreeMap<Uuid, Sight>,
}

impl Viewer<'_> {
    /// Find out what the caller sees of these people. Do this for many at once, before `sight`.
    fn look<'a>(
        &mut self,
        tx: &mut impl QueryServerTransaction<'a>,
        people: impl IntoIterator<Item = Uuid>,
    ) -> Result<()> {
        let wanted = people
            .into_iter()
            .filter(|person| !self.people.contains_key(person))
            .collect();
        let rules = &self.target.config.rules;
        let found = people_access(tx, self.ident, &wanted)?;
        self.people.extend(wanted.into_iter().map(|person| {
            let sight = match found.get(&person) {
                None => Sight::Hidden,
                Some(access) if !review::scope_visible(access) => Sight::Hidden,
                Some(access)
                    if rules
                        .values()
                        .all(|rule| review::mapping_visible(access, rule)) =>
                {
                    Sight::Inputs
                }
                Some(_) => Sight::Scope,
            };
            (person, sight)
        }));
        Ok(())
    }

    fn sight(&self, person: Uuid) -> Sight {
        self.people.get(&person).copied().unwrap_or(Sight::Hidden)
    }

    /// Derived assignment state can disclose eligibility or mapped values. `configure` is whether
    /// the caller may read the confirmed history of people who are gone.
    fn sees_assignment<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        (person, rule): (Uuid, Uuid),
        row: Option<&Assignment>,
        configure: bool,
    ) -> bool {
        self.target.config.rules.contains_key(&rule)
            && match self.sight(person) {
                Sight::Inputs => true,
                Sight::Scope => false,
                Sight::Hidden => {
                    configure
                        && row.is_some_and(|row| {
                            row.person == person
                                && row.rule == rule
                                && self.target.is_removed(tx, row)
                        })
                }
            }
    }

    /// Whether the caller sees everybody whose assignment has this ID or is linked to this User. An
    /// edited external ID does not break the link by provider ID.
    fn sees_user<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        evidence: &Evidence<'_>,
        user: &UnlinkedAccount,
        configure: bool,
    ) -> bool {
        let linked = evidence.linked.get(user.provider_id.as_str());
        std::iter::once(&user.external_id)
            .chain(linked.into_iter().flatten())
            .all(|assignment| {
                // Nobody is disclosed by an identifier that belongs to nobody.
                evidence.subject(assignment).is_none_or(|subject| {
                    let row = evidence.snapshot.assignments.get(assignment);
                    self.sees_assignment(tx, subject, row, configure)
                })
            })
    }
}

/// What the lists of the writer's report are about.
struct Evidence<'s> {
    snapshot: &'s Snapshot,
    /// The person and rule of listed assignments that are no candidates, if there are any.
    correlated: BTreeMap<Uuid, (Uuid, Uuid)>,
    /// The assignments that are linked to each User.
    linked: BTreeMap<&'s str, Vec<Uuid>>,
}

impl Evidence<'_> {
    fn subject(&self, assignment: &Uuid) -> Option<(Uuid, Uuid)> {
        self.snapshot
            .candidate(assignment)
            .or_else(|| self.correlated.get(assignment).copied())
    }

    /// Everybody whom [`Viewer::sees_user`] needs for these Users.
    fn people<'u>(
        &'u self,
        users: impl IntoIterator<Item = &'u UnlinkedAccount> + 'u,
    ) -> impl Iterator<Item = Uuid> + 'u {
        users
            .into_iter()
            .flat_map(|user| {
                let linked = self.linked.get(user.provider_id.as_str());
                std::iter::once(&user.external_id).chain(linked.into_iter().flatten())
            })
            .filter_map(|assignment| Some(self.subject(assignment)?.0))
    }
}

/// The last request, if its outcome is why the writer waits.
fn failed_attempt(row: &Assignment) -> Option<FailedAttempt> {
    let last = row.attempts.last()?;
    match last.outcome {
        // A later change of the account is sent whatever became of this request.
        Outcome::Rejected { status, .. } if last.revision == row.revision => {
            Some(FailedAttempt::Refused(status))
        }
        Outcome::Uncertain | Outcome::Unverified { .. } if row.inactive_observed_at.is_none() => {
            Some(FailedAttempt::Unknown)
        }
        _ => None,
    }
}

impl Target {
    /// Only confirmed history and authoritative absence allow a saved person
    /// UUID to be read without current visibility of that person.
    pub(super) fn saved_removal<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        row: &Assignment,
    ) -> bool {
        self.can(CONFIGURE) && self.is_removed(tx, row)
    }

    fn is_removed<'a>(&self, tx: &mut impl QueryServerTransaction<'a>, row: &Assignment) -> bool {
        row.destination == self.config.id
            && row.confirmed_removal()
            && matches!(
                tx.internal_exists(&filter_all!(f_eq(
                    Attribute::Uuid,
                    PartialValue::Uuid(row.person)
                ))),
                Ok(false)
            )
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
        let visibility = self.rule_visibility(tx, ident, Some(&snapshot.assignments));
        if visibility == RuleVisibility::Hidden {
            return Ok(Reply::Details(None));
        }
        let mut viewer = Viewer {
            target: self,
            ident,
            people: BTreeMap::new(),
        };
        let (outstanding, pending_suspensions) = if visibility.can_enable() {
            self.outstanding(tx, &mut viewer, &snapshot)?.unzip()
        } else {
            (None, None)
        };

        // Only search the directory for what one of the sections can show.
        let reported = self.reported(&snapshot.health);
        let users = self
            .unlinked(&snapshot.health)
            .filter(|_| visibility.can_enable() && self.can(CONFIGURE));
        // A resource with no current candidate can still refer to a former assignment.
        let wanted = reported
            .iter()
            .copied()
            .flatten()
            .copied()
            .chain(users.into_iter().flatten().map(|user| user.external_id))
            .filter(|id| snapshot.candidate(id).is_none())
            .collect();
        let mut linked = BTreeMap::<_, Vec<_>>::new();
        for (&assignment, row) in &snapshot.assignments {
            if let Some(link) = row.link() {
                linked.entry(link.provider_id).or_default().push(assignment);
            }
        }
        let evidence = Evidence {
            correlated: snapshot.correlate(tx, &wanted)?,
            linked,
            snapshot: &snapshot,
        };
        let unresolved = match users {
            Some(users) => {
                viewer.look(tx, evidence.people(users))?;
                users
                    .iter()
                    .all(|user| viewer.sees_user(tx, &evidence, user, true))
                    .then(|| users.clone())
            }
            None => None,
        };
        let explained = visibility == RuleVisibility::Visible;
        let held = match reported {
            Ok(ids) => self.held(tx, &mut viewer, &evidence, ids, explained)?,
            Err(missing) => missing,
        };
        Ok(Reply::Details(Some(Details {
            revision: self.config.revision,
            outstanding,
            pending_suspensions,
            held,
            unresolved,
        })))
    }

    /// Any hidden row withholds both lists.
    fn outstanding<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        viewer: &mut Viewer<'_>,
        snapshot: &Snapshot,
    ) -> Result<Option<(Vec<AssignmentRef>, Vec<PendingSuspension>)>> {
        let rows = || {
            snapshot
                .assignments
                .iter()
                .filter(|(_, row)| row.completed_revision != Some(row.revision))
        };
        viewer.look(tx, rows().map(|(_, row)| row.person))?;
        let configure = self.can(CONFIGURE);
        let mut outstanding = Vec::new();
        let mut pending_suspensions = Vec::new();
        for (&assignment, row) in rows() {
            let Assignment { person, rule, .. } = *row;
            if !viewer.sees_assignment(tx, (person, rule), Some(row), configure) {
                return Ok(None);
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
        Ok(Some((outstanding, pending_suspensions)))
    }

    fn unlinked<'h>(&self, health: &'h Health) -> Option<&'h Vec<UnlinkedAccount>> {
        health.unlinked.as_ref().filter(|users| {
            health.detail_revision == Some(self.config.revision) && users.len() == health.unresolved
        })
    }

    /// The held accounts in the writer's report, or why there is no list.
    fn reported<'h>(
        &self,
        health: &'h Health,
    ) -> std::result::Result<&'h BTreeSet<Uuid>, HeldAccounts> {
        if health.detail_revision != Some(self.config.revision) {
            return Err(HeldAccounts::NotReported);
        }
        match &health.held_ids {
            Some(ids) if ids.len() == health.held => Ok(ids),
            None if health.held > 0 => Err(HeldAccounts::TooMany),
            _ => Err(HeldAccounts::NotReported),
        }
    }

    /// Whoever sees a person here may know that their account is held. The other accounts are
    /// only counted, so that nobody hides the rest.
    fn held<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        viewer: &mut Viewer<'_>,
        evidence: &Evidence<'_>,
        ids: &BTreeSet<Uuid>,
        explained: bool,
    ) -> Result<HeldAccounts> {
        let snapshot = evidence.snapshot;
        // Reading must not depend on whether the session is unlocked.
        let configure = DestinationAccess::load(
            tx,
            &viewer.ident.project_with_scope(AccessScope::ReadWrite),
            self.config.id,
        )?
        .can(CONFIGURE);
        viewer.look(
            tx,
            ids.iter()
                .filter_map(|assignment| Some(evidence.subject(assignment)?.0)),
        )?;

        let mut accounts = Vec::new();
        let mut hidden = 0;
        for &assignment in ids {
            let subject = evidence.subject(&assignment);
            let is_nobody = subject.is_none_or(|(person, _)| snapshot.is_purged(&person));
            let account = match subject {
                Some((person, rule)) if viewer.sight(person) != Sight::Hidden => HeldAccount {
                    assignment: Some(assignment),
                    person: Some(person),
                    rule: Some(rule),
                    reason: None,
                },
                // Only this right shows an account of nobody in the directory.
                _ if configure && is_nobody => HeldAccount {
                    assignment: snapshot
                        .assignments
                        .get(&assignment)
                        .is_some_and(|row| self.is_removed(tx, row))
                        .then_some(assignment),
                    person: None,
                    rule: None,
                    reason: None,
                },
                _ => {
                    hidden += 1;
                    continue;
                }
            };
            accounts.push(account);
        }
        if explained {
            self.explain_held(tx, viewer, evidence, &mut accounts, configure)?;
        }
        // Their place among the others would narrow down an ID that is left out.
        accounts.sort_by_key(|account| account.assignment.is_none());
        Ok(HeldAccounts::Listed { accounts, hidden })
    }

    /// Fill in the reasons that the caller may see, from one evaluation of all these accounts.
    fn explain_held<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        viewer: &mut Viewer<'_>,
        evidence: &Evidence<'_>,
        accounts: &mut [HeldAccount],
        configure: bool,
    ) -> Result<()> {
        let snapshot = evidence.snapshot;
        let explained: BTreeSet<_> = accounts
            .iter()
            .filter(|account| {
                account
                    .person
                    .is_some_and(|person| viewer.sight(person) == Sight::Inputs)
            })
            .filter_map(|account| account.assignment)
            .collect();
        if explained.is_empty() {
            return Ok(());
        }
        // Claims of somebody hidden would show in the result.
        viewer.look(tx, snapshot.assignments.values().map(|row| row.person))?;
        if self.has_hidden_claims(tx, viewer.ident, &snapshot.assignments, |_, row| {
            viewer.sight(row.person) == Sight::Inputs
        })? {
            return Ok(());
        }
        // The provider ID of such a User can be linked to somebody hidden.
        let unlinked: BTreeSet<_> = self
            .unlinked(&snapshot.health)
            .filter(|_| configure)
            .into_iter()
            .flatten()
            .filter(|user| {
                explained.contains(&user.external_id)
                    && viewer.sees_user(tx, evidence, user, configure)
            })
            .map(|user| user.external_id)
            .collect();
        let missing = snapshot.health.missing_ids.as_ref();
        snapshot.evaluate_records(
            observation,
            |id| explained.contains(id),
            |mut results| {
                for account in accounts {
                    let Some(id) = account.assignment.filter(|id| explained.contains(id)) else {
                        continue;
                    };
                    let mut reason = HeldReason {
                        failed_attempt: snapshot.assignments.get(&id).and_then(failed_attempt),
                        ..HeldReason::default()
                    };
                    if let Some(result) = results.remove(&id) {
                        // The records only have the last state of a User, which can be gone.
                        reason.pending_reinstatement = result.action
                            == Action::PendingReinstatement
                            && missing.is_some_and(|missing| !missing.contains(&id));
                        reason.issues = result.issues;
                        // The provider isn't read here, and a request without a result already
                        // says why nothing proves whose the User is.
                        let unknown = reason.failed_attempt == Some(FailedAttempt::Unknown);
                        reason.issues.retain(|issue| match issue {
                            Issue::IncompleteProvider => false,
                            Issue::UnverifiedOwnership => !unknown,
                            _ => true,
                        });
                    }
                    for (issue, reported) in [
                        (Issue::UnverifiedOwnership, Some(&unlinked)),
                        (Issue::MissingLinkedUser, missing),
                    ] {
                        if reported.is_some_and(|ids| ids.contains(&id))
                            && !reason.issues.contains(&issue)
                        {
                            reason.issues.push(issue);
                        }
                    }
                    account.reason = Some(reason);
                }
            },
        );
        Ok(())
    }
}
