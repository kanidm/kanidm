//! What a person approved for each OAuth2 client, so that the same request isn't asked about again.
use crate::{
    prelude::*,
    schema::SchemaAttribute,
    utils::ResourceSet,
    valueset::{uuid_to_proto_string, DbValueSetV2, ScimResolveStatus},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The number of different requests to keep for each client. The oldest is forgotten first, which only
/// means that the person is asked again.
const APPROVALS_PER_CLIENT: usize = 8;

/// One request that a person said yes to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OAuth2Approval {
    // Approvals are ordered by this, so it has to be first.
    pub(crate) at: Cid,
    pub(crate) redirect_uri: Url,
    pub(crate) scopes: BTreeSet<String>,
    /// None is the audience of the client itself. That isn't less than a resource, but another one.
    pub(crate) resource: Option<ResourceSet>,
}

impl OAuth2Approval {
    /// Whether this approval alone answers for everything in a request.
    fn covers(
        &self,
        redirect_uri: &Url,
        scopes: &BTreeSet<String>,
        resource: Option<&ResourceSet>,
    ) -> bool {
        self.redirect_uri == *redirect_uri
            && scopes.is_subset(&self.scopes)
            && match (resource, &self.resource) {
                (None, None) => true,
                (Some(requested), Some(approved)) => requested.is_subset(approved.as_ref()),
                _ => false,
            }
    }

    fn is_same_request(&self, other: &Self) -> bool {
        self.redirect_uri == other.redirect_uri
            && self.scopes == other.scopes
            && self.resource == other.resource
    }
}

/// The last withdrawal by each replica. This says which withdrawals something follows, which one time
/// can't, because replicas withdraw independently and their clocks differ.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Withdrawals(BTreeMap<Uuid, Duration>);

impl Withdrawals {
    fn join(mut self, other: &Self) -> Self {
        for (server, at) in &other.0 {
            let last = self.0.entry(*server).or_insert(*at);
            *last = (*last).max(*at);
        }
        self
    }

    /// What isn't also in the other ones.
    fn beyond(mut self, other: &Self) -> Self {
        self.0.retain(|server, at| other.0.get(server) < Some(&*at));
        self
    }
}

/// The approvals for one client that follow all its withdrawals.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2ClientConsent {
    withdrawn: Withdrawals,
    approvals: BTreeSet<OAuth2Approval>,
}

impl OAuth2ClientConsent {
    pub(crate) fn covers(
        &self,
        redirect_uri: &Url,
        scopes: &BTreeSet<String>,
        resource: Option<&ResourceSet>,
    ) -> bool {
        self.approvals
            .iter()
            .any(|approval| approval.covers(redirect_uri, scopes, resource))
    }

    /// False if everything was withdrawn, and only the marker of that is left.
    fn is_active(&self) -> bool {
        !self.approvals.is_empty()
    }

    /// The newest is the last, even if a replica with a clock that is ahead made the others.
    fn approve(&mut self, mut approval: OAuth2Approval) {
        if let Some(last) = self.approvals.last() {
            approval.at = Cid::new_lamport(approval.at.s_uuid, approval.at.ts, &last.at.ts);
        }
        self.add([approval]);
    }

    /// Keep the last approval of each request, and the newest of those.
    ///
    /// An approval that a later one covers stays, as the result would otherwise depend on the order
    /// in which replicas merge.
    fn add(&mut self, approvals: impl IntoIterator<Item = OAuth2Approval>) {
        let mut all = std::mem::take(&mut self.approvals);
        all.extend(approvals);
        for approval in all.into_iter().rev() {
            if self.approvals.len() == APPROVALS_PER_CLIENT {
                break;
            }
            if !self.approvals.iter().any(|a| a.is_same_request(&approval)) {
                self.approvals.insert(approval);
            }
        }
    }
}

/// Everything that an account approved and didn't withdraw since, for one client or for all.
///
/// An approval only counts if the replica that recorded it knew of every withdrawal. If it hasn't heard
/// of one yet, what is approved there in the meantime is lost, and the person is asked once more.
///
/// Withdrawals are kept for good. Approvals don't expire, so another replica could otherwise bring back
/// what was withdrawn. There is at most one for each replica and client, and one for each replica and
/// all clients.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2AccountConsent {
    withdrawn: Withdrawals,
    // Each has only the withdrawals that aren't also above.
    clients: BTreeMap<Uuid, OAuth2ClientConsent>,
}

impl OAuth2AccountConsent {
    /// This must start from what is stored, as the approval follows the withdrawals in there.
    pub(crate) fn approve(&mut self, client: Uuid, approval: OAuth2Approval) {
        self.clients.entry(client).or_default().approve(approval);
    }

    /// Withdraw what was approved for a client, also where only another replica knows it yet.
    pub(crate) fn withdraw(&mut self, client: Uuid, at: Cid) {
        let mut withdrawn = self.withdrawals(&client);
        withdrawn.0.insert(at.s_uuid, self.next_withdrawal(at));
        let consent = OAuth2ClientConsent {
            withdrawn: withdrawn.beyond(&self.withdrawn),
            approvals: BTreeSet::new(),
        };
        self.clients.insert(client, consent);
    }

    /// Withdraw what was approved for every client, also for those that only another replica knows.
    pub(crate) fn withdraw_all(&mut self, at: Cid) {
        let next = self.next_withdrawal(at);
        let mut withdrawn = std::mem::take(&mut self.withdrawn);
        for consent in std::mem::take(&mut self.clients).into_values() {
            withdrawn = withdrawn.join(&consent.withdrawn);
        }
        withdrawn.0.insert(at.s_uuid, next);
        self.withdrawn = withdrawn;
    }

    /// The time of a replica's next withdrawal. This is later than all its earlier ones for any client,
    /// even if its clock went back, because the ones for all clients replace those for a single one.
    fn next_withdrawal(&self, at: Cid) -> Duration {
        std::iter::once(&self.withdrawn)
            .chain(self.clients.values().map(|c| &c.withdrawn))
            .filter_map(|withdrawn| withdrawn.0.get(&at.s_uuid))
            .max()
            .map_or(at.ts, |last| Cid::new_lamport(at.s_uuid, at.ts, last).ts)
    }

    /// The withdrawals that apply to a client.
    fn withdrawals(&self, client: &Uuid) -> Withdrawals {
        let all = self.withdrawn.clone();
        match self.clients.get(client) {
            Some(consent) => all.join(&consent.withdrawn),
            None => all,
        }
    }

    /// What is approved for a client, and not withdrawn.
    pub(crate) fn client(&self, client: &Uuid) -> Option<&OAuth2ClientConsent> {
        self.clients.get(client).filter(|c| c.is_active())
    }

    /// The clients that something is approved for.
    fn active(&self) -> impl Iterator<Item = (&Uuid, &OAuth2ClientConsent)> {
        self.clients.iter().filter(|(_, c)| c.is_active())
    }

    /// Whether there is nothing to store, not even that something was withdrawn.
    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// For each client, only the approvals of a side that knew all withdrawals of both count. The
    /// result doesn't depend on the order in which replicas merge.
    fn merge(&mut self, other: &Self) {
        let withdrawn = self.withdrawn.clone().join(&other.withdrawn);
        let mut clients = BTreeMap::new();
        let ids: BTreeSet<_> = self.clients.keys().chain(other.clients.keys()).collect();
        for client in ids {
            let known = [&*self, other].map(|side| (side, side.withdrawals(client)));
            let all = known[0].1.clone().join(&known[1].1);
            let mut consent = OAuth2ClientConsent::default();
            for (side, known) in &known {
                if let Some(approved) = side.clients.get(client).filter(|_| *known == all) {
                    consent.add(approved.approvals.iter().cloned());
                }
            }
            consent.withdrawn = all.beyond(&withdrawn);
            if consent != OAuth2ClientConsent::default() {
                clients.insert(*client, consent);
            }
        }
        *self = Self { withdrawn, clients };
    }
}

#[derive(Clone, Debug)]
pub struct ValueSetOauth2Consent {
    consent: OAuth2AccountConsent,
}

impl ValueSetOauth2Consent {
    pub fn new(consent: OAuth2AccountConsent) -> Box<Self> {
        Box::new(Self { consent })
    }

    pub fn from_dbvs2(consent: OAuth2AccountConsent) -> Result<ValueSet, OperationError> {
        Ok(Self::new(consent))
    }
}

impl ValueSetT for ValueSetOauth2Consent {
    fn insert_checked(&mut self, value: Value) -> Result<bool, OperationError> {
        let Value::OAuth2Consent(new) = value else {
            debug_assert!(false);
            return Err(OperationError::InvalidValueState);
        };
        let previous = self.consent.clone();
        self.consent.merge(&new);
        Ok(previous != self.consent)
    }

    fn clear(&mut self) {
        self.consent = OAuth2AccountConsent::default();
    }

    fn remove(&mut self, pv: &PartialValue, cid: &Cid) -> bool {
        if let PartialValue::Refer(client) = pv {
            // Referential integrity also removes other entries than clients here.
            if self.consent.client(client).is_some() {
                self.consent.withdraw(*client, *cid);
            }
        } else {
            debug_assert!(false);
        }
        self.consent.is_empty()
    }

    fn purge(&mut self, cid: &Cid) -> bool {
        self.consent.withdraw_all(*cid);
        // The marker has to stay.
        false
    }

    fn contains(&self, pv: &PartialValue) -> bool {
        match pv {
            PartialValue::Refer(client) => self.consent.client(client).is_some(),
            _ => false,
        }
    }

    fn len(&self) -> usize {
        self.consent.active().count()
    }

    fn generate_idx_eq_keys(&self) -> Vec<String> {
        self.consent
            .active()
            .map(|(client, _)| client.as_hyphenated().to_string())
            .collect()
    }

    fn syntax(&self) -> SyntaxType {
        SyntaxType::Oauth2Consent
    }

    fn validate(&self, _schema_attr: &SchemaAttribute) -> bool {
        true
    }

    fn to_proto_string_clone_iter(&self) -> Box<dyn Iterator<Item = String> + '_> {
        Box::new(self.consent.active().flat_map(|(client, consent)| {
            consent.approvals.iter().map(|approval| {
                format!(
                    "{}: {} {:?} {:?}",
                    uuid_to_proto_string(*client),
                    approval.redirect_uri,
                    approval.scopes,
                    approval.resource.as_ref().map(AsRef::as_ref),
                )
            })
        }))
    }

    fn to_scim_value(&self) -> Option<ScimResolveStatus> {
        None
    }

    fn to_db_valueset_v2(&self) -> DbValueSetV2 {
        DbValueSetV2::Oauth2Consent(self.consent.clone())
    }

    fn to_partialvalue_iter(&self) -> Box<dyn Iterator<Item = PartialValue> + '_> {
        Box::new(
            self.consent
                .active()
                .map(|(client, _)| PartialValue::Refer(*client)),
        )
    }

    fn to_value_iter(&self) -> Box<dyn Iterator<Item = Value> + '_> {
        Box::new(std::iter::once(Value::OAuth2Consent(self.consent.clone())))
    }

    fn equal(&self, other: &ValueSet) -> bool {
        other.as_oauth2_consent() == Some(&self.consent)
    }

    fn merge(&mut self, other: &ValueSet) -> Result<(), OperationError> {
        let other = other
            .as_oauth2_consent()
            .ok_or(OperationError::InvalidValueState)?;
        self.consent.merge(other);
        Ok(())
    }

    fn as_oauth2_consent(&self) -> Option<&OAuth2AccountConsent> {
        Some(&self.consent)
    }

    fn as_ref_uuid_iter(&self) -> Option<Box<dyn Iterator<Item = Uuid> + '_>> {
        // Referential integrity withdraws the approvals of a deleted client. The marker that is left
        // is not a reference.
        Some(Box::new(self.consent.active().map(|(client, _)| *client)))
    }

    fn repl_merge_valueset(&self, older: &ValueSet, _trim_cid: &Cid) -> Option<ValueSet> {
        let mut merged = self.clone();
        merged.consent.merge(older.as_oauth2_consent()?);
        Some(Box::new(merged))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::valueset::from_db_valueset_v2;

    const CLIENT: Uuid = uuid!("6ed8b7d4-8f0c-4c0f-bb8d-4e1d3a0c7f11");
    const OTHER_CLIENT: Uuid = uuid!("0f3f1c52-3f43-4f0e-9a5f-0b8f7f2d9a22");
    const URI: &str = "https://app.example.test/callback";

    fn approval(at: u64, uri: &str, scopes: &[&str], resources: &[&str]) -> OAuth2Approval {
        OAuth2Approval {
            at: Cid::new_count(at),
            redirect_uri: Url::parse(uri).unwrap(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            resource: ResourceSet::new(resources.iter().map(|s| s.to_string())),
        }
    }

    fn set(approvals: impl IntoIterator<Item = OAuth2Approval>) -> ValueSet {
        ValueSetOauth2Consent::new(approve(OAuth2AccountConsent::default(), approvals))
    }

    fn approve(
        mut consent: OAuth2AccountConsent,
        approvals: impl IntoIterator<Item = OAuth2Approval>,
    ) -> OAuth2AccountConsent {
        for approval in approvals {
            consent.approve(CLIENT, approval);
        }
        consent
    }

    /// An approval by a replica that knows what is in this value set.
    fn then_approve(vs: &ValueSet, approval: OAuth2Approval) -> ValueSet {
        let stored = vs.as_oauth2_consent().unwrap().clone();
        ValueSetOauth2Consent::new(approve(stored, [approval]))
    }

    fn consent(vs: &ValueSet) -> &OAuth2ClientConsent {
        &vs.as_oauth2_consent().unwrap().clients[&CLIENT]
    }

    fn covers(vs: &ValueSet, uri: &str, scopes: &[&str], resources: &[&str]) -> bool {
        let request = approval(0, uri, scopes, resources);
        consent(vs).covers(
            &request.redirect_uri,
            &request.scopes,
            request.resource.as_ref(),
        )
    }

    #[test]
    fn one_approval_must_cover_the_whole_request() {
        let vs = set([
            approval(
                1,
                URI,
                &["openid", "email"],
                &["https://a.test", "https://b.test"],
            ),
            approval(2, URI, &["openid", "groups"], &[]),
            approval(3, URI, &["profile"], &[]),
        ]);

        assert!(covers(&vs, URI, &["openid", "email"], &["https://a.test"]));
        assert!(covers(
            &vs,
            URI,
            &["openid"],
            &["https://a.test", "https://b.test"]
        ));
        assert!(covers(&vs, URI, &["groups"], &[]));

        assert!(covers(&vs, URI, &["profile"], &[]));

        // Neither alone has both of these scopes.
        assert!(!covers(&vs, URI, &["groups", "profile"], &[]));
        assert!(!covers(&vs, URI, &["email", "groups"], &[]));
        assert!(!covers(&vs, URI, &["email", "groups"], &["https://a.test"]));
        // The audience of the client isn't part of an approval for resources, or the reverse.
        assert!(!covers(&vs, URI, &["email"], &[]));
        assert!(!covers(&vs, URI, &["groups"], &["https://a.test"]));
        assert!(!covers(
            &vs,
            URI,
            &["email"],
            &["https://a.test", "https://c.test"]
        ));
        assert!(!covers(
            &vs,
            "https://app.example.test/other",
            &["openid"],
            &[]
        ));
    }

    #[test]
    fn the_newest_approvals_of_different_requests_are_kept() {
        let vs = set([
            approval(1, URI, &["openid"], &[]),
            approval(2, URI, &["openid"], &[]),
        ]);
        let approvals: Vec<_> = consent(&vs).approvals.iter().map(|a| a.at).collect();
        assert_eq!(approvals, [Cid::new_count(2)]);
        // Also if the clock went back.
        let vs = then_approve(&vs, approval(1, URI, &["openid"], &[]));
        let approvals: Vec<_> = consent(&vs).approvals.iter().map(|a| a.at).collect();
        assert_eq!(approvals.len(), 1);
        assert!(approvals[0] > Cid::new_count(2));

        let vs = set((0..9).map(|n| approval(n, URI, &[&format!("scope{n}")], &[])));
        assert_eq!(consent(&vs).approvals.len(), 8);
        assert!(!covers(&vs, URI, &["scope0"], &[]));
        assert!(covers(&vs, URI, &["scope1"], &[]));
    }

    #[test]
    fn replicas_agree_in_any_order() {
        // Nothing is trimmed, so a late cutoff doesn't matter.
        let trim = Cid::new_count(u64::MAX);
        let merge = |a: &ValueSet, b: &ValueSet| a.repl_merge_valueset(b, &trim).unwrap();
        let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
        let of = |at: u64, scope: &str| approval(at, URI, &[scope], &[]);
        let many = |from: u64| set(names.iter().zip(from..).map(|(scope, at)| of(at, scope)));

        let mut withdrawn = many(1);
        assert!(!withdrawn.remove(&PartialValue::Refer(CLIENT), &Cid::new_count(12)));
        let mut all_withdrawn = many(1);
        assert!(!all_withdrawn.purge(&Cid::new_count(16)));
        for marker in [&mut withdrawn, &mut all_withdrawn] {
            let before = marker.clone();
            marker.trim(&trim);
            assert!(marker.equal(&before));
        }
        let mut withdrawn_again = all_withdrawn.clone();
        assert!(!withdrawn_again.purge(&Cid::new_count(20)));
        let mut other_client = withdrawn.as_oauth2_consent().unwrap().clone();
        other_client.withdraw(OTHER_CLIENT, Cid::new_count(18));
        other_client.approve(OTHER_CLIENT, of(1, "a"));

        let sets = [
            // More than the limit together, and the same requests at other times.
            many(10),
            many(14),
            // One that covers all others.
            set([of(5, "early"), approval(30, URI, &names, &[])]),
            then_approve(&withdrawn, of(17, "early")),
            then_approve(&withdrawn, of(3, "a")),
            then_approve(&all_withdrawn, of(15, "b")),
            ValueSetOauth2Consent::new(other_client),
            withdrawn,
            all_withdrawn,
            withdrawn_again,
        ];
        for a in &sets {
            assert!(merge(a, a).equal(a));
            for b in &sets {
                assert!(merge(a, b).equal(&merge(b, a)));
                for c in &sets {
                    assert!(merge(&merge(a, b), c).equal(&merge(a, &merge(b, c))));
                }
            }
        }
        let first = merge(&merge(&sets[0], &sets[1]), &sets[2]);
        assert!(covers(&first, URI, &names, &[]));
        assert!(!covers(&first, URI, &["early"], &[]));
        assert_eq!(consent(&first).approvals.len(), 8);
        // Only what follows the last withdrawal is left, however late the other approvals are.
        let then = merge(&first, &merge(&sets[3], &sets[4]));
        assert!(covers(&then, URI, &["early"], &[]));
        assert!(covers(&then, URI, &["a"], &[]));
        assert_eq!(consent(&then).approvals.len(), 2);
    }

    #[test]
    fn a_withdrawal_ends_unknown_approvals_whatever_their_time() {
        let trim = Cid::new_zero();
        let client = PartialValue::Refer(CLIENT);
        let withdraw = |vs: &ValueSet, all: bool, at: u64| {
            let mut vs = vs.clone();
            let is_gone = if all {
                vs.purge(&Cid::new_count(at))
            } else {
                vs.remove(&client, &Cid::new_count(at))
            };
            assert!(!is_gone);
            assert!(vs.is_empty());
            vs
        };
        let known = set([approval(1, URI, &["openid"], &[])]);
        for all in [false, true] {
            let withdrawn = withdraw(&known, all, 10);
            // The clock of the other replica is behind or ahead.
            for at in [2, 20] {
                let mut other = known.clone();
                other
                    .merge(&set([approval(at, URI, &["email"], &[])]))
                    .unwrap();
                for merged in [
                    withdrawn.repl_merge_valueset(&other, &trim).unwrap(),
                    other.repl_merge_valueset(&withdrawn, &trim).unwrap(),
                ] {
                    assert!(merged.equal(&withdrawn));
                    assert!(!merged.contains(&client));
                    assert!(merged.generate_idx_eq_keys().is_empty());
                    assert_eq!(merged.as_ref_uuid_iter().unwrap().count(), 0);
                    assert_eq!(merged.to_proto_string_clone_iter().count(), 0);
                }

                // A replica that knows the withdrawal can record an approval again.
                let again = then_approve(&withdrawn, approval(at, URI, &["groups"], &[]));
                for merged in [
                    again.repl_merge_valueset(&other, &trim).unwrap(),
                    other.repl_merge_valueset(&again, &trim).unwrap(),
                ] {
                    assert!(merged.equal(&again));
                    assert!(covers(&merged, URI, &["groups"], &[]));
                    assert!(!covers(&merged, URI, &["email"], &[]));
                }

                // The next withdrawal ends that, even if the clock went back.
                for all in [false, true] {
                    let withdrawn = withdraw(&again, all, 5);
                    let merged = withdrawn.repl_merge_valueset(&again, &trim).unwrap();
                    assert!(merged.equal(&withdrawn));
                }
            }
        }
    }

    /// Replicas with clocks that differ and go back approve, withdraw and merge at random. What is left
    /// must be exactly what followed every withdrawal that anybody made.
    #[test]
    fn only_what_follows_every_withdrawal_is_left() {
        const CLIENTS: [Uuid; 2] = [CLIENT, OTHER_CLIENT];

        /// What a replica should know: the ids of withdrawals for each client, and approvals with the
        /// withdrawals that they followed.
        #[derive(Clone, Default)]
        struct Expected {
            withdrawn: [BTreeSet<u64>; 2],
            approved: BTreeSet<(usize, String, BTreeSet<u64>)>,
        }

        let mut seed = 1_u64;
        let mut random = |below: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) % below
        };
        let mut left = 0;
        for _ in 0..3000 {
            let mut replicas: Vec<_> = (1..=3)
                .map(|n| {
                    (
                        Uuid::from_u128(n),
                        OAuth2AccountConsent::default(),
                        Expected::default(),
                    )
                })
                .collect();
            for step in 0..12 {
                let at = |ts| Duration::from_secs(ts);
                let (which, client) = (random(3) as usize, random(2) as usize);
                let from = replicas[random(3) as usize].clone();
                let (server, stored, expected) = &mut replicas[which];
                let cid = Cid::new(*server, at(random(5)));
                match random(8) {
                    0 => {
                        stored.withdraw(CLIENTS[client], cid);
                        expected.withdrawn[client].insert(step);
                    }
                    1 => {
                        stored.withdraw_all(cid);
                        for withdrawn in &mut expected.withdrawn {
                            withdrawn.insert(step);
                        }
                    }
                    2..5 => {
                        // Each approval is another request, to tell them apart.
                        let scope = format!("scope{step}");
                        let mut approval = approval(0, URI, &[&scope], &[]);
                        approval.at = cid;
                        stored.approve(CLIENTS[client], approval);
                        let followed = expected.withdrawn[client].clone();
                        expected.approved.insert((client, scope, followed));
                    }
                    _ => {
                        stored.merge(&from.1);
                        for (withdrawn, other) in
                            expected.withdrawn.iter_mut().zip(from.2.withdrawn)
                        {
                            withdrawn.extend(other);
                        }
                        expected.approved.extend(from.2.approved);
                    }
                }
                for (_, stored, expected) in &replicas {
                    for (client, id) in CLIENTS.iter().enumerate() {
                        let approved: BTreeSet<_> = stored
                            .client(id)
                            .into_iter()
                            .flat_map(|c| c.approvals.iter().map(|a| a.scopes.clone()))
                            .collect();
                        let expected: BTreeSet<_> = expected
                            .approved
                            .iter()
                            .filter(|(c, _, followed)| {
                                *c == client && *followed == expected.withdrawn[client]
                            })
                            .map(|(_, scope, _)| BTreeSet::from([scope.clone()]))
                            .collect();
                        left += approved.len();
                        assert!(approved.is_subset(&expected));
                        assert_eq!(approved.len(), expected.len().min(APPROVALS_PER_CLIENT));
                    }
                }
            }
            // The order doesn't matter.
            let [a, b, c] = [0, 1, 2].map(|n| &replicas[n].1);
            let merge = |a: &OAuth2AccountConsent, b: &OAuth2AccountConsent| {
                let mut merged = a.clone();
                merged.merge(b);
                merged
            };
            assert_eq!(merge(a, a), *a);
            assert_eq!(merge(a, b), merge(b, a));
            assert_eq!(merge(&merge(a, b), c), merge(a, &merge(b, c)));
        }
        assert!(left > 10_000);
    }

    #[test]
    fn the_newest_approval_is_kept_if_the_others_are_from_the_future() {
        let mut consent = OAuth2AccountConsent::default();
        for n in 0..8 {
            consent.approve(CLIENT, approval(100 + n, URI, &[&format!("scope{n}")], &[]));
        }
        consent.approve(CLIENT, approval(1, URI, &["new"], &[]));
        let vs: ValueSet = ValueSetOauth2Consent::new(consent);
        assert!(covers(&vs, URI, &["new"], &[]));
        assert!(!covers(&vs, URI, &["scope0"], &[]));
    }

    #[test]
    fn removing_another_entry_leaves_no_marker() {
        let mut vs = set([approval(1, URI, &["openid"], &[])]);
        let before = vs.clone();
        assert!(!vs.remove(&PartialValue::Refer(OTHER_CLIENT), &Cid::new_count(2)));
        assert!(vs.equal(&before));
    }

    #[test]
    fn stored_form_is_stable() {
        let mut stored = OAuth2AccountConsent::default();
        stored.withdraw_all(Cid::new_count(1));
        stored.approve(CLIENT, approval(2, URI, &["openid"], &["https://a.test"]));
        stored.withdraw(OTHER_CLIENT, Cid::new_count(3));
        let vs: ValueSet = ValueSetOauth2Consent::new(stored);

        let stored = serde_json::to_string(&vs.to_db_valueset_v2()).unwrap();
        assert_eq!(
            stored,
            concat!(
                r#"{"OA":{"withdrawn":{"00000000-0000-0000-0000-000000000000":{"secs":1,"nanos":0}},"#,
                r#""clients":{"0f3f1c52-3f43-4f0e-9a5f-0b8f7f2d9a22":{"withdrawn":"#,
                r#"{"00000000-0000-0000-0000-000000000000":{"secs":3,"nanos":0}},"approvals":[]},"#,
                r#""6ed8b7d4-8f0c-4c0f-bb8d-4e1d3a0c7f11":{"withdrawn":{},"approvals":[{"#,
                r#""at":{"ts":{"secs":2,"nanos":0},"s_uuid":"00000000-0000-0000-0000-000000000000"},"#,
                r#""redirect_uri":"https://app.example.test/callback","scopes":["openid"],"#,
                r#""resource":"https://a.test"}]}}}}"#,
            )
        );
        let loaded = from_db_valueset_v2(serde_json::from_str(&stored).unwrap()).unwrap();
        assert!(loaded.equal(&vs));
        assert_eq!(loaded.syntax(), SyntaxType::Oauth2Consent);

        let value = vs.to_value_iter().next().unwrap();
        assert_eq!(value, value.clone());
        assert_ne!(value, Value::OAuth2Consent(OAuth2AccountConsent::default()));
    }
}
