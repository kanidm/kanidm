//! Records of values that were removed from a set, so that a merge with an older state of the same
//! set in replication can not restore them.

use crate::{prelude::*, repl::cid::Cid};
use std::collections::BTreeMap;

/// The ids of removed values, and the change that removed each of them. A record is kept until all
/// servers must have the change. It has no other details of the value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevokedIds {
    map: BTreeMap<Uuid, Cid>,
}

impl RevokedIds {
    /// As with tombstones, the earliest change is kept.
    pub(super) fn insert(&mut self, id: Uuid, cid: Cid) {
        self.map
            .entry(id)
            .and_modify(|existing| *existing = cid.min(*existing))
            .or_insert(cid);
    }

    pub(super) fn merge(&mut self, other: &RevokedIds) {
        for (id, cid) in other.map.iter() {
            self.insert(*id, *cid);
        }
    }

    pub(super) fn trim(&mut self, trim_cid: &Cid) {
        self.map.retain(|_, cid| &*cid >= trim_cid);
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&Uuid, &Cid)> {
        self.map.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn contains(&self, id: &Uuid) -> bool {
        self.map.contains_key(id)
    }
}
