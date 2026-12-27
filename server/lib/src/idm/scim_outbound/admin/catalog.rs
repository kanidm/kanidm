use super::{
    can_view_destination, require, storage, view, Config, DestinationAccess, Result, STATUS,
};
use crate::{
    migration_data::scim_outbound::DESTINATION,
    prelude::*,
    server::administration::{search_access_targets, target_exists},
};
use kanidm_proto::{
    internal::EntryTypeAccess,
    scim_outbound::{DestinationSummary, Destinations, LocalActivation},
};
use std::collections::BTreeMap;

fn visible_candidates<'a>(
    tx: &impl QueryServerTransaction<'a>,
    ident: &Identity,
) -> Option<Filter<FilterInvalid>> {
    // STATUS and UUID can come from different ACPs on the same live destination.
    let status = Filter::join_parts_or(search_access_targets(tx, ident, &STATUS.into()))?;
    let uuid = Filter::join_parts_or(search_access_targets(tx, ident, &Attribute::Uuid))?;
    let destination = filter!(f_eq(Attribute::Class, PartialValue::new_iutf8(DESTINATION)));
    Some(Filter::join_parts_and(
        destination,
        Filter::join_parts_and(status, uuid),
    ))
}

fn is_user(ident: &Identity) -> bool {
    matches!(ident.origin, IdentType::User(_)) && ident.access_scope() != AccessScope::Synchronise
}

/// List the destinations for which this caller can read typed status.
pub fn list<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
) -> Result<Destinations> {
    require(is_user(ident))?;
    storage::check_schema(tx).map_err(|_| OperationError::NoMatchingEntries)?;

    let Some(candidates) = visible_candidates(tx, ident) else {
        return Ok(Destinations {
            destinations: Vec::new(),
        });
    };

    // Scope candidates before the backend applies the result limit. Release summaries only
    // after the regular search and effective permission checks for the caller.
    let entries = tx.impersonate_search(candidates, filter_all!(f_pres(Attribute::Uuid)), ident)?;
    let permissions = tx
        .get_accesscontrols()
        .effective_permission_check(ident, None, &entries)?;
    let mut visible = Vec::new();
    for (entry, permission) in entries.iter().zip(permissions) {
        require(permission.ident == ident.get_uuid() && permission.target == entry.get_uuid())?;
        if can_view_destination(&permission.search) {
            visible.push((Config::from_entry(entry)?, permission));
        }
    }
    // Every read of the assignments is a scan of all of them.
    let mut assignments = if visible.is_empty() {
        BTreeMap::new()
    } else {
        Config::all_assignments(tx)?
    };
    let mut destinations = Vec::new();
    for (config, permission) in visible {
        let records = assignments.remove(&config.id).unwrap_or_default();
        let health = storage::Health::read(tx, config.id)?;
        destinations.push(DestinationSummary {
            endpoint: DestinationAccess(permission).endpoint(&config),
            designation: config.designation,
            local_activation: LocalActivation::Unavailable,
            health: view::health(&config, &health, &records),
            destination: config.id,
            name: config.name,
            revision: config.revision,
            enabled: config.enabled,
            paused: config.paused,
        });
    }
    destinations.sort_unstable_by_key(|summary| summary.destination);
    Ok(Destinations { destinations })
}

pub(crate) fn access<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
) -> EntryTypeAccess {
    if !is_user(ident) || storage::check_schema(tx).is_err() {
        return EntryTypeAccess::default();
    }

    // Creation advice uses the entry shape that the typed mutation supplies to the ACP check.
    // The real write still checks the actual caller scope and request contents.
    let create = Url::parse("https://scim.example.org/scim/v2")
        .ok()
        .and_then(|endpoint| {
            Config::create_entry(Uuid::new_v4(), endpoint, Default::default(), None).ok()
        })
        .is_some_and(|(_, entry)| {
            tx.get_accesscontrols()
                .create_effective_check(&ident.project_with_scope(AccessScope::ReadWrite), &entry)
        });
    let view = visible_candidates(tx, ident).is_some_and(|target| {
        // The normal indexed path can prove existence without reading any entries.
        target_exists(tx, ident, &target)
            .inspect_err(|err| {
                admin_debug!(?err, "Unable to determine SCIM destination visibility")
            })
            .unwrap_or(false)
    });
    EntryTypeAccess { view, create }
}
