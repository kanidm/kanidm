// Manage and generate domain uuid's and/or trust related domain
// management.

// The primary point of this is to generate a unique domain UUID on startup
// which is importart for management of the replication topo and trust
// relationships.
use std::{iter::once, sync::Arc};

use regex::Regex;
use tracing::trace;

use crate::{
    event::{CreateEvent, ModifyEvent},
    plugins::Plugin,
    prelude::*,
    server::branding,
};

pub static DOMAIN_LDAP_BASEDN_RE: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::expect_used)]
    Regex::new(r"^(dc|o|ou)=[a-z][a-z0-9]*(,(dc|o|ou)=[a-z][a-z0-9]*)*$")
        .expect("Invalid domain ldap basedn regex")
});

pub struct Domain {}

impl Plugin for Domain {
    fn id() -> &'static str {
        "plugin_domain"
    }

    #[instrument(level = "debug", name = "domain_pre_create_transform", skip_all)]
    fn pre_create_transform(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<Entry<EntryInvalid, EntryNew>>,
        _ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        Self::modify_inner(qs, cand)
    }

    #[instrument(level = "debug", name = "domain_pre_modify", skip_all)]
    fn pre_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<Entry<EntryInvalid, EntryCommitted>>,
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        Self::apply_manifest_changes(qs, pre_cand, cand)?;
        Self::validate_branding(qs, &me.ident, pre_cand, cand)?;
        Self::modify_inner(qs, cand)
    }

    #[instrument(level = "debug", name = "domain_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<Entry<EntryInvalid, EntryCommitted>>,
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        Self::apply_manifest_changes(qs, pre_cand, cand)?;
        Self::validate_branding(qs, &me.ident, pre_cand, cand)?;
        Self::modify_inner(qs, cand)
    }
}

impl Domain {
    fn validate_branding(
        qs: &QueryServerWriteTransaction,
        ident: &Identity,
        prev: &[Arc<EntrySealedCommitted>],
        cand: &mut [EntryInvalidCommitted],
    ) -> Result<(), OperationError> {
        let attr = Attribute::DomainUiBranding;
        for (prev, next) in prev.iter().zip(cand) {
            if prev.get_uuid() != UUID_DOMAIN_INFO {
                continue;
            }
            if prev.get_ava_set(&attr) == next.get_ava_set(&attr) {
                next.preserve_unchanged_ava(prev, &attr);
            } else if next.attribute_pres(&attr) {
                let result = (|| {
                    branding::check_schema(qs)?;
                    let bytes = next
                        .get_ava_single_private_binary(&attr)
                        .ok_or(OperationError::InvalidValueState)?;
                    branding::validate_record(bytes)
                })();
                if let Err(error) = &result {
                    security_info!(
                        caller = %ident.get_uuid(), target = %UUID_DOMAIN_INFO,
                        replica = %qs.get_server_uuid(), ?error, "Domain branding validation failed"
                    );
                }
                result?;
            }
        }
        Ok(())
    }

    fn apply_manifest_changes(
        qs: &mut QueryServerWriteTransaction,
        prev: &[Arc<EntrySealedCommitted>],
        cand: &mut [EntryInvalidCommitted],
    ) -> Result<(), OperationError> {
        use crate::schema::manifest::{DomainSchemaManifest, DOMAIN_SCHEMA_MANIFEST_LEVEL};

        for (prev, next) in prev.iter().zip(cand) {
            if prev.get_uuid() != UUID_DOMAIN_INFO {
                continue;
            }
            let attr = Attribute::DomainSchemaManifest;
            if prev.get_ava_set(&attr) == next.get_ava_set(&attr) {
                // PUT purges and sets the value even when its content is identical.
                // Keep the old change ID so a retry does not create a replicated edit.
                next.preserve_unchanged_ava(prev, &attr);
                continue;
            }
            if qs.get_domain_version() < DOMAIN_SCHEMA_MANIFEST_LEVEL {
                return Err(DomainSchemaManifest::invalid("requires domain level 1.13"));
            }
            let publisher = qs.schema_manifest_publication_origin()?;
            let edit = next.get_ava_single_utf8(&attr).ok_or_else(|| {
                DomainSchemaManifest::invalid("an installed manifest cannot be removed")
            })?;
            let previous = prev
                .get_ava_single_utf8(&attr)
                .map(DomainSchemaManifest::parse)
                .transpose()?;
            let manifest = DomainSchemaManifest::publish(edit, publisher, previous.as_ref())?;
            if previous.as_ref() == Some(&manifest) {
                next.set_ava(&attr, once(Value::new_utf8(manifest.to_json()?)));
                next.preserve_unchanged_ava(prev, &attr);
                continue;
            }
            next.set_ava(&attr, once(Value::new_utf8(manifest.to_json()?)));
            // The transaction reload validates the extension against the compiled core.
            qs.force_schema_reload();
        }
        Ok(())
    }

    /// Generates the cookie key for the domain.
    fn modify_inner<T: Clone + std::fmt::Debug>(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut [Entry<EntryInvalid, T>],
    ) -> Result<(), OperationError> {
        cand.iter_mut().try_for_each(|e| {
            if e.attribute_equality(Attribute::Class, &EntryClass::DomainInfo.into())
                && e.attribute_equality(Attribute::Uuid, &PVUUID_DOMAIN_INFO)
            {
                // Validate the domain ldap basedn syntax.
                if let Some(basedn) = e.get_ava_single_iutf8(Attribute::DomainLdapBasedn) {
                    if !DOMAIN_LDAP_BASEDN_RE.is_match(basedn) {
                        error!(
                            "Invalid {} '{}'. Must pass regex \"{}\"",
                            Attribute::DomainLdapBasedn,
                            basedn,
                            *DOMAIN_LDAP_BASEDN_RE
                        );
                        return Err(OperationError::InvalidState);
                    }
                }

                // We always set this, because the DB uuid is authoritative.
                let u = Value::Uuid(qs.get_domain_uuid());
                e.set_ava(&Attribute::DomainUuid, once(u));
                trace!("plugin_domain: Applying uuid transform");

                // We only apply this if one isn't provided.
                if !e.attribute_pres(Attribute::DomainName) {
                    let n = Value::new_iname(qs.get_domain_name());
                    e.set_ava(&Attribute::DomainName, once(n));
                    trace!("plugin_domain: Applying domain_name transform");
                }

                // Setup the minimum functional level if one is not set already.
                if !e.attribute_pres(Attribute::Version) {
                    let n = Value::Uint32(DOMAIN_LEVEL_0);
                    e.set_ava(&Attribute::Version, once(n));
                    warn!("plugin_domain: Applying domain version transform");
                } else {
                    debug!("plugin_domain: NOT Applying domain version transform");
                };

                // create the domain_display_name if it's missing. This was the behaviour in versions
                // prior to DL10. Rather than checking the domain version itself, the issue is we
                // have to check the min remigration level. This is because during a server setup
                // we start from the MIN remigration level and work up, and the domain version == 0.
                //
                // So effectively we only skip setting this value after we know that we are at DL12
                // since we could never go back to anything lower than 10 at that point.
                if DOMAIN_MIN_REMIGRATION_LEVEL < DOMAIN_LEVEL_10
                    && !e.attribute_pres(Attribute::DomainDisplayName)
                {
                    let domain_display_name =
                        Value::new_utf8(format!("Kanidm {}", qs.get_domain_name()));
                    security_info!(
                        "plugin_domain: setting default domain_display_name to {:?}",
                        domain_display_name
                    );

                    e.set_ava(&Attribute::DomainDisplayName, once(domain_display_name));
                }

                Ok(())
            } else {
                Ok(())
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::prelude::*;

    // test we can create and generate the id
    #[qs_test]
    async fn test_domain_generate_uuid(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let e_dom = server_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("must not fail");

        let u_dom = server_txn.get_domain_uuid();

        assert!(e_dom.attribute_equality(Attribute::DomainUuid, &PartialValue::Uuid(u_dom)));
    }
}
