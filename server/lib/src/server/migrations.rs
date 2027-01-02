use crate::prelude::*;

use crate::migration_data;
use kanidm_proto::internal::{
    // DomainUpgradeCheckItem as ProtoDomainUpgradeCheckItem,
    DomainUpgradeCheckReport as ProtoDomainUpgradeCheckReport,
    // DomainUpgradeCheckStatus as ProtoDomainUpgradeCheckStatus,
};

use super::ServerPhase;

impl QueryServer {
    #[instrument(level = "info", name = "system_initialisation", skip_all)]
    pub async fn initialise_helper(
        &self,
        ts: Duration,
        domain_target_level: DomainVersion,
    ) -> Result<(), OperationError> {
        // We need to perform this in a single transaction pass to prevent tainting
        // databases during upgrades.
        let mut write_txn = self.write(ts).await?;

        // Because we init the schema here, and commit, this reloads meaning
        // that the on-disk index meta has been loaded, so our subsequent
        // migrations will be correctly indexed.
        //
        // Remember, that this would normally mean that it's possible for schema
        // to be mis-indexed (IE we index the new schemas here before we read
        // the schema to tell us what's indexed), but because we have the in
        // mem schema that defines how schema is structured, and this is all
        // marked "system", then we won't have an issue here.
        if domain_target_level < DOMAIN_LEVEL_1_11 {
            // Check our database version - attempt to do an initial indexing
            // based on the in memory configuration. This ONLY triggers ONCE on
            // the very first run of the instance when the DB in newely created.
            //
            // NOTE: After DL_1_11 this is no longer needed since all the schema
            // is in memory, and we don't need these initial indexes in order
            // to speed up index loading.
            write_txn.upgrade_reindex(SYSTEM_INDEX_VERSION)?;

            // We don't create these in the DB after 1_11
            write_txn
                .initialise_schema_core()
                .and_then(|_| write_txn.reload())?;
        }

        // This is what tells us if the domain entry existed before or not. This
        // is now the primary method of migrations and version detection.
        let db_domain_version = match write_txn.internal_search_uuid(UUID_DOMAIN_INFO) {
            Ok(e) => Ok(e.get_ava_single_uint32(Attribute::Version).unwrap_or(0)),
            Err(OperationError::NoMatchingEntries) => Ok(0),
            Err(r) => Err(r),
        }?;

        debug!(?db_domain_version, "Before setting internal domain info");

        if db_domain_version == DOMAIN_LEVEL_0 {
            // This is here to catch when we increase domain levels but didn't create the migration
            // hooks. If this fails it probably means you need to add another migration hook
            // in the above.
            debug_assert!(domain_target_level <= DOMAIN_MAX_LEVEL);

            // Assert that we have a minimum creation level that is valid.
            const { assert!(DOMAIN_MIN_CREATION_LEVEL == DOMAIN_LEVEL_12) };

            // No domain info was present, so neither was the rest of the IDM. Bring up the
            // full IDM here.

            match domain_target_level {
                DOMAIN_LEVEL_12 => write_txn.migrate_domain_11_to_12()?,
                DOMAIN_LEVEL_13 => write_txn.migrate_domain_12_to_13()?,
                DOMAIN_LEVEL_14 => write_txn.migrate_domain_13_to_14()?,
                DOMAIN_LEVEL_1_11 => write_txn.migrate_domain_1_10_to_1_11()?,
                DOMAIN_LEVEL_1_12 => write_txn.migrate_domain_1_11_to_1_12()?,
                DOMAIN_LEVEL_1_13 => write_txn.migrate_domain_1_12_to_1_13()?,
                DOMAIN_LEVEL_1_14 => write_txn.migrate_domain_1_13_to_1_14()?,
                _ => {
                    error!("Invalid requested domain target level for server bootstrap");
                    debug_assert!(false);
                    return Err(OperationError::MG0009InvalidTargetLevelForBootstrap);
                }
            }

            write_txn
                .internal_apply_domain_migration(domain_target_level)
                .map(|()| {
                    warn!(
                        "Domain level has been bootstrapped to {}",
                        domain_target_level
                    );
                })?;
        }

        // These steps apply both to bootstrapping and normal startup, since we now have
        // a DB with data populated in either path.

        // Domain info is now present, so we need to reflect that in our server
        // domain structures. If we don't do this, the in memory domain level
        // is stuck at 0 which can confuse init domain info below.
        //
        // This also is where the former domain taint flag will be loaded to
        // d_info so that if the *previous* execution of the database was
        // a devel version, we'll still trigger the forced remigration in
        // in the case that we are moving from dev -> stable.
        write_txn.force_domain_reload();

        write_txn.reload()?;

        assert!(write_txn.get_domain_version() > DOMAIN_LEVEL_0);

        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        write_txn.set_phase(ServerPhase::SchemaReady);

        // #2756 - if we *aren't* creating the base IDM entries, then we
        // need to force dyn groups to reload since we're now at schema
        // ready. This is done indirectly by ... reloading the schema again.
        //
        // This is because dyngroups don't load until server phase >= schemaready
        // and the reload path for these is either a change in the dyngroup entry
        // itself or a change to schema reloading. Since we aren't changing the
        // dyngroup here, we have to go via the schema reload path.
        write_txn.force_schema_reload();

        // Reload as init idm affects access controls.
        write_txn.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        write_txn.set_phase(ServerPhase::DomainInfoReady);

        // This is the start of domain info related migrations which we will need in future
        // to handle replication. Due to the access control rework, and the addition of "managed by"
        // syntax, we need to ensure both nodes "fence" replication from each other. We do this
        // by changing domain infos to be incompatible during this phase.

        // The reloads will have populated this structure now.
        let domain_info_version = write_txn.get_domain_version();
        let domain_patch_level = write_txn.get_domain_patch_level();
        let domain_development_taint = write_txn.get_domain_development_taint();
        debug!(
            ?db_domain_version,
            ?domain_patch_level,
            ?domain_development_taint,
            "After setting internal domain info"
        );

        let mut reload_required = false;

        // If the database domain info is a lower version than our target level, we reload.
        if domain_info_version < domain_target_level {
            // if (domain_target_level - domain_info_version) > DOMAIN_MIGRATION_SKIPS {
            if domain_info_version < DOMAIN_MIGRATION_FROM_MIN {
                error!(
                    "UNABLE TO PROCEED. You are attempting a skip update which is NOT SUPPORTED."
                );
                error!(
                    "For more see: https://kanidm.github.io/kanidm/stable/support.html#upgrade-policy and https://kanidm.github.io/kanidm/stable/server_updates.html"
                );
                error!(domain_previous_version = ?domain_info_version, domain_target_version = ?domain_target_level, domain_migration_minimum_limit = ?DOMAIN_MIGRATION_FROM_MIN);
                return Err(OperationError::MG0008SkipUpgradeAttempted);
            }

            // Apply each step in order.
            for domain_target_level_step in domain_info_version..domain_target_level {
                // Rust has no way to do a range with the minimum excluded and the maximum
                // included, so we have to do min -> max which includes min and excludes max,
                // and by adding 1 we gett the same result.
                let domain_target_level_step = domain_target_level_step + 1;

                // Note that this triggers a reload for us, we don't need to manually determine if
                // one is needed or not.
                write_txn
                    .internal_apply_domain_migration(domain_target_level_step)
                    .map(|()| {
                        warn!(
                            "Domain level has been raised to {}",
                            domain_target_level_step
                        );
                    })?;
            }
        } else if domain_info_version > domain_target_level {
            // This is a DOWNGRADE which may not proceed.
            error!("UNABLE TO PROCEED. You are attempting a downgrade which is NOT SUPPORTED.");
            error!(
                "For more see: https://kanidm.github.io/kanidm/stable/support.html#upgrade-policy and https://kanidm.github.io/kanidm/stable/server_updates.html"
            );
            error!(domain_previous_version = ?domain_info_version, domain_target_version = ?domain_target_level);
            return Err(OperationError::MG0010DowngradeNotAllowed);
        } else if domain_development_taint {
            // This forces pre-release versions to re-migrate each start up. This solves
            // the domain-version-sprawl issue so that during a development cycle we can
            // do a single domain version bump, and continue to extend the migrations
            // within that release cycle to contain what we require.
            //
            // If this is a pre-release build
            // AND
            // we are NOT in a test environment
            // AND
            // We did not already need a version migration as above
            write_txn.domain_remigrate(DOMAIN_PREVIOUS_TGT_LEVEL)?;

            reload_required = true;
        }

        // If we are new enough to support patches, and we are lower than the target patch level
        // then a reload will be applied after we raise the patch level.
        let target_patch_level = if domain_target_level >= DOMAIN_LEVEL_1_14 {
            DOMAIN_TGT_PATCH_LEVEL
        } else {
            PATCH_LEVEL_3
        };
        if domain_patch_level < target_patch_level {
            write_txn
                .internal_modify_uuid(
                    UUID_DOMAIN_INFO,
                    &ModifyList::new_purge_and_set(
                        Attribute::PatchLevel,
                        Value::new_uint32(target_patch_level),
                    ),
                )
                .map(|()| {
                    warn!(
                        "Domain patch level has been raised to {}",
                        target_patch_level
                    );
                })?;

            reload_required = true;
        };

        // Execute whatever operations we have batched up and ready to go. This is needed
        // to preserve ordering of the operations - if we reloaded after a remigrate then
        // we would have skipped the patch level fix which needs to have occurred *first*.
        if reload_required {
            write_txn.reload()?;
        }

        // The compiled schema can have new indexes. The domain and patch levels replicate, so they
        // don't say whether this database has the tables.
        let missing_indexes = write_txn.be_txn.missing_idxs()?;
        if !missing_indexes.is_empty() {
            warn!(
                ?missing_indexes,
                "Rebuilding the indexes, as some are missing"
            );
            write_txn.reindex(false)?;
        }

        // Now set the db/domain devel taint flag to match our current release status
        // if it changes. This is what breaks the cycle of db taint from dev -> stable
        let current_devel_flag = option_env!("KANIDM_PRE_RELEASE").is_some();
        if current_devel_flag {
            warn!("Domain Development Taint mode is enabled");
        }
        if domain_development_taint != current_devel_flag {
            write_txn.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::DomainDevelopmentTaint,
                    Value::Bool(current_devel_flag),
                ),
            )?;
        }

        // Existing domains at the current level also need the downstream policies.
        if write_txn.get_domain_version() >= crate::schema::manifest::DOMAIN_SCHEMA_MANIFEST_LEVEL {
            use migration_data::dl_1_13::{
                directory_schema_access_profile, SCOPED_ACP_CREATE_CLASSES,
            };

            write_txn.internal_migrate_or_create(directory_schema_access_profile())?;
            let acp = write_txn.internal_search_uuid(UUID_IDM_ACP_ACP_MANAGE_V1)?;
            let mut changes = ModifyList::new();
            for class in SCOPED_ACP_CREATE_CLASSES {
                if !acp.attribute_equality(Attribute::AcpCreateClass, &class.to_partialvalue()) {
                    changes.push_mod(Modify::Present(Attribute::AcpCreateClass, class.to_value()));
                }
            }
            if !changes.is_empty() {
                write_txn.internal_modify_uuid(UUID_IDM_ACP_ACP_MANAGE_V1, &changes)?;
            }
        }

        // We are ready to run
        write_txn.set_phase(ServerPhase::Running);

        // Commit all changes, this also triggers the final reload, this should be a no-op
        // since we already did all the needed loads above.
        write_txn.commit()?;

        debug!("Database version check and migrations success! ☀️  ");
        Ok(())
    }
}

impl QueryServerWriteTransaction<'_> {
    /// Apply a domain migration `to_level`. Errors if `to_level` is not greater than or equal to
    /// the active level.
    #[instrument(level = "debug", skip(self))]
    pub(crate) fn internal_apply_domain_migration(
        &mut self,
        to_level: u32,
    ) -> Result<(), OperationError> {
        self.internal_modify_uuid(
            UUID_DOMAIN_INFO,
            &ModifyList::new_purge_and_set(Attribute::Version, Value::new_uint32(to_level)),
        )
        .and_then(|()| self.reload())
    }

    fn internal_migrate_or_create_batch(
        &mut self,
        msg: &str,
        entries: Vec<EntryInitNew>,
    ) -> Result<(), OperationError> {
        let r: Result<(), _> = entries
            .into_iter()
            .try_for_each(|entry| self.internal_migrate_or_create(entry));

        if let Err(err) = r {
            error!(?err, msg);
            debug_assert!(false);
        }

        Ok(())
    }

    #[instrument(level = "debug", skip_all)]
    /// - If the thing exists:
    ///   - Ensure the set of attributes match and are present
    ///     (but don't delete multivalue, or extended attributes in the situation.
    /// - If not:
    ///   - Create the entry
    ///
    /// This will extra classes an attributes alone!
    ///
    /// NOTE: `gen_modlist*` IS schema aware and will handle multivalue correctly!
    fn internal_migrate_or_create(
        &mut self,
        e: Entry<EntryInit, EntryNew>,
    ) -> Result<(), OperationError> {
        // NOTE: Ignoring an attribute only affects the migration phase, not create.
        self.internal_migrate_or_create_ignore_attrs(
            e,
            &[
                // If the credential type is present, we don't want to touch it.
                Attribute::CredentialTypeMinimum,
            ],
        )
    }

    #[instrument(level = "debug", skip_all)]
    fn internal_delete_batch(
        &mut self,
        msg: &str,
        entries: Vec<Uuid>,
    ) -> Result<(), OperationError> {
        let filter = entries
            .into_iter()
            .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)))
            .collect();

        // Don't attempt to delete already removed entries that are in the recycle bin.
        let filter = filter!(f_or(filter));

        let result = self.internal_delete(&filter);

        match result {
            Ok(_) | Err(OperationError::NoMatchingEntries) => Ok(()),
            Err(err) => {
                error!(?err, msg);
                Err(err)
            }
        }
    }

    /// This is the same as [QueryServerWriteTransaction::internal_migrate_or_create]
    /// but it will ignore the specified list of attributes, so that if an admin has
    /// modified those values then we don't stomp them.
    #[instrument(level = "trace", skip_all)]
    fn internal_migrate_or_create_ignore_attrs(
        &mut self,
        mut e: Entry<EntryInit, EntryNew>,
        attrs: &[Attribute],
    ) -> Result<(), OperationError> {
        debug!("operating on {:?}", e.get_display_id());
        trace!(?e, ?attrs);

        let Some(filt) = e.filter_from_attrs(&[Attribute::Uuid]) else {
            return Err(OperationError::FilterGeneration);
        };

        trace!("search {:?}", filt);

        let results = self.internal_search(filt.clone())?;

        if results.is_empty() {
            // The entry does not exist. Create it.

            // If there are create-once members, set them up now.
            if let Some(members_create_once) = e.pop_ava(Attribute::MemberCreateOnce) {
                if let Some(members) = e.get_ava_mut(Attribute::Member) {
                    // Merge
                    members.merge(&members_create_once).inspect_err(|err| {
                        error!(?err, "Unable to merge member sets, mismatched types?");
                    })?;
                } else {
                    // Just push
                    e.set_ava_set(&Attribute::Member, members_create_once);
                }
            };

            self.internal_create(vec![e])
        } else if results.len() == 1 {
            // This is always ignored during migration.
            e.remove_ava(&Attribute::MemberCreateOnce);

            // For each ignored attr, we remove it from entry.
            for attr in attrs.iter() {
                e.remove_ava(attr);
            }

            // If the thing is subset, pass
            match e.gen_modlist_assert(&self.schema) {
                Ok(modlist) => {
                    // Apply to &results[0]
                    trace!(?modlist);
                    self.internal_modify(&filt, &modlist)
                }
                Err(e) => Err(OperationError::SchemaViolation(e)),
            }
        } else {
            admin_error!(
                "Invalid Result Set - Expected One Entry for {:?} - {:?}",
                filt,
                results
            );
            Err(OperationError::InvalidDbState)
        }
    }

    // Commented as an example of patch application
    /*
    /// Patch Application - This triggers a one-shot fixup task for issue #3178
    /// to force access controls to re-migrate in existing databases so that they're
    /// content matches expected values.
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_patch_level_2(&mut self) -> Result<(), OperationError> {
        admin_warn!("applying domain patch 2.");

        debug_assert!(*self.phase >= ServerPhase::SchemaReady);

        let idm_data = migration_data::dl9::phase_7_builtin_access_control_profiles();

        idm_data
            .into_iter()
            .try_for_each(|entry| self.internal_migrate_or_create(entry))
            .map_err(|err| {
                error!(?err, "migrate_domain_patch_level_2 -> Error");
                err
            })?;

        self.reload()?;

        Ok(())
    }
    */

    /// Migration domain level 11 to 12 (1.8.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_11_to_12(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_11 {
            error!("Unable to raise domain level from 11 to 12.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.internal_migrate_or_create_batch(
            "phase 1 - schema attrs",
            migration_data::dl12::phase_1_schema_attrs(),
        )?;

        self.internal_migrate_or_create_batch(
            "phase 2 - schema classes",
            migration_data::dl12::phase_2_schema_classes(),
        )?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl12::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            migration_data::dl12::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl12::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl12::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl12::phase_7_builtin_access_control_profiles(),
        )?;

        self.reload()?;

        // Cleanup any leftover id keys
        let modlist = ModifyList::new_purge(Attribute::IdVerificationEcKey);
        let filter = filter_all!(f_pres(Attribute::IdVerificationEcKey));

        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    /// Migration domain level 12 to 13 (1.9.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_12_to_13(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_12 {
            error!("Unable to raise domain level from 12 to 13.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.internal_migrate_or_create_batch(
            "phase 1 - schema attrs",
            migration_data::dl13::phase_1_schema_attrs(),
        )?;

        self.internal_migrate_or_create_batch(
            "phase 2 - schema classes",
            migration_data::dl13::phase_2_schema_classes(),
        )?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl13::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            migration_data::dl13::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl13::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl13::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl13::phase_7_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch(
            "phase 8 - delete UUIDS",
            migration_data::dl13::phase_8_delete_uuids(),
        )?;

        self.reload()?;

        Ok(())
    }

    /// Migration domain level 13 to 14 (1.10.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_13_to_14(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_13 {
            error!("Unable to raise domain level from 13 to 14.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.internal_migrate_or_create_batch(
            &format!("phase 1 - schema attrs target {}", DOMAIN_TGT_LEVEL),
            migration_data::dl14::phase_1_schema_attrs(),
        )?;

        self.internal_migrate_or_create_batch(
            "phase 2 - schema classes",
            migration_data::dl14::phase_2_schema_classes(),
        )?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl14::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - dl14 system entries",
            migration_data::dl14::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl14::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl14::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl14::phase_7_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch(
            "phase 8 - delete UUIDS",
            migration_data::dl14::phase_8_delete_uuids(),
        )?;

        self.reload()?;

        // Default PasswordChangedTime to UNIX_EPOCH
        let filter = filter_all!(f_and!([
            f_eq(Attribute::Class, EntryClass::Person.into()),
            f_andnot(f_pres(Attribute::PasswordChangedTime)),
        ]));
        let modlist = ModifyList::new_purge_and_set(
            Attribute::PasswordChangedTime,
            Value::DateTime(time::OffsetDateTime::UNIX_EPOCH),
        );
        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    pub(crate) fn migrate_schema_1_11(&mut self) -> Result<(), OperationError> {
        // Flag that the schema changes - this is important because now that the
        // schema is in memory only, the on-disk triggers won't fire now.
        self.force_schema_reload();

        self.schema.extend_in_memory(
            migration_data::dl15::phase_1_schema_attrs(),
            migration_data::dl15::phase_2_schema_classes(),
        )
    }

    /// Migration domain level 14 to 15 (1.11.0)
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_10_to_1_11(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_14 {
            error!(
                "Unable to raise domain level from {} to {}.",
                DOMAIN_LEVEL_14, DOMAIN_LEVEL_1_11
            );
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // =========== Apply changes ==============
        self.migrate_schema_1_11()?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Delete all existing DB contained schema.

        let filter = filter!(f_and(vec![
            f_eq(Attribute::Class, EntryClass::ClassType.into()),
            f_eq(Attribute::Class, EntryClass::AttributeType.into()),
        ]));

        self.internal_delete_if_exists(&filter)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            migration_data::dl15::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - dl15 system entries",
            migration_data::dl15::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            migration_data::dl15::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            migration_data::dl15::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            migration_data::dl15::phase_7_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch(
            "phase 8 - delete UUIDS",
            migration_data::dl15::phase_8_delete_uuids(),
        )?;

        self.reload()?;

        // Default PasswordChangedTime to UNIX_EPOCH
        let filter = filter_all!(f_and!([
            f_eq(Attribute::Class, EntryClass::Person.into()),
            f_andnot(f_pres(Attribute::PasswordChangedTime)),
        ]));
        let modlist = ModifyList::new_purge_and_set(
            Attribute::PasswordChangedTime,
            Value::DateTime(time::OffsetDateTime::UNIX_EPOCH),
        );
        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    pub(crate) fn migrate_schema_1_12(&mut self) -> Result<(), OperationError> {
        // Flag that the schema changes - this is important because now that the
        // schema is in memory only, the on-disk triggers won't fire now.
        self.force_schema_reload();

        self.schema.extend_in_memory(
            migration_data::dl_1_12::phase_1_schema_attrs(),
            migration_data::dl_1_12::phase_2_schema_classes(),
        )
    }

    /// Migration domain level 1.11 to 1.12
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_11_to_1_12(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_1_12 {
            error!("Unable to raise domain level from 1_11 to 1_12.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        use migration_data::dl_1_12 as dl_target;

        if self.get_phase() >= ServerPhase::DomainInfoReady {
            // Rewrite all entries in place to cause them to re-write their on disk format.
            let filter = filter_all!(f_or!([
                // Uuid
                f_pres(Attribute::DomainUuid),
                f_pres(Attribute::InMemoriam),
                f_pres(Attribute::OAuth2AccountCredentialUuid),
                f_pres(Attribute::Uuid),
                f_pres(Attribute::CascadeDeleted),
                // Refer
                f_pres(Attribute::KeyProvider),
                f_pres(Attribute::LinkedGroup),
                f_pres(Attribute::SyncParentUuid),
                f_pres(Attribute::Refers),
                f_pres(Attribute::OAuth2AccountProvider),
                f_pres(Attribute::EntryManagedBy),
                // Iutf8
                f_pres(Attribute::LoginShell),
                f_pres(Attribute::DomainLdapBasedn),
                f_pres(Attribute::AttributeName),
                f_pres(Attribute::ClassName),
                f_pres(Attribute::SyncExternalId),
                // Iname
                f_pres(Attribute::DomainName),
                f_pres(Attribute::OAuth2RsName),
                f_pres(Attribute::Name),
                // Url
                f_pres(Attribute::ApplicationUrl),
                f_pres(Attribute::OAuth2RsOriginLanding),
                f_pres(Attribute::OAuth2TokenEndpoint),
                f_pres(Attribute::SyncCredentialPortal),
                f_pres(Attribute::OAuth2AuthorisationEndpoint),
                f_pres(Attribute::OAuth2TokenIntrospectEndpoint),
            ]));

            let mut entries = self.internal_search_writeable(&filter)?;

            // Migrate the formerly multivalue types to single value types.
            for (_, entry) in entries.iter_mut() {
                for attr in [
                    // Uuid
                    Attribute::DomainUuid,
                    Attribute::InMemoriam,
                    Attribute::OAuth2AccountCredentialUuid,
                    Attribute::Uuid,
                    Attribute::CascadeDeleted,
                    // Refer
                    Attribute::KeyProvider,
                    Attribute::LinkedGroup,
                    Attribute::SyncParentUuid,
                    Attribute::Refers,
                    Attribute::OAuth2AccountProvider,
                    Attribute::EntryManagedBy,
                    // Iutf8
                    Attribute::LoginShell,
                    Attribute::DomainLdapBasedn,
                    Attribute::AttributeName,
                    Attribute::ClassName,
                    Attribute::SyncExternalId,
                    // Iname
                    Attribute::DomainName,
                    Attribute::OAuth2RsName,
                    Attribute::Name,
                    // Url
                    Attribute::ApplicationUrl,
                    Attribute::OAuth2RsOriginLanding,
                    Attribute::OAuth2TokenEndpoint,
                    Attribute::SyncCredentialPortal,
                    Attribute::OAuth2AuthorisationEndpoint,
                    Attribute::OAuth2TokenIntrospectEndpoint,
                ] {
                    entry.migrate_ava(attr)?;
                }
            }

            let count = entries.len();

            self.internal_apply_writable(entries)?;

            debug!("Updated DB format for {} entries", count);
        }

        // =========== Apply changes ==============
        self.migrate_schema_1_12()?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Delete all existing DB contained schema.

        let filter = filter!(f_and(vec![
            f_eq(Attribute::Class, EntryClass::ClassType.into()),
            f_eq(Attribute::Class, EntryClass::AttributeType.into()),
        ]));

        self.internal_delete_if_exists(&filter)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            dl_target::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            dl_target::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            dl_target::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            dl_target::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            dl_target::phase_7_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch("phase 8 - delete UUIDS", dl_target::phase_8_delete_uuids())?;

        self.reload()?;

        let filter = filter_all!(f_and!([f_eq(
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.into()
        ),]));
        let modlist =
            ModifyList::new_append(Attribute::Class, EntryClass::KeyObjectJweA256GCM.into());
        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    pub(crate) fn migrate_schema_1_13(&mut self) -> Result<(), OperationError> {
        // Flag that the schema changes - this is important because now that the
        // schema is in memory only, the on-disk triggers won't fire now.
        self.force_schema_reload();

        self.schema.extend_in_memory(
            migration_data::dl_1_13::phase_1_schema_attrs(),
            migration_data::dl_1_13::phase_2_schema_classes(),
        )
    }

    /// Migration domain level 1.12 to 1.13
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_12_to_1_13(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_1_13 {
            error!("Unable to raise domain level from 1_12 to 1_13.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        use migration_data::dl_1_13 as dl_target;

        // =========== Apply changes ==============
        self.migrate_schema_1_13()?;

        // Reload for the new schema.
        self.reload()?;

        // Since we just loaded in a ton of schema, lets reindex it in case we added
        // new indexes, or this is a bootstrap and we have no indexes yet.
        self.reindex(false)?;

        // Set Phase
        // Indicate the schema is now ready, which allows dyngroups to work when they
        // are created in the next phase of migrations.
        self.set_phase(ServerPhase::SchemaReady);

        self.internal_migrate_or_create_batch(
            "phase 3 - key provider",
            dl_target::phase_3_key_provider(),
        )?;

        // Reload for the new key providers
        self.reload()?;

        self.internal_migrate_or_create_batch(
            "phase 4 - system entries",
            dl_target::phase_4_system_entries(),
        )?;

        // Reload for the new system entries
        self.reload()?;

        // Domain info is now ready and reloaded, we can proceed.
        self.set_phase(ServerPhase::DomainInfoReady);

        // Bring up the IDM entries.
        self.internal_migrate_or_create_batch(
            "phase 5 - builtin admin entries",
            dl_target::phase_5_builtin_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 6 - builtin not admin entries",
            dl_target::phase_6_builtin_non_admin_entries()?,
        )?;

        self.internal_migrate_or_create_batch(
            "phase 7 - builtin access control profiles",
            dl_target::phase_7_builtin_access_control_profiles(),
        )?;

        self.internal_delete_batch("phase 8 - delete UUIDS", dl_target::phase_8_delete_uuids())?;

        self.reload()?;

        // Update any holder of the Legacy Crypto Enable flag to have RS256 enabled in their
        // algorithm selection.
        let filter = filter_all!(f_and!([
            f_eq(Attribute::Class, EntryClass::OAuth2ResourceServer.into()),
            f_eq(
                Attribute::OAuth2JwtLegacyCryptoEnable,
                PartialValue::Bool(true)
            )
        ]));

        let modlist = ModifyList::new_set(
            Attribute::OAuth2IdTokenAlgorithm,
            ValueSetAsymmetricAlg::new(AsymmetricAlg::RS256),
        );

        self.internal_modify(&filter, &modlist)?;

        // Purge the legacy flag now.
        let filter = filter_all!(f_eq(
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.into()
        ));

        let modlist = ModifyList::new_purge(Attribute::OAuth2JwtLegacyCryptoEnable);

        self.internal_modify(&filter, &modlist)?;

        Ok(())
    }

    pub(crate) fn migrate_schema_1_14(&mut self) -> Result<(), OperationError> {
        use migration_data::{dl_1_13, oauth2_dcr, scim_outbound};

        if !scim_outbound::LEVEL_SUPPORTED {
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }
        self.force_schema_reload();
        let mut attrs = dl_1_13::phase_1_schema_attrs();
        let mut classes = dl_1_13::phase_2_schema_classes();
        attrs.extend(scim_outbound::attributes());
        attrs.extend(oauth2_dcr::attributes());
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2RsResourceIndicators,
            uuid: uuid!("8310ad5e-e666-480f-89df-82809065a608"),
            description: "Explicit resource indicator URIs allowed for OAuth2 grants".into(),
            multivalue: true,
            syntax: SyntaxType::ResourceIndicator,
            ..Default::default()
        });
        for attr in &mut attrs {
            if attr.name == Attribute::OAuth2ConsentScopeMap {
                attr.description =
                    "What this account approved before oauth2_consent. This is no longer used"
                        .into();
            }
        }
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2Consent,
            uuid: uuid!("b1c39b1e-2a0a-4f4f-9d8e-6c4b8f0f7a35"),
            description: "The requests of OAuth2 clients that this account has approved".into(),
            multivalue: true,
            indexed: true,
            syntax: SyntaxType::Oauth2Consent,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2RsAdfsCompat,
            uuid: uuid!("6b0f3a0c-6f0e-4a55-9d0b-0f0a3c1f7e52"),
            description: "Serve this public OAuth2 client on the ADFS compatibility endpoints"
                .into(),
            syntax: SyntaxType::Boolean,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2RsAdfsClientId,
            uuid: uuid!("d5b0a7de-51c1-4f0f-8c3e-3b7d5a1e9c46"),
            description: "Fixed client IDs that identify this OAuth2 client on the ADFS compatibility endpoints"
                .into(),
            multivalue: true,
            unique: true,
            syntax: SyntaxType::UuidN,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2RsAdfsTokenClient,
            uuid: uuid!("6ab44363-d15a-4ded-b3a5-34d0f877c611"),
            description:
                "The OAuth2 client whose issuer and key the access tokens from the ADFS compatibility endpoints have"
                    .into(),
            syntax: SyntaxType::ReferenceUuid,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2GrantLifetime,
            uuid: uuid!("3b730e2a-1c15-4937-b2ea-06ba119c3349"),
            description:
                "The time in seconds after which a person has to sign in to the OAuth2 client again. Access can then outlive the session that approved it"
                    .into(),
            syntax: SyntaxType::Uint32,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2GrantLifetimeLimit,
            uuid: uuid!("4e4362d6-fe19-47ed-aa5d-6c3460be8d40"),
            description:
                "The time in seconds for which OAuth2 access of the members may outlive the session that approved it"
                    .into(),
            syntax: SyntaxType::Uint32,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::OAuth2RefreshTokenReuse,
            uuid: uuid!("df177b98-6101-43b8-a413-f58d941482e4"),
            description:
                "The time in seconds of use for which a refresh token of the OAuth2 client still works after it was replaced"
                    .into(),
            syntax: SyntaxType::Uint32,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::DomainAllowEmailLogin,
            uuid: uuid!("4a775e4f-711f-4dec-94a7-d085da3d443c"),
            description:
                "Whether people can sign in with an email address of their account in place of the username"
                    .into(),
            syntax: SyntaxType::Boolean,
            ..Default::default()
        });
        attrs.push(SchemaAttribute {
            name: Attribute::DomainUiBranding,
            uuid: uuid!("c16c3e3b-300a-4ea6-a7cc-e844a91b50c5"),
            description: "Published visual presentation of the domain's web client".into(),
            syntax: SyntaxType::PrivateBinary,
            ..Default::default()
        });
        classes.extend(scim_outbound::classes());
        oauth2_dcr::extend_classes(&mut classes)?;
        let resource_server = classes
            .iter_mut()
            .find(|class| class.name == EntryClass::OAuth2ResourceServer.as_str())
            .ok_or_else(|| {
                OperationError::InvalidSchemaState(
                    "compiled schema is missing the OAuth2 resource server class".into(),
                )
            })?;
        resource_server.systemmay.extend([
            Attribute::OAuth2RsResourceIndicators,
            Attribute::OAuth2GrantLifetime,
            Attribute::OAuth2RefreshTokenReuse,
        ]);
        let account_policy = classes
            .iter_mut()
            .find(|class| class.name == EntryClass::AccountPolicy.as_str())
            .ok_or_else(|| {
                OperationError::InvalidSchemaState(
                    "compiled schema is missing the account policy class".into(),
                )
            })?;
        account_policy
            .systemmay
            .push(Attribute::OAuth2GrantLifetimeLimit);
        let domain_info = classes
            .iter_mut()
            .find(|class| class.name == EntryClass::DomainInfo.as_str())
            .ok_or_else(|| {
                OperationError::InvalidSchemaState(
                    "compiled schema is missing the domain info class".into(),
                )
            })?;
        domain_info.systemmay.extend([
            Attribute::DomainAllowEmailLogin,
            Attribute::DomainUiBranding,
        ]);
        // Only a public client can be served without a client secret.
        let public_client = classes
            .iter_mut()
            .find(|class| class.name == EntryClass::OAuth2ResourceServerPublic.as_str())
            .ok_or_else(|| {
                OperationError::InvalidSchemaState(
                    "compiled schema is missing the public OAuth2 resource server class".into(),
                )
            })?;
        public_client.systemmay.extend([
            Attribute::OAuth2RsAdfsCompat,
            Attribute::OAuth2RsAdfsClientId,
            Attribute::OAuth2RsAdfsTokenClient,
        ]);
        for class in classes.iter_mut().filter(|class| {
            [EntryClass::Person, EntryClass::ServiceAccount]
                .iter()
                .any(|account| class.name == account.as_str())
        }) {
            class.systemmay.push(Attribute::OAuth2Consent);
        }
        self.schema.extend_in_memory(attrs, classes)
    }

    pub(crate) fn migrate_domain_patch_level_4(&mut self) -> Result<(), OperationError> {
        self.extend_builtin_access(
            UUID_IDM_ACP_OAUTH2_MANAGE_V1,
            ATTR_OAUTH2_RS_RESOURCE_INDICATORS,
            &[
                Attribute::AcpSearchAttr,
                Attribute::AcpCreateAttr,
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
            ],
        )
    }

    /// People, and those who manage an account, can see and withdraw consent. Nobody can give it for
    /// somebody else.
    pub(crate) fn migrate_domain_patch_level_5(&mut self) -> Result<(), OperationError> {
        for (profile, access) in [
            (UUID_IDM_ACP_SELF_READ, Attribute::AcpSearchAttr),
            (UUID_IDM_ACP_SELF_WRITE_V1, Attribute::AcpModifyRemovedAttr),
            (UUID_IDM_ACP_PEOPLE_READ_V1, Attribute::AcpSearchAttr),
            (
                UUID_IDM_ACP_PEOPLE_MANAGE_V1,
                Attribute::AcpModifyRemovedAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_MANAGE_V1,
                Attribute::AcpSearchAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_MANAGE_V1,
                Attribute::AcpModifyRemovedAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_ENTRY_MANAGER_V1,
                Attribute::AcpSearchAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_ENTRY_MANAGER_V1,
                Attribute::AcpModifyRemovedAttr,
            ),
        ] {
            self.extend_builtin_access(profile, ATTR_OAUTH2_CONSENT, &[access])?;
        }
        // The attribute is new, so its index has to be built. The index metadata comes from the
        // schema, which may have been extended in this same reload.
        self.reload_schema()?;
        self.reindex(false)
    }

    pub(crate) fn migrate_domain_patch_level_6(&mut self) -> Result<(), OperationError> {
        for name in [ATTR_OAUTH2_RS_ADFS_COMPAT, ATTR_OAUTH2_RS_ADFS_CLIENT_ID] {
            self.extend_builtin_access(
                UUID_IDM_ACP_OAUTH2_MANAGE_V1,
                name,
                &[
                    Attribute::AcpSearchAttr,
                    Attribute::AcpCreateAttr,
                    Attribute::AcpModifyPresentAttr,
                    Attribute::AcpModifyRemovedAttr,
                ],
            )?;
        }
        Ok(())
    }

    pub(crate) fn migrate_domain_patch_level_7(&mut self) -> Result<(), OperationError> {
        self.extend_builtin_access(
            UUID_IDM_ACP_OAUTH2_MANAGE_V1,
            ATTR_OAUTH2_GRANT_LIFETIME,
            &[
                Attribute::AcpSearchAttr,
                Attribute::AcpCreateAttr,
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
            ],
        )?;
        self.extend_builtin_access(
            UUID_IDM_ACP_GROUP_ACCOUNT_POLICY_MANAGE,
            ATTR_OAUTH2_GRANT_LIFETIME_LIMIT,
            &[
                Attribute::AcpSearchAttr,
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
            ],
        )?;
        // People could already end their own login sessions.
        self.extend_builtin_access(
            UUID_IDM_ACP_SELF_WRITE_V1,
            ATTR_OAUTH2_SESSION,
            &[Attribute::AcpModifyRemovedAttr],
        )
    }

    pub(crate) fn migrate_domain_patch_level_8(&mut self) -> Result<(), OperationError> {
        self.extend_builtin_access(
            UUID_IDM_ACP_OAUTH2_MANAGE_V1,
            ATTR_OAUTH2_REFRESH_TOKEN_REUSE,
            &[
                Attribute::AcpSearchAttr,
                Attribute::AcpCreateAttr,
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
            ],
        )
    }

    /// Those who manage the other settings of the domain can manage this one too.
    pub(crate) fn migrate_domain_patch_level_9(&mut self) -> Result<(), OperationError> {
        self.extend_builtin_access(
            UUID_IDM_ACP_DOMAIN_ADMIN_V1,
            ATTR_DOMAIN_ALLOW_EMAIL_LOGIN,
            &[
                Attribute::AcpSearchAttr,
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
            ],
        )
    }

    pub(crate) fn migrate_domain_patch_level_10(&mut self) -> Result<(), OperationError> {
        self.extend_builtin_access(
            UUID_IDM_ACP_OAUTH2_MANAGE_V1,
            ATTR_OAUTH2_RS_ADFS_TOKEN_CLIENT,
            &[
                Attribute::AcpSearchAttr,
                Attribute::AcpCreateAttr,
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
            ],
        )
    }

    pub(crate) fn migrate_domain_patch_level_11(&mut self) -> Result<(), OperationError> {
        self.extend_builtin_access(
            UUID_IDM_ACP_DOMAIN_ADMIN_V1,
            ATTR_DOMAIN_UI_BRANDING,
            &[
                Attribute::AcpSearchAttr,
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
            ],
        )
    }

    /// Add an attribute to a built-in access control profile, if the profile still exists.
    fn extend_builtin_access(
        &mut self,
        profile_uuid: Uuid,
        name: &str,
        access: &[Attribute],
    ) -> Result<(), OperationError> {
        let profile = match self.internal_search_uuid(profile_uuid) {
            Ok(profile) => profile,
            Err(OperationError::NoMatchingEntries) => return Ok(()),
            Err(error) => return Err(error),
        };
        let partial = PartialValue::new_iutf8(name);
        let mut changes = ModifyList::new();
        for attr in access {
            if !profile.attribute_equality(attr, &partial) {
                changes.push_mod(Modify::Present(attr.clone(), Value::new_iutf8n(name)));
            }
        }
        if !changes.is_empty() {
            self.internal_modify_uuid(profile_uuid, &changes)?;
        }
        Ok(())
    }

    /// Migration domain level 1.13 to 1.14 (provisional).
    #[instrument(level = "info", skip_all)]
    pub(crate) fn migrate_domain_1_13_to_1_14(&mut self) -> Result<(), OperationError> {
        if !cfg!(test) && DOMAIN_TGT_LEVEL < DOMAIN_LEVEL_1_14 {
            error!("Unable to raise domain level from 1_13 to 1_14.");
            return Err(OperationError::MG0004DomainLevelInDevelopment);
        }

        // A fresh bootstrap has no base entries. Upgrades already have these
        // and must not replay unrelated 1.13 data migrations.
        if self.get_domain_version() == DOMAIN_LEVEL_0 {
            self.migrate_domain_1_12_to_1_13()?;
        }
        self.migrate_schema_1_14()?;
        self.reload()?;
        self.internal_migrate_or_create(migration_data::scim_outbound::access::administrators())?;
        self.internal_modify_uuid(
            UUID_IDM_HIGH_PRIVILEGE,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(UUID_IDM_SCIM_ADMINS)),
        )?;
        for profile in migration_data::scim_outbound::access::profiles().into_iter() {
            self.internal_migrate_or_create(profile)?;
        }
        self.reload()
    }

    #[instrument(level = "info", skip_all)]
    pub(crate) fn initialise_schema_core(&mut self) -> Result<(), OperationError> {
        debug!("initialise_schema_core -> start ...");
        // Load in all the "core" schema, that we already have in "memory".
        let entries = self.schema.to_entries();

        // admin_debug!("Dumping schemas: {:?}", entries);

        // internal_migrate_or_create.
        let r: Result<_, _> = entries.into_iter().try_for_each(|e| {
            trace!(?e, "init schema entry");
            self.internal_migrate_or_create(e)
        });
        if r.is_ok() {
            debug!("initialise_schema_core -> Ok!");
        } else {
            error!(?r, "initialise_schema_core -> Error");
        }
        // why do we have error handling if it's always supposed to be `Ok`?
        debug_assert!(r.is_ok());
        r
    }
}

impl QueryServerReadTransaction<'_> {
    /// Retrieve the domain info of this server
    pub fn domain_upgrade_check(
        &mut self,
    ) -> Result<ProtoDomainUpgradeCheckReport, OperationError> {
        let d_info = &self.d_info;

        let name = d_info.d_name.clone();
        let uuid = d_info.d_uuid;
        let current_level = d_info.d_vers;
        let upgrade_level = DOMAIN_TGT_NEXT_LEVEL;

        let report_items = Vec::with_capacity(1);

        // Intentionally left commented to serve as a future check template.
        /*
        if current_level <= DOMAIN_LEVEL_7 && upgrade_level >= DOMAIN_LEVEL_8 {
            let item = self
                .domain_upgrade_check_7_to_8_oauth2_strict_redirect_uri()
                .map_err(|err| {
                    error!(
                        ?err,
                        "Failed to perform domain upgrade check 7 to 8 - oauth2-strict-redirect_uri"
                    );
                    err
                })?;
            report_items.push(item);
        }
        */

        Ok(ProtoDomainUpgradeCheckReport {
            name,
            uuid,
            current_level,
            upgrade_level,
            report_items,
        })
    }

    // Intentionally left commented to serve as a future check template.
    /*
    pub(crate) fn domain_upgrade_check_7_to_8_oauth2_strict_redirect_uri(
        &mut self,
    ) -> Result<ProtoDomainUpgradeCheckItem, OperationError> {
        let filter = filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::OAuth2ResourceServer.into()),
            f_andnot(f_pres(Attribute::OAuth2StrictRedirectUri)),
        ]));

        let results = self.internal_search(filter)?;

        let affected_entries = results
            .into_iter()
            .map(|entry| entry.get_display_id())
            .collect::<Vec<_>>();

        let status = if affected_entries.is_empty() {
            ProtoDomainUpgradeCheckStatus::Pass7To8Oauth2StrictRedirectUri
        } else {
            ProtoDomainUpgradeCheckStatus::Fail7To8Oauth2StrictRedirectUri
        };

        Ok(ProtoDomainUpgradeCheckItem {
            status,
            from_level: DOMAIN_LEVEL_7,
            to_level: DOMAIN_LEVEL_8,
            affected_entries,
        })
    }
    */
}

#[cfg(test)]
mod tests {
    // use super::{ProtoDomainUpgradeCheckItem, ProtoDomainUpgradeCheckStatus};
    use crate::{
        be::{Backend, BackendConfig},
        idm::oauth2::dynamic::{installed, is_dynamic, RegistrationError},
        migration_data::oauth2_dcr::ELIGIBILITY_STATE,
        prelude::*,
        schema::{Schema, SchemaTransaction},
        value::{CredentialType, OAuth2Session, SessionState},
        valueset::ValueSetCredentialType,
    };
    use kanidm_proto::{
        internal::FsType,
        oauth2_registration::{Command, DynamicProfile, RegistrationRequest, Reply},
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::Path,
    };
    use time::OffsetDateTime;

    #[qs_test]
    async fn test_init_idempotent_schema_core(server: &QueryServer) {
        {
            // Setup and abort.
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
        }
        {
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
            assert!(server_txn.initialise_schema_core().is_ok());
            assert!(server_txn.commit().is_ok());
        }
        {
            // Now do it again in a new txn, but abort
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
        }
        {
            // Now do it again in a new txn.
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            assert!(server_txn.initialise_schema_core().is_ok());
            assert!(server_txn.commit().is_ok());
        }
    }

    #[qs_test]
    async fn test_branding_compiled_schema(server: &QueryServer) {
        let mut tx = server.read().await.unwrap();
        let attr = tx
            .get_schema()
            .get_attributes()
            .get(&Attribute::DomainUiBranding)
            .unwrap();
        assert_eq!(attr.syntax, SyntaxType::PrivateBinary);
        assert!(bool::from(attr.replicated));
        assert!(!attr.multivalue && !attr.indexed && !attr.unique && !attr.sync_allowed);
        let domain = tx.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
        assert!(!domain.attribute_pres(Attribute::DomainUiBranding));
    }

    fn open_migration_db(database: &Path) -> QueryServer {
        let schema = Schema::new().unwrap();
        let indexes = schema.write().reload_idxmeta();
        let config = BackendConfig::new(Some(database), 1, FsType::Generic, Some(2048));
        let backend = Backend::new(config, indexes, false).unwrap();
        QueryServer::new(backend, schema, "example.com".into(), Duration::ZERO).unwrap()
    }

    const BRANDING_GRANT_LISTS: [Attribute; 3] = [
        Attribute::AcpSearchAttr,
        Attribute::AcpModifyPresentAttr,
        Attribute::AcpModifyRemovedAttr,
    ];

    #[tokio::test]
    async fn test_branding_patch_upgrade() {
        let profile_uuid = UUID_IDM_ACP_DOMAIN_ADMIN_V1;
        let grant = PartialValue::new_iutf8(ATTR_DOMAIN_UI_BRANDING);
        let other_profiles = filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::AccessControlProfile.into()),
            f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(profile_uuid))),
        ]));
        for (old_patch, delete) in [
            (PATCH_LEVEL_10, false),
            (PATCH_LEVEL_8, false),
            (PATCH_LEVEL_10, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let database = dir.path().join("kanidm.db");
            let server = open_migration_db(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            let (previous, others) = {
                let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
                let profile = tx.internal_search_uuid(profile_uuid).unwrap();
                assert!(BRANDING_GRANT_LISTS
                    .iter()
                    .all(|list| profile.attribute_equality(list, &grant)));
                let mut changes = ModifyList::new_list(
                    BRANDING_GRANT_LISTS
                        .iter()
                        .map(|attr| Modify::Removed(attr.clone(), grant.clone()))
                        .collect(),
                );
                if old_patch < PATCH_LEVEL_9 {
                    for attr in BRANDING_GRANT_LISTS {
                        changes.push_mod(Modify::Removed(
                            attr,
                            PartialValue::new_iutf8(ATTR_DOMAIN_ALLOW_EMAIL_LOGIN),
                        ));
                    }
                }
                for change in [
                    Modify::Removed(
                        Attribute::AcpSearchAttr,
                        PartialValue::new_iutf8(ATTR_DOMAIN_DISPLAY_NAME),
                    ),
                    Modify::Removed(
                        Attribute::AcpModifyPresentAttr,
                        PartialValue::new_iutf8(ATTR_DOMAIN_DISPLAY_NAME),
                    ),
                    Modify::Purged(Attribute::AcpReceiverGroup),
                    Modify::Present(
                        Attribute::AcpReceiverGroup,
                        Value::ReferN(UUID_SYSTEM_ADMINS),
                    ),
                    Modify::Purged(Attribute::AcpTargetScope),
                    Modify::Present(
                        Attribute::AcpTargetScope,
                        Value::new_json_filter(kanidm_proto::internal::Filter::Eq(
                            ATTR_UUID.into(),
                            UUID_DOMAIN_INFO.to_string(),
                        )),
                    ),
                ] {
                    changes.push_mod(change);
                }
                tx.internal_modify_uuid(profile_uuid, &changes).unwrap();
                if delete {
                    tx.internal_delete_uuid(profile_uuid).unwrap();
                }
                tx.internal_modify_uuid(
                    UUID_DOMAIN_INFO,
                    &ModifyList::new_purge_and_set(Attribute::PatchLevel, Value::Uint32(old_patch)),
                )
                .unwrap();
                let previous = tx.internal_search_uuid(profile_uuid);
                let others = tx
                    .internal_search(other_profiles.clone())
                    .unwrap()
                    .into_iter()
                    .map(|entry| (entry.get_uuid(), entry))
                    .collect::<BTreeMap<_, _>>();
                tx.commit().unwrap();
                (previous, others)
            };
            drop(server);
            let mut first = None;
            for retry in [false, true] {
                let server = open_migration_db(&database);
                server
                    .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                    .await
                    .unwrap();
                let mut tx = server.read().await.unwrap();
                assert_eq!(tx.get_domain_patch_level(), PATCH_LEVEL_11);
                let domain = tx.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
                assert!(!domain.attribute_pres(Attribute::DomainUiBranding));
                let current_others = tx
                    .internal_search(other_profiles.clone())
                    .unwrap()
                    .into_iter()
                    .map(|entry| (entry.get_uuid(), entry))
                    .collect::<BTreeMap<_, _>>();
                assert_eq!(current_others, others);
                if delete {
                    assert_eq!(
                        tx.internal_search_uuid(profile_uuid),
                        Err(OperationError::NoMatchingEntries)
                    );
                } else {
                    let profile = tx.internal_search_uuid(profile_uuid).unwrap();
                    let previous = previous.as_ref().unwrap();
                    for attr in [Attribute::AcpReceiverGroup, Attribute::AcpTargetScope] {
                        assert!(previous.attribute_pres(&attr));
                        assert_eq!(profile.get_ava_set(&attr), previous.get_ava_set(&attr));
                    }
                    assert!(!profile.attribute_equality(Attribute::AcpCreateAttr, &grant,));
                    for attr in BRANDING_GRANT_LISTS {
                        let mut expected = previous
                            .get_ava_as_iutf8(&attr)
                            .cloned()
                            .unwrap_or_default();
                        expected.insert(ATTR_DOMAIN_UI_BRANDING.to_string());
                        if old_patch < PATCH_LEVEL_9 {
                            expected.insert(ATTR_DOMAIN_ALLOW_EMAIL_LOGIN.to_string());
                        }
                        assert_eq!(profile.get_ava_as_iutf8(&attr), Some(&expected));
                    }
                    if let Some(first) = &first {
                        assert_eq!(profile.get_changestate(), first);
                    } else {
                        first = Some(profile.get_changestate().clone());
                    }
                }
                drop(tx);
                if !retry {
                    // Force patch 11 to run again against the already-upgraded profile.
                    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
                    tx.internal_modify_uuid(
                        UUID_DOMAIN_INFO,
                        &ModifyList::new_purge_and_set(
                            Attribute::PatchLevel,
                            Value::Uint32(PATCH_LEVEL_10),
                        ),
                    )
                    .unwrap();
                    tx.commit().unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn test_oauth2_schema_startup() {
        let open = open_migration_db;
        let resource_attribute = Attribute::OAuth2RsResourceIndicators;
        let has_resource_access = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            let profile = tx
                .internal_search_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1)
                .unwrap();
            profile.attribute_equality(
                Attribute::AcpModifyPresentAttr,
                &PartialValue::new_iutf8(ATTR_OAUTH2_RS_RESOURCE_INDICATORS),
            )
        };
        let adfs_access: Vec<(Attribute, &str)> = [
            Attribute::AcpSearchAttr,
            Attribute::AcpCreateAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpModifyRemovedAttr,
        ]
        .into_iter()
        .flat_map(|list| {
            [ATTR_OAUTH2_RS_ADFS_COMPAT, ATTR_OAUTH2_RS_ADFS_CLIENT_ID]
                .map(|name| (list.clone(), name))
        })
        .collect();
        let has_adfs_access = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            let profile = tx
                .internal_search_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1)
                .unwrap();
            adfs_access
                .iter()
                .map(|(list, name)| {
                    profile.attribute_equality(list, &PartialValue::new_iutf8(name))
                })
                .collect::<Vec<_>>()
        };
        let grant_access: Vec<(Uuid, Attribute, &str)> = [
            (
                UUID_IDM_ACP_OAUTH2_MANAGE_V1,
                ATTR_OAUTH2_GRANT_LIFETIME,
                &[
                    Attribute::AcpSearchAttr,
                    Attribute::AcpCreateAttr,
                    Attribute::AcpModifyPresentAttr,
                    Attribute::AcpModifyRemovedAttr,
                ][..],
            ),
            (
                UUID_IDM_ACP_GROUP_ACCOUNT_POLICY_MANAGE,
                ATTR_OAUTH2_GRANT_LIFETIME_LIMIT,
                &[
                    Attribute::AcpSearchAttr,
                    Attribute::AcpModifyPresentAttr,
                    Attribute::AcpModifyRemovedAttr,
                ],
            ),
            (
                UUID_IDM_ACP_SELF_WRITE_V1,
                ATTR_OAUTH2_SESSION,
                &[Attribute::AcpModifyRemovedAttr],
            ),
        ]
        .into_iter()
        .flat_map(|(profile, name, lists)| {
            lists.iter().map(move |list| (profile, list.clone(), name))
        })
        .collect();
        let has_grant_access = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            grant_access
                .iter()
                .map(|(profile, list, name)| {
                    tx.internal_search_uuid(*profile)
                        .unwrap()
                        .attribute_equality(list, &PartialValue::new_iutf8(name))
                })
                .collect::<Vec<_>>()
        };
        let remove_grant_access = |tx: &mut QueryServerWriteTransaction| {
            for (profile, list, name) in &grant_access {
                let change = ModifyList::new_remove(list.clone(), PartialValue::new_iutf8(name));
                tx.internal_modify_uuid(*profile, &change).unwrap();
            }
        };
        let reuse_lists = [
            Attribute::AcpSearchAttr,
            Attribute::AcpCreateAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpModifyRemovedAttr,
        ];
        let has_reuse_access = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            let profile = tx
                .internal_search_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1)
                .unwrap();
            reuse_lists.clone().map(|list| {
                let name = PartialValue::new_iutf8(ATTR_OAUTH2_REFRESH_TOKEN_REUSE);
                profile.attribute_equality(list, &name)
            })
        };
        let remove_reuse_access = ModifyList::new_list(
            reuse_lists
                .iter()
                .map(|list| {
                    let name = PartialValue::new_iutf8(ATTR_OAUTH2_REFRESH_TOKEN_REUSE);
                    Modify::Removed(list.clone(), name)
                })
                .collect(),
        );
        let email_lists = [
            Attribute::AcpSearchAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpModifyRemovedAttr,
        ];
        let email_name = || PartialValue::new_iutf8(ATTR_DOMAIN_ALLOW_EMAIL_LOGIN);
        let has_email_access = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            assert!(!tx.domain_info().allow_email_login());
            let profile = tx
                .internal_search_uuid(UUID_IDM_ACP_DOMAIN_ADMIN_V1)
                .unwrap();
            email_lists
                .clone()
                .map(|list| profile.attribute_equality(list, &email_name()))
        };
        let remove_email_access = ModifyList::new_list(
            email_lists
                .iter()
                .map(|list| Modify::Removed(list.clone(), email_name()))
                .collect(),
        );
        let has_branding_access = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            let profile = tx
                .internal_search_uuid(UUID_IDM_ACP_DOMAIN_ADMIN_V1)
                .unwrap();
            BRANDING_GRANT_LISTS.map(|list| {
                profile.attribute_equality(&list, &PartialValue::new_iutf8(ATTR_DOMAIN_UI_BRANDING))
            })
        };
        let remove_branding_access = ModifyList::new_list(
            BRANDING_GRANT_LISTS
                .into_iter()
                .map(|list| Modify::Removed(list, PartialValue::new_iutf8(ATTR_DOMAIN_UI_BRANDING)))
                .collect(),
        );
        let token_client_lists = [
            Attribute::AcpSearchAttr,
            Attribute::AcpCreateAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpModifyRemovedAttr,
        ];
        let token_client_name = || PartialValue::new_iutf8(ATTR_OAUTH2_RS_ADFS_TOKEN_CLIENT);
        let has_token_client_access = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            let profile = tx
                .internal_search_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1)
                .unwrap();
            token_client_lists
                .clone()
                .map(|list| profile.attribute_equality(list, &token_client_name()))
        };
        let remove_token_client_access = ModifyList::new_list(
            token_client_lists
                .iter()
                .map(|list| Modify::Removed(list.clone(), token_client_name()))
                .collect(),
        );
        let has_all_indexes = async |server: &QueryServer| {
            let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
            tx.get_be_txn().missing_idxs().unwrap().is_empty()
        };
        let remove_adfs_access = ModifyList::new_list(
            adfs_access
                .iter()
                .map(|(list, name)| Modify::Removed(list.clone(), PartialValue::new_iutf8(name)))
                .collect(),
        );
        let remove_resource_access = ModifyList::new_remove(
            Attribute::AcpModifyPresentAttr,
            PartialValue::new_iutf8(ATTR_OAUTH2_RS_RESOURCE_INDICATORS),
        );
        let consent = PartialValue::new_iutf8(ATTR_OAUTH2_CONSENT);
        let consent_access = [
            (UUID_IDM_ACP_SELF_READ, Attribute::AcpSearchAttr),
            (UUID_IDM_ACP_SELF_WRITE_V1, Attribute::AcpModifyRemovedAttr),
            (UUID_IDM_ACP_PEOPLE_READ_V1, Attribute::AcpSearchAttr),
            (
                UUID_IDM_ACP_PEOPLE_MANAGE_V1,
                Attribute::AcpModifyRemovedAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_MANAGE_V1,
                Attribute::AcpSearchAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_MANAGE_V1,
                Attribute::AcpModifyRemovedAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_ENTRY_MANAGER_V1,
                Attribute::AcpSearchAttr,
            ),
            (
                UUID_IDM_ACP_SERVICE_ACCOUNT_ENTRY_MANAGER_V1,
                Attribute::AcpModifyRemovedAttr,
            ),
        ];
        // How many of the profiles above have the access.
        let consent_profiles = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            let mut count = 0;
            for (profile, access) in &consent_access {
                let profile = tx.internal_search_uuid(*profile).unwrap();
                assert!(!profile.attribute_equality(Attribute::AcpModifyPresentAttr, &consent));
                count += usize::from(profile.attribute_equality(access, &consent));
            }
            count
        };
        let registration_request = RegistrationRequest {
            redirect_uris: vec!["com.example.client:/callback".to_string()],
            ..Default::default()
        };
        let scopes = BTreeSet::from(["read".to_string()]);

        let consent_index = format!("idx_eq_{ATTR_OAUTH2_CONSENT}");
        let has_consent_index = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            tx.get_be_txn()
                .list_indexes()
                .unwrap()
                .contains(&consent_index)
        };

        // The session of a person with an application, as it was stored before the patches.
        let person_uuid = Uuid::new_v4();
        let session = OAuth2Session {
            parent: None,
            state: SessionState::ExpiresAt(OffsetDateTime::UNIX_EPOCH + Duration::from_secs(9000)),
            issued_at: OffsetDateTime::UNIX_EPOCH + Duration::from_secs(6000),
            rs_uuid: Uuid::new_v4(),
            dynamic: None,
            rotated_from: Some(5000),
            current_refresh: None,
            authorised_at: None,
        };
        let stored_sessions = async |server: &QueryServer| {
            let mut tx = server.read().await.unwrap();
            let person = tx.internal_search_uuid(person_uuid).unwrap();
            person
                .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
                .cloned()
                .unwrap()
        };

        for (initial_level, initial_patch_level) in [
            (DOMAIN_LEVEL_1_13, None),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_3)),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_4)),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_5)),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_6)),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_7)),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_8)),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_9)),
            (DOMAIN_LEVEL_1_14, Some(PATCH_LEVEL_10)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let database = dir.path().join("kanidm.db");
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), initial_level)
                .await
                .unwrap();
            {
                let tx = server.read().await.unwrap();
                let expect_dcr = initial_level == DOMAIN_LEVEL_1_14;
                assert_eq!(installed(&tx), expect_dcr);
                assert_eq!(
                    tx.get_schema()
                        .get_attributes()
                        .contains_key(&Attribute::from(ELIGIBILITY_STATE)),
                    expect_dcr,
                );
                assert_eq!(
                    tx.get_schema()
                        .get_attributes()
                        .contains_key(&resource_attribute),
                    expect_dcr,
                );
            }
            assert_eq!(
                has_resource_access(&server).await,
                initial_level == DOMAIN_LEVEL_1_14
            );
            assert_eq!(
                consent_profiles(&server).await,
                if initial_level == DOMAIN_LEVEL_1_14 {
                    consent_access.len()
                } else {
                    0
                }
            );
            let service_uuid = Uuid::new_v4();
            {
                let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
                tx.internal_create(vec![entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Account.to_value()),
                    (
                        Attribute::Class,
                        EntryClass::OAuth2ResourceServer.to_value()
                    ),
                    (
                        Attribute::Class,
                        EntryClass::OAuth2ResourceServerPublic.to_value()
                    ),
                    (Attribute::Name, Value::new_iname("service")),
                    (Attribute::DisplayName, Value::new_utf8s("Service")),
                    (Attribute::Uuid, Value::Uuid(service_uuid)),
                    (
                        Attribute::OAuth2RsOriginLanding,
                        Value::new_url_s("https://service.example.com/cb").unwrap()
                    ),
                    (
                        Attribute::OAuth2RsScopeMap,
                        Value::new_oauthscopemap(UUID_IDM_ALL_PERSONS, scopes.clone()).unwrap()
                    )
                )])
                .unwrap();
                tx.internal_create(vec![entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Account.to_value()),
                    (Attribute::Class, EntryClass::Person.to_value()),
                    (Attribute::Name, Value::new_iname("person")),
                    (Attribute::DisplayName, Value::new_utf8s("Person")),
                    (Attribute::Uuid, Value::Uuid(person_uuid)),
                    (
                        Attribute::OAuth2Session,
                        Value::OAuth2Session(
                            Uuid::new_v4(),
                            OAuth2Session {
                                rs_uuid: service_uuid,
                                ..session.clone()
                            }
                        )
                    )
                )])
                .unwrap();
                if let Some(patch_level) = initial_patch_level {
                    // Simulate a 1.14 database from before the patches.
                    if patch_level < PATCH_LEVEL_4 {
                        tx.internal_modify_uuid(
                            UUID_IDM_ACP_OAUTH2_MANAGE_V1,
                            &remove_resource_access,
                        )
                        .unwrap();
                    }
                    if patch_level < PATCH_LEVEL_5 {
                        for (profile, access) in &consent_access {
                            tx.internal_modify_uuid(
                                *profile,
                                &ModifyList::new_remove(access.clone(), consent.clone()),
                            )
                            .unwrap();
                        }
                    }
                    if patch_level < PATCH_LEVEL_6 {
                        tx.internal_modify_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1, &remove_adfs_access)
                            .unwrap();
                    }
                    if patch_level < PATCH_LEVEL_7 {
                        remove_grant_access(&mut tx);
                    }
                    if patch_level < PATCH_LEVEL_8 {
                        tx.internal_modify_uuid(
                            UUID_IDM_ACP_OAUTH2_MANAGE_V1,
                            &remove_reuse_access,
                        )
                        .unwrap();
                    }
                    if patch_level < PATCH_LEVEL_9 {
                        tx.internal_modify_uuid(UUID_IDM_ACP_DOMAIN_ADMIN_V1, &remove_email_access)
                            .unwrap();
                    }
                    if patch_level < PATCH_LEVEL_10 {
                        tx.internal_modify_uuid(
                            UUID_IDM_ACP_OAUTH2_MANAGE_V1,
                            &remove_token_client_access,
                        )
                        .unwrap();
                    }
                    tx.internal_modify_uuid(UUID_IDM_ACP_DOMAIN_ADMIN_V1, &remove_branding_access)
                        .unwrap();
                    tx.internal_modify_uuid(
                        UUID_DOMAIN_INFO,
                        &ModifyList::new_purge_and_set(
                            Attribute::PatchLevel,
                            Value::Uint32(patch_level),
                        ),
                    )
                    .unwrap();
                }
                tx.commit().unwrap();
            }
            let sessions_before = stored_sessions(&server).await;
            assert_eq!(sessions_before.len(), 1);
            drop(server);
            let had_consent = initial_patch_level.is_some_and(|level| level >= PATCH_LEVEL_5);
            if initial_patch_level.is_some() && !had_consent {
                rusqlite::Connection::open(&database)
                    .unwrap()
                    .execute(&format!("DROP TABLE {consent_index}"), [])
                    .unwrap();
            }

            // The new process must build the in-memory schema from either on-disk level.
            let server = open(&database);
            assert_eq!(has_consent_index(&server).await, had_consent);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            {
                let tx = server.read().await.unwrap();
                assert_eq!(tx.get_domain_version(), DOMAIN_LEVEL_1_14);
                assert_eq!(tx.get_domain_patch_level(), DOMAIN_TGT_PATCH_LEVEL);
                assert!(installed(&tx));
            }
            assert!(has_resource_access(&server).await);
            assert_eq!(consent_profiles(&server).await, consent_access.len());
            assert!(has_consent_index(&server).await);
            assert_eq!(has_adfs_access(&server).await, [true; 8]);
            assert_eq!(has_grant_access(&server).await, [true; 8]);
            assert_eq!(has_reuse_access(&server).await, [true; 4]);
            assert_eq!(has_email_access(&server).await, [true; 3]);
            assert_eq!(has_branding_access(&server).await, [true; 3]);
            assert_eq!(has_token_client_access(&server).await, [true; 4]);
            assert_eq!(stored_sessions(&server).await, sessions_before);
            assert!(has_all_indexes(&server).await);

            // The existing resource server can issue client IDs after administrator opt-in.
            let ct = duration_from_epoch_now();
            let origin = Url::parse("https://example.com").unwrap();
            let (idms, _delayed, _audit) =
                IdmServer::new(server, &origin, false, ct).await.unwrap();
            assert!(matches!(
                idms.proxy_read().await.unwrap().oauth2_register(
                    "service",
                    &registration_request,
                    ct
                ),
                Err(RegistrationError::Unavailable)
            ));
            let mut tx = idms.proxy_write(ct).await.unwrap();
            let admin = Identity::from_impersonate_entry_readwrite(
                tx.qs_write.internal_search_uuid(UUID_IDM_ADMIN).unwrap(),
            );
            let reply = tx
                .oauth2_registration_mutate(
                    &admin,
                    service_uuid,
                    Command::Enable {
                        allowed_profiles: [DynamicProfile::Interactive].into(),
                        scopes: scopes.clone(),
                        eligible: [UUID_IDM_ALL_PERSONS].into(),
                    },
                    ct,
                )
                .unwrap();
            assert!(matches!(
                reply,
                Reply::Applied {
                    generation: Some(_)
                }
            ));
            tx.commit().unwrap();
            let registration = idms
                .proxy_read()
                .await
                .unwrap()
                .oauth2_register("service", &registration_request, ct)
                .unwrap();
            assert!(is_dynamic(&registration.client_id));
            assert_eq!(registration.scope, scopes);

            // Subsequent starts preserve an operator's narrower permissions.
            let mut tx = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
            tx.qs_write
                .internal_modify_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1, &remove_resource_access)
                .unwrap();
            let (profile, access) = &consent_access[0];
            tx.qs_write
                .internal_modify_uuid(
                    *profile,
                    &ModifyList::new_remove(access.clone(), consent.clone()),
                )
                .unwrap();
            tx.commit().unwrap();
            drop(idms);
            // The metadata of the server doesn't decide this, so that it can't hide a mistake.
            let has_index_tables = || {
                let connection = rusqlite::Connection::open(&database).unwrap();
                ["eq", "pres"].into_iter().all(|index| {
                    connection
                        .prepare(&format!(
                            "SELECT * FROM idx_{index}_{ATTR_OAUTH2_RS_ADFS_CLIENT_ID}"
                        ))
                        .is_ok()
                })
            };
            assert!(has_index_tables());
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert!(!has_resource_access(&server).await);
            assert_eq!(consent_profiles(&server).await, consent_access.len() - 1);

            // The next patch adds its own attributes, and keeps the narrower permissions.
            let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
            tx.internal_modify_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1, &remove_adfs_access)
                .unwrap();
            tx.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(Attribute::PatchLevel, Value::Uint32(PATCH_LEVEL_5)),
            )
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(has_adfs_access(&server).await, [false; 8]);
            drop(server);
            let drop_indexes = || {
                let connection = rusqlite::Connection::open(&database).unwrap();
                for index in ["eq", "pres"] {
                    connection
                        .execute_batch(&format!(
                            "DROP TABLE idx_{index}_{ATTR_OAUTH2_RS_ADFS_CLIENT_ID}"
                        ))
                        .unwrap();
                }
            };
            drop_indexes();
            assert!(!has_index_tables());
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert_eq!(has_adfs_access(&server).await, [true; 8]);
            assert!(!has_resource_access(&server).await);
            assert_eq!(consent_profiles(&server).await, consent_access.len() - 1);
            assert!(has_all_indexes(&server).await);

            // Another replica can have raised the patch level, which doesn't make the indexes here.
            drop(server);
            assert!(has_index_tables());
            drop_indexes();
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert!(has_all_indexes(&server).await);
            assert!(has_index_tables());

            // The same for the lifetime of grants.
            let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
            remove_grant_access(&mut tx);
            tx.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(Attribute::PatchLevel, Value::Uint32(PATCH_LEVEL_6)),
            )
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(has_grant_access(&server).await, [false; 8]);
            drop(server);
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert_eq!(has_grant_access(&server).await, [true; 8]);
            assert!(!has_resource_access(&server).await);

            // And for the time in which replaced refresh tokens work.
            let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
            tx.internal_modify_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1, &remove_reuse_access)
                .unwrap();
            tx.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(Attribute::PatchLevel, Value::Uint32(PATCH_LEVEL_7)),
            )
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(has_reuse_access(&server).await, [false; 4]);
            drop(server);
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert_eq!(has_reuse_access(&server).await, [true; 4]);
            assert!(!has_resource_access(&server).await);

            // And for signing in with an email address.
            let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
            tx.internal_modify_uuid(UUID_IDM_ACP_DOMAIN_ADMIN_V1, &remove_email_access)
                .unwrap();
            tx.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(Attribute::PatchLevel, Value::Uint32(PATCH_LEVEL_8)),
            )
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(has_email_access(&server).await, [false; 3]);
            drop(server);
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert_eq!(has_email_access(&server).await, [true; 3]);
            assert_eq!(has_branding_access(&server).await, [true; 3]);
            assert!(!has_resource_access(&server).await);

            // And for access tokens of another client.
            let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
            tx.internal_modify_uuid(UUID_IDM_ACP_OAUTH2_MANAGE_V1, &remove_token_client_access)
                .unwrap();
            tx.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(Attribute::PatchLevel, Value::Uint32(PATCH_LEVEL_9)),
            )
            .unwrap();
            tx.commit().unwrap();
            assert_eq!(has_token_client_access(&server).await, [false; 4]);
            drop(server);
            let server = open(&database);
            server
                .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert_eq!(has_token_client_access(&server).await, [true; 4]);
            assert!(!has_resource_access(&server).await);

            // An explicit remigration that reapplies the built-in profiles
            // also restores the permissions from the patches.
            let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
            tx.domain_remigrate(DOMAIN_LEVEL_1_12).unwrap();
            tx.commit().unwrap();
            assert!(has_resource_access(&server).await);
            assert_eq!(consent_profiles(&server).await, consent_access.len());
            assert_eq!(has_grant_access(&server).await, [true; 8]);
            assert_eq!(has_reuse_access(&server).await, [true; 4]);
            assert_eq!(has_email_access(&server).await, [true; 3]);
            assert_eq!(has_branding_access(&server).await, [true; 3]);
            assert_eq!(has_token_client_access(&server).await, [true; 4]);
        }
    }

    #[qs_test(domain_level = DOMAIN_LEVEL_1_12)]
    async fn test_migrations_dl_1_12_to_1_13_restores_builtin_admin(server: &QueryServer) {
        assert_migration_preserves_customisations(
            server,
            DOMAIN_LEVEL_1_12,
            DOMAIN_LEVEL_1_13,
            true,
        )
        .await;
    }

    #[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
    async fn test_migrations_dl_previous_to_dl_target(server: &QueryServer) {
        assert_migration_preserves_customisations(
            server,
            DOMAIN_LEVEL_1_13,
            DOMAIN_LEVEL_1_14,
            false,
        )
        .await;
    }

    async fn assert_migration_preserves_customisations(
        server: &QueryServer,
        previous_level: DomainVersion,
        target_level: DomainVersion,
        restores_builtin_admin: bool,
    ) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, previous_level);

        // == SETUP ==

        // Replace the default administrator with an added member.
        let modlist = ModifyList::new_set(
            Attribute::Member,
            // This achieves both because this removes IDM_ADMIN from the group
            // while setting only anon as a member.
            ValueSetReferN::new(UUID_ANONYMOUS),
        );
        write_txn
            .internal_modify_uuid(UUID_IDM_ADMINS, &modlist)
            .expect("Unable to change idm_admins membership");

        // Remove a group from an object that is "create once".  It should not
        // be re-added.
        let modlist = ModifyList::new_purge(Attribute::Member);
        write_txn
            .internal_modify_uuid(UUID_IDM_PEOPLE_SELF_NAME_WRITE, &modlist)
            .expect("Unable to remove idm_all_persons from self-write");

        // Change default account policy - it should not be reverted.
        let modlist = ModifyList::new_set(
            Attribute::CredentialTypeMinimum,
            ValueSetCredentialType::new(CredentialType::Any),
        );
        write_txn
            .internal_modify_uuid(UUID_IDM_ALL_PERSONS, &modlist)
            .expect("Unable to modify CredentialTypeMinimum");

        write_txn.commit().expect("Unable to commit");

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(target_level)
            .expect("Unable to set domain level");

        // post migration verification.
        let idm_admins_entry = write_txn
            .internal_search_uuid(UUID_IDM_ADMINS)
            .expect("Unable to retrieve idm_admins");

        debug!(?idm_admins_entry);

        let members = idm_admins_entry
            .get_ava_refer(Attribute::Member)
            .expect("No members present");

        assert!(members.contains(&UUID_ANONYMOUS));
        // 1.13 refreshed the built-in group. The 1.14 upgrade leaves it alone.
        assert_eq!(members.contains(&UUID_IDM_ADMIN), restores_builtin_admin);

        // Check that self-write still doesn't have all persons.
        let idm_people_self_name_write_entry = write_txn
            .internal_search_uuid(UUID_IDM_PEOPLE_SELF_NAME_WRITE)
            .expect("Unable to retrieve all persons");

        let members = idm_people_self_name_write_entry.get_ava_refer(Attribute::Member);

        // There are no members!
        assert!(members.is_none());

        // Check that the account policy did not revert.
        let all_persons_entry = write_txn
            .internal_search_uuid(UUID_IDM_ALL_PERSONS)
            .expect("Unable to retrieve all persons");

        assert_eq!(
            all_persons_entry.get_ava_single_credential_type(Attribute::CredentialTypeMinimum),
            Some(CredentialType::Any)
        );

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_TGT_LEVEL)]
    async fn test_migrations_prevent_downgrades(server: &QueryServer) {
        let curtime = duration_from_epoch_now();

        let mut write_txn = server.write(curtime).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_TGT_LEVEL);

        drop(write_txn);

        // MUST NOT SUCCEED.
        let err = server
            .initialise_helper(curtime, DOMAIN_PREVIOUS_TGT_LEVEL)
            .await
            .expect_err("Domain level was lowered!!!!");

        assert_eq!(err, OperationError::MG0010DowngradeNotAllowed);
    }

    #[qs_test(domain_level=DOMAIN_MIGRATION_FROM_INVALID)]
    async fn test_migrations_prevent_skips(server: &QueryServer) {
        let curtime = duration_from_epoch_now();

        let mut write_txn = server.write(curtime).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_MIGRATION_FROM_INVALID);

        drop(write_txn);

        // MUST NOT SUCCEED.
        let err = server
            .initialise_helper(curtime, DOMAIN_TGT_LEVEL)
            .await
            .expect_err("Migration went ahead!!!!");

        assert_eq!(err, OperationError::MG0008SkipUpgradeAttempted);
    }

    #[qs_test(domain_level=DOMAIN_MIGRATION_FROM_MIN)]
    async fn test_migrations_skip_valid(server: &QueryServer) {
        let curtime = duration_from_epoch_now();
        // This is a smoke test that X -> Z migrations work for some range. This doesn't
        // absolve us of the need to write more detailed migration tests.
        let mut write_txn = server.write(curtime).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_MIGRATION_FROM_MIN);

        drop(write_txn);

        // MUST SUCCEED.
        server
            .initialise_helper(curtime, DOMAIN_TGT_LEVEL)
            .await
            .expect("Migration failed!!!!")
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_12)]
    async fn test_migrations_dl12_dl13(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_12);

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_13)
            .expect("Unable to set domain level to version 13");

        // post migration verification.

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_13)]
    async fn test_migrations_dl13_dl14(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_13);

        // Create a person without pwd_changed_time
        let tuuid = Uuid::new_v4();
        let e1 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(tuuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        );

        write_txn
            .internal_create(vec![e1])
            .expect("Unable to create test person");

        let user = write_txn
            .internal_search_uuid(tuuid)
            .expect("Unable to load test person");

        // sanity check
        assert!(user
            .get_ava_single_datetime(Attribute::PasswordChangedTime)
            .is_none());

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_14)
            .expect("Unable to set domain level to version 14");

        // post migration verification.
        // pwd_changed_time should be defaulted to UNIX_EPOCH
        let user = write_txn
            .internal_search_uuid(tuuid)
            .expect("Unable to load test person after migration");

        let pwd_changed = user
            .get_ava_single_datetime(Attribute::PasswordChangedTime)
            .expect("PasswordChangedTime should be set after DL13->DL14 migration");

        assert_eq!(pwd_changed, time::OffsetDateTime::UNIX_EPOCH);

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_14)]
    async fn test_migrations_dl14_dl1_11(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_14);

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_11)
            .expect("Unable to set domain level to version 1_11");

        // post migration verification.

        // Assert all lingering schema db entries are removed.

        let filter = filter!(f_and(vec![
            f_eq(Attribute::Class, EntryClass::ClassType.into()),
            f_eq(Attribute::Class, EntryClass::AttributeType.into()),
        ]));

        let entries_remain = write_txn.internal_exists(&filter).unwrap();
        assert!(!entries_remain);

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_1_11)]
    async fn test_migrations_dl1_11_to_dl_1_12(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_1_11);

        // Create an OAuth2 Client

        let oauth2_client_uuid = Uuid::new_v4();
        let oauth2_client_entry = EntryInitNew::from_iter([
            (
                Attribute::Class,
                ValueSetIutf8N::from_iter([
                    EntryClass::Object.into(),
                    EntryClass::Account.into(),
                    EntryClass::OAuth2ResourceServer.into(),
                    EntryClass::OAuth2ResourceServerBasic.into(),
                ])
                .unwrap() as _,
            ),
            (Attribute::Name, ValueSetIname::new("test_oauth2_client")),
            (
                Attribute::DisplayName,
                vs_utf8!("test_oauth2_client".to_string()),
            ),
            (Attribute::Uuid, vs_uuid!(oauth2_client_uuid)),
            (
                Attribute::OAuth2RsOriginLanding,
                ValueSetUrl::new(Url::parse("https://demo.example.com").unwrap()) as ValueSet,
            ),
        ]);

        write_txn
            .internal_create(vec![oauth2_client_entry])
            .expect("Unable to create entries");

        let oauth2_client_entry_pre = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        // sanity check
        assert!(!oauth2_client_entry_pre.has_class(&EntryClass::KeyObjectJweA256GCM));

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_12)
            .expect("Unable to set domain level to version 1_12");

        // post migration verification.
        let oauth2_client_entry_pre = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        // Must now have the A256GCM class
        assert!(oauth2_client_entry_pre.has_class(&EntryClass::KeyObjectJweA256GCM));

        write_txn.commit().expect("Unable to commit");
    }

    #[qs_test(domain_level=DOMAIN_LEVEL_1_12)]
    async fn test_migrations_dl1_12_to_dl_1_13(server: &QueryServer) {
        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        let db_domain_version = write_txn
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .expect("unable to access domain entry")
            .get_ava_single_uint32(Attribute::Version)
            .expect("Attribute Version not present");

        assert_eq!(db_domain_version, DOMAIN_LEVEL_1_12);

        // Setup an OAuth2 Client
        let oauth2_client_uuid = Uuid::new_v4();
        let oauth2_client_entry = EntryInitNew::from_iter([
            (
                Attribute::Class,
                ValueSetIutf8N::from_iter([
                    EntryClass::Object.into(),
                    EntryClass::Account.into(),
                    EntryClass::OAuth2ResourceServer.into(),
                    EntryClass::OAuth2ResourceServerBasic.into(),
                ])
                .unwrap() as _,
            ),
            (Attribute::Name, ValueSetIname::new("test_oauth2_client")),
            (
                Attribute::DisplayName,
                vs_utf8!("test_oauth2_client".to_string()),
            ),
            (Attribute::Uuid, vs_uuid!(oauth2_client_uuid)),
            (
                Attribute::OAuth2RsOriginLanding,
                ValueSetUrl::new(Url::parse("https://demo.example.com").unwrap()) as ValueSet,
            ),
            (
                Attribute::OAuth2JwtLegacyCryptoEnable,
                ValueSetBool::new(true),
            ),
        ]);

        write_txn
            .internal_create(vec![oauth2_client_entry])
            .expect("Unable to create entries");

        let oauth2_client_entry_pre = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        assert!(oauth2_client_entry_pre
            .get_ava_set(Attribute::OAuth2JwtLegacyCryptoEnable)
            .is_some());

        assert!(oauth2_client_entry_pre
            .get_ava_set(Attribute::OAuth2IdTokenAlgorithm)
            .is_none());

        write_txn.commit().expect("Unable to commit");

        // == pre migration verification. ==
        // check we currently would fail a migration.

        // let mut read_txn = server.read().await.unwrap();
        // drop(read_txn);

        let mut write_txn = server.write(duration_from_epoch_now()).await.unwrap();

        // Fix any issues

        // == Increase the version ==
        write_txn
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_13)
            .expect("Unable to set domain level to version 1_13");

        // post migration verification.

        let oauth2_client_entry_post = write_txn
            .internal_search_uuid(oauth2_client_uuid)
            .expect("Unable to load oauth2 client");

        // Must now have the A256GCM class
        assert!(oauth2_client_entry_post
            .get_ava_set(Attribute::OAuth2JwtLegacyCryptoEnable)
            .is_none());

        assert_eq!(
            oauth2_client_entry_post
                .get_ava_single_asymmetric_alg(Attribute::OAuth2IdTokenAlgorithm),
            Some(AsymmetricAlg::RS256)
        );

        write_txn.commit().expect("Unable to commit");
    }
}
