//! What a user can administer, so that a client can offer it to them.

use super::{
    access::AccessControlsTransaction, identity::AccessScope, QueryServerReadTransaction,
    QueryServerTransactionPublic, QueryServerWriteTransaction,
};
use crate::{
    be::BackendTransaction, entry::entry_init_fn, idm::oauth2::dynamic,
    idm::scim_outbound::admin::catalog, prelude::*,
};
use kanidm_proto::internal::{AdministrationAccess, EntryTypeAccess};

/// The classes of a person that a client creates.
pub const PERSON_CREATE_CLASSES: &[EntryClass] = &[EntryClass::Account, EntryClass::Person];
/// The classes of a group that a client creates.
pub const GROUP_CREATE_CLASSES: &[EntryClass] = &[EntryClass::Group];
/// The classes of a service account that a client creates.
pub const SERVICE_ACCOUNT_CREATE_CLASSES: &[EntryClass] =
    &[EntryClass::Account, EntryClass::ServiceAccount];
/// The classes of an OAuth2 client that can keep a secret.
pub const OAUTH2_BASIC_CREATE_CLASSES: &[EntryClass] = &[
    EntryClass::Account,
    EntryClass::OAuth2ResourceServer,
    EntryClass::OAuth2ResourceServerBasic,
];
/// The classes of an OAuth2 client that can't, such as an app on a device.
pub const OAUTH2_PUBLIC_CREATE_CLASSES: &[EntryClass] = &[
    EntryClass::Account,
    EntryClass::OAuth2ResourceServer,
    EntryClass::OAuth2ResourceServerPublic,
];

impl QueryServerReadTransaction<'_> {
    /// Which types of entries this user can see and create. This is advice to the user, derived
    /// from the same access control profiles that later decide about each operation.
    #[instrument(level = "debug", skip_all)]
    pub fn administration_access(
        &mut self,
        ident: &Identity,
    ) -> Result<AdministrationAccess, OperationError> {
        if !matches!(ident.origin, IdentType::User(_)) {
            return Ok(AdministrationAccess::default());
        }

        let oauth2_client = [
            (Attribute::Name, Value::new_iname("access_check")),
            (Attribute::DisplayName, Value::new_utf8s("access_check")),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::Url(URL_SERVICE_DOCUMENTATION.clone()),
            ),
        ];

        Ok(AdministrationAccess {
            person: EntryTypeAccess {
                view: self.can_view_others(ident, EntryClass::Person)?,
                create: self.can_create(
                    ident,
                    PERSON_CREATE_CLASSES,
                    &[
                        (Attribute::Name, Value::new_iname("access_check")),
                        (Attribute::DisplayName, Value::new_utf8s("access_check")),
                    ],
                ),
            },
            group: EntryTypeAccess {
                view: self.can_view_others(ident, EntryClass::Group)?,
                create: self.can_create(
                    ident,
                    GROUP_CREATE_CLASSES,
                    &[(Attribute::Name, Value::new_iname("access_check"))],
                ),
            },
            oauth2_client: EntryTypeAccess {
                view: self.can_view_others(ident, EntryClass::OAuth2ResourceServer)?,
                create: [OAUTH2_BASIC_CREATE_CLASSES, OAUTH2_PUBLIC_CREATE_CLASSES]
                    .into_iter()
                    .any(|classes| self.can_create(ident, classes, &oauth2_client)),
            },
            service_account: EntryTypeAccess {
                view: self.can_view_others(ident, EntryClass::ServiceAccount)?,
                create: self.can_create(
                    ident,
                    SERVICE_ACCOUNT_CREATE_CLASSES,
                    &[
                        (Attribute::Name, Value::new_iname("access_check")),
                        (Attribute::DisplayName, Value::new_utf8s("access_check")),
                        (Attribute::EntryManagedBy, Value::Refer(ident.get_uuid())),
                    ],
                ),
            },
            custom_field: self.person_field_permissions(ident)?.into(),
            scim_outbound: catalog::access(self, ident),
            dynamic_registration_available: dynamic::installed(self),
        })
    }

    /// Whether there are entries of this class, other than the user themself, of which the user
    /// can see the name.
    ///
    /// Searching for them instead would load every entry of the class, which exceeds the resource
    /// limits of a user on a large site. This asks the indexes about each profile.
    fn can_view_others(
        &mut self,
        ident: &Identity,
        class: EntryClass,
    ) -> Result<bool, OperationError> {
        match self.can_read(
            ident,
            &Attribute::Name,
            f_and(vec![
                f_eq(Attribute::Class, class.into()),
                f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(ident.get_uuid()))),
            ]),
        ) {
            // If there are too many candidates to look at, then it is likely that one matches.
            Err(OperationError::ResourceLimit) => Ok(true),
            result => result,
        }
    }

    /// Whether the user can read this attribute of at least one of these entries, if it is there.
    /// This is `ResourceLimit` if that is unknown, because there are too many candidates.
    pub(super) fn can_read(
        &mut self,
        ident: &Identity,
        attr: &Attribute,
        among: FC,
    ) -> Result<bool, OperationError> {
        let among = Filter::new_ignore_hidden(among);
        let targets = search_access_targets(self, ident, attr);
        let mut is_unknown = false;
        for target in targets {
            let filter = Filter::join_parts_and(among.clone(), target);
            match target_exists(self, ident, &filter) {
                Ok(false) => {}
                Ok(true) => return Ok(true),
                Err(OperationError::ResourceLimit) => is_unknown = true,
                Err(err) => return Err(err),
            }
        }

        if is_unknown {
            Err(OperationError::ResourceLimit)
        } else {
            Ok(false)
        }
    }

    /// Whether the user can create an entry with these classes and attributes. A session without
    /// privileges can create nothing, so this answers for a session that has them.
    pub(super) fn can_create(
        &self,
        ident: &Identity,
        classes: &[EntryClass],
        attrs: &[(Attribute, Value)],
    ) -> bool {
        let entry = entry_init_fn(
            classes
                .iter()
                .map(|class| (Attribute::Class, class.to_value()))
                .chain(attrs.iter().cloned()),
        );

        self.get_accesscontrols()
            .create_effective_check(&ident.project_with_scope(AccessScope::ReadWrite), &entry)
    }
}

/// Search ACP targets for one attribute, including entry-manager receivers. Capabilities that
/// require several attributes must prove that all their target conditions hold on the same entry.
pub(crate) fn search_access_targets<'a>(
    tx: &impl QueryServerTransaction<'a>,
    ident: &Identity,
    attribute: &Attribute,
) -> Vec<Filter<FilterInvalid>> {
    let managed = Filter::new(f_or(
        ident
            .get_memberof()
            .into_iter()
            .flatten()
            .copied()
            .chain(std::iter::once(ident.get_uuid()))
            .map(|uuid| f_eq(Attribute::EntryManagedBy, PartialValue::Refer(uuid)))
            .collect(),
    ));

    tx.get_accesscontrols()
        .search_targets(ident, attribute)
        .into_iter()
        .map(|(only_managed, target)| {
            let target = target.clone().invalidate();
            if only_managed {
                Filter::join_parts_and(target, managed.clone())
            } else {
                target
            }
        })
        .collect()
}

/// Ask the indexes about server-generated targets without decoding entry payloads.
pub(crate) fn target_exists<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
    target: &Filter<FilterInvalid>,
) -> Result<bool, OperationError> {
    let filter = target
        .validate(tx.get_schema())
        .map_err(OperationError::SchemaViolation)?;

    let (be_txn, resolve_filter_cache) = tx.get_resolve_filter_cache_and_be_txn();
    let filter = filter.resolve(ident, Some(be_txn.get_idxmeta_ref()), resolve_filter_cache)?;
    be_txn.exists(ident.limits(), &filter)
}

impl QueryServerWriteTransaction<'_> {
    /// Refuse to give access to an entry that is not a group. It has no members, so doing that would
    /// have no effect.
    pub fn require_group(&mut self, uuid: Uuid) -> Result<(), OperationError> {
        let is_group = self.internal_exists(&filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::Group.into()),
            f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))
        ])))?;
        if is_group {
            Ok(())
        } else {
            error!(%uuid, "The target is not a group");
            Err(OperationError::NoMatchingEntries)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idm::scim_outbound::admin::{mutate_without_writer, MutationResult};
    use kanidm_proto::scim_outbound::{
        Command, DisplayOwnership, Mapping, Mutation, Proposal, RuleConfig, Source,
    };

    const UUID_PERSON: Uuid = uuid!("a0a1c1a3-3a0c-4b46-9d2a-8f0f8c1d0001");
    const UUID_OTHER_PERSON: Uuid = uuid!("a0a1c1a3-3a0c-4b46-9d2a-8f0f8c1d0002");
    const UUID_TEAM: Uuid = uuid!("a0a1c1a3-3a0c-4b46-9d2a-8f0f8c1d0003");
    const UUID_CLIENT: Uuid = uuid!("a0a1c1a3-3a0c-4b46-9d2a-8f0f8c1d0004");
    const UUID_SERVICE_ACCOUNT: Uuid = uuid!("a0a1c1a3-3a0c-4b46-9d2a-8f0f8c1d0005");

    const NOTHING: EntryTypeAccess = EntryTypeAccess {
        view: false,
        create: false,
    };
    const VIEW: EntryTypeAccess = EntryTypeAccess {
        view: true,
        create: false,
    };
    const EVERYTHING: EntryTypeAccess = EntryTypeAccess {
        view: true,
        create: true,
    };

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name))
        )
    }

    /// What the person can administer, after they were added to these groups.
    async fn access_of_member(server: &QueryServer, groups: &[Uuid]) -> AdministrationAccess {
        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        for group in [
            UUID_IDM_PEOPLE_ADMINS,
            UUID_IDM_PEOPLE_ON_BOARDING,
            UUID_IDM_SERVICE_DESK,
            UUID_IDM_GROUP_ADMINS,
            UUID_IDM_OAUTH2_ADMINS,
            UUID_IDM_SERVICE_ACCOUNT_ADMINS,
        ] {
            let modlist = if groups.contains(&group) {
                ModifyList::new_append(Attribute::Member, Value::ReferN(UUID_PERSON))
            } else {
                ModifyList::new_remove(Attribute::Member, PartialValue::Refer(UUID_PERSON))
            };
            write.internal_modify_uuid(group, &modlist).unwrap();
        }
        write.commit().unwrap();

        let mut read = server.read().await.unwrap();
        let entry = read.internal_search_uuid(UUID_PERSON).unwrap();
        // The answer is the same whether or not the session has privileges.
        let locked = read
            .administration_access(&Identity::from_impersonate_entry_readonly(entry.clone()))
            .unwrap();
        let unlocked = read
            .administration_access(&Identity::from_impersonate_entry_readwrite(entry))
            .unwrap();
        assert_eq!(locked, unlocked);
        locked
    }

    #[qs_test]
    async fn test_administration_access(server: &QueryServer) {
        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        write
            .internal_create(vec![person("person", UUID_PERSON)])
            .unwrap();
        write.commit().unwrap();

        // There is nobody to administer yet, but they can be created.
        let access = access_of_member(server, &[UUID_IDM_PEOPLE_ADMINS]).await;
        assert!(access.person.create);
        let access = access_of_member(server, &[UUID_IDM_OAUTH2_ADMINS]).await;
        assert_eq!(
            access.oauth2_client,
            EntryTypeAccess {
                view: false,
                create: true
            }
        );

        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        write
            .internal_create(vec![
                person("other_person", UUID_OTHER_PERSON),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Group.to_value()),
                    (Attribute::Name, Value::new_iname("team")),
                    (Attribute::Uuid, Value::Uuid(UUID_TEAM))
                ),
                entry_init!(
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
                    (Attribute::Name, Value::new_iname("wiki")),
                    (Attribute::DisplayName, Value::new_utf8s("Wiki")),
                    (Attribute::Uuid, Value::Uuid(UUID_CLIENT)),
                    (
                        Attribute::OAuth2RsOriginLanding,
                        Value::Url(URL_SERVICE_DOCUMENTATION.clone())
                    )
                ),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Account.to_value()),
                    (Attribute::Class, EntryClass::ServiceAccount.to_value()),
                    (Attribute::Name, Value::new_iname("backup")),
                    (Attribute::DisplayName, Value::new_utf8s("Backup")),
                    (Attribute::Uuid, Value::Uuid(UUID_SERVICE_ACCOUNT))
                ),
            ])
            .unwrap();
        write.commit().unwrap();

        for (groups, person, group, oauth2_client, service_account) in [
            (&[][..], NOTHING, NOTHING, NOTHING, NOTHING),
            (
                &[UUID_IDM_PEOPLE_ADMINS][..],
                EVERYTHING,
                NOTHING,
                NOTHING,
                NOTHING,
            ),
            (
                &[UUID_IDM_PEOPLE_ON_BOARDING][..],
                EVERYTHING,
                NOTHING,
                NOTHING,
                NOTHING,
            ),
            (
                &[UUID_IDM_SERVICE_DESK][..],
                VIEW,
                NOTHING,
                NOTHING,
                NOTHING,
            ),
            (
                &[UUID_IDM_GROUP_ADMINS][..],
                NOTHING,
                EVERYTHING,
                NOTHING,
                NOTHING,
            ),
            (
                &[UUID_IDM_OAUTH2_ADMINS][..],
                NOTHING,
                NOTHING,
                EVERYTHING,
                NOTHING,
            ),
            (
                &[UUID_IDM_SERVICE_ACCOUNT_ADMINS][..],
                NOTHING,
                NOTHING,
                NOTHING,
                EVERYTHING,
            ),
            (
                &[UUID_IDM_PEOPLE_ADMINS, UUID_IDM_GROUP_ADMINS][..],
                EVERYTHING,
                EVERYTHING,
                NOTHING,
                NOTHING,
            ),
        ] {
            assert_eq!(
                access_of_member(server, groups).await,
                AdministrationAccess {
                    person,
                    group,
                    oauth2_client,
                    service_account,
                    custom_field: NOTHING,
                    scim_outbound: NOTHING,
                    dynamic_registration_available: false,
                },
                "{groups:?}"
            );
        }

        // Someone who manages a group or a service account sees that one, whether they do so in
        // person or as the member of a group.
        for manager in [UUID_PERSON, UUID_IDM_ALL_PERSONS, UUID_OTHER_PERSON] {
            let mut write = server.write(duration_from_epoch_now()).await.unwrap();
            for managed in [UUID_TEAM, UUID_SERVICE_ACCOUNT] {
                write
                    .internal_modify_uuid(
                        managed,
                        &ModifyList::new_purge_and_set(
                            Attribute::EntryManagedBy,
                            Value::Refer(manager),
                        ),
                    )
                    .unwrap();
            }
            write.commit().unwrap();

            let expected = if manager == UUID_OTHER_PERSON {
                NOTHING
            } else {
                VIEW
            };
            assert_eq!(
                access_of_member(server, &[]).await,
                AdministrationAccess {
                    person: NOTHING,
                    group: expected,
                    oauth2_client: NOTHING,
                    service_account: expected,
                    custom_field: NOTHING,
                    scim_outbound: NOTHING,
                    dynamic_registration_available: false,
                },
                "{manager}"
            );
        }
    }

    #[qs_test]
    async fn test_administration_access_internal(server: &QueryServer) {
        let mut read = server.read().await.unwrap();
        assert_eq!(
            read.administration_access(&Identity::from_internal()),
            Ok(AdministrationAccess::default())
        );
    }

    #[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
    async fn test_scim_outbound_administration_access(server: &QueryServer) {
        let mut read = server.read().await.unwrap();
        let actor = Identity::from_impersonate_entry_readonly(
            read.internal_search_uuid(UUID_ADMIN).unwrap(),
        );
        assert_eq!(
            read.administration_access(&actor).unwrap().scim_outbound,
            NOTHING
        );
        assert_eq!(
            catalog::list(&mut read, &actor),
            Err(OperationError::NoMatchingEntries)
        );
        drop(read);

        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        write
            .internal_create(vec![person("person", UUID_PERSON)])
            .unwrap();
        write
            .internal_apply_domain_migration(DOMAIN_LEVEL_1_14)
            .unwrap();
        write.commit().unwrap();

        let mut read = server.read().await.unwrap();
        let actor = Identity::from_impersonate_entry_readonly(
            read.internal_search_uuid(UUID_ADMIN).unwrap(),
        );
        let unprivileged = Identity::from_impersonate_entry_readonly(
            read.internal_search_uuid(UUID_PERSON).unwrap(),
        );
        assert_eq!(
            read.administration_access(&actor).unwrap().scim_outbound,
            EntryTypeAccess {
                view: false,
                create: true
            }
        );
        assert!(catalog::list(&mut read, &actor)
            .unwrap()
            .destinations
            .is_empty());
        drop(read);

        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        let create = || Mutation {
            destination: None,
            command: Command::Create {
                name: None,
                endpoint: Url::parse("https://scim.example.org/scim/v2").unwrap(),
                policy: Default::default(),
            },
        };
        assert!(matches!(
            mutate_without_writer(&mut write, &actor, create()),
            Err(OperationError::AccessDenied)
        ));
        let elevated = actor.project_with_scope(AccessScope::ReadWrite);
        mutate_without_writer(&mut write, &elevated, create()).unwrap();
        write.commit().unwrap();

        let mut read = server.read().await.unwrap();
        for ident in [&actor, &elevated] {
            assert_eq!(
                read.administration_access(ident).unwrap().scim_outbound,
                EVERYTHING
            );
        }
        assert_eq!(
            read.administration_access(&unprivileged)
                .unwrap()
                .scim_outbound,
            NOTHING
        );
        let idm_admin = Identity::from_impersonate_entry_readonly(
            read.internal_search_uuid(UUID_IDM_ADMIN).unwrap(),
        );
        assert_eq!(
            read.administration_access(&idm_admin)
                .unwrap()
                .scim_outbound,
            EVERYTHING
        );
        drop(read);

        // Only those who can see a person can give them an account.
        let mut write = server.write(duration_from_epoch_now()).await.unwrap();
        for (uuid, expected) in [
            (UUID_ADMIN, Err(OperationError::AccessDenied)),
            (UUID_IDM_ADMIN, Ok(())),
        ] {
            let actor = Identity::from_impersonate_entry_readwrite(
                write.internal_search_uuid(uuid).unwrap(),
            );
            let MutationResult::Applied {
                destination,
                revision,
            } = mutate_without_writer(&mut write, &actor, create()).unwrap()
            else {
                unreachable!()
            };
            let rule = RuleConfig {
                name: None,
                sources: [Source::Person(UUID_PERSON)].into(),
                primary: Mapping::Fixed("person@example.org".into()),
                aliases: Default::default(),
                display_name: true,
                display_mapping: None,
                display_ownership: DisplayOwnership::ReportOnly,
                retired: false,
            };
            let apply = Mutation {
                destination: Some(destination),
                command: Command::Apply {
                    proposal: Proposal {
                        revision,
                        rules: [(Uuid::new_v4(), rule)].into(),
                        loss_threshold: None,
                    },
                    confirmation: None,
                },
            };
            assert_eq!(
                mutate_without_writer(&mut write, &actor, apply).map(|_| ()),
                expected
            );
        }
    }
}
