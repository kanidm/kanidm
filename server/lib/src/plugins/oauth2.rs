use crate::{
    event::{CreateEvent, ModifyEvent},
    plugins::Plugin,
    prelude::*,
    schema::SchemaTransaction,
    utils::password_from_random,
    valueset::ValueSetUuid,
};
use compact_jwt::{crypto::JwsRs256Signer, JwsEs256Signer};
use kanidm_proto::constants::OAUTH2_REFRESH_TOKEN_REUSE_MAX;
use std::{collections::BTreeSet, sync::Arc};

pub struct OAuth2 {}

impl Plugin for OAuth2 {
    fn id() -> &'static str {
        "plugin_oauth2"
    }

    #[instrument(level = "debug", name = "oauth2_pre_create_transform", skip_all)]
    fn pre_create_transform(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<Entry<EntryInvalid, EntryNew>>,
        _ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        if cand
            .iter()
            .any(|entry| own_name_as_resource(entry).is_some())
        {
            return Err(own_name_error());
        }
        check_reuse(cand)?;
        let ids = cand.iter().flat_map(fixed_ids).copied().collect();
        let uuids = cand
            .iter()
            .filter(|entry| is_client(entry))
            .filter_map(|entry| entry.get_uuid())
            .collect();
        Self::check_fixed_ids(qs, ids, uuids)?;
        Self::check_token_clients(qs, None, cand)?;
        Self::modify_inner(qs, cand)
    }

    #[instrument(level = "debug", name = "oauth2_pre_modify", skip_all)]
    fn pre_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<Entry<EntryInvalid, EntryCommitted>>,
        _me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        Self::check_own_name(pre_cand, cand)?;
        check_reuse(cand)?;
        Self::check_changed_fixed_ids(qs, pre_cand, cand)?;
        Self::check_token_clients(qs, Some(pre_cand), cand)?;
        Self::modify_inner(qs, cand)
    }

    #[instrument(level = "debug", name = "oauth2_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<Entry<EntryInvalid, EntryCommitted>>,
        _me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        Self::check_own_name(pre_cand, cand)?;
        check_reuse(cand)?;
        Self::check_changed_fixed_ids(qs, pre_cand, cand)?;
        Self::check_token_clients(qs, Some(pre_cand), cand)?;
        Self::modify_inner(qs, cand)
    }
}

/// The name of a client that is also one of its resources. The name is the audience of tokens
/// without a resource. A service must be able to tell these from the ones that somebody authorised
/// for its host name.
fn own_name_as_resource<VALID, STATE>(entry: &Entry<VALID, STATE>) -> Option<&str> {
    let resources = entry
        .get_ava_set(Attribute::OAuth2RsResourceIndicators)?
        .as_resource_indicator_set()?;
    entry
        .get_ava_single_iname(Attribute::Name)
        .filter(|name| resources.contains(*name))
}

fn own_name_error() -> OperationError {
    let message = "An OAuth2 client can't have its own name as a resource";
    admin_error!("{message}");
    OperationError::InvalidAttribute(message.to_string())
}

/// An old refresh token can only work for a limited time, and no value turns that off.
fn check_reuse<VALID, STATE>(cand: &[Entry<VALID, STATE>]) -> Result<(), OperationError> {
    let limits = 1..=OAUTH2_REFRESH_TOKEN_REUSE_MAX;
    if cand
        .iter()
        .filter_map(|entry| entry.get_ava_single_uint32(Attribute::OAuth2RefreshTokenReuse))
        .all(|seconds| limits.contains(&seconds))
    {
        return Ok(());
    }
    let message = format!(
        "{} must be from 1 to {OAUTH2_REFRESH_TOKEN_REUSE_MAX} seconds",
        Attribute::OAuth2RefreshTokenReuse
    );
    admin_error!("{message}");
    Err(OperationError::InvalidAttribute(message))
}

fn fixed_ids<VALID, STATE>(entry: &Entry<VALID, STATE>) -> impl Iterator<Item = &Uuid> {
    entry
        .get_ava_set(Attribute::OAuth2RsAdfsClientId)
        .and_then(|ids| ids.as_uuid_set())
        .into_iter()
        .flatten()
}

fn is_client<VALID, STATE>(entry: &Entry<VALID, STATE>) -> bool {
    entry.attribute_equality(Attribute::Class, &EntryClass::OAuth2ResourceServer.into())
        && !entry.attribute_equality(Attribute::Class, &EntryClass::Recycled.into())
}

impl OAuth2 {
    /// Only what a change adds is checked, so that a conflict between replicas doesn't stop a client
    /// from storing its sessions. An entry can also become a client again when it is revived.
    fn check_changed_fixed_ids(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[Entry<EntryInvalid, EntryCommitted>],
    ) -> Result<(), OperationError> {
        let mut ids = BTreeSet::new();
        let mut uuids = BTreeSet::new();
        for (pre, post) in pre_cand.iter().zip(cand) {
            let is_new = is_client(post) && !is_client(pre.as_ref());
            if is_new {
                uuids.insert(pre.get_uuid());
            }
            ids.extend(
                fixed_ids(post)
                    .filter(|id| is_new || !fixed_ids(pre.as_ref()).any(|existing| existing == *id))
                    .copied(),
            );
        }
        Self::check_fixed_ids(qs, ids, uuids)
    }

    /// Requests can also name a client by its UUID, so that can't be the fixed ID of another one.
    /// The usual uniqueness check only compares the fixed IDs with each other.
    fn check_fixed_ids(
        qs: &mut QueryServerWriteTransaction,
        added_ids: BTreeSet<Uuid>,
        new_clients: BTreeSet<Uuid>,
    ) -> Result<(), OperationError> {
        let any_of = |attribute: Attribute, uuids: BTreeSet<Uuid>| {
            f_or(
                uuids
                    .into_iter()
                    .map(|uuid| f_eq(attribute.clone(), PartialValue::Uuid(uuid)))
                    .collect(),
            )
        };
        let mut is_conflict = !added_ids.is_disjoint(&new_clients);
        if !added_ids.is_empty() {
            is_conflict |= qs.internal_exists(&filter!(f_and!([
                f_eq(
                    Attribute::Class,
                    EntryClass::OAuth2ResourceServer.to_partialvalue()
                ),
                any_of(Attribute::Uuid, added_ids)
            ])))?;
        }
        // Older domains don't have the attribute.
        let has_fixed_ids = qs
            .get_schema()
            .get_attributes()
            .contains_key(&Attribute::OAuth2RsAdfsClientId);
        if has_fixed_ids && !new_clients.is_empty() {
            is_conflict |= qs.internal_exists(&filter!(any_of(
                Attribute::OAuth2RsAdfsClientId,
                new_clients
            )))?;
        }
        if is_conflict {
            admin_error!("A fixed client ID can't be the UUID of an OAuth2 client");
            return Err(OperationError::AttributeUniqueness(vec![
                Attribute::OAuth2RsAdfsClientId,
            ]));
        }
        Ok(())
    }

    /// The token client must be another OAuth2 client. Like above, this only checks a change. The
    /// reference also stays when that client is deleted, see `SchemaWriteTransaction`.
    fn check_token_clients<STATE>(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: Option<&[Arc<EntrySealedCommitted>]>,
        cand: &[Entry<EntryInvalid, STATE>],
    ) -> Result<(), OperationError> {
        let token_client = Attribute::OAuth2RsAdfsTokenClient;
        for (index, entry) in cand.iter().enumerate() {
            let Some(target) = entry.get_ava_single_refer(&token_client) else {
                continue;
            };
            let previous = pre_cand
                .and_then(|pre_cand| pre_cand.get(index))
                .and_then(|pre| pre.get_ava_single_refer(&token_client));
            if previous == Some(target) {
                continue;
            }
            let is_new_client = |entry: &Entry<EntryInvalid, STATE>| {
                pre_cand.is_none() && is_client(entry) && entry.get_uuid() == Some(target)
            };
            let is_valid = entry.get_uuid() != Some(target)
                && (cand.iter().any(is_new_client)
                    || qs.internal_exists(&filter!(f_and!([
                        f_eq(
                            Attribute::Class,
                            EntryClass::OAuth2ResourceServer.to_partialvalue()
                        ),
                        f_eq(Attribute::Uuid, PartialValue::Uuid(target))
                    ])))?);
            if !is_valid {
                let message = format!("{token_client} must be another OAuth2 client");
                admin_error!("{message}");
                return Err(OperationError::InvalidAttribute(message));
            }
        }
        Ok(())
    }

    /// Two replicas can each make half of this change. The client then ignores the resource, but
    /// must still be able to store sessions.
    fn check_own_name(
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[Entry<EntryInvalid, EntryCommitted>],
    ) -> Result<(), OperationError> {
        if pre_cand.iter().zip(cand).any(|(pre, post)| {
            let name = own_name_as_resource(post);
            name.is_some() && name != own_name_as_resource(pre)
        }) {
            return Err(own_name_error());
        }
        Ok(())
    }

    fn modify_inner<T: Clone>(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut [Entry<EntryInvalid, T>],
    ) -> Result<(), OperationError> {
        let domain_level = qs.get_domain_version();

        cand.iter_mut()
            .filter(|entry| {
                entry.attribute_equality(Attribute::Class, &EntryClass::OAuth2Account.into())
            })
            .for_each(|entry| {
                if entry
                    .get_ava_set(Attribute::OAuth2AccountCredentialUuid)
                    .is_none()
                {
                    entry.set_ava_set(
                        &Attribute::OAuth2AccountCredentialUuid,
                        ValueSetUuid::new(Uuid::new_v4()),
                    )
                }
            });

        // Populate attributes into the oauth2 clients.
        cand.iter_mut()
            .filter(|entry| {
                entry.attribute_equality(Attribute::Class, &EntryClass::OAuth2ResourceServer.into())
            })
            .try_for_each(|entry| {
                // Regenerate the basic secret, if needed
                if entry.attribute_equality(Attribute::Class, &EntryClass::OAuth2ResourceServerBasic.into()) &&
                    !entry.attribute_pres(Attribute::OAuth2RsBasicSecret) {
                        security_info!("regenerating oauth2 basic secret");
                        let v = Value::SecretValue(password_from_random());
                        entry.add_ava(Attribute::OAuth2RsBasicSecret, v);
                }

            let has_rs256 = if domain_level >= DOMAIN_LEVEL_1_13 {
                    entry.get_ava_single_asymmetric_alg(Attribute::OAuth2IdTokenAlgorithm)
                        .unwrap_or_default() == AsymmetricAlg::RS256
                        // The ADFS endpoints always sign with RS256.
                        || entry.get_ava_single_bool(Attribute::OAuth2RsAdfsCompat).unwrap_or(false)
                } else {
                    entry.get_ava_single_bool(Attribute::OAuth2JwtLegacyCryptoEnable).unwrap_or(false)
                };

            if domain_level >= DOMAIN_LEVEL_10 {
                debug!("Generating OAuth2 Key Object");
                // OAuth2 now requires a KeyObject, configure it now.
                entry.add_ava(Attribute::Class, EntryClass::KeyObject.to_value());
                entry.add_ava(Attribute::Class, EntryClass::KeyObjectJwtEs256.to_value());

                if has_rs256 {
                    entry.add_ava(Attribute::Class, EntryClass::KeyObjectJwtRs256.to_value());
                }

                if domain_level >= DOMAIN_LEVEL_1_12 {
                    entry.add_ava(Attribute::Class, EntryClass::KeyObjectJweA256GCM.to_value());
                } else {
                    entry.add_ava(Attribute::Class, EntryClass::KeyObjectJweA128GCM.to_value());
                }
            } else {
                if !entry.attribute_pres(Attribute::OAuth2RsTokenKey) {
                    security_info!("regenerating oauth2 token key");
                    let k = password_from_random();
                    let v = Value::new_secret_str(&k);
                    entry.add_ava(Attribute::OAuth2RsTokenKey, v);
                }
                if !entry.attribute_pres(Attribute::Es256PrivateKeyDer) {
                    security_info!("regenerating oauth2 es256 private key");
                    let der = JwsEs256Signer::generate_es256()
                        .and_then(|jws| jws.private_key_to_der())
                        .map_err(|e| {
                            admin_error!(err = ?e, "Unable to generate ES256 JwsSigner private key");
                            OperationError::CryptographyError
                        })?;
                    let v = Value::new_privatebinary(&der);
                    entry.add_ava(Attribute::Es256PrivateKeyDer, v);
                }
                    if has_rs256 && !entry.attribute_pres(Attribute::Rs256PrivateKeyDer) {
                    security_info!("regenerating oauth2 legacy rs256 private key");
                    let der = JwsRs256Signer::generate_rs256()
                        .and_then(|jws| jws.private_key_to_der())
                        .map_err(|e| {
                            admin_error!(err = ?e, "Unable to generate Legacy RS256 JwsSigner private key");
                            OperationError::CryptographyError
                        })?;
                    let v = Value::new_privatebinary(&der);
                    entry.add_ava(Attribute::Rs256PrivateKeyDer, v);
                }
            }

            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::prelude::*;

    #[test]
    fn test_pre_create_oauth2_secrets() {
        let preload: Vec<Entry<EntryInit, EntryNew>> = Vec::with_capacity(0);

        let uuid = Uuid::new_v4();
        let e: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServerBasic.to_value()
            ),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (
                Attribute::DisplayName,
                Value::new_utf8s("test_resource_server")
            ),
            (Attribute::Name, Value::new_iname("test_resource_server")),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://demo.example.com").unwrap()
            ),
            (
                Attribute::OAuth2RsScopeMap,
                Value::new_oauthscopemap(
                    UUID_IDM_ALL_ACCOUNTS,
                    btreeset![OAUTH2_SCOPE_READ.to_string()]
                )
                .expect("invalid oauthscope")
            )
        );

        let create = vec![e];

        run_create_test!(
            Ok(None),
            preload,
            create,
            None,
            |qs: &mut QueryServerWriteTransaction| {
                let e = qs
                    .internal_search_uuid(uuid)
                    .expect("failed to get oauth2 config");
                assert!(e.attribute_pres(Attribute::OAuth2RsBasicSecret));
            }
        );
    }

    #[test]
    fn test_modify_oauth2_secrets_regenerate() {
        let uuid = Uuid::new_v4();

        let e: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServerBasic.to_value()
            ),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Name, Value::new_iname("test_resource_server")),
            (
                Attribute::DisplayName,
                Value::new_utf8s("test_resource_server")
            ),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://demo.example.com").unwrap()
            ),
            (
                Attribute::OAuth2RsScopeMap,
                Value::new_oauthscopemap(
                    UUID_IDM_ALL_ACCOUNTS,
                    btreeset![OAUTH2_SCOPE_READ.to_string()]
                )
                .expect("invalid oauthscope")
            ),
            (
                Attribute::OAuth2RsBasicSecret,
                Value::new_secret_str("12345")
            )
        );

        let preload = vec![e];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))),
            ModifyList::new_list(vec![
                Modify::Purged(Attribute::OAuth2RsBasicSecret,),
                Modify::Purged(Attribute::OAuth2RsTokenKey,)
            ]),
            None,
            |_| {},
            |qs: &mut QueryServerWriteTransaction| {
                let e = qs
                    .internal_search_uuid(uuid)
                    .expect("failed to get oauth2 config");
                assert!(e.attribute_pres(Attribute::OAuth2RsBasicSecret));
                // Check the values are different.
                assert!(e.get_ava_single_secret(Attribute::OAuth2RsBasicSecret) != Some("12345"));
            }
        );
    }

    #[qs_test]
    async fn test_name_is_not_a_resource(server: &QueryServer) {
        let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
        let uuid = Uuid::new_v4();
        let client = |name: &str, resource: &str, uuid| {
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
                (Attribute::Uuid, Value::Uuid(uuid)),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::DisplayName, Value::new_utf8s(name)),
                (
                    Attribute::OAuth2RsOriginLanding,
                    Value::new_url_s("https://demo.example.com").unwrap()
                ),
                (
                    Attribute::OAuth2RsResourceIndicators,
                    Value::ResourceIndicator(resource.to_string())
                )
            )
        };
        let refused = |result| assert!(matches!(result, Err(OperationError::InvalidAttribute(_))));

        refused(tx.internal_create(vec![client(
            "mail.example.com",
            "mail.example.com",
            Uuid::new_v4(),
        )]));
        tx.internal_create(vec![client("mail", "mail.example.com", uuid)])
            .unwrap();
        // The host name is there first.
        refused(tx.internal_modify_uuid(
            uuid,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("mail.example.com")),
        ));
        // The name is there first.
        tx.internal_modify_uuid(
            uuid,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("imap.example.com")),
        )
        .unwrap();
        let add = |resource: &str| {
            ModifyList::new_append(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(resource.to_string()),
            )
        };
        refused(tx.internal_modify_uuid(uuid, &add("imap.example.com")));
        tx.internal_modify_uuid(uuid, &add("https://imap.example.com"))
            .unwrap();
    }

    #[qs_test]
    async fn test_refresh_token_reuse_limits(server: &QueryServer) {
        let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
        let client = |name: &str, seconds: Option<u32>, uuid| {
            let mut entry = entry_init!(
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
                (Attribute::Uuid, Value::Uuid(uuid)),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::DisplayName, Value::new_utf8s(name)),
                (
                    Attribute::OAuth2RsOriginLanding,
                    Value::new_url_s("https://demo.example.com").unwrap()
                )
            );
            if let Some(seconds) = seconds {
                entry.add_ava(Attribute::OAuth2RefreshTokenReuse, Value::Uint32(seconds));
            }
            entry
        };
        let refused = |result| assert!(matches!(result, Err(OperationError::InvalidAttribute(_))));
        let set = |seconds| {
            ModifyList::new_purge_and_set(
                Attribute::OAuth2RefreshTokenReuse,
                Value::Uint32(seconds),
            )
        };

        let uuid = Uuid::new_v4();
        tx.internal_create(vec![client("mail", None, uuid)])
            .unwrap();
        for (number, seconds) in [0, 604_801, u32::MAX].into_iter().enumerate() {
            let name = format!("invalid{number}");
            refused(tx.internal_create(vec![client(&name, Some(seconds), Uuid::new_v4())]));
            refused(tx.internal_modify_uuid(uuid, &set(seconds)));
            refused(tx.internal_batch_modify([(uuid, set(seconds))].into_iter()));
        }
        for (number, seconds) in [1, 604_800].into_iter().enumerate() {
            let name = format!("valid{number}");
            tx.internal_create(vec![client(&name, Some(seconds), Uuid::new_v4())])
                .unwrap();
            tx.internal_modify_uuid(uuid, &set(seconds)).unwrap();
        }
        tx.internal_modify_uuid(
            uuid,
            &ModifyList::new_purge(Attribute::OAuth2RefreshTokenReuse),
        )
        .unwrap();
    }
}
