use crate::{
    event::{CreateEvent, ModifyEvent},
    plugins::Plugin,
    prelude::*,
    utils::password_from_random,
    valueset::ValueSetUuid,
};
use compact_jwt::{crypto::JwsRs256Signer, JwsEs256Signer};
use std::sync::Arc;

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

impl OAuth2 {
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
}
