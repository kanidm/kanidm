use super::{encode_theme, image_limit, invalid, BrandingImage, BrandingSnapshot};
use crate::{
    prelude::*,
    server::access::{Access, AccessControlsTransaction},
    valueset::ValueSetPrivateBinary,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use kanidm_proto::internal::{
    BrandingAdminInfo, BrandingField, BrandingImageData, BrandingMediaType, BrandingPut,
    BrandingReason, BrandingState, BrandingTheme, SiteBranding, BRANDING_FORMAT_V1,
};
use std::{convert::Infallible, sync::Arc};

pub fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl BrandingSnapshot {
    pub fn site(&self) -> Option<SiteBranding> {
        let Self::Ready(ready) = self else {
            return None;
        };
        Some(SiteBranding {
            revision: ready.revision.clone(),
            format: BRANDING_FORMAT_V1,
            fields: ready.public().clone(),
        })
    }

    pub fn admin(&self) -> BrandingAdminInfo {
        let (state, theme) = match self {
            Self::Ready(ready) => {
                let Ok(fields) = ready.theme().try_map_images(|_, image| {
                    Ok::<_, Infallible>(BrandingImageData {
                        media_type: image.media_type.as_str().to_owned(),
                        data: STANDARD.encode(&image.data),
                    })
                });
                (
                    BrandingState::Ready,
                    Some(BrandingTheme {
                        format: BRANDING_FORMAT_V1,
                        fields,
                    }),
                )
            }
            Self::Unset => (BrandingState::Unset, None),
            Self::Unavailable { .. } => (BrandingState::Unavailable, None),
        };
        BrandingAdminInfo {
            state,
            revision: self.revision().into(),
            theme,
        }
    }
}

fn branding_filter() -> Filter<FilterInvalid> {
    filter!(f_and!([
        f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_DOMAIN_INFO)),
        f_eq(Attribute::Class, EntryClass::DomainInfo.into()),
    ]))
}

#[derive(Clone, Copy)]
enum Action {
    Read,
    Replace,
    Reset,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Replace => "publish",
            Self::Reset => "reset",
        }
    }
}

fn check_access<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
    action: Action,
) -> Result<Arc<EntrySealedCommitted>, OperationError> {
    let filter_orig = branding_filter()
        .validate(tx.get_schema())
        .map_err(OperationError::SchemaViolation)?;
    let entries =
        tx.impersonate_search_valid(filter_orig.clone().into_ignore_hidden(), filter_orig, ident)?;
    let [entry] = entries.as_slice() else {
        return Err(OperationError::AccessDenied);
    };
    let permissions = tx
        .get_accesscontrols()
        .effective_permission_check(ident, None, &entries)?;
    let [perm] = permissions.as_slice() else {
        return Err(OperationError::AccessDenied);
    };
    let permitted = |access: &Access| match access {
        Access::Grant => true,
        Access::Deny => false,
        Access::Allow(attrs) => attrs.contains(&Attribute::DomainUiBranding),
    };
    if permitted(&perm.search)
        && match action {
            Action::Read => true,
            Action::Reset => permitted(&perm.modify_rem),
            Action::Replace => permitted(&perm.modify_rem) && permitted(&perm.modify_pres),
        }
    {
        Ok(Arc::clone(entry))
    } else {
        Err(OperationError::AccessDenied)
    }
}

fn log_denial(ident: &Identity, action: Action, error: &OperationError) {
    if matches!(error, OperationError::AccessDenied) {
        security_info!(
            caller = %ident.get_uuid(), target = %UUID_DOMAIN_INFO, action = action.name(),
            "Domain branding access denied"
        );
    }
}

impl QueryServerReadTransaction<'_> {
    pub fn branding_admin(
        &mut self,
        ident: &Identity,
    ) -> Result<BrandingAdminInfo, OperationError> {
        check_access(self, ident, Action::Read)
            .inspect_err(|error| log_denial(ident, Action::Read, error))?;
        Ok(self.domain_info().branding().admin())
    }

    pub(in crate::server) fn can_view_branding(
        &mut self,
        ident: &Identity,
    ) -> Result<bool, OperationError> {
        match check_access(self, ident, Action::Read) {
            Ok(_) => Ok(true),
            Err(OperationError::AccessDenied) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

impl QueryServerWriteTransaction<'_> {
    /// Return None for a stale revision. The caller must commit before
    /// returning a successful result to the editor.
    pub fn update_branding(
        &mut self,
        ident: Identity,
        put: BrandingPut,
    ) -> Result<Option<BrandingSnapshot>, OperationError> {
        let action = if put.theme.is_some() {
            Action::Replace
        } else {
            Action::Reset
        };
        let current = check_access(self, &ident, action)
            .inspect_err(|error| log_denial(&ident, action, error))?;
        if put.base_revision != "unset" && !valid_digest(&put.base_revision) {
            return Err(OperationError::InvalidValueState);
        }

        let (current_revision, _) =
            super::stored_revision(current.get_ava_set(Attribute::DomainUiBranding));
        if put.base_revision != current_revision {
            security_info!(
                caller = %ident.get_uuid(), target = %UUID_DOMAIN_INFO, action = action.name(),
                "Domain branding revision conflict"
            );
            return Ok(None);
        }

        let attr = Attribute::DomainUiBranding;
        let mods = match put.theme {
            Some(theme) => {
                super::check_schema(self).map_err(|_| OperationError::TemporarilyUnavailable)?;
                let bytes = decode_input(&theme).inspect_err(|error| {
                    security_info!(
                        caller = %ident.get_uuid(), target = %UUID_DOMAIN_INFO,
                        replica = %self.get_server_uuid(), ?error, "Domain branding validation failed"
                    );
                })?;
                ModifyList::new_set(attr, ValueSetPrivateBinary::new(bytes))
            }
            None => ModifyList::new_purge(attr),
        };
        let event = ModifyEvent::from_internal_parts(ident, &mods, &branding_filter(), self)?;
        self.modify(&event)?;
        self.reload_domain_info()?;
        Ok(Some(self.domain_info().branding().clone()))
    }
}

fn decode_input(theme: &BrandingTheme) -> Result<Vec<u8>, OperationError> {
    if theme.format != BRANDING_FORMAT_V1 {
        return Err(invalid(BrandingField::Format, BrandingReason::Unsupported));
    }

    let fields = theme.fields.try_map_images(|field, image| {
        let media_type = match image.media_type.as_str() {
            "image/png" => BrandingMediaType::Png,
            "image/webp" => BrandingMediaType::Webp,
            _ => return Err(invalid(field, BrandingReason::Unsupported)),
        };
        if image.data.len() > image_limit(field).div_ceil(3) * 4 {
            return Err(invalid(field, BrandingReason::Size));
        }
        let data = STANDARD
            .decode(&image.data)
            .map_err(|_| invalid(field, BrandingReason::Invalid))?;
        Ok(BrandingImage { media_type, data })
    })?;
    encode_theme(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kanidm_proto::internal::{BrandingFields, BrandingLayout};

    #[qs_test]
    async fn test_branding_denial_keeps_data_and_change_id(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let attr = Attribute::DomainUiBranding;
        let draft = |revision: &str, layout| BrandingPut {
            base_revision: revision.into(),
            theme: Some(BrandingTheme {
                format: BRANDING_FORMAT_V1,
                fields: BrandingFields {
                    layout: Some(layout),
                    ..Default::default()
                },
            }),
        };

        let mut tx = server.write(ct).await.unwrap();
        let admin = Identity::from_impersonate_entry_readwrite(
            tx.internal_search_uuid(UUID_ADMIN).unwrap(),
        );
        tx.d_info.get_mut().d_patch_level = PATCH_LEVEL_10;
        assert!(matches!(
            tx.update_branding(admin.clone(), draft("unset", BrandingLayout::Split)),
            Err(OperationError::TemporarilyUnavailable)
        ));
        tx.d_info.get_mut().d_patch_level = PATCH_LEVEL_11;
        let original = tx
            .update_branding(admin, draft("unset", BrandingLayout::Split))
            .unwrap()
            .unwrap();
        tx.commit().unwrap();

        let mut tx = server.write(ct).await.unwrap();
        let domain = tx.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
        let old_cid = domain.get_changestate().get_attr_cid(&attr).copied();
        let old_value = domain.get_ava_single_private_binary(&attr).unwrap();
        let admin = tx.internal_search_uuid(UUID_ADMIN).unwrap();
        let read_only = Identity::from_impersonate_entry_readonly(Arc::clone(&admin));
        let idm_admin = Identity::from_impersonate_entry_readwrite(
            tx.internal_search_uuid(UUID_IDM_ADMIN).unwrap(),
        );
        for denied in [read_only, idm_admin] {
            assert!(matches!(
                tx.update_branding(denied, draft("unset", BrandingLayout::Centred)),
                Err(OperationError::AccessDenied)
            ));
        }
        let admin = Identity::from_impersonate_entry_readwrite(admin);
        assert!(tx
            .update_branding(admin, draft("unset", BrandingLayout::Centred))
            .unwrap()
            .is_none());
        tx.commit().unwrap();
        let mut tx = server.read().await.unwrap();
        let after = tx.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
        assert_eq!(
            after.get_changestate().get_attr_cid(&attr).copied(),
            old_cid
        );
        assert_eq!(after.get_ava_single_private_binary(&attr), Some(old_value));
        assert_eq!(tx.domain_info().branding(), &original);
    }
}
