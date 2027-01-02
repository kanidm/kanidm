use super::{QueryServerReadV1, QueryServerWriteV1};
use kanidm_proto::internal::{BrandingAdminInfo, BrandingPut};
use kanidmd_lib::{
    idm::{authentication::ClientAuthInfo, server::IdmServerTransaction},
    prelude::*,
};

impl QueryServerReadV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_branding_get(
        &self,
        auth: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<BrandingAdminInfo, OperationError> {
        let mut tx = self.idms.proxy_read().await?;
        let ident = tx.validate_client_auth_info_to_ident(auth, duration_from_epoch_now())?;
        tx.qs_read.branding_admin(&ident)
    }
}

impl QueryServerWriteV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_branding_put(
        &self,
        auth: ClientAuthInfo,
        request: BrandingPut,
        eventid: Uuid,
    ) -> Result<Option<BrandingAdminInfo>, OperationError> {
        let ct = duration_from_epoch_now();
        let mut tx = self.idms.proxy_write(ct).await?;
        let ident = tx.validate_client_auth_info_to_ident(auth, duration_from_epoch_now())?;
        let Some(snapshot) = tx.qs_write.update_branding(ident, request)? else {
            return Ok(None);
        };
        tx.commit()?;
        Ok(Some(snapshot.admin()))
    }
}
