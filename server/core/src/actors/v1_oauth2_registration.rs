//! Dynamic client registration. The administration commits only after a success, and always
//! validates the caller again in the same transaction.
use super::{QueryServerReadV1, QueryServerWriteV1};
use kanidm_proto::oauth2_registration::{
    Command, Query, RegistrationRequest, RegistrationResponse, Reply,
};
use kanidmd_lib::{
    idm::{
        oauth2::{
            dynamic::{admin::Introspection, RegistrationError},
            AccessTokenIntrospectRequest, Oauth2Error,
        },
        server::IdmServerTransaction,
    },
    prelude::*,
};

impl QueryServerReadV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_oauth2_register(
        &self,
        resource_server: &str,
        request: &RegistrationRequest,
        eventid: Uuid,
    ) -> Result<RegistrationResponse, RegistrationError> {
        let ct = duration_from_epoch_now();
        let mut tx = self.idms.proxy_read().await?;
        tx.oauth2_register(resource_server, request, ct)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_oauth2_token_introspect(
        &self,
        auth: ClientAuthInfo,
        request: AccessTokenIntrospectRequest,
        eventid: Uuid,
    ) -> Result<Introspection, Oauth2Error> {
        let ct = duration_from_epoch_now();
        let mut tx = self
            .idms
            .proxy_read()
            .await
            .map_err(Oauth2Error::ServerError)?;
        tx.check_oauth2_token_introspect_caller(&auth, &request, ct)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_oauth2_registration_query(
        &self,
        auth: ClientAuthInfo,
        resource_server: &str,
        query: Query,
        eventid: Uuid,
    ) -> Result<Reply, OperationError> {
        let ct = duration_from_epoch_now();
        let mut tx = self.idms.proxy_read().await?;
        let ident = tx.validate_client_auth_info_to_ident(auth, ct)?;
        let parent = tx.qs_read.name_to_uuid(resource_server)?;
        tx.oauth2_registration_query(&ident, parent, &query, ct)
    }
}

impl QueryServerWriteV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_oauth2_registration_mutate(
        &self,
        auth: ClientAuthInfo,
        resource_server: &str,
        command: Command,
        eventid: Uuid,
    ) -> Result<Reply, OperationError> {
        let ct = duration_from_epoch_now();
        let mut tx = self.idms.proxy_write(ct).await?;
        let ident = tx.validate_client_auth_info_to_ident(auth, ct)?;
        let actor = ident.get_uuid();
        let parent = tx.qs_write.name_to_uuid(resource_server)?;
        let operation = match &command {
            Command::Enable { .. } => "enable",
            Command::SetScopes { .. } => "set_scopes",
            Command::UpdateEligible { .. } => "update_eligible",
            Command::RotateKey { .. } => "rotate_key",
            Command::RetireReplacedKeys { .. } => "retire_replaced_keys",
            Command::RevokeKey { .. } => "revoke_key",
            Command::Disable { .. } => "disable",
            Command::RevokeRegistration { .. } => "revoke_registration",
            Command::RevokeGrant { .. } => "revoke_grant",
            Command::IssueIntrospectionCredential => "issue_introspection_credential",
            Command::RevokeIntrospectionCredential => "revoke_introspection_credential",
            Command::AllowAnonymousIntrospection => "allow_anonymous_introspection",
        };
        let result = tx
            .oauth2_registration_mutate(&ident, parent, command, ct)
            .and_then(|reply| tx.commit().map(|()| reply));
        match &result {
            // Never log the reply, because it can have a credential.
            Ok(_) => {
                security_info!(%actor, resource_server = %parent, operation, "Dynamic registration change committed");
            }
            Err(err) => {
                security_info!(?err, %actor, resource_server = %parent, operation, "Dynamic registration change rejected");
            }
        }
        result
    }
}
