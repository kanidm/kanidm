use crate::{idm::server::IdmServerProxyWriteTransaction, prelude::*};
use std::{collections::BTreeSet, fmt};

// TODO: Move to constants once we have a good path here. Will probably need to be part
// of the axum config etc.
// I'm pretty sure this can preserve query strings if we wanted to stash info or flag things?
pub const OAUTH2_CLIENT_AUTHORISATION_RESPONSE_PATH: &str = "/oauth2/callback";

#[derive(Clone)]
pub enum OAuth2SubjectVerifier {
    None,
    Rfc7662TokenIntrospection { endpoint: Url },
}

#[derive(Clone)]
pub struct OAuth2ClientProvider {
    pub(crate) name: String,
    pub(crate) uuid: Uuid,
    pub(crate) client_id: String,
    pub(crate) client_basic_secret: String,
    /// This is the origin of THIS kanidm server.
    pub(crate) client_origin: Url,
    pub(crate) request_scopes: BTreeSet<String>,
    pub(crate) authorisation_endpoint: Url,
    pub(crate) token_endpoint: Url,
    pub(crate) user_sub_verifier: OAuth2SubjectVerifier,
}

impl fmt::Debug for OAuth2ClientProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2ClientProvider")
            .field("provider_id", &self.name)
            .field("provider_name", &self.uuid)
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl OAuth2ClientProvider {
    pub(crate) fn client_redirect_uri(&self) -> Url {
        let mut client_redirect_uri = self.client_origin.clone();
        client_redirect_uri.set_path(OAUTH2_CLIENT_AUTHORISATION_RESPONSE_PATH);
        client_redirect_uri
    }

    #[cfg(test)]
    pub fn new_test<'a, I: IntoIterator<Item = &'a str>>(
        client_id: &str,
        domain: &str,
        request_scopes: I,
        introspect_url: &str,
    ) -> Self {
        let client_origin = Url::parse("https://idm.example.com").expect("invalid test data");

        let mut domain = Url::parse(domain).expect("invalid test data");

        domain.set_path("/oauth2/authorise");
        let authorisation_endpoint = domain.clone();

        domain.set_path("/oauth2/token");
        let token_endpoint = domain.clone();

        let client_basic_secret = crate::utils::password_from_random();

        let request_scopes = request_scopes.into_iter().map(String::from).collect();

        let endpoint = Url::parse(introspect_url).expect("invalid test data");
        let user_sub_verifier = OAuth2SubjectVerifier::Rfc7662TokenIntrospection { endpoint };

        Self {
            name: "test_client_provider".to_string(),
            uuid: Uuid::new_v4(),
            client_id: client_id.to_string(),
            client_basic_secret,
            client_origin,
            request_scopes,
            authorisation_endpoint,
            token_endpoint,
            user_sub_verifier,
        }
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    #[instrument(level = "debug", skip_all)]
    pub(crate) fn reload_oauth2_client_providers(&mut self) -> Result<(), OperationError> {
        let oauth2_client_provider_entries = self.qs_write.internal_search(filter!(f_eq(
            Attribute::Class,
            EntryClass::OAuth2Client.into(),
        )))?;

        reload_oauth2_client_provider_entries(
            self.origin,
            &mut self.oauth2_client_providers,
            oauth2_client_provider_entries,
        )
    }
}

/// Shared by startup and the frozen directory commit path.
pub(super) fn reload_oauth2_client_provider_entries(
    origin: &Url,
    providers: &mut concread::hashmap::HashMapWriteTxn<'_, Uuid, OAuth2ClientProvider>,
    oauth2_client_provider_entries: Vec<std::sync::Arc<EntrySealedCommitted>>,
) -> Result<(), OperationError> {
    // Preprocess
    let mut oauth2_client_provider_structs =
        Vec::with_capacity(oauth2_client_provider_entries.len());

    for provider_entry in oauth2_client_provider_entries {
        let uuid = provider_entry.get_uuid();
        trace!(?uuid, "Checking OAuth2 Provider configuration");

        let name = provider_entry
            .get_ava_single_iname(Attribute::Name)
            .map(str::to_string)
            .ok_or(OperationError::InvalidValueState)?;

        let client_id = provider_entry
            .get_ava_single_utf8(Attribute::OAuth2ClientId)
            .map(str::to_string)
            .ok_or(OperationError::InvalidValueState)?;

        let client_basic_secret = provider_entry
            .get_ava_single_utf8(Attribute::OAuth2ClientSecret)
            .map(str::to_string)
            .ok_or(OperationError::InvalidValueState)?;

        let authorisation_endpoint = provider_entry
            .get_ava_single_url(Attribute::OAuth2AuthorisationEndpoint)
            .cloned()
            .ok_or(OperationError::InvalidValueState)?;

        let token_endpoint = provider_entry
            .get_ava_single_url(Attribute::OAuth2TokenEndpoint)
            .cloned()
            .ok_or(OperationError::InvalidValueState)?;

        let request_scopes = provider_entry
            .get_ava_as_oauthscopes(Attribute::OAuth2RequestScopes)
            .ok_or(OperationError::InvalidValueState)?
            .map(str::to_string)
            .collect();

        let maybe_rfc7662_endpoint = provider_entry
            .get_ava_single_url(Attribute::OAuth2TokenIntrospectEndpoint)
            .cloned();

        let user_sub_verifier = match maybe_rfc7662_endpoint {
            Some(endpoint) => OAuth2SubjectVerifier::Rfc7662TokenIntrospection { endpoint },
            None => OAuth2SubjectVerifier::None,
        };

        let provider = OAuth2ClientProvider {
            name,
            uuid,
            client_id,
            client_basic_secret,
            client_origin: origin.clone(),
            request_scopes,
            authorisation_endpoint,
            token_endpoint,
            user_sub_verifier,
        };

        oauth2_client_provider_structs.push((uuid, provider));
    }

    // Clear the existing set.
    providers.clear();

    // Add them all
    providers.extend(oauth2_client_provider_structs);

    // Done!
    Ok(())
}
