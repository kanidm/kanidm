use std::collections::BTreeSet;

use kanidm_proto::oauth2_registration::{
    Command, Cursor, DynamicProfile, GrantPage, Query, Reply, Status,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{ClientError, KanidmClient, KOPID, KVERSION};

/// A committed dynamic grant revocation reported by the answering server.
#[derive(Debug, Serialize)]
pub struct Oauth2RegistrationRevocation {
    pub grants: usize,
    /// Observation time in Unix seconds.
    pub observed_at: u64,
    /// Server operation ID from the response header, when present.
    pub operation_id: Option<Uuid>,
}

impl KanidmClient {
    /// Read the dynamic registration policy for an OAuth2 resource server.
    pub async fn idm_oauth2_registration_status(
        &self,
        resource_server: &str,
    ) -> Result<Status, ClientError> {
        let endpoint = format!("{}/_query", registration_endpoint(resource_server)?);
        let response = self
            .registration_response(&self.client, &endpoint, Query::Status)
            .await?;
        registration_reply(response, |reply, _| match reply {
            Reply::Status(status) => Some(status),
            _ => None,
        })
        .await
    }

    /// Read one page of dynamic registration grants visible to the caller.
    pub async fn idm_oauth2_registration_grants(
        &self,
        resource_server: &str,
        registration: Option<Uuid>,
        person: Option<Uuid>,
        include_inactive: bool,
        after: Option<Cursor>,
        limit: usize,
    ) -> Result<GrantPage, ClientError> {
        let endpoint = format!("{}/_query", registration_endpoint(resource_server)?);
        let query = Query::Grants {
            registration,
            person,
            include_inactive,
            after,
            limit,
        };
        let response = self
            .registration_response(&self.client, &endpoint, query)
            .await?;
        registration_reply(response, |reply, _| match reply {
            Reply::Grants(page) => Some(page),
            _ => None,
        })
        .await
    }

    /// Enable dynamic registration and return the new policy generation.
    pub async fn idm_oauth2_registration_enable(
        &self,
        resource_server: &str,
        allowed_profiles: BTreeSet<DynamicProfile>,
        scopes: BTreeSet<String>,
        eligible: BTreeSet<Uuid>,
    ) -> Result<Uuid, ClientError> {
        self.registration_apply(
            resource_server,
            Command::Enable {
                allowed_profiles,
                scopes,
                eligible,
            },
            None,
        )
        .await
    }

    /// Replace the scope ceiling for the reviewed policy generation. With the `revision` from its
    /// status, the server refuses this if the settings have changed since.
    pub async fn idm_oauth2_registration_set_scopes(
        &self,
        resource_server: &str,
        generation: Uuid,
        revision: Option<Uuid>,
        scopes: BTreeSet<String>,
    ) -> Result<Uuid, ClientError> {
        self.registration_apply(
            resource_server,
            Command::SetScopes {
                generation,
                revision,
                scopes,
            },
            Some(generation),
        )
        .await
    }

    /// Apply eligibility deltas to the reviewed policy generation. With the `revision` from its
    /// status, the server refuses this if the settings have changed since.
    pub async fn idm_oauth2_registration_update_eligible(
        &self,
        resource_server: &str,
        generation: Uuid,
        revision: Option<Uuid>,
        add: BTreeSet<Uuid>,
        remove: BTreeSet<Uuid>,
    ) -> Result<Uuid, ClientError> {
        self.registration_apply(
            resource_server,
            Command::UpdateEligible {
                generation,
                revision,
                add,
                remove,
            },
            Some(generation),
        )
        .await
    }

    /// Disable the reviewed policy generation and end its open grants.
    pub async fn idm_oauth2_registration_disable(
        &self,
        resource_server: &str,
        generation: Uuid,
    ) -> Result<Oauth2RegistrationRevocation, ClientError> {
        self.registration_revocation(resource_server, Command::Disable { generation })
            .await
    }

    /// End the open grants of a registration if they match the reviewed set.
    pub async fn idm_oauth2_registration_revoke(
        &self,
        resource_server: &str,
        registration: Uuid,
        reviewed: BTreeSet<Uuid>,
    ) -> Result<Oauth2RegistrationRevocation, ClientError> {
        let reviewed_count = reviewed.len();
        let outcome = self
            .registration_revocation(
                resource_server,
                Command::RevokeRegistration {
                    registration,
                    reviewed,
                },
            )
            .await?;
        if outcome.grants != 0 && outcome.grants != reviewed_count {
            return Err(unexpected_registration_reply(outcome.operation_id));
        }
        Ok(outcome)
    }

    async fn registration_apply(
        &self,
        resource_server: &str,
        command: Command,
        expected_generation: Option<Uuid>,
    ) -> Result<Uuid, ClientError> {
        let response = self.registration_mutate(resource_server, command).await?;
        registration_reply(response, |reply, _| match reply {
            Reply::Applied {
                generation: Some(generation),
            } if expected_generation.is_none_or(|expected| expected == generation) => {
                Some(generation)
            }
            _ => None,
        })
        .await
    }

    async fn registration_revocation(
        &self,
        resource_server: &str,
        command: Command,
    ) -> Result<Oauth2RegistrationRevocation, ClientError> {
        let response = self.registration_mutate(resource_server, command).await?;
        registration_reply(response, |reply, operation_id| match reply {
            Reply::Revoked {
                grants,
                observed_at,
            } => Some(Oauth2RegistrationRevocation {
                grants,
                observed_at,
                operation_id,
            }),
            _ => None,
        })
        .await
    }

    async fn registration_mutate(
        &self,
        resource_server: &str,
        command: Command,
    ) -> Result<reqwest::Response, ClientError> {
        let endpoint = registration_endpoint(resource_server)?;

        // A DCR command may already have committed when a redirect or error is received.
        let client = self
            .registration_mutation_client
            .get_or_try_init(|| async {
                self.builder
                    .http_client_builder(&self.client_cookies)
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .build()
                    .map_err(ClientError::Transport)
            })
            .await?;

        self.registration_response(client, &endpoint, command).await
    }

    async fn registration_response<R: Serialize>(
        &self,
        client: &reqwest::Client,
        endpoint: &str,
        request: R,
    ) -> Result<reqwest::Response, ClientError> {
        let response = self.send_post_request(client, endpoint, request).await?;
        let opid = self.get_kopid_from_response(&response);
        if response.status().is_redirection() {
            return Err(ClientError::Http(response.status(), None, opid));
        }
        // Intermediaries may return an HTTP error without a Kanidm version header.
        if response.status().is_success() || response.headers().contains_key(KVERSION) {
            self.expect_version(&response).await;
        }
        self.ok_or_clienterror(&opid, response).await
    }
}

fn registration_endpoint(resource_server: &str) -> Result<String, ClientError> {
    if matches!(resource_server, "" | "." | "..") {
        return Err(ClientError::InvalidRequest(
            "Expected an OAuth2 resource server name or UUID".into(),
        ));
    }
    let resource_server = urlencoding::encode(resource_server);
    Ok(format!("/v1/oauth2/{resource_server}/_registration"))
}

async fn registration_reply<T>(
    response: reqwest::Response,
    select: impl FnOnce(Reply, Option<Uuid>) -> Option<T>,
) -> Result<T, ClientError> {
    let operation_id = response
        .headers()
        .get(KOPID)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value).ok());
    // Unexpected variants and decoder errors may contain credential material.
    response
        .json()
        .await
        .ok()
        .and_then(|reply| select(reply, operation_id))
        .ok_or_else(|| unexpected_registration_reply(operation_id))
}

fn unexpected_registration_reply(operation_id: Option<Uuid>) -> ClientError {
    let message = "Unexpected dynamic registration administration response";
    ClientError::InvalidResponseFormat(match operation_id {
        Some(id) => format!("{message} (operation ID {id})"),
        None => message.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_endpoint_encodes_the_resource_server_as_one_path_segment() {
        let path = registration_endpoint("service/../other%2f?param#frag").unwrap();
        let base = url::Url::parse("https://kanidm.example.com").unwrap();
        let url = base.join(&path).unwrap();
        assert_eq!(
            url.path(),
            "/v1/oauth2/service%2F..%2Fother%252f%3Fparam%23frag/_registration"
        );
        assert!(url.query().is_none());
        assert!(url.fragment().is_none());
        for invalid in ["", ".", ".."] {
            assert!(registration_endpoint(invalid).is_err());
        }
    }

    #[tokio::test]
    async fn registration_reply_redacts_unexpected_or_malformed_credentials() {
        let operation_id = "ac126151-bbb8-491d-bbac-4c097e4fedc6";
        for body in [
            r#"{"introspection_credential":{"client_id":"test-credential","secret":"test-secret"}}"#,
            r#""test-secret""#,
        ] {
            let response = http::Response::builder()
                .header(KOPID, operation_id)
                .body(body)
                .unwrap();
            let error =
                registration_reply(reqwest::Response::from(response), |reply, _| match reply {
                    Reply::Status(status) => Some(status),
                    _ => None,
                })
                .await
                .unwrap_err();
            assert!(matches!(&error, ClientError::InvalidResponseFormat(_)));
            let error = format!("{error:?}");
            assert!(error.contains(operation_id));
            assert!(!error.contains("test-credential"));
            assert!(!error.contains("test-secret"));
        }
    }
}
