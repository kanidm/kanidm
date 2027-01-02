//! Where we hide the error handling widgets
//!

use axum::{
    http::{header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};

use hyper::header::WWW_AUTHENTICATE;
use kanidm_proto::oauth2::ErrorResponse;
use kanidmd_lib::idm::oauth2::Oauth2Error;
use utoipa::ToSchema;

use kanidm_proto::internal::{OperationError, PluginError};

/// The web app's top level error type, this takes an `OperationError` and converts it into a HTTP response.
#[derive(Debug, ToSchema)]
pub enum WebError {
    /// Something went wrong when doing things.
    OperationError(OperationError),
    InternalServerError(String),
    #[schema(value_type=Object)]
    OAuth2(Oauth2Error),
    /// The request can't be performed in the current state, such as after a credential update
    /// session has ended.
    Conflict(OperationError),
}

impl From<OperationError> for WebError {
    fn from(inner: OperationError) -> Self {
        WebError::OperationError(inner)
    }
}

impl From<Oauth2Error> for WebError {
    fn from(inner: Oauth2Error) -> Self {
        WebError::OAuth2(inner)
    }
}

impl WebError {
    pub(crate) fn response_with_access_control_origin_header(self) -> Response {
        let mut res = self.into_response();
        res.headers_mut().insert(
            ACCESS_CONTROL_ALLOW_ORIGIN,
            #[allow(clippy::expect_used)]
            HeaderValue::from_str("*").expect("Header generation failed, this is weird."),
        );
        res
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        match self {
            WebError::OAuth2(error) => match error {
                Oauth2Error::AuthenticationRequired => (
                    StatusCode::UNAUTHORIZED,
                    [
                        (WWW_AUTHENTICATE, "Bearer"),
                        (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                )
                    .into_response(),
                Oauth2Error::TemporarilyUnavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                    Json(ErrorResponse {
                        error: error.to_string(),
                        ..Default::default()
                    }),
                )
                    .into_response(),
                Oauth2Error::InvalidToken => (
                    StatusCode::UNAUTHORIZED,
                    [
                        (WWW_AUTHENTICATE, "Bearer"),
                        (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                    Json(ErrorResponse {
                        error: error.to_string(),
                        ..Default::default()
                    }),
                )
                    .into_response(),
                _ => (
                    StatusCode::BAD_REQUEST,
                    [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                    Json(ErrorResponse {
                        error: error.to_string(),
                        ..Default::default()
                    }),
                )
                    .into_response(),
            },
            WebError::InternalServerError(inner) => {
                (StatusCode::INTERNAL_SERVER_ERROR, inner).into_response()
            }
            WebError::Conflict(inner) => (StatusCode::CONFLICT, Json(inner)).into_response(),
            WebError::OperationError(OperationError::AttributeUniqueness(attrs)) => (
                StatusCode::CONFLICT,
                Json(serde_json::json!( {
                    "error" : "Attribute uniqueness error",
                    "conflicting_attributes": &attrs
                })),
            )
                .into_response(),
            WebError::OperationError(inner) => {
                let (code, headers) = match &inner {
                    OperationError::TemporarilyUnavailable => {
                        (StatusCode::SERVICE_UNAVAILABLE, None)
                    }
                    OperationError::NotAuthenticated | OperationError::SessionExpired => {
                        // https://datatracker.ietf.org/doc/html/rfc7235#section-4.1
                        (
                            StatusCode::UNAUTHORIZED,
                            Some([("WWW-Authenticate", "Bearer"); 1]),
                        )
                    }
                    OperationError::SystemProtectedObject
                    | OperationError::AccessDenied
                    | OperationError::NotAuthorised
                    | OperationError::AS0001FeatureDisabled
                    | OperationError::AS0002FeatureDisabled
                    | OperationError::AS0003FeatureDisabled => (StatusCode::FORBIDDEN, None),

                    // A credential reset link that is not known here. It may not have been
                    // replicated yet.
                    OperationError::Wait(_) | OperationError::NoMatchingEntries => {
                        (StatusCode::NOT_FOUND, None)
                    }
                    OperationError::CU0004SessionInconsistent
                    | OperationError::CU0005IntentTokenConflict
                    | OperationError::CU0006IntentTokenInvalidated
                    | OperationError::CU0011CredentialsChanged
                    | OperationError::DuplicateLabel
                    | OperationError::DuplicateKey => (StatusCode::CONFLICT, None),
                    OperationError::PasswordQuality(_)
                    | OperationError::EmptyRequest
                    | OperationError::InvalidAttribute(_)
                    | OperationError::InvalidAttributeName(_)
                    | OperationError::InvalidBranding { .. }
                    | OperationError::SchemaViolation(_)
                    | OperationError::InvalidLabel
                    | OperationError::CU0001WebauthnAttestationNotTrusted
                    | OperationError::CU0002WebauthnRegistrationError
                    | OperationError::CU0003WebauthnUserNotVerified
                    | OperationError::Plugin(PluginError::ReferentialIntegrity(_))
                    | OperationError::ResourceLimit
                    | OperationError::SC0003MailSyntaxInvalid
                    | OperationError::SC0005BoolSyntaxInvalid
                    | OperationError::SC0006Uint32SyntaxInvalid
                    | OperationError::SC0007UrlSyntaxInvalid
                    | OperationError::SC0010DateTimeSyntaxInvalid
                    | OperationError::SC0016InameSyntaxInvalid
                    | OperationError::SC0026Utf8SyntaxInvalid
                    | OperationError::SC0027ClassSetInvalid
                    | OperationError::SC0029PaginationOutOfBounds
                    | OperationError::SC0035AsymmetricAlgSyntaxInvalid
                    | OperationError::VL0001ValueSshPublicKeyString => {
                        (StatusCode::BAD_REQUEST, None)
                    }
                    _ => (StatusCode::INTERNAL_SERVER_ERROR, None),
                };

                match headers {
                    Some(headers) => (code, headers, Json(inner)).into_response(),
                    None => (code, Json(inner)).into_response(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use kanidm_proto::attribute::Attribute;

    #[tokio::test]
    async fn temporary_error_mapping_preserves_status_body_and_headers() {
        use super::*;
        for (error, expected) in [
            (
                WebError::OAuth2(Oauth2Error::TemporarilyUnavailable),
                serde_json::to_value(ErrorResponse {
                    error: "temporarily_unavailable".to_string(),
                    ..Default::default()
                })
                .unwrap(),
            ),
            (
                WebError::OperationError(OperationError::TemporarilyUnavailable),
                serde_json::json!("temporarilyunavailable"),
            ),
        ] {
            let response = error.into_response();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
            assert!(!response.headers().contains_key(hyper::header::RETRY_AFTER));
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json, expected);
        }
        assert_eq!(
            WebError::OperationError(OperationError::NotAuthenticated)
                .into_response()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            WebError::OperationError(OperationError::AccessDenied)
                .into_response()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn test_attributeuniqueness_error_response() {
        use super::*;
        use axum::response::IntoResponse;

        let err =
            WebError::OperationError(OperationError::AttributeUniqueness(vec![Attribute::Uuid]));
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
}
