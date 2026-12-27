use super::{
    errors::WebError, extractors::VerifiedClientInformation, middleware::KOpId, ServerState,
};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use kanidm_proto::{
    internal::OperationError,
    scim_outbound::{Destinations, Mutation, Query, Reply},
};
use uuid::Uuid;

fn error(err: OperationError) -> Response {
    match err {
        OperationError::InvalidState => (StatusCode::CONFLICT, Json(err)).into_response(),
        OperationError::InvalidValueState => (StatusCode::BAD_REQUEST, Json(err)).into_response(),
        _ => WebError::from(err).into_response(),
    }
}

fn decode<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, OperationError> {
    // Never reflect a decoder error from a credential-bearing request.
    body.map(|Json(payload)| payload)
        .map_err(|_| OperationError::InvalidValueState)
}

pub(super) async fn list(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(auth): VerifiedClientInformation,
) -> Result<Json<Destinations>, Response> {
    state
        .qe_r_ref
        .outbound_list(auth, kopid.eventid)
        .await
        .map(Json)
        .map_err(error)
}

pub(super) async fn query(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(auth): VerifiedClientInformation,
    Path(destination): Path<Uuid>,
    body: Result<Json<Query>, JsonRejection>,
) -> Result<Json<Reply>, Response> {
    let query = decode(body).map_err(error)?;
    state
        .qe_r_ref
        .outbound_query(auth, kopid.eventid, destination, query)
        .await
        .map(Json)
        .map_err(error)
}

pub(super) async fn mutate(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(auth): VerifiedClientInformation,
    body: Result<Json<Mutation>, JsonRejection>,
) -> Result<Json<Reply>, Response> {
    let request = decode(body).map_err(error)?;
    state
        .qe_w_ref
        .outbound_mutate(auth, kopid.eventid, request)
        .await
        .map(Json)
        .map_err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_credential_error_is_redacted() {
        let invalid = br#"{"command":{"set_credential":{"revision":"synthetic-secret","token":"synthetic-only"}}}"#;
        assert!(matches!(
            decode(Json::<Mutation>::from_bytes(invalid)),
            Err(OperationError::InvalidValueState)
        ));
    }

    #[test]
    fn activation_requires_explicit_isolation_confirmation() {
        let id = Uuid::new_v4();
        let mut request = serde_json::json!({
            "destination": id,
            "command": {"activate": {"revision": id, "generation": id}}
        });
        assert!(serde_json::from_value::<Mutation>(request.clone()).is_err());
        request["command"]["activate"]["previous_writer_isolated"] = true.into();
        assert!(serde_json::from_value::<Mutation>(request).is_ok());
    }

    #[test]
    fn enable_requires_revision_and_generation() {
        let mut request = serde_json::json!({
            "destination": Uuid::new_v4(),
            "command": {"enable": {"revision": Uuid::new_v4()}}
        });
        assert!(serde_json::from_value::<Mutation>(request.clone()).is_err());
        request["command"]["enable"]["generation"] = serde_json::json!(Uuid::new_v4());
        assert!(serde_json::from_value::<Mutation>(request.clone()).is_ok());
        request["command"]["enable"]["revision"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Mutation>(request).is_err());
    }

    #[test]
    fn recovery_requires_destination_bound_review_and_both_acknowledgements() {
        let id = Uuid::new_v4();
        let review = serde_json::json!({
            "destination": id, "revision": id, "generation": id,
            "evidence": "opaque-synthetic-evidence", "unresolved": 0,
        });
        let mut request = serde_json::json!({
            "destination": id,
            "command": {"finish_recovery": {"review": review}},
        });
        assert!(serde_json::from_value::<Mutation>(request.clone()).is_err());
        request["command"]["finish_recovery"]["previous_writer_isolated"] = true.into();
        assert!(serde_json::from_value::<Mutation>(request.clone()).is_err());
        request["command"]["finish_recovery"]["inflight_work_accounted_for"] = true.into();
        assert!(serde_json::from_value::<Mutation>(request.clone()).is_ok());
        request["command"]["finish_recovery"]["review"]["destination"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Mutation>(request).is_err());
    }

    #[test]
    fn administration_http_errors() {
        for (err, code) in [
            (OperationError::InvalidState, StatusCode::CONFLICT),
            (OperationError::InvalidValueState, StatusCode::BAD_REQUEST),
            (OperationError::AccessDenied, StatusCode::FORBIDDEN),
            (OperationError::SessionExpired, StatusCode::UNAUTHORIZED),
        ] {
            assert_eq!(error(err).status(), code);
        }
    }
}
