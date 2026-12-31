use super::*;
use crate::{be::dbvalue::DbValueOauth2Session, value::OAuth2DynamicProfile};

fn session(
    profile: Option<DynamicProfile>,
    binding: Option<OAuth2ProofBinding>,
    pending: bool,
) -> OAuth2Session {
    OAuth2Session {
        parent: Some(SAM),
        state: SessionState::ExpiresAt(OffsetDateTime::UNIX_EPOCH + 10 * HOUR),
        issued_at: OffsetDateTime::UNIX_EPOCH + HOUR,
        rs_uuid: SERVICE,
        dynamic: Some(Box::new(OAuth2DynamicGrant {
            resource: None,
            profile: profile.map(|profile| OAuth2DynamicProfile {
                registration_format: 2,
                profile,
            }),
            eligibility: Some(BTreeMap::new()),
            binding,
            writer: Some(ADMIN),
            client_digest: digest("client"),
            registration: SAM,
            generation: STAFF,
            key_id: "key".into(),
            authorised_at: OffsetDateTime::UNIX_EPOCH + HOUR,
            scopes: scopes("read"),
            label: None,
            pending,
        })),
        rotated_from: None,
        current_refresh: None,
        authorised_at: None,
    }
}

fn encoded(session: OAuth2Session) -> DbValueOauth2Session {
    let DbValueSetV2::Oauth2Session(mut values) =
        ValueSetOauth2Session::new(SAM, session).to_db_valueset_v2()
    else {
        panic!("sessions expected")
    };
    values.pop().unwrap()
}

#[test]
fn new_profile_storage_requires_provenance_and_preserves_historical_format() {
    for (profile, binding, pending) in [
        (DynamicProfile::Interactive, None, true),
        (DynamicProfile::Interactive, None, false),
        (
            DynamicProfile::BackgroundDpop,
            Some(OAuth2ProofBinding {
                jkt: None,
                deadline: 7200,
            }),
            true,
        ),
        (
            DynamicProfile::BackgroundDpop,
            Some(OAuth2ProofBinding {
                jkt: Some([7; 32]),
                deadline: 7200,
            }),
            false,
        ),
    ] {
        let original = session(Some(profile), binding, pending);
        let stored = encoded(original.clone());
        assert!(matches!(&stored, DbValueOauth2Session::V5 { .. }));
        let json = serde_json::to_value(&stored).unwrap();
        let restored =
            ValueSetOauth2Session::from_dbvs2(vec![serde_json::from_value(json.clone()).unwrap()])
                .unwrap();
        assert_eq!(
            restored.as_oauth2session_map().unwrap().get(&SAM),
            Some(&original)
        );
        for field in ["f", "d"] {
            let mut damaged = json.clone();
            damaged["V5"].as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<DbValueOauth2Session>(damaged).is_err());
        }
        for field in ["registration_format", "profile"] {
            let mut damaged = json.clone();
            damaged["V5"]["f"].as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<DbValueOauth2Session>(damaged).is_err());
        }
        let mut damaged = json.clone();
        damaged["V5"]["f"]["profile"] = serde_json::json!("unknown");
        assert!(serde_json::from_value::<DbValueOauth2Session>(damaged).is_err());
        let mut damaged = json;
        damaged["V5"]["f"]["registration_format"] = serde_json::json!(1);
        let decoded = serde_json::from_value(damaged).unwrap();
        assert!(ValueSetOauth2Session::from_dbvs2(vec![decoded])
            .unwrap()
            .as_oauth2session_map()
            .unwrap()
            .is_empty());
    }
    let old = session(None, None, true);
    let stored = encoded(old.clone());
    assert!(matches!(&stored, DbValueOauth2Session::V4 { .. }));
    assert_eq!(
        ValueSetOauth2Session::from_dbvs2(vec![stored])
            .unwrap()
            .as_oauth2session_map()
            .unwrap()
            .get(&SAM),
        Some(&old)
    );
}

#[test]
fn resource_grant_round_trips_through_database_format() {
    let mut original = session(Some(DynamicProfile::Interactive), None, false);
    let resource = "https://mail.example.com/tenant-a?name=Example%2fTest";
    original.dynamic.as_mut().unwrap().resource = ResourceSet::new([resource.to_string()]);
    let json = serde_json::to_value(encoded(original.clone())).unwrap();
    assert_eq!(json["V5"]["d"]["t"], resource);
    let stored = serde_json::from_value(json).unwrap();
    let restored = ValueSetOauth2Session::from_dbvs2(vec![stored]).unwrap();
    assert_eq!(
        restored.as_oauth2session_map().unwrap().get(&SAM),
        Some(&original)
    );
}

#[test]
fn grant_for_several_resources_round_trips_through_database_format() {
    let mut original = session(Some(DynamicProfile::Interactive), None, false);
    let resources = ["https://mail.example.com/jmap", "mail.example.com"];
    original.dynamic.as_mut().unwrap().resource = ResourceSet::new(resources.map(str::to_string));
    let json = serde_json::to_value(encoded(original.clone())).unwrap();
    assert!(json["V5"]["d"].get("t").is_none());
    assert_eq!(json["V5"]["d"]["ts"], serde_json::json!(resources));
    let stored = serde_json::from_value(json).unwrap();
    let restored = ValueSetOauth2Session::from_dbvs2(vec![stored]).unwrap();
    assert_eq!(
        restored.as_oauth2session_map().unwrap().get(&SAM),
        Some(&original)
    );
}

#[test]
fn profile_storage_denies_inconsistent_binding_and_independent_code_requirements() {
    let interactive = Some(OAuth2DynamicProfile {
        registration_format: 2,
        profile: DynamicProfile::Interactive,
    });
    let background = Some(OAuth2DynamicProfile {
        registration_format: 2,
        profile: DynamicProfile::BackgroundDpop,
    });
    let pending_binding = Some(OAuth2ProofBinding {
        jkt: None,
        deadline: 7200,
    });
    let exact_binding = Some(OAuth2ProofBinding {
        jkt: Some([7; 32]),
        deadline: 7200,
    });
    for proof in [
        CodeProof::None,
        CodeProof::AnyKey,
        CodeProof::ExactKey([7; 32]),
    ] {
        assert!(code_proof_valid(interactive, Some(proof), None, true));
        assert!(!code_proof_valid(
            interactive,
            Some(proof),
            pending_binding,
            true
        ));
    }
    assert!(!code_proof_valid(interactive, None, None, true));
    assert!(!code_proof_valid(None, Some(CodeProof::None), None, true));
    assert!(!code_proof_valid(
        background,
        Some(CodeProof::None),
        pending_binding,
        true
    ));
    assert!(code_proof_valid(
        background,
        Some(CodeProof::AnyKey),
        pending_binding,
        true
    ));
    assert!(code_proof_valid(
        background,
        Some(CodeProof::ExactKey([7; 32])),
        exact_binding,
        true
    ));
    assert!(!code_proof_valid(
        background,
        Some(CodeProof::ExactKey([8; 32])),
        exact_binding,
        true
    ));
    assert!(!code_proof_valid(
        background,
        Some(CodeProof::AnyKey),
        None,
        true
    ));
    for inconsistent in [
        session(Some(DynamicProfile::Interactive), exact_binding, false),
        session(Some(DynamicProfile::BackgroundDpop), None, true),
        session(Some(DynamicProfile::BackgroundDpop), pending_binding, false),
    ] {
        let restored = ValueSetOauth2Session::from_dbvs2(vec![encoded(inconsistent)]).unwrap();
        assert!(restored.as_oauth2session_map().unwrap().is_empty());
    }
}
