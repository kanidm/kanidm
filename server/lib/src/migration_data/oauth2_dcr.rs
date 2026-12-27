//! Compiled schema for dynamic client registration and authenticated introspection at domain
//! level 1.14. Deploy binaries supporting this schema on every replica before enabling policies.
//!
//! Both policies are separate entries that refer to their resource server. A replication merge of
//! concurrent changes can therefore never make the resource server itself invalid, which would
//! also affect its manually configured clients.
use crate::prelude::*;

/// A registration policy is also its dedicated key object. Its UUID is the generation. Enabling
/// always creates a new entry, so an earlier generation can never become valid again.
pub(crate) const REGISTRATION: &str = "oauth2_dynamic_registration";
pub(crate) const ELIGIBLE: &str = "oauth2_dcr_eligible";
pub(crate) const PROFILES: &str = "oauth2_dcr_profiles";
pub(crate) const SCOPE: &str = "oauth2_dcr_scope";
/// Internal person state, independent of locally known grants.
pub(crate) const ELIGIBILITY_STATE: &str = "oauth2_dcr_eligibility_state";
/// Once this is present, nothing removes it. Deletion alone isn't final, because a concurrent
/// change on another replica can write the classes again and so undo it.
pub(crate) const DISABLED: &str = "oauth2_dcr_disabled";
/// Limits the keys that the current one replaced to verification. Like the other key actions, this
/// is never stored.
pub(crate) const KEY_ACTION_RETAIN: &str = "oauth2_dcr_key_action_retain";

/// While this entry exists, introspection for its resource server requires authentication.
pub(crate) const INTROSPECTION: &str = "oauth2_introspection_policy";
/// The SHA-256 of the credential. Without it, nobody can introspect.
pub(crate) const INTROSPECTION_SECRET: &str = "oauth2_introspection_secret";

pub(crate) fn attributes() -> [SchemaAttribute; 7] {
    [
        SchemaAttribute {
            name: PROFILES.into(),
            uuid: uuid!("7036c68a-b1af-4f5d-93b1-065b30c810eb"),
            description: "Immutable allowed dynamic registration profiles".into(),
            multivalue: true,
            syntax: SyntaxType::Utf8StringInsensitiveN,
            ..Default::default()
        },
        SchemaAttribute {
            name: ELIGIBILITY_STATE.into(),
            uuid: uuid!("134fe515-a7d0-4ac4-a8b0-7a975e63a9d1"),
            description: "Durable per-policy effective eligibility observations and losses".into(),
            syntax: SyntaxType::Oauth2DcrState,
            ..Default::default()
        },
        SchemaAttribute {
            name: ELIGIBLE.into(),
            uuid: uuid!("6b1f0b52-2f0e-4c39-8f0d-6c7f1e2a9d34"),
            description: "Persons and groups that may authorise dynamically registered clients"
                .into(),
            multivalue: true,
            // The other reference type can only hold a single value.
            syntax: SyntaxType::ReferenceUuidN,
            ..Default::default()
        },
        SchemaAttribute {
            name: SCOPE.into(),
            uuid: uuid!("c84d2a17-93e6-4b7a-b1c5-2e5a80f6d419"),
            description: "Scopes that dynamically registered clients may request".into(),
            multivalue: true,
            syntax: SyntaxType::OauthScope,
            ..Default::default()
        },
        SchemaAttribute {
            name: DISABLED.into(),
            uuid: uuid!("71c9e0ab-5b36-4e8f-a0d4-93f27c1b6e58"),
            description: "This dynamic registration policy has permanently ended".into(),
            syntax: SyntaxType::Boolean,
            ..Default::default()
        },
        SchemaAttribute {
            name: KEY_ACTION_RETAIN.into(),
            uuid: uuid!("d95b7f24-0c83-4a61-b7e9-5f1a3d8c2e40"),
            description: "Limit replaced dynamic registration keys to verification".into(),
            phantom: true,
            syntax: SyntaxType::Boolean,
            ..Default::default()
        },
        SchemaAttribute {
            name: INTROSPECTION_SECRET.into(),
            uuid: uuid!("0f7a5c0e-5d0b-4f0c-9a53-0d1f4b8c7e61"),
            description: "Digest of the credential for OAuth2 token introspection".into(),
            syntax: SyntaxType::SecretUtf8String,
            ..Default::default()
        },
    ]
}

pub(crate) fn classes() -> [SchemaClass; 2] {
    [
        SchemaClass {
            name: REGISTRATION.into(),
            uuid: uuid!("a2e9d6f3-7b48-4d15-8c02-f91b3e5d7a06"),
            description: "OAuth2 dynamic client registration policy of a resource server".into(),
            systemmust: vec![Attribute::Refers],
            systemmay: vec![
                ELIGIBLE.into(),
                SCOPE.into(),
                DISABLED.into(),
                PROFILES.into(),
            ],
            systemsupplements: vec![EntryClass::KeyObject.into()],
            ..Default::default()
        },
        SchemaClass {
            name: INTROSPECTION.into(),
            uuid: uuid!("3d5be0a8-41f6-4a0e-9c1b-7e2f60d9b853"),
            description: "OAuth2 token introspection policy of a resource server".into(),
            systemmust: vec![Attribute::Refers],
            systemmay: vec![INTROSPECTION_SECRET.into()],
            ..Default::default()
        },
    ]
}

/// Extend Person directly so internal eligibility writes do not have to change its classes.
pub(crate) fn extend_classes(compiled: &mut Vec<SchemaClass>) -> Result<(), OperationError> {
    let person = compiled
        .iter_mut()
        .find(|class| class.name == EntryClass::Person.as_str())
        .ok_or_else(|| {
            OperationError::InvalidSchemaState("compiled schema is missing the person class".into())
        })?;
    person.systemmay.push(ELIGIBILITY_STATE.into());
    compiled.extend(classes());
    Ok(())
}
