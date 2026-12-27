//! What a provider's response shows, from the body and headers that it sent.
//!
//! Everything here comes from the provider, so nothing is trusted to be valid. Text that the
//! provider wrote for people, such as `detail`, is dropped because it can contain personal data.

use kanidm_proto::scim_outbound::EmailMode;
use reqwest::header::{HeaderMap, HeaderName, DATE, RETRY_AFTER};
use serde::{
    de::{Error, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{Map, Value};
use std::{fmt, time::Duration};
use time::{
    format_description::well_known::{Rfc2822, Rfc3339},
    OffsetDateTime,
};

/// Longer identifiers and entity tags are not usable, because a writer has to store them.
pub(super) const MAX_IDENTIFIER: usize = 2048;
const MAX_SCIM_TYPE: usize = 64;

/// Whether a server that decodes separators first could resolve this path to a different parent.
pub(super) fn has_dot_segments(path: &str) -> bool {
    path.to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .split(['/', '\\'])
        .any(|segment| segment == "." || segment == "..")
}

/// Whether two logins or email values are the same. SCIM ignores their case. This doesn't apply
/// any other Unicode normalisation, so a provider that does can cause a hold.
pub(super) fn same_ignoring_case(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}

/// The provider's opaque identifier for a User. It can always be one segment of a URL's path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProviderId(String);

impl ProviderId {
    /// Returns nothing if a URL with this identifier could mean another resource.
    pub fn new(id: &str) -> Option<Self> {
        // The URL parser skips dot segments and some control characters instead of encoding them.
        let usable = !id.is_empty()
            && id.len() <= MAX_IDENTIFIER
            && !id.chars().any(char::is_control)
            && !has_dot_segments(id);
        usable.then(|| ProviderId(id.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Exactly one entity tag. In `If-Match`, `*` or a list could match a version that nobody read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityTag(String);

impl EntityTag {
    pub fn new(value: &str) -> Option<Self> {
        let opaque = value.strip_prefix("W/").unwrap_or(value);
        let valid = value.len() <= MAX_IDENTIFIER
            && opaque
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .is_some_and(|tag| tag.bytes().all(|byte| matches!(byte, 0x21 | 0x23..=0x7e)));
        valid.then(|| EntityTag(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A User as the provider returned it.
#[derive(Clone, PartialEq, Eq)]
pub struct ObservedUser {
    pub id: ProviderId,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    pub active: Option<bool>,
    /// Every value in `emails`. A provider can include one that it derived from the login.
    pub emails: Vec<String>,
    /// `meta.created` in seconds since the epoch by the provider's clock, if it is usable.
    pub created: Option<i64>,
}

pub(super) struct ParsedUser {
    pub user: ObservedUser,
    pub aliases_compatible: bool,
}

/// This omits everything that can identify a person.
impl fmt::Debug for ObservedUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedUser")
            .field("id", &self.id)
            .field("active", &self.active)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl ObservedUser {
    /// This expects the result of [`parse_json`]. Preserve strict identity parsing. A User with
    /// unusable alias evidence can still be identified for recovery or suspension.
    pub(super) fn parse(value: &Value, email_mode: Option<EmailMode>) -> Option<ParsedUser> {
        let user_name = optional_text(value, "username")??;
        let (emails, aliases_compatible) = match email_mode {
            Some(EmailMode::ManagedAliases) => match routed_emails(value, &user_name) {
                Some(emails) => (emails, true),
                None => (Vec::new(), false),
            },
            Some(EmailMode::Contacts) => (Vec::new(), true),
            None => (email_values(value)?, true),
        };
        let user = ObservedUser {
            id: ProviderId::new(value.get("id")?.as_str()?)?,
            external_id: optional_text(value, "externalid")?,
            user_name,
            display_name: optional_text(value, "displayname")?,
            active: match value.get("active") {
                None | Some(Value::Null) => None,
                Some(active) => Some(active.as_bool()?),
            },
            emails,
            created: value
                .get("meta")
                .and_then(|meta| meta.get("created")?.as_str())
                .and_then(|created| OffsetDateTime::parse(created, &Rfc3339).ok())
                .map(OffsetDateTime::unix_timestamp),
        };
        Some(ParsedUser {
            user,
            aliases_compatible,
        })
    }
}

fn email_values(value: &Value) -> Option<Vec<String>> {
    match value.get("emails") {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(emails)) => emails
            .iter()
            .filter_map(|email| match email {
                Value::Object(_) => match optional_text(email, "value") {
                    Some(None) => None,
                    value => Some(value.flatten()),
                },
                _ => Some(None),
            })
            .collect(),
        Some(_) => None,
    }
}

/// Routing requires the complete email array, including proof that it is empty when no values
/// are present. A routed-alias provider can echo the login as its primary email.
fn routed_emails(value: &Value, user_name: &str) -> Option<Vec<String>> {
    let mut emails = value
        .get("emails")?
        .as_array()?
        .iter()
        .map(|email| {
            let address = email.get("value")?.as_str()?;
            let supported = match email.get("primary") {
                None | Some(Value::Null | Value::Bool(false)) => true,
                Some(Value::Bool(true)) => same_ignoring_case(address, user_name),
                _ => false,
            };
            (supported && !address.trim().is_empty()).then(|| address.to_string())
        })
        .collect::<Option<Vec<_>>>()?;
    // SCIM gives no ordering guarantee. Keep the exact spellings and duplicate entries.
    emails.sort_unstable();
    Some(emails)
}

/// Text that may be missing. The outer option is empty if the attribute isn't text.
fn optional_text(value: &Value, name: &str) -> Option<Option<String>> {
    match value.get(name) {
        None | Some(Value::Null) => Some(None),
        Some(text) => Some(Some(text.as_str()?.to_string())),
    }
}

/// A response that isn't a success. It never contains the provider's own description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorResponse {
    pub status: u16,
    /// The `scimType`, if it looks like one.
    pub scim_type: Option<String>,
    /// How many seconds the provider asked the client to wait, rounded up.
    pub retry_after: Option<u64>,
}

impl ErrorResponse {
    pub(super) fn parse(
        status: u16,
        headers: &HeaderMap,
        body: Option<&Value>,
        now: OffsetDateTime,
    ) -> Self {
        ErrorResponse {
            status,
            scim_type: body
                .and_then(|body| body.get("scimtype")?.as_str())
                .filter(|scim_type| {
                    scim_type.len() <= MAX_SCIM_TYPE
                        && scim_type.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
                .map(str::to_string),
            retry_after: single_header(headers, &RETRY_AFTER)
                .and_then(|value| parse_retry_after(value, now)),
        }
    }
}

/// The value of a header that appears exactly once.
pub(super) fn single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

/// The `Date` header, in seconds since the epoch.
pub(super) fn parse_date(headers: &HeaderMap) -> Option<i64> {
    OffsetDateTime::parse(single_header(headers, &DATE)?, &Rfc2822)
        .ok()
        .map(OffsetDateTime::unix_timestamp)
}

/// `Retry-After` is a number of seconds or an HTTP date. This rounds up, so that it never ends
/// early.
fn parse_retry_after(value: &str, now: OffsetDateTime) -> Option<u64> {
    value.parse().ok().or_else(|| {
        let date = OffsetDateTime::parse(value, &Rfc2822).ok()?;
        let wait = date - now + Duration::from_nanos(999_999_999);
        Some(wait.whole_seconds().try_into().unwrap_or(0))
    })
}

/// Parse JSON and make attribute names lower case, because SCIM ignores their case. Values stay
/// the same.
///
/// A name that an object repeats is ambiguous, whether or not the case differs. The provider and
/// this client could then read different values, so the whole document is invalid.
pub(super) fn parse_json(body: &[u8]) -> Option<Value> {
    serde_json::from_slice(body)
        .ok()
        .map(|Unambiguous(value)| value)
}

/// `Value` itself keeps the last of several equal names without an error.
struct Unambiguous(Value);

impl<'de> Deserialize<'de> for Unambiguous {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(UnambiguousVisitor)
            .map(Unambiguous)
    }
}

struct UnambiguousVisitor;

impl<'de> Visitor<'de> for UnambiguousVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without repeated names")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Unambiguous(value)) = seq.next_element()? {
            values.push(value);
        }
        Ok(values.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut attributes = Map::new();
        while let Some((name, Unambiguous(value))) = map.next_entry::<String, _>()? {
            if attributes
                .insert(name.to_ascii_lowercase(), value)
                .is_some()
            {
                // The name could be personal data in an extension, so it isn't reported.
                return Err(A::Error::custom("repeated name"));
            }
        }
        Ok(attributes.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;
    use serde_json::json;

    #[test]
    fn repeated_names_are_invalid() {
        for ambiguous in [
            r#"{"id": "1", "id": "1"}"#,
            r#"{"id": "1", "ID": "2"}"#,
            r#"{"id": "1", "id": "2"}"#,
            r#"{"meta": {"created": null, "Created": null}}"#,
            r#"[{"a": [{"b": 1, "B": 1}]}]"#,
        ] {
            assert_eq!(parse_json(ambiguous.as_bytes()), None, "{ambiguous}");
        }
        for invalid in ["", "{", "{} {}", "<html></html>"] {
            assert_eq!(parse_json(invalid.as_bytes()), None, "{invalid}");
        }
        assert_eq!(
            parse_json(br#"{"Id": "A", "Meta": {"ID": [1, -1, 0.5, true, null]}}"#),
            Some(json!({"id": "A", "meta": {"id": [1, -1, 0.5, true, null]}}))
        );
    }

    #[test]
    fn users_need_valid_attributes() {
        let valid = json!({"id": "1", "username": "sam"});
        let user = ObservedUser::parse(&valid, None)
            .expect("Invalid user")
            .user;
        assert_eq!(user.id.as_str(), "1");
        assert_eq!((user.external_id, user.active), (None, None));

        for (name, value) in [
            ("id", json!(null)),
            ("id", json!(1)),
            ("id", json!("..")),
            ("username", json!(null)),
            ("externalid", json!(5)),
            ("displayname", json!(["Sam"])),
            ("active", json!("true")),
            ("emails", json!({"value": "sam@example.org"})),
            ("emails", json!(["sam@example.org"])),
            ("emails", json!([{"value": 1}])),
        ] {
            let mut user = valid.clone();
            user[name] = value;
            assert!(ObservedUser::parse(&user, None).is_none(), "{user}");
        }

        // An unusable creation time proves nothing, but the User still exists.
        let mut user = valid;
        user["meta"] = json!({"created": "yesterday"});
        user["emails"] = json!([{"type": "work"}, {"value": "sam@example.org"}]);
        let user = ObservedUser::parse(&user, None).expect("Invalid user").user;
        assert_eq!(user.created, None);
        assert_eq!(user.emails, ["sam@example.org"]);
    }

    #[test]
    fn debug_output_omits_personal_data() {
        let user = json!({
            "id": "1",
            "externalid": "private-external",
            "username": "private-login",
            "displayname": "private-name",
            "emails": [{"value": "private-email"}],
        });
        let user = ObservedUser::parse(&user, None).expect("Invalid user").user;
        assert!(!format!("{user:?}").contains("private"));
    }

    #[test]
    fn provider_ids_are_one_path_segment() {
        for unusable in [
            "",
            ".",
            "..",
            "a/../b",
            "a\\..",
            "%2E%2e",
            "a%2f..",
            "a\tb",
            "a\nb",
            &"a".repeat(MAX_IDENTIFIER + 1),
        ] {
            assert_eq!(ProviderId::new(unusable), None, "{unusable:?}");
        }
        for usable in ["fixture:1", "a/b", "a?b#c", "a b", "100%", "é", "..."] {
            assert!(ProviderId::new(usable).is_some(), "{usable:?}");
        }
    }

    #[test]
    fn only_entity_tags_are_validators() {
        for (value, valid) in [
            ("\"1\"", true),
            ("W/\"1\"", true),
            ("*", false),
            ("\"1\", \"2\"", false),
            ("1", false),
            ("\"", false),
            ("", false),
        ] {
            assert_eq!(EntityTag::new(value).is_some(), valid, "{value}");
        }
    }

    #[test]
    fn retry_after_never_ends_early() {
        let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).expect("Invalid time")
            + Duration::from_millis(750);
        for (value, expected) in [
            ("Sun, 15 Jun 2025 15:06:42 GMT", Some(2)),
            ("Sun, 15 Jun 2025 15:06:00 GMT", Some(0)),
            ("120", Some(120)),
            ("-1", None),
            ("soon", None),
        ] {
            assert_eq!(parse_retry_after(value, now), expected, "{value}");
        }
    }

    #[test]
    fn errors_keep_only_known_formats() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut headers = HeaderMap::new();
        headers.append(RETRY_AFTER, HeaderValue::from_static("1"));
        let body = json!({"scimtype": "uniqueness", "detail": "sam@example.org exists"});
        let error = ErrorResponse::parse(409, &headers, Some(&body), now);
        assert_eq!(error.scim_type.as_deref(), Some("uniqueness"));
        assert_eq!(error.retry_after, Some(1));
        assert!(!format!("{error:?}").contains("sam"));

        // Two values are ambiguous, and a login isn't a `scimType`.
        headers.append(RETRY_AFTER, HeaderValue::from_static("2"));
        let body = json!({"scimtype": "sam@example.org"});
        let error = ErrorResponse::parse(409, &headers, Some(&body), now);
        assert_eq!((error.scim_type, error.retry_after), (None, None));
    }
}
