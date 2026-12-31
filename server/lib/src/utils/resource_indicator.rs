use crate::prelude::*;
use kanidm_proto::oauth2::Audience;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use url::{Host, Url};

/// What an administrator can register as a resource of an OAuth2 client.
pub(crate) fn valid_resource_identifier(resource: &str) -> bool {
    valid_resource_indicator(resource) || valid_resource_hostname(resource)
}

/// What the resource attribute of an OAuth2 client can store. Applications that expect AD FS can name a service with
/// the GUID of an application, which only the ADFS endpoints accept in a request.
pub(crate) fn valid_registered_resource(resource: &str) -> bool {
    valid_resource_identifier(resource) || valid_application_guid(resource)
}

/// Validate the canonical form of a GUID, so that requests can be compared exactly.
fn valid_application_guid(resource: &str) -> bool {
    Uuid::parse_str(resource).is_ok_and(|guid| guid.hyphenated().to_string() == resource)
}

/// Validate a bare host name, which identifies a server for protocols without a URI for one, such
/// as IMAP and SMTP submission. RFC 8707 doesn't have these. They are from section 5.2 of
/// draft-ietf-mailmaint-oauth-public-08.
///
/// Only the canonical form is valid, which is lowercase and has A-labels for international names.
/// Requests can then be compared exactly, as for a URI.
fn valid_resource_hostname(name: &str) -> bool {
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(is_label)
        // This also refuses IP addresses, and A-labels that don't encode a name.
        && matches!(Host::parse(name), Ok(Host::Domain(domain)) if domain == name)
}

/// Validate an RFC 8707 identifier without changing its spelling. The URL
/// parser accepts some inputs it can repair, so check the raw syntax as well.
pub(crate) fn valid_resource_indicator(resource: &str) -> bool {
    let Some((_, location)) = resource.split_once(':') else {
        return false;
    };
    let Ok(url) = Url::parse(resource) else {
        return false;
    };

    if location.is_empty() || url.fragment().is_some() {
        return false;
    }

    let path_and_query = if let Some(authority_and_rest) = location.strip_prefix("//") {
        let authority_end = authority_and_rest
            .find(['/', '?'])
            .unwrap_or(authority_and_rest.len());
        let (authority, rest) = authority_and_rest.split_at(authority_end);
        if authority.is_empty() || !url.has_host() || authority.contains(['@', '*']) {
            return false;
        }
        rest
    } else {
        if matches!(url.scheme(), "http" | "https" | "ftp" | "ws" | "wss") {
            return false;
        }
        location
    };
    if path_and_query.contains(['[', ']']) {
        return false;
    }

    let mut bytes = resource.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !(byte.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=".contains(&byte)) {
            return false;
        }
    }

    true
}

/// The resources that a client asked for, and that its grant or token is limited to.
///
/// This is never empty. A client that doesn't name a resource has no set at all, and its tokens are
/// for the OAuth2 client itself, so running out of resources must not look like that.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
// A single resource has the form that it had when there could only be one.
#[serde(try_from = "Audience", into = "Audience")]
pub(crate) struct ResourceSet(BTreeSet<String>);

impl ResourceSet {
    /// None if there are no resources.
    pub(crate) fn new(resources: impl IntoIterator<Item = String>) -> Option<Self> {
        let resources: BTreeSet<_> = resources.into_iter().collect();
        (!resources.is_empty()).then_some(ResourceSet(resources))
    }

    pub(crate) fn contains(&self, resource: &str) -> bool {
        self.0.contains(resource)
    }

    pub(crate) fn is_subset(&self, other: &BTreeSet<String>) -> bool {
        self.0.is_subset(other)
    }

    /// The part of these that is in the other set. None if there isn't one, which must be refused.
    pub(crate) fn intersection(&self, other: &BTreeSet<String>) -> Option<Self> {
        Self::new(self.0.intersection(other).cloned())
    }
}

impl AsRef<BTreeSet<String>> for ResourceSet {
    fn as_ref(&self) -> &BTreeSet<String> {
        &self.0
    }
}

impl From<ResourceSet> for BTreeSet<String> {
    fn from(resources: ResourceSet) -> Self {
        resources.0
    }
}

impl From<ResourceSet> for Audience {
    fn from(ResourceSet(mut resources): ResourceSet) -> Self {
        match resources.pop_last() {
            Some(resource) if resources.is_empty() => Audience::One(resource),
            last => Audience::Many(resources.into_iter().chain(last).collect()),
        }
    }
}

impl TryFrom<Audience> for ResourceSet {
    type Error = OperationError;

    fn try_from(audience: Audience) -> Result<Self, Self::Error> {
        match audience {
            Audience::One(resource) => Self::new([resource]),
            Audience::Many(resources) => Self::new(resources),
        }
        .ok_or(OperationError::InvalidValueState)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        valid_registered_resource, valid_resource_hostname, valid_resource_identifier,
        valid_resource_indicator, ResourceSet,
    };

    #[test]
    fn test_resource_indicator_uri_syntax() {
        for uri in [
            "https://mail.example.test",
            "https://Mail.example.test:443/JMAP?tenant=Example%2fTest",
            "imaps://mail.example.test:993",
            "https://[2001:db8::1]/",
            "urn:example:Mail",
            // The dot is legal in a URI scheme. This opaque URI has no host.
            "mail.example.test:993",
        ] {
            assert!(valid_resource_indicator(uri), "{uri}");
        }

        for uri in [
            "",
            "/relative",
            "//mail.example.test",
            "mail.example.test",
            "https:///mail.example.test",
            "https:mail.example.test",
            "https://*.example.test",
            "https://user@mail.example.test",
            "imaps://@mail.example.test",
            "https://mail.example.test/#",
            "https://mail.example.test/a b",
            "https://mail.example.test/[path]",
            "https://mail.example.test/%",
            "https://mail.example.test/%not-escaped",
            "https://mail.example.test/é",
        ] {
            assert!(!valid_resource_indicator(uri), "{uri}");
        }
    }

    #[test]
    fn test_resource_hostname_syntax() {
        let long_label = "a".repeat(63);
        for name in [
            "mail.example.test",
            "imap-1.mail.example.test",
            "1.example.test",
            "xn--bcher-kva.example.test",
            &format!("{long_label}.example.test"),
        ] {
            assert!(valid_resource_hostname(name), "{name}");
            assert!(valid_resource_identifier(name), "{name}");
            // The rules for a URI stay the same.
            assert!(!valid_resource_indicator(name), "{name}");
        }

        for name in [
            "",
            ".",
            "localhost",
            // These are not canonical.
            "Mail.example.test",
            "mail.example.test.",
            "bücher.example.test",
            "XN--bcher-kva.example.test",
            // This is not the encoding of a name.
            "xn--a.example.test",
            "mail..example.test",
            ".example.test",
            "-mail.example.test",
            "mail-.example.test",
            "*.example.test",
            "_imap.example.test",
            "mail.example.test/imap",
            "user@mail.example.test",
            "mail example.test",
            "mail%2eexample.test",
            "192.0.2.1",
            "192.0.513",
            "2001:db8::1",
            "[2001:db8::1]",
            &format!("a{long_label}.example.test"),
            &format!("{}example.test", "a.".repeat(125)),
        ] {
            assert!(!valid_resource_hostname(name), "{name}");
        }
    }

    #[test]
    fn test_application_guid_syntax() {
        let guid = "00000002-0000-0ff1-ce00-000000000000";
        assert!(valid_registered_resource(guid));
        // The standard endpoints don't accept it.
        assert!(!valid_resource_identifier(guid));

        for other in [
            "00000002-0000-0FF1-CE00-000000000000",
            "{00000002-0000-0ff1-ce00-000000000000}",
            "0000000200000ff1ce00000000000000",
            "00000002-0000-0ff1-ce00",
        ] {
            assert!(!valid_registered_resource(other), "{other}");
        }
    }

    #[test]
    fn test_resource_set_format() {
        let one = ResourceSet::new(["https://a.example.test".to_string()]).unwrap();
        let many =
            ResourceSet::new(["mail.example.test", "https://a.example.test"].map(String::from))
                .unwrap();
        for (set, json) in [
            (one, r#""https://a.example.test""#),
            (many, r#"["https://a.example.test","mail.example.test"]"#),
        ] {
            assert_eq!(serde_json::to_string(&set).unwrap(), json);
            assert_eq!(serde_json::from_str::<ResourceSet>(json).unwrap(), set);
        }

        // Nothing is not the same as no restriction.
        assert!(serde_json::from_str::<ResourceSet>("[]").is_err());
        assert!(ResourceSet::new([]).is_none());
    }
}
