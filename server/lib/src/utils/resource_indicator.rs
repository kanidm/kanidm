use url::Url;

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

#[cfg(test)]
mod tests {
    use super::valid_resource_indicator;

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
}
