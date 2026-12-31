//! Reject requests that another site caused a browser to send with the user's credentials.
//!
//! See "Request origin check" in the web client and HTTP API design for the rules.

use crate::https::{
    errors::WebError,
    extractors::ClientConnInfo,
    middleware::{caching::set_dont_cache, KOpId},
};
use axum::{
    body::Body,
    extract::State,
    http::{
        header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, ORIGIN},
        Method, Request,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;
use kanidm_proto::internal::{
    OperationError, COOKIE_AUTHORISE, COOKIE_AUTHORISE_RESPONSE, COOKIE_AUTH_SESSION_ID,
    COOKIE_BEARER_TOKEN, COOKIE_CSRF_NONCE, COOKIE_LOGIN,
};
use url::Url;

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Every cookie we set, except [COOKIE_AUTH_SESSION_ID].
const KANIDM_COOKIES: [&str; 5] = [
    COOKIE_BEARER_TOKEN,
    COOKIE_AUTHORISE,
    COOKIE_AUTHORISE_RESPONSE,
    COOKIE_LOGIN,
    COOKIE_CSRF_NONCE,
];

/// The state is the configured origin of this server.
pub async fn origin_check_layer(
    State(origin): State<Url>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let has_client_cert = request
        .extensions()
        .get::<ClientConnInfo>()
        .is_some_and(|conn_info| conn_info.client_cert.is_some());

    // Matching on the undecoded path is correct, as this is what the router matches on.
    let path = request.uri().path();

    if is_allowed(
        request.method(),
        path,
        request.headers(),
        has_client_cert,
        &origin,
    ) {
        next.run(request).await
    } else {
        let eventid = request.extensions().get::<KOpId>().map(|k| k.eventid);
        // Log the path only. The query and headers can contain tokens.
        warn!(?eventid, %path, "Rejected a request that did not come from our own origin");

        let mut response = WebError::from(OperationError::AccessDenied).into_response();
        set_dont_cache(&mut response);
        response
    }
}

fn is_read(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

/// Does this check apply to the route at all?
///
/// Other sites, such as those in emails and OAuth2 clients, send browsers to `/ui`,
/// `/oauth2/authorise` and `/oauth2/callback`, so these must remain reachable. Every address under
/// `/ui` has the same static content. The OAuth2 protocol endpoints do not accept cookies.
fn is_covered(path: &str) -> bool {
    path.starts_with("/v1/") || path.starts_with("/scim/v1/")
}

/// Routes that set or clear a cookie for any caller, such as that of the session. These don't
/// need an existing credential to have an effect, so another site must never be able to call them.
fn changes_browser_cookies(path: &str) -> bool {
    matches!(
        path,
        "/v1/auth" | "/v1/logout" | "/v1/account_request/_challenge"
    )
}

/// Check a header that must have exactly one value. This is none if the header is not present.
fn check_header(
    headers: &HeaderMap,
    name: HeaderName,
    is_valid: impl Fn(&HeaderValue) -> bool,
) -> Option<bool> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    Some(is_valid(value) && values.next().is_none())
}

fn is_allowed(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    has_client_cert: bool,
    server_origin: &Url,
) -> bool {
    // Browsers don't attach this header by themselves, and when it is present the extractors
    // ignore the bearer cookie.
    if !is_covered(path) || headers.contains_key(AUTHORIZATION) {
        return true;
    }

    let jar = CookieJar::from_headers(headers);
    let has_kanidm_cookie = jar.iter().any(|c| KANIDM_COOKIES.contains(&c.name()));
    let has_login_cookie = jar.get(COOKIE_AUTH_SESSION_ID).is_some();

    let uses_ambient_credentials = has_kanidm_cookie || has_login_cookie || has_client_cert;

    if !uses_ambient_credentials && !changes_browser_cookies(path) {
        return true;
    }

    if let Some(allowed) = check_header(headers, SEC_FETCH_SITE, |site| {
        site == "same-origin" || (site == "none" && is_read(method))
    }) {
        return allowed;
    }

    if let Some(allowed) = check_header(headers, ORIGIN, |origin| {
        origin == server_origin.origin().ascii_serialization().as_str()
    }) {
        return allowed;
    }

    // Neither header is present, so this is not a current browser.
    //
    // Client certificates don't cause a rejection here as they have non-browser users. Nor does
    // the in-progress login cookie of API clients: kanidm_client stores it, and only /v1/auth uses
    // it.
    is_read(method) || path == "/v1/auth" || !has_kanidm_cookie
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{http::StatusCode, middleware::from_fn_with_state, routing::any, Router};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use crypto_glue::{
        traits::DecodeDer,
        x509::{x509_digest_public_key_sha256, Certificate},
    };
    use kanidmd_lib::prelude::ClientCertInfo;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tower::Service;

    // Test only certificate. This is a self-signed server cert.
    const TEST_CERTIFICATE: &str = "\
        MIICeDCCAh6gAwIBAgIBAjAKBggqhkjOPQQDAjCBhDELMAkGA1UEBhMCQVUxDDAK\
        BgNVBAgMA1FMRDEPMA0GA1UECgwGS2FuaWRtMRwwGgYDVQQDDBNLYW5pZG0gR2Vu\
        ZXJhdGVkIENBMTgwNgYDVQQLDC9EZXZlbG9wbWVudCBhbmQgRXZhbHVhdGlvbiAt\
        IE5PVCBGT1IgUFJPRFVDVElPTjAeFw0yNTA3MjkwMzMxMDNaFw0yNTA4MDMwMzMx\
        MDNaMHoxCzAJBgNVBAYTAkFVMQwwCgYDVQQIDANRTEQxDzANBgNVBAoMBkthbmlk\
        bTESMBAGA1UEAwwJbG9jYWxob3N0MTgwNgYDVQQLDC9EZXZlbG9wbWVudCBhbmQg\
        RXZhbHVhdGlvbiAtIE5PVCBGT1IgUFJPRFVDVElPTjBZMBMGByqGSM49AgEGCCqG\
        SM49AwEHA0IABPFkpVzFH+feItm9JFFm/noge+BlZLpdGWOuSUvfoivAzCgPr7Kr\
        nGd8kUzIyJermePzu2SVQLaEt/7GY8Ha+2ujgYkwgYYwCQYDVR0TBAIwADAOBgNV\
        HQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFOjucEtX\
        mj/wQ7npVaMOyDtLU6dUMB8GA1UdIwQYMBaAFNo5o+5ea0sNMlW/75VgGJCv2AcJ\
        MBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAKBggqhkjOPQQDAgNIADBFAiEA1TACf4eS\
        g07LRiKhlMgA+6xxztxiZCuV6LakRp7FZdECIFp0rFSiFJdkLEO9IyqYc+zPW770\
        ta41VMU3u9UQfHxF";

    const BEARER: (&str, &str) = ("cookie", "other=1; bearer=token");
    const LOGIN: (&str, &str) = ("cookie", "auth-session-id=token");
    const API_LOGIN: (&str, &str) = ("cookie", "__Host-login=token");
    const SAME_ORIGIN: (&str, &str) = ("sec-fetch-site", "same-origin");
    const SAME_SITE: (&str, &str) = ("sec-fetch-site", "same-site");
    const CROSS_SITE: (&str, &str) = ("sec-fetch-site", "cross-site");
    const USER_INITIATED: (&str, &str) = ("sec-fetch-site", "none");
    const OUR_ORIGIN: (&str, &str) = ("origin", "https://idm.example.com");

    fn check_cert(
        method: &Method,
        path: &str,
        headers: &[(&'static str, &str)],
        cert: bool,
    ) -> bool {
        let headers: HeaderMap = headers
            .iter()
            .map(|(k, v)| {
                (
                    HeaderName::from_static(k),
                    HeaderValue::from_str(v).expect("Invalid header value"),
                )
            })
            .collect();
        let origin = Url::parse("https://idm.example.com/").expect("Invalid origin");
        is_allowed(method, path, &headers, cert, &origin)
    }

    fn check(method: &Method, path: &str, headers: &[(&'static str, &str)]) -> bool {
        check_cert(method, path, headers, false)
    }

    #[test]
    fn fetch_metadata() {
        for path in ["/v1/person", "/scim/v1/Person", "/v1/logout"] {
            for method in [Method::GET, Method::HEAD, Method::POST, Method::DELETE] {
                let read = is_read(&method);
                assert!(check(&method, path, &[BEARER, SAME_ORIGIN]));
                assert!(!check(&method, path, &[BEARER, SAME_SITE]));
                assert!(!check(&method, path, &[BEARER, CROSS_SITE]));
                assert_eq!(check(&method, path, &[BEARER, USER_INITIATED]), read);
                assert!(!check(&method, path, &[BEARER, ("sec-fetch-site", "")]));
            }
        }
        // Fetch metadata takes priority over the origin.
        assert!(!check(
            &Method::POST,
            "/v1/person",
            &[BEARER, SAME_SITE, OUR_ORIGIN]
        ));
    }

    #[test]
    fn origin_header() {
        for method in [Method::GET, Method::POST] {
            assert!(check(&method, "/v1/person", &[BEARER, OUR_ORIGIN]));
            for origin in [
                "null",
                "http://idm.example.com",
                "https://idm.example.com:8443",
                "https://other.example.com",
                "https://idm.example.com.evil.example",
            ] {
                assert!(!check(
                    &method,
                    "/v1/person",
                    // The host header must have no influence.
                    &[BEARER, ("origin", origin), ("host", "other.example.com")]
                ));
            }
        }
    }

    #[test]
    fn missing_headers() {
        assert!(check(&Method::GET, "/v1/person", &[BEARER]));
        assert!(check(&Method::HEAD, "/v1/person", &[BEARER]));
        assert!(!check(&Method::POST, "/v1/person", &[BEARER]));
        assert!(!check(&Method::POST, "/v1/logout", &[BEARER]));
        // kanidm_client may still hold the cookie of an earlier login.
        assert!(check(
            &Method::POST,
            "/v1/credential/_exchange_intent",
            &[LOGIN]
        ));
        assert!(!check(
            &Method::POST,
            "/v1/credential/_exchange_intent",
            &[LOGIN, CROSS_SITE]
        ));
    }

    #[test]
    fn no_ambient_credentials() {
        let bearer = ("authorization", "Bearer token");
        for site in [CROSS_SITE, ("origin", "https://other.example.com")] {
            assert!(check(&Method::POST, "/v1/person", &[site]));
            assert!(check(&Method::POST, "/v1/person", &[site, BEARER, bearer]));
            assert!(check(&Method::POST, "/v1/auth", &[site, bearer]));
        }
        assert!(check(&Method::POST, "/v1/person", &[("cookie", "other=1")]));
    }

    #[test]
    fn client_certificates() {
        assert!(check_cert(&Method::POST, "/v1/person", &[], true));
        assert!(check_cert(&Method::POST, "/v1/person", &[LOGIN], true));
        assert!(check_cert(
            &Method::POST,
            "/v1/person",
            &[SAME_ORIGIN],
            true
        ));
        assert!(!check_cert(
            &Method::POST,
            "/v1/person",
            &[CROSS_SITE],
            true
        ));
        assert!(!check_cert(&Method::GET, "/v1/person", &[CROSS_SITE], true));
        assert!(!check_cert(&Method::POST, "/v1/person", &[BEARER], true));
    }

    #[test]
    fn login_and_logout() {
        // These have an effect without a credential.
        for path in ["/v1/auth", "/v1/logout", "/v1/account_request/_challenge"] {
            assert!(check(&Method::POST, path, &[]));
            assert!(check(&Method::POST, path, &[SAME_ORIGIN]));
            assert!(check(&Method::POST, path, &[OUR_ORIGIN]));
            assert!(!check(&Method::POST, path, &[SAME_SITE]));
            assert!(!check(&Method::POST, path, &[CROSS_SITE]));
            assert!(!check(&Method::POST, path, &[("origin", "null")]));
        }
        assert!(check(&Method::POST, "/v1/auth", &[BEARER]));
        assert!(check(&Method::POST, "/v1/auth", &[LOGIN]));
        assert!(check(&Method::POST, "/v1/logout", &[LOGIN]));
    }

    #[test]
    fn api_login_cookie() {
        for path in ["/v1/auth", "/v1/reauth", "/v1/reauth/_verify"] {
            assert!(check(&Method::POST, path, &[API_LOGIN, SAME_ORIGIN]));
            assert!(check(&Method::POST, path, &[API_LOGIN, OUR_ORIGIN]));
            assert!(!check(&Method::POST, path, &[API_LOGIN, SAME_SITE]));
            assert!(!check(&Method::POST, path, &[API_LOGIN, CROSS_SITE]));
        }
        // Only browsers have this cookie.
        assert!(!check(&Method::POST, "/v1/reauth/_verify", &[API_LOGIN]));

        // An external provider returns the browser here.
        for cookie in [API_LOGIN, BEARER] {
            assert!(check(
                &Method::GET,
                "/oauth2/callback",
                &[cookie, CROSS_SITE]
            ));
        }
    }

    #[test]
    fn authorise_cookie() {
        const AUTHORISE: (&str, &str) = ("cookie", "__Host-authorise=token");

        for step in ["_next", "_permit", "_reject"] {
            let path = format!("/v1/authorise/4b7e6f0a-3c1d-4f5e-9a2b-8c7d6e5f4a3b/{step}");
            for cookie in [AUTHORISE, BEARER] {
                assert!(check(&Method::POST, &path, &[cookie, SAME_ORIGIN]));
                assert!(check(&Method::POST, &path, &[cookie, OUR_ORIGIN]));
                assert!(!check(&Method::POST, &path, &[cookie, SAME_SITE]));
                assert!(!check(&Method::POST, &path, &[cookie, CROSS_SITE]));
                assert!(!check(&Method::POST, &path, &[cookie]));
            }
        }
        // An application sends the browser here.
        assert!(check(
            &Method::GET,
            "/oauth2/authorise",
            &[AUTHORISE, CROSS_SITE]
        ));
    }

    #[test]
    fn navigation_from_other_sites() {
        for path in [
            "/",
            "/ui",
            "/ui/",
            "/ui/reset",
            "/ui/credentials",
            "/ui/apps",
            "/oauth2/authorise",
        ] {
            assert!(check(&Method::GET, path, &[BEARER, CROSS_SITE]), "{path}");
        }
    }

    /// Confirm that the layer finds the certificate that the connection was made with.
    #[tokio::test]
    async fn client_certificate_connection() {
        let der = STANDARD
            .decode(TEST_CERTIFICATE)
            .expect("Invalid certificate encoding");
        let certificate = Certificate::from_der(&der).expect("Invalid certificate");
        let public_key_s256 =
            x509_digest_public_key_sha256(&certificate).expect("Invalid public key");

        let conn_info = |client_cert| ClientConnInfo {
            connection_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            client_ip_addr: IpAddr::from(Ipv4Addr::LOCALHOST),
            client_cert,
        };
        let with_cert = conn_info(Some(ClientCertInfo {
            public_key_s256,
            certificate,
        }));

        let origin = Url::parse("https://idm.example.com/").expect("Invalid origin");
        let mut app: Router = Router::new()
            .route("/v1/person", any(|| async { StatusCode::NO_CONTENT }))
            .layer(from_fn_with_state(origin, origin_check_layer));

        for (conn_info, site, expect) in [
            (with_cert.clone(), None, StatusCode::NO_CONTENT),
            (
                with_cert.clone(),
                Some("same-origin"),
                StatusCode::NO_CONTENT,
            ),
            (with_cert, Some("cross-site"), StatusCode::FORBIDDEN),
            (conn_info(None), Some("cross-site"), StatusCode::NO_CONTENT),
        ] {
            let mut request = Request::post("/v1/person").extension(conn_info);
            if let Some(site) = site {
                request = request.header(SEC_FETCH_SITE, site);
            }
            let request = request.body(Body::empty()).expect("Invalid request");
            let response = app.call(request).await.expect("Infallible");
            assert_eq!(response.status(), expect);
        }
    }

    #[test]
    fn repeated_headers() {
        let method = Method::POST;
        for (name, valid, invalid) in [
            (SEC_FETCH_SITE, SAME_ORIGIN.1, CROSS_SITE.1),
            (ORIGIN, OUR_ORIGIN.1, "https://example.com"),
        ] {
            for values in [[valid, invalid], [invalid, valid], [valid, valid]] {
                let mut headers = HeaderMap::new();
                headers.insert("cookie", HeaderValue::from_static(BEARER.1));
                for value in values {
                    headers.append(&name, HeaderValue::from_static(value));
                }
                let origin = Url::parse(OUR_ORIGIN.1).expect("Invalid origin");
                assert!(!is_allowed(&method, "/v1/person", &headers, false, &origin));
            }
        }
    }
}
