//! What the server has at each address, apart from the API.

use crate::testkit::session::{
    create_person, set_cookies, Browser, CROSS_SITE, SAME_ORIGIN, SAME_SITE,
};
use kanidm_client::{http::header, KanidmClient, StatusCode};
use kanidm_proto::constants::uri::OAUTH2_AUTHORISE;
use kanidmd_core::config::ServerRole;
use kanidmd_testkit::{
    assert_no_cache, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD,
    NOT_ADMIN_TEST_USERNAME, TEST_INTEGRATION_RS_DISPLAY, TEST_INTEGRATION_RS_ID,
    TEST_INTEGRATION_RS_URL,
};
use reqwest::{Method, Response};
use serde_json::Value;

/// The page of the synthetic client that testkit configures.
pub(crate) const WEB_CLIENT: &str = include_str!("../../web-client/index.html");

const WEB_CLIENT_PAGES: [&str; 13] = [
    "/ui",
    "/ui/",
    "/ui/login",
    "/ui/login/external-failed",
    "/ui/authorise",
    "/ui/authorise/failed",
    // Links in messages.
    "/ui/reset",
    "/ui/revoke",
    "/ui/signup/verify",
    "/ui/credentials",
    "/ui/people/some.name/details",
    "/ui/assets.js",
    // The client says that this does not exist.
    "/ui/does/not/exist",
];
const WEB_CLIENT_ASSET: &str = "/ui/assets/index-synthetic.js";

/// Addresses of the web UI of earlier versions. Those that a page had are now the client, which
/// does not know them.
const FORMER_ADDRESSES: [&str; 10] = [
    "/manifest.webmanifest",
    "/pkg",
    "/pkg/style.css",
    "/pkg/override.css",
    "/pkg/external/htmx.min.1.9.12.js",
    "/pkg/img/logo-square.svg",
    "/pkg/web-client/index.html",
    "/hpkg/style.css",
    "/oauth2/authorise/permit",
    "/oauth2/authorise/reject",
];
const FORMER_PAGES: [&str; 11] = [
    "/ui/oauth2",
    "/ui/oauth2/resume",
    "/ui/oauth2/consent",
    "/ui/login/oauth2_landing",
    "/ui/login/begin",
    "/ui/logout",
    "/ui/update_credentials",
    "/ui/enrol",
    "/ui/images/domain",
    "/ui/images/oauth2/name",
    "/ui/api/admin/group/create",
];

const UNKNOWN_API_PATHS: [&str; 6] = [
    "/v1/unknown",
    "/v1/ui",
    "/scim/v1/unknown",
    "/oauth2/unknown",
    "/.well-known/unknown",
    "/unknown",
];

fn assert_strict_policy(response: &Response) {
    let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(policy.starts_with("default-src 'none'; script-src 'self'; "));
    assert!(policy.contains("form-action 'self'"));
    assert!(policy.contains("frame-ancestors 'none'"));
    assert!(!policy.contains("unsafe") && !policy.contains("sha384"));
}

/// The error of a path that does not exist is never the page of the client.
async fn assert_not_found(response: Response, path: &str) {
    assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    let is_html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.to_str().unwrap().contains("html"));
    assert!(!is_html, "{path}");
    assert!(!response.text().await.unwrap().contains("<html"), "{path}");
}

async fn test_web_client(rsclient: &KanidmClient) {
    let client = rsclient.client();
    let get = async |path: &str| client.get(rsclient.make_url(path)).send().await.unwrap();

    for page in WEB_CLIENT_PAGES.into_iter().chain(FORMER_PAGES) {
        let response = get(&format!("{page}?tx=ignored")).await;
        assert_eq!(response.status(), StatusCode::OK, "{page}");
        // No former address leads anywhere else.
        assert_eq!(response.url().path(), page);
        assert_no_cache!(response);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html");
        assert_strict_policy(&response);
        assert_eq!(response.text().await.unwrap(), WEB_CLIENT);

        let response = client.post(rsclient.make_url(page)).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{page}");
    }

    let response = get(WEB_CLIENT_ASSET).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/javascript");
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    assert_strict_policy(&response);

    // These are not the page, which would hide the error.
    for path in [
        "/ui/assets/missing.js",
        "/ui/assets/",
        "/ui/assets/..%2findex.html",
    ] {
        let response = get(path).await;
        assert_no_cache!(response);
        assert_not_found(response, path).await;
    }

    for path in UNKNOWN_API_PATHS.into_iter().chain(FORMER_ADDRESSES) {
        assert_not_found(get(path).await, path).await;
    }

    // This follows the redirect.
    let response = get("/").await;
    assert_eq!(response.url().path(), "/ui");
    assert_eq!(response.text().await.unwrap(), WEB_CLIENT);

    // The API has the same policy, as nothing needs a weaker one.
    let response = get("/v1/site").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_strict_policy(&response);
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_client_write_replica(rsclient: &KanidmClient) {
    test_web_client(rsclient).await;
}

#[kanidmd_testkit::test(role = ServerRole::ReadOnlyReplica)]
async fn test_web_client_read_only_replica(rsclient: &KanidmClient) {
    test_web_client(rsclient).await;
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplicaNoUI)]
async fn test_web_client_without_ui(rsclient: &KanidmClient) {
    for path in WEB_CLIENT_PAGES
        .into_iter()
        .chain(FORMER_PAGES)
        .chain(FORMER_ADDRESSES)
        .chain(UNKNOWN_API_PATHS)
        .chain([
            "/",
            WEB_CLIENT_ASSET,
            "/ui/oauth2?client_id=dcr~e30.e30.e30",
            "/oauth2/authorise",
            "/oauth2/callback",
        ])
    {
        let request = rsclient.client().get(rsclient.make_url(path));
        assert_not_found(request.send().await.unwrap(), path).await;
    }
}

/// Opening a page changes nothing, wherever the link is. Only the requests of the client do.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_client_links_from_other_sites(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    for page in WEB_CLIENT_PAGES.into_iter().chain(FORMER_PAGES) {
        for site in [CROSS_SITE, SAME_SITE, SAME_ORIGIN] {
            let response = browser
                .bare(Method::GET, page, Some(&bearer))
                .header(site.0, site.1)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{page}");
            assert!(set_cookies(&response).is_empty());
            assert_eq!(response.text().await.unwrap(), WEB_CLIENT);
        }
    }
    assert_eq!(
        browser.session(Some(&bearer)).await["state"],
        "authenticated"
    );
}

/// The addresses that other software learns from the server.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_well_known_addresses(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    rsclient
        .idm_oauth2_rs_basic_create(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_DISPLAY,
            TEST_INTEGRATION_RS_URL,
        )
        .await
        .unwrap();
    let browser = Browser::new(rsclient);
    let get = async |path: &str| {
        let response = browser.bare(Method::GET, path, None).send().await;
        response.unwrap()
    };

    let id = TEST_INTEGRATION_RS_ID;
    for path in [
        format!("/oauth2/openid/{id}/.well-known/openid-configuration"),
        format!("/.well-known/openid-configuration/oauth2/openid/{id}"),
        format!("/oauth2/openid/{id}/.well-known/oauth-authorization-server"),
        format!("/.well-known/oauth-authorization-server/oauth2/openid/{id}"),
    ] {
        let response = get(&path).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let document: Value = response.json().await.unwrap();
        assert_eq!(
            document["authorization_endpoint"],
            rsclient.make_url(OAUTH2_AUTHORISE).as_str(),
            "{path}"
        );
    }

    let response = get("/.well-known/change-password").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/ui/credentials");

    let response = get("/.well-known/passkey-endpoints").await;
    assert_eq!(response.status(), StatusCode::OK);
    let endpoints: Value = response.json().await.unwrap();
    assert_eq!(
        endpoints["manage"],
        rsclient.make_url("/ui/credentials").as_str()
    );
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplicaNoUI)]
async fn test_branding_middleware_with_no_ui(rsclient: &KanidmClient) {
    use kanidm_proto::internal::{BrandingPut, BrandingTheme};
    use kanidmd_testkit::login_put_admin_idm_admins;

    login_put_admin_idm_admins(rsclient).await;
    let browser = Browser::new(rsclient);
    let theme = BrandingTheme::from_json(include_bytes!("fixtures/branding-split.json")).unwrap();
    rsclient
        .idm_domain_branding_put(&BrandingPut {
            base_revision: "unset".into(),
            theme: Some(theme),
        })
        .await
        .unwrap();
    let site = browser.send(Method::GET, "/v1/site", None).await;
    assert_no_cache!(site);
    assert_strict_policy(&site);
    let site: Value = site.json().await.unwrap();
    let digest = site["branding"]["logo"].as_str().unwrap();
    let path = format!("/v1/site/branding/{digest}");
    let response = browser.send(Method::GET, &path, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "private, max-age=3600, immutable"
    );
    assert_eq!(
        response.headers()[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    assert_eq!(
        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    rsclient.idm_domain_branding_reset().await.unwrap();
    let response = browser
        .bare(Method::GET, &path, None)
        .header(header::IF_NONE_MATCH, format!("\"{digest}\""))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_no_cache!(response);
}
