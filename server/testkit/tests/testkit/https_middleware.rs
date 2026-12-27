use kanidm_client::{http::header, KanidmClient, StatusCode};
use kanidmd_core::config::ServerRole;
use kanidmd_testkit::assert_no_cache;

/// The page of the synthetic client that testkit configures.
pub(crate) const WEB_CLIENT: &str = include_str!("../../web-client/index.html");

const WEB_CLIENT_PAGES: [&str; 3] = [
    "/ui/authorise",
    "/ui/authorise/failed",
    "/ui/login/external-failed",
];
const WEB_CLIENT_ASSET: &str = "/ui/assets/index-synthetic.js";

async fn test_web_client(rsclient: &KanidmClient) {
    let client = rsclient.client();
    let get = async |path: &str| client.get(rsclient.make_url(path)).send().await.unwrap();

    for page in WEB_CLIENT_PAGES {
        let response = get(&format!("{page}?tx=ignored")).await;
        assert_eq!(response.status(), StatusCode::OK, "{page}");
        assert_no_cache!(response);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html");
        let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(policy.starts_with("default-src 'none'; script-src 'self'; "));
        assert!(policy.contains("frame-ancestors 'none'"));
        assert!(!policy.contains("unsafe"));
        assert_eq!(response.text().await.unwrap(), WEB_CLIENT);

        let response = client.post(rsclient.make_url(page)).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    let response = get(WEB_CLIENT_ASSET).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "text/javascript");
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );

    // These are not the page, which would hide the error.
    for path in [
        "/ui/assets/missing.js",
        "/ui/assets/",
        "/ui/assets/..%2findex.html",
    ] {
        let response = get(path).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert_no_cache!(response);
    }

    // Until cutover, the current UI has every other address.
    for path in ["/ui/authorise/other", "/ui/people", "/ui/credentials"] {
        assert_eq!(get(path).await.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let login = get("/ui/login").await.text().await.unwrap();
    assert!(login.contains(r#"action="/ui/login/begin""#));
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
        .chain([WEB_CLIENT_ASSET, "/ui/oauth2?client_id=dcr~e30.e30.e30"])
    {
        let request = rsclient.client().get(rsclient.make_url(path));
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_https_middleware_headers(rsclient: &KanidmClient) {
    // We need to do manual reqwests here.
    let client = rsclient.client();

    // here we test the /ui/ endpoint which should have the headers
    let response = match client.get(rsclient.make_url("/ui")).send().await {
        Ok(value) => value,
        Err(error) => {
            panic!(
                "Failed to query {:?} : {:#?}",
                rsclient.make_url("/ui"),
                error
            );
        }
    };
    eprintln!("response: {response:#?}");
    assert_eq!(response.status(), 200);
    eprintln!(
        "csp headers: {:#?}",
        response.headers().get(header::CONTENT_SECURITY_POLICY)
    );
    assert_ne!(
        response.headers().get(header::CONTENT_SECURITY_POLICY),
        None
    );

    // here we test the /ui/login endpoint which should have the headers
    let response = match client.get(rsclient.make_url("/ui/login")).send().await {
        Ok(value) => value,
        Err(error) => {
            panic!(
                "Failed to query {:?} : {:#?}",
                rsclient.make_url("/ui/login"),
                error
            );
        }
    };
    eprintln!("response: {response:#?}");
    assert_eq!(response.status(), 200);

    eprintln!(
        "csp headers: {:#?}",
        response.headers().get(header::CONTENT_SECURITY_POLICY)
    );
    assert_ne!(
        response.headers().get(header::CONTENT_SECURITY_POLICY),
        None
    );
}
