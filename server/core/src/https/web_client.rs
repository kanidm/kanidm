//! Serve the pages of the web client that complete an OAuth2 authorisation request.
//!
//! Until cutover every other page is one of [super::views]. See "Serving and builds" in the web
//! client and HTTP API design.

use super::{
    api_authorise::{AUTHORISE_FAILED_PATH, AUTHORISE_PATH},
    api_login::EXTERNAL_FAILED_PATH,
    middleware::caching::{dont_cache_me, set_dont_cache},
    ServerState,
};
use axum::{
    body::Body,
    http::{
        header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY},
        HeaderValue, Request,
    },
    middleware::{from_fn, Next},
    response::Response,
    Router,
};
use std::path::Path;
use tower_http::services::{ServeDir, ServeFile};

/// The directory of the built client, within the UI package path.
pub(super) const DIRECTORY: &str = "web-client";

/// The pages that the server sends a browser to. The client chooses what to show from the address.
const PAGES: [&str; 3] = [
    AUTHORISE_PATH,
    AUTHORISE_FAILED_PATH,
    // A login with an external provider that began on the first of these can fail.
    EXTERNAL_FAILED_PATH,
];

/// From "Content security policy" in the design.
const SECURITY_POLICY: &str = concat!(
    "default-src 'none'; ",
    "script-src 'self'; ",
    "style-src 'self'; ",
    "img-src 'self' data:; ",
    "font-src 'self'; ",
    "connect-src 'self'; ",
    "manifest-src 'self'; ",
    "base-uri 'none'; ",
    "form-action 'self'; ",
    "frame-ancestors 'none'",
);

async fn security_policy(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(SECURITY_POLICY),
    );
    response
}

/// The name of an asset contains a hash of its content.
async fn cache_asset(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    if response.status().is_success() {
        response.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    } else if !response.status().is_redirection() {
        // Another server of the same site can have it, for example during an upgrade.
        set_dont_cache(&mut response);
    }
    response
}

/// This fails if the client has not been built, as OAuth2 clients would otherwise send people to
/// pages that don't exist.
pub(super) fn router(client: &Path) -> Result<Router<ServerState>, ()> {
    let index = client.join("index.html");
    let assets = client.join("assets");
    for (path, is_present) in [(&index, index.is_file()), (&assets, assets.is_dir())] {
        if !is_present {
            error!(
                path = %path.display(),
                "The web client is missing - cancelling startup! In a source tree, build it with `make build/web-client`"
            );
            return Err(());
        }
    }

    let pages = PAGES
        .into_iter()
        .fold(Router::new(), |router, page| {
            router.route_service(page, ServeFile::new(&index))
        })
        .layer(from_fn(dont_cache_me));
    let assets = Router::new()
        .nest_service(
            "/ui/assets",
            ServeDir::new(&assets).append_index_html_on_directories(false),
        )
        .layer(from_fn(cache_asset));
    Ok(pages.merge(assets).layer(from_fn(security_policy)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// The rest of the behaviour has tests in testkit.
    #[test]
    fn an_incomplete_client_prevents_startup() {
        let dir = tempfile::tempdir().expect("Failed to create directory");
        assert!(router(dir.path()).is_err());
        fs::write(dir.path().join("index.html"), "").expect("Failed to write page");
        assert!(router(dir.path()).is_err());
        fs::create_dir(dir.path().join("assets")).expect("Failed to create directory");
        assert!(router(dir.path()).is_ok());
    }
}
