//! Serve the web client.
//!
//! See "Serving and builds" in the web client and HTTP API design.

use super::{
    middleware::caching::{dont_cache_me, set_dont_cache},
    ServerState,
};
use axum::{
    body::Body,
    http::{header::CACHE_CONTROL, HeaderValue, Request},
    middleware::{from_fn, Next},
    response::Response,
    Router,
};
use std::path::Path;
use tower_http::services::{ServeDir, ServeFile};

/// The directory of the built client, within the UI package path.
pub(super) const DIRECTORY: &str = "web-client";

/// Every address below `/ui`, except those of the assets. The client chooses what to show from the
/// address, which includes that a page does not exist.
const PAGES: [&str; 3] = ["/ui", "/ui/", "/ui/{*path}"];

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

/// This fails if the client has not been built, as the server would otherwise have no pages.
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
    Ok(pages.merge(assets))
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
