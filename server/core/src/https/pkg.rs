//! Serve the files of [super::views] at `/pkg`.
//!
//! Until cutover, the UI package path also contains the built [super::web_client], which has a
//! stricter content security policy and its own caching. Only name what the views need, so that
//! `/pkg` never serves the client as well.

use super::middleware::caching::cache_me_short;
use axum::{middleware::from_fn, Router};
use std::path::Path;
use tower_http::services::{ServeDir, ServeFile};

const DIRECTORIES: [&str; 3] = ["external", "img", "modules"];
const FILES: [&str; 5] = [
    "csrf.js",
    "override.css",
    "pkhtml.js",
    "style.css",
    "style.js",
];

pub(super) fn router<S>(package: &Path) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let router = DIRECTORIES.into_iter().fold(Router::new(), |router, name| {
        router.nest_service(&format!("/pkg/{name}"), ServeDir::new(package.join(name)))
    });
    FILES
        .into_iter()
        .fold(router, |router, name| {
            router.route_service(&format!("/pkg/{name}"), ServeFile::new(package.join(name)))
        })
        // TODO: Add in the br precompress
        .layer(from_fn(cache_me_short))
}

#[cfg(test)]
mod tests {
    use super::{super::web_client, *};
    use axum::{
        body::{to_bytes, Body, Bytes},
        http::{header::CACHE_CONTROL, Request, StatusCode},
    };
    use std::{fs, path::PathBuf};
    use tower::Service;

    /// Every file below this directory, relative to it.
    fn files(root: &Path, directory: &Path) -> Vec<PathBuf> {
        fs::read_dir(root.join(directory))
            .expect("Failed to read directory")
            .flat_map(|entry| {
                let entry = entry.expect("Failed to read entry");
                let path = directory.join(entry.file_name());
                if entry.path().is_dir() {
                    files(root, &path)
                } else {
                    vec![path]
                }
            })
            .collect()
    }

    fn copy(from: &Path, to: &Path, paths: &[PathBuf]) {
        for path in paths {
            let target = to.join(path);
            fs::create_dir_all(target.parent().expect("Missing parent"))
                .expect("Failed to create directory");
            fs::copy(from.join(path), target).expect("Failed to copy file");
        }
    }

    async fn get(router: &mut Router, path: &str) -> (StatusCode, Option<String>, Bytes) {
        let request = Request::get(path) // skip_route_check
            .body(Body::empty())
            .expect("Invalid request");
        let response = router.call(request).await.expect("Failed to respond");
        let caching = response
            .headers()
            .get(CACHE_CONTROL)
            .map(|value| value.to_str().expect("Invalid header").to_string());
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("Failed to read body");
        (status, caching, body)
    }

    /// A package has the files of the source tree and the built client in one directory. This also
    /// fails if somebody adds a file for the views that is not served.
    #[tokio::test]
    async fn a_package_serves_every_file_except_the_web_client() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = tempfile::tempdir().expect("Failed to create directory");
        let package = dir.path();

        // The source tree has a built client too, if somebody has built it.
        let views = source.join("static");
        let mut view_files = files(&views, Path::new(""));
        view_files.retain(|path| !path.starts_with(web_client::DIRECTORY) && !is_hidden(path));
        assert!(view_files.len() > FILES.len());
        copy(&views, package, &view_files);

        let client = source.join("../testkit/web-client");
        let client_files = files(&client, Path::new(""));
        assert!(client_files.contains(&PathBuf::from("index.html")));
        assert!(client_files.iter().any(|path| path.starts_with("assets")));
        copy(&client, &package.join(web_client::DIRECTORY), &client_files);

        let mut router = router::<()>(package);
        for path in &view_files {
            let address = format!("/pkg/{}", path.display());
            let (status, caching, body) = get(&mut router, &address).await;
            assert_eq!(status, StatusCode::OK, "{address}");
            assert_eq!(caching.as_deref(), Some("private, max-age=300"));
            let expected = fs::read(views.join(path)).expect("Failed to read file");
            assert!(body == expected, "{address}");
        }

        for path in &client_files {
            for prefix in [
                "/pkg/web-client",
                "/pkg//web-client",
                "/pkg/./web-client",
                "/pkg/web%2dclient",
                // Some file systems ignore case.
                "/pkg/WEB-CLIENT",
                "/pkg/img/../web-client",
                "/pkg/img/..%2fweb-client",
                "/pkg/img/%2e%2e/web-client",
                "/pkg/style.css/../web-client",
            ] {
                let address = format!("{prefix}/{}", path.display());
                let (status, _, _) = get(&mut router, &address).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{address}");
            }
        }
        for address in ["/pkg", "/pkg/", "/pkg/web-client", "/pkg/web-client/"] {
            let (status, _, _) = get(&mut router, address).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{address}");
        }
    }

    /// For example `.DS_Store`.
    fn is_hidden(path: &Path) -> bool {
        path.file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with('.'))
    }
}
