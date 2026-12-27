use self::{extractors::ClientConnInfo, javascript::*};
use crate::{
    actors::{QueryServerReadV1, QueryServerWriteV1},
    config::{AddressSet, Configuration, HttpVersions, ServerRole, TcpAddressInfo},
    tcp::process_client_addr,
    CoreAction,
};
use axum::{
    body::Body,
    extract::connect_info::IntoMakeServiceWithConnectInfo,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{from_fn, from_fn_with_state},
    response::{IntoResponse, Redirect, Response},
    routing::*,
    Router,
};
use axum_extra::extract::cookie::CookieJar;
use compact_jwt::{error::JwtError, JwsCompact, JwsHs256Signer, JwsSigner, JwsVerifier};
use crypto_glue::{
    traits::DecodeDer,
    x509::{x509_digest_public_key_sha256, Certificate},
};
use futures::pin_mut;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use kanidm_proto::{constants::KSESSIONID, internal::COOKIE_AUTH_SESSION_ID};
use kanidmd_lib::{
    idm::{authentication::ClientCertInfo, oauth2_client::OAUTH2_CLIENT_CALLBACK_PATH},
    status::StatusActor,
};
use serde::de::DeserializeOwned;
use sketching::*;
use std::{
    fmt::Write, io::ErrorKind, net::SocketAddr, path::PathBuf, str::FromStr, sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::broadcast,
    task,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};
use url::Url;
use uuid::Uuid;

const HTTPS_CLIENT_CONN_TIMEOUT: Duration = Duration::from_secs(30);
const HTTPS_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(60);
const HTTPS_CLIENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

mod api_account_request;
mod api_authorise;
mod api_login;
mod apidocs;
pub(crate) mod cache_buster;
pub(crate) mod errors;
mod extractors;
mod generic;
mod javascript;
mod manifest;
pub(crate) mod middleware;
pub(crate) mod oauth2;
mod oauth2_registration;
mod pkg;
pub(crate) mod trace;
mod v1;
mod v1_domain;
mod v1_oauth2;
mod v1_scim;
mod v1_scim_outbound;
mod v1_session;
mod views;
mod web_client;

struct ServerContext {
    trusted_tcp_info_ips: TcpAddressInfo,
    http_server_versions: HttpVersions,
}

#[derive(Clone)]
pub struct ServerState {
    pub(crate) status_ref: &'static StatusActor,
    pub(crate) qe_w_ref: &'static QueryServerWriteV1,
    pub(crate) qe_r_ref: &'static QueryServerReadV1,
    // Store the token management parts.
    pub(crate) jws_signer: JwsHs256Signer,
    pub(crate) trust_x_forward_for_ips: Option<Arc<AddressSet>>,
    pub(crate) csp_header: HeaderValue,
    pub(crate) csp_header_no_form_action: HeaderValue,
    pub(crate) origin: Url,
    pub(crate) domain: String,
    // This is set to true by default, and is only false on integration tests.
    pub(crate) secure_cookies: bool,
    /// These can't be used again, even if a browser still has them.
    pub(crate) ended_transactions: api_authorise::EndedTransactions,
    /// So that we can work out which ID to use for spans
    pub(crate) logging_pipeline: LoggerType,
}

impl ServerState {
    /// Deserialize some input string validating that it was signed by our instance's
    /// HMAC signer. This is used for short lived server-only sessions and context
    /// data. This has applications in both accessing cookie content and header content.
    fn deserialise_from_str<T: DeserializeOwned>(&self, input: &str) -> Option<T> {
        match JwsCompact::from_str(input) {
            Ok(val) => match self.jws_signer.verify(&val) {
                Ok(val) => val.from_json::<T>().ok(),
                Err(err) => {
                    error!(?err, "Failed to deserialise JWT from request");
                    if matches!(err, JwtError::InvalidSignature) {
                        // The server has an ephemeral in memory HMAC signer. This is important as
                        // auth (login) sessions on one node shouldn't validate on another. Sessions
                        // that are shared between nodes use the internal ECDSA signer.
                        //
                        // But because of this if the server restarts it rolls the key. Additionally
                        // it can occur if the load balancer isn't sticking sessions to the correct
                        // node. That can cause this error. So we want to specifically call it out
                        // to admins so they can investigate that the fault is occurring *outside*
                        // of kanidm.
                        warn!("Invalid Signature errors can occur if your instance restarted recently, if a load balancer is not configured for sticky sessions, or a session was tampered with.");
                    }
                    None
                }
            },
            Err(_) => None,
        }
    }

    #[instrument(level = "trace", skip_all)]
    fn get_current_auth_session_id(&self, headers: &HeaderMap, jar: &CookieJar) -> Option<Uuid> {
        // We see if there is a signed header copy first.
        headers
            .get(KSESSIONID)
            .and_then(|hv| {
                trace!("trying header");
                // Get the first header value.
                hv.to_str().ok()
            })
            .or_else(|| {
                trace!("trying cookie");
                jar.get(COOKIE_AUTH_SESSION_ID).map(|c| c.value())
            })
            .and_then(|s| self.deserialise_from_str::<Uuid>(s))
    }
}

pub(crate) fn get_js_files(role: ServerRole) -> Result<Vec<JavaScriptFile>, ()> {
    let mut all_pages: Vec<JavaScriptFile> = Vec::new();

    if !matches!(role, ServerRole::WriteReplicaNoUI) {
        // let's set up the list of js module hashes
        let pkg_path = env!("KANIDM_SERVER_UI_PKG_PATH").to_owned();

        let filelist = [
            "external/bootstrap.bundle.min.js",
            "external/htmx.min.1.9.12.js",
            "external/confetti.js",
            "external/base64.js",
            "modules/cred_update.mjs",
            "csrf.js",
            "pkhtml.js",
            "style.js",
        ];

        for filepath in filelist {
            match generate_integrity_hash(format!("{pkg_path}/{filepath}",)) {
                Ok(hash) => {
                    debug!("Integrity hash for {}: {}", filepath, hash);
                    let js = JavaScriptFile { hash };
                    all_pages.push(js)
                }
                Err(err) => {
                    let cwd_path = std::env::current_dir().unwrap_or_default();
                    error!(
                        ?err,
                        cwd = %cwd_path.display(),
                        "Failed to generate integrity hash for {} - cancelling startup!",
                        filepath
                    );
                    return Err(());
                }
            }
        }
    }
    Ok(all_pages)
}

async fn handler_404() -> Response {
    (StatusCode::NOT_FOUND, "Route not found").into_response()
}

pub async fn create_https_server(
    config: Configuration,
    status_ref: &'static StatusActor,
    qe_w_ref: &'static QueryServerWriteV1,
    qe_r_ref: &'static QueryServerReadV1,
    server_message_tx: broadcast::Sender<CoreAction>,
    maybe_tls_acceptor: Option<TlsAcceptor>,
    tls_acceptor_reload_tx: &broadcast::Sender<TlsAcceptor>,
) -> Result<Vec<task::JoinHandle<()>>, ()> {
    let js_checksums = match config.role {
        ServerRole::WriteReplicaNoUI => String::new(),
        ServerRole::WriteReplica | ServerRole::ReadOnlyReplica => {
            let all_js_files = get_js_files(config.role)?;
            // set up the CSP headers
            // script-src 'self'
            //      'sha384-Zao7ExRXVZOJobzS/uMp0P1jtJz3TTqJU4nYXkdmsjpiVD+/wcwCyX7FGqRIqvIz'
            //      'sha384-MrcW6ZMFYlzcLA8Nl+NtUVF0sA7MsXsP1UyJoMp4YLEuNSfAP+JcXn/tWtIaxVXM';

            let js_directives = all_js_files
                .into_iter()
                .map(|f| f.hash)
                .collect::<Vec<String>>();

            let js_checksums: String =
                js_directives
                    .iter()
                    .fold(String::new(), |mut output, value| {
                        let _ = write!(output, " 'sha384-{value}'");
                        output
                    });

            js_checksums
        }
    };

    let csp_header = format!(
        concat!(
            "default-src 'self'; ",
            "base-uri 'none'; ",
            "form-action 'self'; ",
            "frame-ancestors 'none'; ",
            "img-src 'self' data:; ",
            "worker-src 'none'; ",
            "script-src 'self' 'unsafe-eval'{};",
            // https://datatracker.ietf.org/doc/html/rfc9700#name-clickjacking
            "frame-ancestors 'none'; ",
        ),
        js_checksums
    );

    let csp_header = HeaderValue::from_str(&csp_header).map_err(|err| {
        error!(?err, "Unable to generate content security policy");
    })?;

    // Omit form action - form action is interpreted by chrome to also control valid
    // redirect targets on submit. This breaks oauth2 in many cases.
    //
    // Normally this would be considered BAD to remove a CSP control to make Oauth2 work
    // but we need to consider the primary attack form-action protects from - open redirectors
    // in the form submission. Since the paths that use this header do NOT have open
    // redirectors, we are safe to remove the form-action directive.
    let csp_header_no_form_action = format!(
        concat!(
            "default-src 'self'; ",
            "base-uri 'none'; ",
            "frame-ancestors 'none'; ",
            "img-src 'self' data:; ",
            "worker-src 'none'; ",
            "script-src 'self' 'unsafe-eval'{};",
            // https://datatracker.ietf.org/doc/html/rfc9700#name-clickjacking
            "frame-ancestors 'none'; ",
        ),
        js_checksums
    );

    let csp_header_no_form_action =
        HeaderValue::from_str(&csp_header_no_form_action).map_err(|err| {
            error!(
                ?err,
                "Unable to generate content security policy with no form action"
            );
        })?;

    let http_server_versions = config.http_server_versions;

    let trust_x_forward_for_ips = config
        .http_client_address_info
        .trusted_x_forward_for()
        .map(Arc::new);

    let trusted_tcp_info_ips = config.http_client_address_info.trusted_tcp_info();

    let web_client_path = config.integration_test_config.as_ref().map_or_else(
        || PathBuf::from(env!("KANIDM_SERVER_UI_PKG_PATH")).join(web_client::DIRECTORY),
        |test_config| test_config.web_client_path.clone(),
    );

    let logging_pipeline = if config.otel_grpc_endpoint.is_some() {
        LoggerType::OpenTelemetry
    } else {
        LoggerType::TracingForest
    };

    let jws_signer = match JwsHs256Signer::generate_hs256() {
        Ok(k) => k.set_sign_option_embed_kid(false),
        Err(e) => {
            error!("Unable to setup jws signer -> {:?}", e);
            return Err(());
        }
    };

    let state = ServerState {
        status_ref,
        qe_w_ref,
        qe_r_ref,
        jws_signer,
        trust_x_forward_for_ips,
        csp_header,
        csp_header_no_form_action,
        origin: config.origin,
        domain: config.domain.clone(),
        // Integration tests use plaintext, unless they configure TLS.
        secure_cookies: config.integration_test_config.is_none() || config.tls_config.is_some(),
        ended_transactions: Default::default(),
        logging_pipeline,
    };

    let static_routes = match config.role {
        ServerRole::WriteReplica | ServerRole::ReadOnlyReplica => {
            Router::new()
                .route("/ui/images/oauth2/{rs_name}", get(oauth2::oauth2_image_get))
                .route("/ui/images/domain", get(v1_domain::image_get))
                .route("/manifest.webmanifest", get(manifest::manifest)) // skip_route_check
                // Layers only apply to routes that are *already* added, not the ones
                // added after.
                .layer(middleware::compression::new())
                .layer(from_fn(middleware::caching::cache_me_short))
                .route(
                    OAUTH2_CLIENT_CALLBACK_PATH,
                    get(api_login::oauth2_callback_get)
                        .layer(from_fn(middleware::caching::dont_cache_me)),
                )
                .merge(api_account_request::route_setup())
                .merge(api_authorise::route_setup())
                .merge(web_client::router(&web_client_path)?)
                .route("/", get(|| async { Redirect::to("/ui") }))
                .nest("/ui", views::view_router(state.clone()))
            // Can't compress on anything that changes
        }
        ServerRole::WriteReplicaNoUI => Router::new(),
    };
    let app = Router::new()
        .merge(oauth2::route_setup(state.clone(), config.role))
        .merge(v1_scim::route_setup())
        .merge(v1::route_setup(state.clone()))
        .merge(v1_session::route_setup())
        .route("/robots.txt", get(generic::robots_txt))
        .route(
            views::constants::Urls::WellKnownChangePassword.as_ref(),
            get(generic::redirect_to_update_credentials),
        )
        .route(
            views::constants::Urls::WellKnownPasskeyEndpoints.as_ref(),
            get(generic::passkey_endpoints),
        );

    let app = match config.role {
        ServerRole::WriteReplicaNoUI => app,
        ServerRole::WriteReplica | ServerRole::ReadOnlyReplica => {
            let pkg_path = PathBuf::from(env!("KANIDM_SERVER_UI_PKG_PATH"));
            if !pkg_path.exists() {
                eprintln!(
                    "Couldn't find htmx UI package path: ({}), quitting.",
                    env!("KANIDM_SERVER_UI_PKG_PATH")
                );
                std::process::exit(1);
            }
            app.merge(pkg::router(&pkg_path))
        }
    };

    // this sets up the default span which logs the URL etc.
    let span_creator = trace::SpanCreator {
        log_engine: state.logging_pipeline,
    };

    let trace_layer = TraceLayer::new_for_http()
        .make_span_with(span_creator)
        .on_request(span_creator)
        .on_response(span_creator);

    let app = app
        .merge(static_routes)
        .layer(from_fn_with_state(
            state.origin.clone(),
            middleware::origin_check::origin_check_layer,
        ))
        .layer(from_fn_with_state(
            state.clone(),
            middleware::security_headers::security_headers_layer,
        ))
        .layer(from_fn(middleware::version_middleware));

    // layer which checks the responses have a content-type of JSON when we're in debug mode
    #[cfg(any(test, debug_assertions))]
    let app = app.layer(from_fn(middleware::are_we_json_yet));

    let app = app
        .route("/status", get(generic::status))
        // 404 handler
        .fallback(handler_404)
        // This must be the LAST middleware.
        // This is because the last middleware here is the first to be entered and the last
        // to be exited, and this middleware sets up ids' and other bits for for logging
        // coherence to be maintained.
        .route_layer(from_fn_with_state(
            state.clone(),
            middleware::kopid_middleware,
        ))
        .merge(apidocs::router())
        // Apply Request Timeouts
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            HTTPS_CLIENT_REQUEST_TIMEOUT,
        ))
        // this MUST be the last functional layer before with_state else the span never starts and everything breaks.
        .layer(trace_layer)
        // OK except for the ip_address_middleware.
        .layer(from_fn_with_state(
            state.clone(),
            middleware::ip_address_middleware,
        ))
        .with_state(state)
        // the connect_info bit here lets us pick up the remote address of the client
        .into_make_service_with_connect_info::<ClientConnInfo>();

    let addrs: Vec<SocketAddr> = config
        .address
        .iter()
        .map(|addr_str| {
            SocketAddr::from_str(addr_str).map_err(|err| {
                error!(
                    "Failed to parse address ({:?}) from config: {:?}",
                    addr_str, err
                );
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    info!("Starting the web server...");

    let server_ctx = Arc::new(ServerContext {
        trusted_tcp_info_ips,
        http_server_versions,
    });

    let mut listener_handles = Vec::with_capacity(addrs.len());
    for addr in addrs {
        let listener = match TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(err) => {
                error!(?err, "Failed to bind tcp listener");
                return Err(());
            }
        };

        let app = app.clone();
        let rx = server_message_tx.subscribe();
        let server_ctx = server_ctx.clone();

        let handle = match &maybe_tls_acceptor {
            Some(tls_acceptor) => {
                let tls_acceptor = tls_acceptor.clone();
                let server_message_tx = server_message_tx.clone();
                let tls_acceptor_reload_rx = tls_acceptor_reload_tx.subscribe();

                task::spawn(server_tls_loop(
                    tls_acceptor,
                    listener,
                    app,
                    rx,
                    server_message_tx,
                    tls_acceptor_reload_rx,
                    server_ctx,
                ))
            }
            None => task::spawn(server_plaintext_loop(listener, app, rx, server_ctx)),
        };

        listener_handles.push(handle);
    }

    Ok(listener_handles)
}

async fn server_tls_loop(
    mut tls_acceptor: TlsAcceptor,
    listener: TcpListener,
    app: IntoMakeServiceWithConnectInfo<Router, ClientConnInfo>,
    mut rx: broadcast::Receiver<CoreAction>,
    server_message_tx: broadcast::Sender<CoreAction>,
    mut tls_acceptor_reload_rx: broadcast::Receiver<TlsAcceptor>,
    server_ctx: Arc<ServerContext>,
) {
    pin_mut!(listener);

    loop {
        tokio::select! {
            Ok(action) = rx.recv() => {
                match action {
                    CoreAction::Shutdown => break,
                    CoreAction::Reload => {},
                }
            }
            accept = listener.accept() => {
                match accept {
                    Ok((stream, addr)) => {
                        let tls_acceptor = tls_acceptor.clone();
                        let app = app.clone();
                        task::spawn(handle_tls_conn(tls_acceptor, stream, app, addr, server_ctx.clone()));
                    }
                    Err(err) => {
                        error!("Web server exited with {:?}", err);
                        if let Err(err) = server_message_tx.send(CoreAction::Shutdown) {
                            error!("Web server failed to send shutdown message! {:?}", err)
                        };
                        break;
                    }
                }
            }
            Ok(mut new_tls_acceptor) = tls_acceptor_reload_rx.recv() => {
                std::mem::swap(&mut tls_acceptor, &mut new_tls_acceptor);
                info!("Reloaded http tls acceptor");
            }
        }
    }

    info!("Stopped {}", super::TaskName::HttpsServer);
}

async fn server_plaintext_loop(
    listener: TcpListener,
    app: IntoMakeServiceWithConnectInfo<Router, ClientConnInfo>,
    mut rx: broadcast::Receiver<CoreAction>,
    server_ctx: Arc<ServerContext>,
) {
    pin_mut!(listener);

    loop {
        tokio::select! {
            Ok(action) = rx.recv() => {
                match action {
                    CoreAction::Shutdown => break,
                    CoreAction::Reload => {}
                }
            }
            accept = listener.accept() => {
                match accept {
                    Ok((stream, addr)) => {
                        let app = app.clone();
                        task::spawn(handle_conn(stream, app, addr, server_ctx.clone()));
                    }
                    Err(err) => {
                        error!("Web server exited with {:?}", err);
                        break;
                    }
                }
            }
        }
    }

    info!("Stopped {}", super::TaskName::HttpsServer);
}

/// This handles an individual connection.
async fn handle_conn(
    stream: TcpStream,
    app: IntoMakeServiceWithConnectInfo<Router, ClientConnInfo>,
    connection_addr: SocketAddr,
    server_ctx: Arc<ServerContext>,
) -> Result<(), std::io::Error> {
    let (stream, client_addr) = process_client_addr(
        stream,
        connection_addr,
        HTTPS_CLIENT_CONN_TIMEOUT,
        &server_ctx.trusted_tcp_info_ips,
    )
    .await?;

    let client_ip_addr = client_addr.ip();

    let client_conn_info = ClientConnInfo {
        connection_addr,
        client_ip_addr,
        client_cert: None,
    };

    // Hyper has its own `AsyncRead` and `AsyncWrite` traits and doesn't use tokio.
    // `TokioIo` converts between them.
    let stream = TokioIo::new(stream);

    process_client_hyper(stream, app, client_conn_info, server_ctx).await
}

/// This handles an individual connection.
async fn handle_tls_conn(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    app: IntoMakeServiceWithConnectInfo<Router, ClientConnInfo>,
    connection_addr: SocketAddr,
    server_ctx: Arc<ServerContext>,
) -> Result<(), std::io::Error> {
    let (stream, client_addr) = process_client_addr(
        stream,
        connection_addr,
        HTTPS_CLIENT_CONN_TIMEOUT,
        &server_ctx.trusted_tcp_info_ips,
    )
    .await?;

    let client_ip_addr = client_addr.ip();

    // Don't both starting to build anything until there is actually something to do.
    // This is pretty common with "health checks" that open a connection and then just
    // quit.
    match timeout(HTTPS_CLIENT_CONN_TIMEOUT, stream.readable()).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            debug!(?err, "Connection closed before we recieved initial data");
            return Err(std::io::Error::from(ErrorKind::ConnectionAborted));
        }
        Err(_) => {
            debug!("Timeout waiting for initial data");
            return Err(std::io::Error::from(ErrorKind::TimedOut));
        }
    };

    let tls_stream = match timeout(HTTPS_CLIENT_CONN_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(tls_stream)) => tls_stream,
        Ok(Err(err)) => {
            match err.kind() {
                ErrorKind::ConnectionReset => {
                    debug!(%client_addr, %connection_addr, "Connection reset before we setup TLS")
                }
                _ => error!(?err, "Failed to create TLS stream"),
            }
            return Err(std::io::Error::from(ErrorKind::ConnectionAborted));
        }
        Err(_) => {
            error!("Timeout creating TLS stream");
            return Err(std::io::Error::from(ErrorKind::TimedOut));
        }
    };

    let maybe_peer_cert = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        // The first certificate relates to the peer.
        .and_then(|peer_certs| peer_certs.first());

    // Process the client cert (if any)
    let client_cert = if let Some(peer_cert) = maybe_peer_cert {
        // We don't need to check the CRL here - it's already completed as part of the
        // TLS connection establishment process.

        // Extract the cert from rustls DER to x509-cert which is a better
        // parser to handle the various extensions.
        let certificate = Certificate::from_der(peer_cert).map_err(|ossl_err| {
            error!(?ossl_err, "unable to process DER certificate to x509");
            std::io::Error::from(ErrorKind::ConnectionAborted)
        })?;

        let public_key_s256 = x509_digest_public_key_sha256(&certificate).ok_or_else(|| {
            error!("subject public key bitstring is not octet aligned");
            std::io::Error::from(ErrorKind::ConnectionAborted)
        })?;

        Some(ClientCertInfo {
            public_key_s256,
            certificate,
        })
    } else {
        None
    };

    let client_conn_info = ClientConnInfo {
        connection_addr,
        client_ip_addr,
        client_cert,
    };

    // Hyper has its own `AsyncRead` and `AsyncWrite` traits and doesn't use tokio.
    // `TokioIo` converts between them.
    let stream = TokioIo::new(tls_stream);

    process_client_hyper(stream, app, client_conn_info, server_ctx).await
}

async fn process_client_hyper<T>(
    mut stream: TokioIo<T>,
    mut app: IntoMakeServiceWithConnectInfo<Router, ClientConnInfo>,
    client_conn_info: ClientConnInfo,
    // http_server_versions: HttpVersions,
    server_ctx: Arc<ServerContext>,
) -> Result<(), std::io::Error>
where
    T: AsyncRead + AsyncWrite + std::marker::Unpin + std::marker::Send + 'static,
{
    debug!(?client_conn_info);
    // Don't both starting to build anything until there is actually something to do.
    let mut zero_buf: [u8; 0] = [];
    match timeout(
        HTTPS_CLIENT_CONN_TIMEOUT,
        stream.inner_mut().read(&mut zero_buf),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            debug!(
                ?err,
                "connection was closed before initial data could be sent"
            );
            return Err(std::io::Error::from(ErrorKind::ConnectionAborted));
        }
        Err(_) => {
            error!("connection timed out waiting for initial request data");
            return Err(std::io::Error::from(ErrorKind::TimedOut));
        }
    };

    let svc = tower::MakeService::<ClientConnInfo, hyper::Request<Body>>::make_service(
        &mut app,
        client_conn_info,
    );

    let svc = svc.await.map_err(|e| {
        error!("Failed to build HTTP response: {:?}", e);
        std::io::Error::from(ErrorKind::Other)
    })?;

    // Hyper also has its own `Service` trait and doesn't use tower. We can use
    // `hyper::service::service_fn` to create a hyper `Service` that calls our app through
    // `tower::Service::call`.
    let hyper_service = hyper::service::service_fn(move |request: Request<Incoming>| {
        // We have to clone `tower_service` because hyper's `Service` uses `&self` whereas
        // tower's `Service` requires `&mut self`.
        //
        // We don't need to call `poll_ready` since `Router` is always ready.
        svc.clone().call(request)
    });

    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());

    match server_ctx.http_server_versions {
        HttpVersions::All | HttpVersions::V1_1 => {
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(HTTPS_CLIENT_IO_TIMEOUT);
        }
        _ => {}
    }

    match server_ctx.http_server_versions {
        HttpVersions::All | HttpVersions::V2_0 => {
            builder
                .http2()
                .timer(TokioTimer::new())
                .keep_alive_timeout(HTTPS_CLIENT_IO_TIMEOUT)
                .keep_alive_interval(HTTPS_CLIENT_IO_TIMEOUT);
        }
        _ => {}
    }

    builder
        .serve_connection_with_upgrades(stream, hyper_service)
        .await
        .map_err(|e| {
            debug!("Failed to complete connection: {:?}", e);
            std::io::Error::from(ErrorKind::ConnectionAborted)
        })
}

/// Construct the real OAuth router around an explicit synthetic library server.
/// This function is absent from all production builds; ordinary constructors
/// never acquire the library fixture capability.
#[cfg(test)]
pub(crate) async fn oauth2_fixture_router(
    idms: Arc<kanidmd_lib::prelude::IdmServer>,
    writer: &'static QueryServerWriteV1,
) -> Router {
    oauth2_fixture_router_with_state(idms, writer).await.0
}

#[cfg(test)]
async fn oauth2_fixture_router_with_state(
    idms: Arc<kanidmd_lib::prelude::IdmServer>,
    writer: &'static QueryServerWriteV1,
) -> (Router, ServerState) {
    let ldap = Arc::new(
        kanidmd_lib::idm::ldap::LdapServer::new(&idms)
            .await
            .unwrap(),
    );
    let state = ServerState {
        status_ref: StatusActor::start(),
        qe_w_ref: writer,
        qe_r_ref: QueryServerReadV1::start_static(idms, ldap, None),
        jws_signer: JwsHs256Signer::generate_hs256().unwrap(),
        trust_x_forward_for_ips: None,
        csp_header: HeaderValue::from_static("default-src 'self'"),
        csp_header_no_form_action: HeaderValue::from_static("default-src 'self'"),
        origin: Url::parse("https://idm.example.com").unwrap(),
        domain: "example.com".to_string(),
        secure_cookies: false,
        ended_transactions: Default::default(),
        logging_pipeline: LoggerType::TracingForest,
    };
    let router = oauth2::route_setup(state.clone(), ServerRole::WriteReplica)
        .merge(api_authorise::route_setup())
        .merge(v1::route_setup(state.clone()).layer(from_fn_with_state(
            state.origin.clone(),
            middleware::origin_check::origin_check_layer,
        )))
        .with_state(state.clone())
        .layer(axum::Extension(middleware::KOpId {
            eventid: Uuid::new_v4(),
        }))
        .layer(axum::Extension(ClientConnInfo {
            connection_addr: "127.0.0.1:1".parse().unwrap(),
            client_ip_addr: "127.0.0.1".parse().unwrap(),
            client_cert: None,
        }));
    (router, state)
}

#[cfg(test)]
mod oauth2_capture_tests;
