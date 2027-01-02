//! A test-only proxy that makes one chosen request fail in a controlled way.
//!
//! The proxy forwards to a single approved endpoint and adds the provider credential itself.
//! Clients authenticate with a separate token that is only valid here. It keeps two kinds of
//! knowledge apart. Its log and [`FaultProxy::release_delayed`] show what really happened. The
//! client only sees its own connection.

use super::{
    client::{http_client, normalise, Credential, CORRELATION_ID},
    tls::{Server, TestCa},
};
use hyper::{
    body::Bytes,
    header::{
        AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, DATE, ETAG, HOST, IF_MATCH, LOCATION,
        RETRY_AFTER,
    },
    Method, Request, Response, StatusCode,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};
use tokio::sync::Notify;
use url::Url;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Close the next connection before the TLS handshake.
    RefuseConnection,
    /// Read the create request, then discard it and close the connection.
    LoseRequest,
    /// Close the connection, but keep the create request until [`FaultProxy::release_delayed`].
    DelayRequest,
    /// Forward the create request, then discard the response and close the connection.
    LoseResponse,
    /// Forward the create request, then never respond.
    StallResponse,
    /// As for [`Fault::LoseRequest`], but for the next PATCH.
    LoseUpdate,
    /// As for [`Fault::LoseResponse`], but for the next PATCH.
    LoseUpdateResponse,
    /// As for [`Fault::StallResponse`], but for the next PATCH.
    StallUpdateResponse,
    /// Return a gateway 503 instead of forwarding the next PATCH.
    FailUpdate,
    /// As for [`Fault::FailUpdate`], but with a 403.
    RefuseUpdate,
}

impl Fault {
    fn applies_to(self, method: &Method) -> bool {
        match self {
            Fault::RefuseConnection => false,
            Fault::LoseUpdate
            | Fault::LoseUpdateResponse
            | Fault::StallUpdateResponse
            | Fault::FailUpdate
            | Fault::RefuseUpdate => method == Method::PATCH,
            Fault::LoseRequest
            | Fault::DelayRequest
            | Fault::LoseResponse
            | Fault::StallResponse => method == Method::POST,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Phase {
    ConnectionRefused,
    RequestLost,
    GatewayFailure,
    RequestDelayed,
    /// The provider processed the request and the proxy received its response.
    Forwarded,
    /// The provider's response was withheld from the client.
    ResponseLost,
}

/// A log entry. This must never contain credentials, addresses or message contents.
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub elapsed_ms: u128,
    pub phase: Phase,
    pub method: Option<String>,
    pub correlation_id: Option<Uuid>,
    pub status: Option<u16>,
    pub resource_id: Option<String>,
}

struct Inner {
    http: reqwest::Client,
    credential: Credential,
    client_token: String,
    started: Instant,
    fenced: Mutex<bool>,
    fault: Mutex<Option<Fault>>,
    delayed: Mutex<Option<Request<Bytes>>>,
    events: Mutex<Vec<Event>>,
    observe: Option<RequestObserver>,
    stalled: Notify,
    login_lookup: Notify,
}

type RequestObserver = Arc<dyn Fn(&Request<Bytes>) + Send + Sync>;

pub struct FaultProxy {
    server: Server,
    inner: Arc<Inner>,
}

impl FaultProxy {
    /// Forward to the endpoint that the credential is bound to.
    pub async fn start(ca: &TestCa, credential: Credential, upstream_ca: Option<&Path>) -> Self {
        Self::start_observed(ca, credential, upstream_ca, None).await
    }

    /// Inspect authenticated requests in a disposable fixture before forwarding or injecting faults.
    #[allow(dead_code)] // The library's writer tests share this proxy without an observer.
    pub async fn start_observed(
        ca: &TestCa,
        credential: Credential,
        upstream_ca: Option<&Path>,
        observe: Option<RequestObserver>,
    ) -> Self {
        Self::listen(
            ca,
            credential,
            http_client(upstream_ca),
            Uuid::new_v4().to_string(),
            observe,
        )
        .await
    }

    /// A second listener for the same destination with its own fence, faults and log.
    #[allow(dead_code)] // Used by the library's process tests.
    pub async fn peer(&self, ca: &TestCa) -> Self {
        Self::listen(
            ca,
            self.inner.credential.clone(),
            self.inner.http.clone(),
            self.inner.client_token.clone(),
            None,
        )
        .await
    }

    async fn listen(
        ca: &TestCa,
        credential: Credential,
        http: reqwest::Client,
        client_token: String,
        observe: Option<RequestObserver>,
    ) -> Self {
        let inner = Arc::new(Inner {
            http,
            credential,
            client_token,
            fenced: Mutex::new(false),
            started: Instant::now(),
            fault: Mutex::new(None),
            delayed: Mutex::new(None),
            events: Mutex::new(Vec::new()),
            observe,
            stalled: Notify::new(),
            login_lookup: Notify::new(),
        });
        let admit = inner.clone();
        let handler = inner.clone();
        let server = Server::start(
            ca,
            move || {
                if *lock(&admit.fenced)
                    || admit
                        .take_fault(|fault| fault == Fault::RefuseConnection)
                        .is_some()
                {
                    admit.log(Phase::ConnectionRefused, None, None);
                    return false;
                }
                true
            },
            move |request| {
                let handler = handler.clone();
                async move { handler.handle(request).await }
            },
        )
        .await;
        FaultProxy { server, inner }
    }

    /// The credential that clients use for the proxy.
    pub fn credential(&self) -> Credential {
        Credential::bind(
            self.server.url(self.inner.credential.endpoint().path()),
            self.inner.client_token.clone(),
        )
    }

    /// Refuse all new connections before TLS. Previously admitted requests can still finish.
    #[allow(dead_code)] // Used by the library's process tests.
    pub fn fence(&self, blocked: bool) {
        *lock(&self.inner.fenced) = blocked;
    }

    /// Apply a fault once, to the next connection or create request.
    pub fn inject(&self, fault: Fault) {
        let previous = lock(&self.inner.fault).replace(fault);
        assert_eq!(previous, None, "The previous fault was never applied");
    }

    /// The writer pauses after this lookup. Inventory page counts depend on the provider.
    pub async fn login_lookup(&self) {
        self.inner.login_lookup.notified().await;
    }

    /// Wait until the provider has processed a mutation whose response is stalled.
    pub async fn stalled(&self) {
        self.inner.stalled.notified().await;
    }

    /// Send the delayed create request to the provider and return the status of its response.
    pub async fn release_delayed(&self) -> StatusCode {
        let request = lock(&self.inner.delayed)
            .take()
            .expect("No request was delayed");
        self.inner.forward(&request).await.status()
    }

    pub fn events(&self) -> Vec<Event> {
        lock(&self.inner.events).clone()
    }

    /// The create requests that the provider has processed through this proxy.
    pub fn forwarded_creates(&self) -> Vec<Event> {
        self.events()
            .into_iter()
            .filter(|event| {
                event.phase == Phase::Forwarded && event.method.as_deref() == Some("POST")
            })
            .collect()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("The proxy panicked")
}

fn empty(status: StatusCode) -> Response<Bytes> {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = status;
    response
}

/// The User in a response. The body is optional after a create, so this also uses `Location`.
fn resource_id(response: &Response<Bytes>) -> Option<String> {
    let body = serde_json::from_slice::<Value>(response.body()).map(normalise);
    if let Some(id) = body
        .ok()
        .and_then(|body| body["id"].as_str().map(str::to_string))
    {
        return Some(id);
    }
    let location = response.headers().get(LOCATION)?.to_str().ok()?;
    let encoded = location.rsplit('/').next()?.replace('+', "%2B");
    url::form_urlencoded::parse(encoded.as_bytes())
        .next()
        .map(|(id, _)| id.into_owned())
}

impl Inner {
    fn take_fault(&self, applies: impl Fn(Fault) -> bool) -> Option<Fault> {
        lock(&self.fault).take_if(|fault| applies(*fault))
    }

    fn log(
        &self,
        phase: Phase,
        request: Option<&Request<Bytes>>,
        response: Option<&Response<Bytes>>,
    ) {
        let correlation_id = request
            .and_then(|request| request.headers().get(CORRELATION_ID))
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        // List responses have no identifier at the top level.
        let resource_id = response.and_then(resource_id);
        lock(&self.events).push(Event {
            elapsed_ms: self.started.elapsed().as_millis(),
            phase,
            method: request.map(|request| request.method().to_string()),
            correlation_id,
            status: response.map(|response| response.status().as_u16()),
            resource_id,
        });
    }

    async fn handle(&self, request: Request<Bytes>) -> Option<Response<Bytes>> {
        let expected = format!("Bearer {}", self.client_token);
        if request
            .headers()
            .get(AUTHORIZATION)
            .is_none_or(|value| value.as_bytes() != expected.as_bytes())
        {
            return Some(empty(StatusCode::UNAUTHORIZED));
        }
        if let Some(observe) = &self.observe {
            observe(&request);
        }

        match self.take_fault(|fault| fault.applies_to(request.method())) {
            Some(fault @ (Fault::FailUpdate | Fault::RefuseUpdate)) => {
                let response = empty(if fault == Fault::RefuseUpdate {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                });
                self.log(Phase::GatewayFailure, Some(&request), Some(&response));
                Some(response)
            }
            Some(Fault::LoseRequest | Fault::LoseUpdate) => {
                self.log(Phase::RequestLost, Some(&request), None);
                None
            }
            Some(Fault::DelayRequest) => {
                self.log(Phase::RequestDelayed, Some(&request), None);
                *lock(&self.delayed) = Some(request);
                None
            }
            Some(Fault::LoseResponse | Fault::LoseUpdateResponse) => {
                let response = self.forward(&request).await;
                self.log(Phase::ResponseLost, Some(&request), Some(&response));
                None
            }
            Some(Fault::StallResponse | Fault::StallUpdateResponse) => {
                let response = self.forward(&request).await;
                self.log(Phase::ResponseLost, Some(&request), Some(&response));
                self.stalled.notify_one();
                std::future::pending().await
            }
            Some(Fault::RefuseConnection) | None => Some(self.forward(&request).await),
        }
    }

    async fn forward(&self, request: &Request<Bytes>) -> Response<Bytes> {
        let mut url: Url = self.credential.endpoint().clone();
        url.set_path(request.uri().path());
        url.set_query(request.uri().query());
        // This is the only place that uses the provider credential. Requests outside the
        // approved endpoint stop here.
        let Some(authorization) = self.credential.authorization_for(&url) else {
            return empty(StatusCode::NOT_FOUND);
        };

        let mut upstream = self
            .http
            .request(request.method().clone(), url)
            .header(AUTHORIZATION, authorization)
            .body(request.body().clone());
        for name in [
            CACHE_CONTROL.as_str(),
            CONTENT_TYPE.as_str(),
            IF_MATCH.as_str(),
            CORRELATION_ID,
        ] {
            if let Some(value) = request.headers().get(name) {
                upstream = upstream.header(name, value);
            }
        }

        // Like any gateway, report an unknown outcome as a server error.
        let Ok(received) = upstream.send().await else {
            return empty(StatusCode::BAD_GATEWAY);
        };
        let mut response = empty(received.status());
        for name in [AGE, CONTENT_TYPE, DATE, ETAG, LOCATION, RETRY_AFTER] {
            if let Some(value) = received.headers().get(&name) {
                response.headers_mut().insert(name, value.clone());
            }
        }
        // The client may only use its credential here, so give it a location that it can read.
        let location = received
            .headers()
            .get(LOCATION)
            .and_then(|location| location.to_str().ok()?.parse::<Url>().ok())
            .filter(|location| self.credential.authorization_for(location).is_some());
        if let (Some(location), Some(host)) = (location, request.headers().get(HOST)) {
            let host = host.to_str().unwrap_or_default();
            let location = format!("https://{host}{}", location.path());
            response
                .headers_mut()
                .insert(LOCATION, location.parse().expect("Invalid location"));
        }
        let Ok(body) = received.bytes().await else {
            return empty(StatusCode::BAD_GATEWAY);
        };
        *response.body_mut() = body;
        self.log(Phase::Forwarded, Some(request), Some(&response));
        if request.uri().query().is_some_and(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .any(|(k, v)| k == "filter" && v.starts_with("userName eq "))
        }) {
            self.login_lookup.notify_one();
        }
        response
    }
}
