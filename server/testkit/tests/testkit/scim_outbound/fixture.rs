//! A SCIM provider with controllable behaviour.
//!
//! The default is a provider that supports what the contract uses from RFC 7643 and RFC 7644.
//! [`Behaviour`] turns off what those make optional, and covers what they leave open. Nothing
//! here is evidence of how a real provider behaves.

use super::{
    client::{
        normalise, same_ignoring_case, Credential, LIST_SCHEMA, PATCH_SCHEMA, SCIM_JSON,
        USER_SCHEMA,
    },
    now,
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
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;

const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const MAX_PAGE_SIZE: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterSupport {
    Supported,
    Refused,
    /// Return everything, as if there were no filter. This is a fault, because RFC 7644 requires
    /// an error.
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Etags {
    None,
    Strong,
    /// Accept weak ETags in `If-Match`, as in the examples of RFC 7644.
    Weak,
    /// Return weak ETags, but never accept them in `If-Match`. HTTP requires this comparison.
    WeakReadOnly,
}

/// How a list goes wrong after some Users have been returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListFault {
    /// Later pages are empty, although `totalResults` counts more Users.
    ShortAfter(usize),
    /// Later pages fail.
    ErrorAfter(usize),
    /// Once, replace the first User after a first page. The total stays the same, but the next
    /// page skips a User.
    ReplaceFirst,
    /// `Resources` isn't a list, although `totalResults` is zero.
    Malformed,
    /// The response has no `schemas`, and claims to be empty.
    NoSchema,
    /// The same, but with the schema of an error.
    WrongSchema,
    /// The response also claims to be empty, with the same names in lower case.
    RepeatedNames,
    /// A cache returns an old, empty list, unless the client asks for a new one.
    Cached,
    /// A cache returns an old, empty list in any case.
    AlwaysCached,
    /// Return the Users in the opposite order for every other complete read.
    Reordered,
    /// Every page claims to be the first one.
    WrongStart,
}

/// Which requests fail with 503.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outage {
    None,
    /// Only the writer's tests in `kanidmd_lib` use these.
    #[allow(dead_code)]
    Lists,
    #[allow(dead_code)]
    Everything,
}

#[derive(Clone, Debug)]
pub struct Behaviour {
    pub outage: Outage,
    /// The path before `/Users`. This can be empty.
    pub base_path: &'static str,
    /// The domains that logins and routing aliases may use. Empty permits any text.
    pub domains: Vec<String>,
    /// The login is the primary address and other emails participate in routing.
    pub emails_are_aliases: bool,
    /// Refuse an alias that another User has as an alias or login. Logins are always unique.
    pub unique_aliases: bool,
    /// Refuse an `externalId` that another User already has.
    pub unique_external_id: bool,
    /// How many matching lists omit a new User before it becomes visible.
    pub hidden_lists: usize,
    /// Return `meta.created`.
    pub report_created: bool,
    /// Return the `Date` header.
    pub report_date: bool,
    /// Return `meta.version`, if there are ETags at all.
    pub report_meta_version: bool,
    /// Support for ETags and conditional updates.
    pub etags: Etags,
    /// Round `Date` up to the next second.
    pub round_date_up: bool,
    /// Fail to return a single User.
    pub fail_reads: bool,
    /// Fail only this User's single-resource reads.
    pub failed_read_id: Option<String>,
    /// Reject this User's single-resource reads as unauthenticated.
    pub rejected_read_id: Option<String>,
    /// Keep aliases, instead of silently ignoring them.
    pub store_aliases: bool,
    /// Return the User after creating it, and not only its location.
    pub return_created_user: bool,
    /// Remove emails from successful POST and PATCH representations.
    pub omit_change_emails: bool,
    /// Return attribute names in lower case.
    pub lower_case_names: bool,
    /// Refuse all creates because of a rate limit, with this `Retry-After`.
    pub rate_limit: Option<u64>,
    /// Store and return `externalId`.
    pub store_external_id: bool,
    pub filters: FilterSupport,
    /// Change the version when an administrator suspends a User that is already suspended.
    pub hold_changes_version: bool,
    pub list_fault: Option<ListFault>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Behaviour {
            outage: Outage::None,
            base_path: "/scim/v2",
            domains: Vec::new(),
            emails_are_aliases: false,
            unique_aliases: true,
            unique_external_id: false,
            hidden_lists: 0,
            report_created: true,
            report_date: true,
            report_meta_version: true,
            etags: Etags::Strong,
            round_date_up: false,
            fail_reads: false,
            failed_read_id: None,
            rejected_read_id: None,
            store_aliases: true,
            return_created_user: true,
            omit_change_emails: false,
            lower_case_names: false,
            rate_limit: None,
            store_external_id: true,
            filters: FilterSupport::Supported,
            hold_changes_version: false,
            list_fault: None,
        }
    }
}

#[derive(Clone, Debug)]
struct User {
    external_id: Option<String>,
    user_name: String,
    display_name: Option<String>,
    /// There is one setting for this, whoever changes it.
    active: bool,
    aliases: Vec<String>,
    primary_email_override: Option<String>,
    created: SystemTime,
    version: u64,
    hidden_lists: usize,
}

struct State {
    behaviour: Behaviour,
    token: String,
    next_id: u64,
    users: BTreeMap<String, User>,
    reserved_logins: Vec<String>,
    /// How many times a list was read from the start.
    lists: usize,
}

#[derive(Debug)]
struct ScimError {
    status: StatusCode,
    scim_type: Option<&'static str>,
}

fn error(status: StatusCode) -> ScimError {
    ScimError {
        status,
        scim_type: None,
    }
}

fn bad_request(scim_type: &'static str) -> ScimError {
    ScimError {
        status: StatusCode::BAD_REQUEST,
        scim_type: Some(scim_type),
    }
}

const NOT_UNIQUE: ScimError = ScimError {
    status: StatusCode::CONFLICT,
    scim_type: Some("uniqueness"),
};

pub struct Fixture {
    server: Server,
    state: Arc<Mutex<State>>,
}

impl Fixture {
    pub async fn start(ca: &TestCa, behaviour: Behaviour) -> Self {
        let state = Arc::new(Mutex::new(State {
            behaviour,
            token: Uuid::new_v4().to_string(),
            next_id: 1,
            users: BTreeMap::new(),
            reserved_logins: Vec::new(),
            lists: 0,
        }));
        let handler_state = state.clone();
        let server = Server::start(
            ca,
            || true,
            move |request| {
                let mut state = lock(&handler_state);
                let mut response = state.handle(&request);
                if state.behaviour.lower_case_names {
                    if let Ok(body) = serde_json::from_slice(response.body()) {
                        *response.body_mut() = normalise(body).to_string().into();
                    }
                }
                if state.behaviour.report_date {
                    let rounding = u64::from(state.behaviour.round_date_up) * 999;
                    let date = http_date((now() + Duration::from_millis(rounding)).into());
                    response
                        .headers_mut()
                        .insert(DATE, date.parse().expect("Invalid date"));
                }
                drop(state);
                async move { Some(response) }
            },
        )
        .await;
        Fixture { server, state }
    }

    /// The disposable credential, which is only valid for this fixture.
    pub fn credential(&self) -> Credential {
        let state = lock(&self.state);
        Credential::bind(
            self.server.url(state.behaviour.base_path),
            state.token.clone(),
        )
    }

    /// Only accept another token from now on. Returns the previous one.
    #[allow(dead_code)]
    pub fn replace_token(&self, token: &str) -> String {
        std::mem::replace(&mut lock(&self.state).token, token.to_string())
    }

    pub fn set_behaviour(&self, change: impl FnOnce(&mut Behaviour)) {
        change(&mut lock(&self.state).behaviour);
    }

    /// How many Users really have this `externalId`, whether or not lists show them.
    pub fn count(&self, external_id: &str) -> usize {
        lock(&self.state)
            .users
            .values()
            .filter(|user| user.external_id.as_deref() == Some(external_id))
            .count()
    }

    /// Add an account directly in the provider, without SCIM.
    pub fn add_local_user(&self, user_name: &str, external_id: Option<&str>) -> String {
        lock(&self.state).insert(User {
            external_id: external_id.map(str::to_string),
            user_name: user_name.to_string(),
            display_name: None,
            active: true,
            aliases: Vec::new(),
            primary_email_override: None,
            created: now(),
            version: 1,
            hidden_lists: 0,
        })
    }

    /// Hide a User from the next lists that would contain it.
    pub fn hide(&self, id: &str, lists: usize) {
        let mut state = lock(&self.state);
        let user = state.users.get_mut(id).expect("User not found");
        user.hidden_lists = lists;
    }

    /// Stop accepting connections.
    pub async fn stop(self) {
        self.server.stop().await;
    }

    /// Delete Users directly in the provider.
    pub fn remove(&self, external_id: &str) {
        lock(&self.state)
            .users
            .retain(|_, user| user.external_id.as_deref() != Some(external_id));
    }

    /// Change a User as the provider's administrator, or replace it with another one that gets the
    /// same identifier.
    pub fn rename(&self, id: &str, user_name: &str, external_id: Option<&str>) {
        let mut state = lock(&self.state);
        let user = state.users.get_mut(id).expect("User not found");
        user.user_name = user_name.to_string();
        user.external_id = external_id.map(str::to_string);
        user.version += 1;
    }

    /// Model a reservation independent of the User and its current addresses.
    pub fn reserve_login(&self, login: &str) {
        lock(&self.state).reserved_logins.push(login.to_string());
    }

    /// Reactivate a User as the provider's administrator.
    #[allow(dead_code)]
    pub fn reactivate(&self, id: &str) {
        let mut state = lock(&self.state);
        let user = state.users.get_mut(id).expect("User not found");
        user.active = true;
        user.version += 1;
    }

    /// Suspend a User as the provider's administrator.
    pub fn hold(&self, id: &str) {
        let mut state = lock(&self.state);
        let hold_changes_version = state.behaviour.hold_changes_version;
        let user = state.users.get_mut(id).expect("User not found");
        if user.active || hold_changes_version {
            user.version += 1;
        }
        user.active = false;
    }

    /// Add an alias as the provider's administrator.
    pub fn add_local_alias(&self, id: &str, alias: &str) {
        let mut state = lock(&self.state);
        let user = state.users.get_mut(id).expect("User not found");
        user.aliases.push(alias.to_string());
        user.version += 1;
    }

    /// Set the primary email shown by SCIM independently of the login.
    #[allow(dead_code)]
    pub fn set_local_primary_email(&self, id: &str, primary: &str) {
        let mut state = lock(&self.state);
        let user = state.users.get_mut(id).expect("User not found");
        user.primary_email_override = Some(primary.to_owned());
        user.version += 1;
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().expect("The fixture panicked")
}

impl State {
    fn insert(&mut self, user: User) -> String {
        // Deliberately not a UUID.
        let id = format!("fixture:{}", self.next_id);
        self.next_id += 1;
        self.users.insert(id.clone(), user);
        id
    }

    fn handle(&mut self, request: &Request<Bytes>) -> Response<Bytes> {
        self.route(request).unwrap_or_else(|error| {
            let mut body = json!({
                "schemas": [ERROR_SCHEMA],
                "status": error.status.as_u16().to_string(),
            });
            if let Some(scim_type) = error.scim_type {
                body["scimType"] = scim_type.into();
            }
            respond(error.status, &body)
                .body(body.to_string().into())
                .expect("Invalid response")
        })
    }

    fn route(&mut self, request: &Request<Bytes>) -> Result<Response<Bytes>, ScimError> {
        let header = |name| {
            request
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
        };
        if header(AUTHORIZATION) != Some(format!("Bearer {}", self.token).as_str()) {
            return Err(error(StatusCode::UNAUTHORIZED));
        }
        if self.behaviour.outage == Outage::Everything {
            return Err(error(StatusCode::SERVICE_UNAVAILABLE));
        }
        let base_path = self.behaviour.base_path;
        let base = format!("https://{}{base_path}", header(HOST).unwrap_or_default());
        let path = request
            .uri()
            .path()
            .strip_prefix(base_path)
            .and_then(|path| path.strip_prefix("/Users"))
            .ok_or(error(StatusCode::NOT_FOUND))?;

        if path.is_empty() {
            return match *request.method() {
                Method::GET if self.behaviour.outage == Outage::Lists => {
                    Err(error(StatusCode::SERVICE_UNAVAILABLE))
                }
                Method::GET => {
                    let cached = match self.behaviour.list_fault {
                        Some(ListFault::Cached) => header(CACHE_CONTROL) != Some("no-cache"),
                        fault => fault == Some(ListFault::AlwaysCached),
                    };
                    if cached {
                        let body = json!({"schemas": [LIST_SCHEMA], "totalResults": 0});
                        return Ok(respond(StatusCode::OK, &body)
                            .header(AGE, 60)
                            .body(body.to_string().into())
                            .expect("Invalid response"));
                    }
                    self.list(request.uri().query().unwrap_or_default(), &base)
                }
                Method::POST => self.create(&parse_body(request)?, &base),
                _ => Err(error(StatusCode::METHOD_NOT_ALLOWED)),
            };
        }
        let id = path
            .strip_prefix('/')
            .ok_or(error(StatusCode::NOT_FOUND))?
            .to_string();
        if !self.users.contains_key(&id) {
            return Err(error(StatusCode::NOT_FOUND));
        }
        match *request.method() {
            Method::GET if self.behaviour.rejected_read_id.as_ref() == Some(&id) => {
                Err(error(StatusCode::UNAUTHORIZED))
            }
            Method::GET
                if self.behaviour.fail_reads
                    || self.behaviour.failed_read_id.as_ref() == Some(&id) =>
            {
                Err(error(StatusCode::SERVICE_UNAVAILABLE))
            }
            Method::GET => Ok(self.user_response(StatusCode::OK, &id, &base, false)),
            Method::PATCH => {
                let etag = self.etag(&id);
                if let (Some(expected), Some(etag)) = (header(IF_MATCH), etag) {
                    if expected != etag || self.behaviour.etags == Etags::WeakReadOnly {
                        return Err(error(StatusCode::PRECONDITION_FAILED));
                    }
                }
                self.patch(&id, &parse_body(request)?)?;
                Ok(self.user_response(StatusCode::OK, &id, &base, true))
            }
            // The exporter never replaces or deletes a User, so neither is available.
            _ => Err(error(StatusCode::METHOD_NOT_ALLOWED)),
        }
    }

    /// The current validator, if this provider has them.
    fn etag(&self, id: &str) -> Option<String> {
        let version = self.users[id].version;
        match self.behaviour.etags {
            Etags::None => None,
            Etags::Strong => Some(format!("\"{version}\"")),
            Etags::Weak | Etags::WeakReadOnly => Some(format!("W/\"{version}\"")),
        }
    }

    fn create(&mut self, body: &Value, base: &str) -> Result<Response<Bytes>, ScimError> {
        if let Some(seconds) = self.behaviour.rate_limit {
            return Ok(Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(RETRY_AFTER, seconds)
                .body(Bytes::new())
                .expect("Invalid response"));
        }
        require_schema(body, USER_SCHEMA)?;
        let text = |name: &str| body[name].as_str().map(str::to_string);
        let user_name = text("username").ok_or(bad_request("invalidValue"))?;
        let external_id = text("externalid").filter(|_| self.behaviour.store_external_id);
        let aliases = email_values(&body["emails"])?
            .into_iter()
            .filter(|email| self.behaviour.store_aliases && !self.is_primary(email, &user_name))
            .collect::<Vec<_>>();
        self.check_login(&user_name, None)?;
        for email in &aliases {
            self.check_email(email, None)?;
        }
        if self.behaviour.unique_external_id
            && external_id.is_some()
            && self
                .users
                .values()
                .any(|user| user.external_id == external_id)
        {
            return Err(NOT_UNIQUE);
        }
        let id = self.insert(User {
            external_id,
            user_name,
            display_name: text("displayname"),
            active: body["active"].as_bool().unwrap_or(true),
            aliases,
            primary_email_override: None,
            created: now(),
            version: 1,
            hidden_lists: self.behaviour.hidden_lists,
        });
        let mut response = self.user_response(StatusCode::CREATED, &id, base, true);
        if !self.behaviour.return_created_user {
            *response.body_mut() = Bytes::new();
        }
        Ok(response)
    }

    fn check_login(&self, login: &str, owner: Option<&str>) -> Result<(), ScimError> {
        // Logins stay unique even in the negative control that permits duplicate aliases.
        if self.users.iter().any(|(id, user)| {
            owner != Some(id.as_str()) && same_ignoring_case(&user.user_name, login)
        }) {
            return Err(NOT_UNIQUE);
        }
        self.check_domain(login)?;
        self.check_routing_conflicts(login, owner)
    }

    fn is_primary(&self, address: &str, login: &str) -> bool {
        self.behaviour.emails_are_aliases && same_ignoring_case(address, login)
    }

    fn check_email(&self, address: &str, owner: Option<&str>) -> Result<(), ScimError> {
        if self.behaviour.emails_are_aliases {
            self.check_domain(address)?;
            self.check_routing_conflicts(address, owner)?;
        }
        Ok(())
    }

    fn check_domain(&self, address: &str) -> Result<(), ScimError> {
        let domains = &self.behaviour.domains;
        let enabled = address.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domains.iter().any(|enabled| enabled == domain)
        });
        if !domains.is_empty() && !enabled {
            return Err(bad_request("invalidValue"));
        }
        Ok(())
    }

    fn check_routing_conflicts(&self, address: &str, owner: Option<&str>) -> Result<(), ScimError> {
        let taken = self.behaviour.emails_are_aliases
            && self.behaviour.unique_aliases
            && self.users.iter().any(|(id, user)| {
                owner != Some(id.as_str())
                    && user
                        .aliases
                        .iter()
                        .chain([&user.user_name])
                        .any(|used| same_ignoring_case(used, address))
            });
        if taken
            || self
                .reserved_logins
                .iter()
                .any(|login| same_ignoring_case(login, address))
        {
            return Err(NOT_UNIQUE);
        }
        Ok(())
    }

    /// Apply all operations or none of them.
    fn patch(&mut self, id: &str, body: &Value) -> Result<(), ScimError> {
        require_schema(body, PATCH_SCHEMA)?;
        let mut user = self.users[id].clone();
        for operation in body["operations"]
            .as_array()
            .ok_or(bad_request("invalidSyntax"))?
        {
            let value = &operation["value"];
            let text = |name: &str| operation[name].as_str().unwrap_or_default();
            // Values in a path keep their case.
            let path = text("path");
            let attribute = path.split('[').next().unwrap_or_default();
            match (
                text("op").to_ascii_lowercase().as_str(),
                attribute.to_ascii_lowercase().as_str(),
            ) {
                ("replace", "active") => {
                    user.active = value.as_bool().ok_or(bad_request("invalidValue"))?;
                }
                ("replace", "username") => {
                    let login = value.as_str().ok_or(bad_request("invalidValue"))?;
                    self.check_login(login, Some(id))?;
                    user.user_name = login.to_string();
                }
                ("replace", "displayname") => {
                    let name = value.as_str().ok_or(bad_request("invalidValue"))?;
                    user.display_name = Some(name.to_string());
                }
                ("add", "emails") => {
                    for email in email_values(value)? {
                        self.check_email(&email, Some(id))?;
                        if !self.is_primary(&email, &user.user_name)
                            && !user
                                .aliases
                                .iter()
                                .any(|existing| same_ignoring_case(existing, &email))
                        {
                            user.aliases.push(email);
                        }
                    }
                }
                ("remove", "emails") => {
                    let alias = path[attribute.len()..]
                        .strip_prefix('[')
                        .and_then(|rest| rest.strip_suffix(']'))
                        .and_then(|filter| equality(filter, "value"))
                        .ok_or(bad_request("invalidPath"))?;
                    if self.is_primary(&alias, &user.user_name) {
                        return Err(bad_request("mutability"));
                    }
                    let before = user.aliases.len();
                    user.aliases
                        .retain(|existing| !same_ignoring_case(existing, &alias));
                    if user.aliases.len() == before {
                        return Err(bad_request("noTarget"));
                    }
                }
                _ => return Err(bad_request("invalidPath")),
            }
        }
        user.version += 1;
        self.users.insert(id.to_string(), user);
        Ok(())
    }

    fn list(&mut self, query: &str, base: &str) -> Result<Response<Bytes>, ScimError> {
        let query: BTreeMap<_, _> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let filter = match (query.get("filter"), self.behaviour.filters) {
            (Some(text), FilterSupport::Supported) => Some(Filter::parse(text)?),
            (Some(_), FilterSupport::Refused) => return Err(bad_request("invalidFilter")),
            (Some(_), FilterSupport::Ignored) | (None, _) => None,
        };
        let number = |name: &str, default: usize| match query.get(name) {
            Some(value) => value.parse().map_err(|_| bad_request("invalidValue")),
            None => Ok(default),
        };
        let start = number("startIndex", 1)?.max(1) - 1;
        let count = number("count", 100)?.min(MAX_PAGE_SIZE);

        let mut found = Vec::new();
        for (id, user) in &mut self.users {
            if filter
                .as_ref()
                .is_some_and(|filter| !filter.accepts(id, user))
            {
                continue;
            }
            if user.hidden_lists > 0 {
                user.hidden_lists -= 1;
                continue;
            }
            found.push(id.clone());
        }

        if start == 0 {
            self.lists += 1;
        }
        if self.behaviour.list_fault == Some(ListFault::Reordered) && self.lists.is_multiple_of(2) {
            found.reverse();
        }

        let mut end = found.len();
        match self.behaviour.list_fault {
            Some(ListFault::ShortAfter(limit)) => end = end.min(limit),
            Some(ListFault::ErrorAfter(limit)) if start >= limit => {
                return Err(error(StatusCode::INTERNAL_SERVER_ERROR));
            }
            Some(ListFault::ErrorAfter(limit)) => end = end.min(limit),
            _ => {}
        }
        let resources: Vec<Value> = found[..end]
            .iter()
            .skip(start)
            .take(count)
            .map(|id| self.render(id, base))
            .collect();
        let mut body = json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": found.len(),
            "startIndex": start + 1,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        });
        match self.behaviour.list_fault {
            Some(ListFault::Malformed) => {
                body["totalResults"] = 0.into();
                body["Resources"] = json!({});
            }
            Some(ListFault::NoSchema) => body = json!({"totalResults": 0}),
            Some(ListFault::WrongSchema) => {
                body = json!({"schemas": [ERROR_SCHEMA], "totalResults": 0});
            }
            Some(ListFault::RepeatedNames) => {
                body["totalresults"] = 0.into();
                body["resources"] = json!([]);
            }
            Some(ListFault::WrongStart) => body["startIndex"] = 1.into(),
            Some(ListFault::ReplaceFirst) if start == 0 && found.len() > count => {
                self.behaviour.list_fault = None;
                let first = self.users.remove(&found[0]).expect("User not found");
                self.insert(User {
                    user_name: format!("replacement-{}", first.user_name),
                    ..first
                });
            }
            _ => {}
        }
        Ok(respond(StatusCode::OK, &body)
            .body(body.to_string().into())
            .expect("Invalid response"))
    }

    fn render(&self, id: &str, base: &str) -> Value {
        let user = &self.users[id];
        let primary = user.primary_email_override.as_deref().or_else(|| {
            self.behaviour
                .emails_are_aliases
                .then_some(user.user_name.as_str())
        });
        let emails: Vec<Value> = primary
            .into_iter()
            .map(|value| json!({"value": value, "primary": true}))
            .chain(user.aliases.iter().map(|alias| json!({"value": alias})))
            .collect();
        let mut body = json!({
            "schemas": [USER_SCHEMA],
            "id": id,
            "userName": user.user_name,
            "active": user.active,
            "emails": emails,
            "meta": {
                "resourceType": "User",
                "location": format!("{base}/Users/{id}"),
            },
        });
        if let Some(etag) = self.etag(id).filter(|_| self.behaviour.report_meta_version) {
            body["meta"]["version"] = etag.into();
        }
        if let Some(external_id) = &user.external_id {
            body["externalId"] = external_id.as_str().into();
        }
        if let Some(display_name) = &user.display_name {
            body["displayName"] = display_name.as_str().into();
        }
        if self.behaviour.report_created {
            body["meta"]["created"] = OffsetDateTime::from(user.created)
                .format(&Rfc3339)
                .expect("Invalid time")
                .into();
        }
        body
    }

    fn user_response(
        &self,
        status: StatusCode,
        id: &str,
        base: &str,
        changed: bool,
    ) -> Response<Bytes> {
        let mut body = self.render(id, base);
        if changed && self.behaviour.omit_change_emails {
            body.as_object_mut().expect("User object").remove("emails");
        }
        let mut response = respond(status, &body);
        if let Some(etag) = self.etag(id) {
            response = response.header(ETAG, etag);
        }
        response
            .body(body.to_string().into())
            .expect("Invalid response")
    }
}

/// The equality filters that the contract needs.
enum Filter {
    Id(String),
    ExternalId(String),
    UserName(String),
}

impl Filter {
    fn parse(text: &str) -> Result<Self, ScimError> {
        equality(text, "id")
            .map(Filter::Id)
            .or_else(|| equality(text, "externalId").map(Filter::ExternalId))
            .or_else(|| equality(text, "userName").map(Filter::UserName))
            .ok_or(bad_request("invalidFilter"))
    }

    fn accepts(&self, id: &str, user: &User) -> bool {
        match self {
            Filter::Id(value) => id == value,
            Filter::ExternalId(value) => user.external_id.as_ref() == Some(value),
            Filter::UserName(value) => same_ignoring_case(&user.user_name, value),
        }
    }
}

/// The fixed format of HTTP dates, which are always in UTC.
fn http_date(time: OffsetDateTime) -> String {
    format!(
        "{:.3}, {:02} {:.3} {:04} {:02}:{:02}:{:02} GMT",
        time.weekday().to_string(),
        time.day(),
        time.month().to_string(),
        time.year(),
        time.hour(),
        time.minute(),
        time.second(),
    )
}

/// The value in `attribute eq "value"`. SCIM ignores the case of the first two parts.
fn equality(filter: &str, attribute: &str) -> Option<String> {
    let mut parts = filter.splitn(3, ' ');
    let matches =
        parts.next()?.eq_ignore_ascii_case(attribute) && parts.next()?.eq_ignore_ascii_case("eq");
    serde_json::from_str(parts.next()?).ok().filter(|_| matches)
}

fn parse_body(request: &Request<Bytes>) -> Result<Value, ScimError> {
    serde_json::from_slice(request.body())
        .map(normalise)
        .map_err(|_| bad_request("invalidSyntax"))
}

fn require_schema(body: &Value, schema: &str) -> Result<(), ScimError> {
    body["schemas"]
        .as_array()
        .is_some_and(|schemas| schemas.iter().any(|value| value == schema))
        .then_some(())
        .ok_or(bad_request("invalidSyntax"))
}

fn email_values(emails: &Value) -> Result<Vec<String>, ScimError> {
    emails
        .as_array()
        .into_iter()
        .flatten()
        .map(|email| {
            email["value"]
                .as_str()
                .map(str::to_string)
                .ok_or(bad_request("invalidValue"))
        })
        .collect()
}

fn respond(status: StatusCode, body: &Value) -> hyper::http::response::Builder {
    let mut response = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, SCIM_JSON);

    if status == StatusCode::CREATED {
        if let Some(location) = body["meta"]["location"].as_str() {
            response = response.header(LOCATION, location);
        }
    }
    response
}
