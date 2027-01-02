//! Tests of the endpoints that the web client administers entries with.

use crate::testkit::session::{create_person, recorded_sessions, Browser, SAME_ORIGIN};
use kanidm_client::{KanidmClient, StatusCode};
use kanidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
};
use reqwest::Method;
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// The browser of the test person, who is a member of some of the built-in groups.
struct Administrator<'a> {
    rsclient: &'a KanidmClient,
    browser: Browser<'a>,
    bearer: String,
}

impl<'a> Administrator<'a> {
    async fn new(rsclient: &'a KanidmClient, groups: &[&str]) -> Self {
        create_person(rsclient).await;
        rsclient
            .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to authenticate as idm_admin");
        for group in groups {
            rsclient
                .idm_group_add_members(group, &[NOT_ADMIN_TEST_USERNAME])
                .await
                .expect("Failed to add the member");
        }

        let browser = Browser::new(rsclient);
        let bearer = browser
            .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
            .await;
        recorded_sessions(&browser, &bearer, 1).await;
        Administrator {
            rsclient,
            browser,
            bearer,
        }
    }

    async fn unlock(&mut self) {
        self.bearer = self
            .browser
            .cookie_reauth(&self.bearer, NOT_ADMIN_TEST_PASSWORD)
            .await;
    }

    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let request = self
            .browser
            .bare(method, path, Some(&self.bearer))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1);
        let response = match body {
            Some(body) => request.json(&body),
            None => request,
        }
        .send()
        .await
        .expect("Failed to send request");
        let status = response.status();
        assert_eq!(
            response.headers()["cache-control"],
            "no-store, no-cache, max-age=0"
        );
        let body = response.text().await.expect("Failed to read response");
        (
            status,
            serde_json::from_str(&body).unwrap_or(Value::String(body)),
        )
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.send(Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(Method::POST, path, Some(body)).await
    }

    async fn put(&self, body: Value) -> (StatusCode, Value) {
        self.send(Method::PUT, "/scim/v1/Entry", Some(body)).await
    }

    async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.send(Method::DELETE, path, None).await
    }

    /// The names of the entries in the list, sorted.
    async fn list(&self, path: &str, filter: &str) -> Vec<String> {
        let mut url = self.rsclient.make_url(path);
        url.query_pairs_mut()
            .append_pair("sortBy", "name")
            .append_pair("filter", filter);
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let (status, list) = self.get(&path).await;
        assert_eq!(status, StatusCode::OK, "{list}");
        list["resources"]
            .as_array()
            .expect("No resources")
            .iter()
            .map(|entry| entry["name"].as_str().expect("No name").to_string())
            .collect()
    }

    async fn access(&self) -> Value {
        let (status, access) = self.get("/v1/self/_administration").await;
        assert_eq!(status, StatusCode::OK);
        access
    }
}

const NO_ACCESS: (bool, bool) = (false, false);
const ALL_ACCESS: (bool, bool) = (true, true);

fn access(
    person: (bool, bool),
    group: (bool, bool),
    oauth2_client: (bool, bool),
    service_account: (bool, bool),
) -> Value {
    json!({
        "person": { "view": person.0, "create": person.1 },
        "group": { "view": group.0, "create": group.1 },
        "oauth2_client": { "view": oauth2_client.0, "create": oauth2_client.1 },
        "service_account": { "view": service_account.0, "create": service_account.1 },
        "custom_field": { "view": false, "create": false },
        "scim_outbound": { "view": false, "create": false },
        "domain": { "view": false, "create": false },
        "dynamic_registration_available": true
    })
}

const SERVICE_ACCOUNTS: &str = "/scim/v1/ServiceAccount";
const PERSON_FIELDS: &str = "/scim/v1/PersonField";

fn desk(group: Option<&str>, own: &str) -> Value {
    json!({ "name": "ext_desk", "label": "Desk", "access": { "group": group, "own": own } })
}

fn backup(manager: &str) -> Value {
    json!({ "name": "backup", "displayname": "Nightly Backup", "entry_managed_by": manager })
}

fn token(label: &str) -> Value {
    json!({ "label": label, "expiry": null, "read_write": false, "compact": false })
}

fn wiki() -> Value {
    json!({
        "name": "wiki",
        "displayname": "Team Wiki",
        "oauth2_rs_origin_landing": "https://wiki.example.com"
    })
}

#[kanidmd_testkit::test]
async fn test_administration_of_nothing(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &[]).await;
    assert_eq!(
        user.access().await,
        access(NO_ACCESS, NO_ACCESS, NO_ACCESS, NO_ACCESS)
    );
    user.unlock().await;
    assert_eq!(
        user.access().await,
        access(NO_ACCESS, NO_ACCESS, NO_ACCESS, NO_ACCESS)
    );

    // The user sees only themself.
    assert_eq!(
        user.list("/scim/v1/Person", "name pr").await,
        [NOT_ADMIN_TEST_USERNAME]
    );
    for (path, body) in [
        (
            "/scim/v1/Person",
            json!({ "name": "lena", "displayname": "Lena" }),
        ),
        ("/scim/v1/Group", json!({ "name": "team" })),
        ("/scim/v1/OAuth2Service/_basic", wiki()),
        ("/scim/v1/OAuth2Service/_public", wiki()),
        (SERVICE_ACCOUNTS, backup(NOT_ADMIN_TEST_USERNAME)),
        (PERSON_FIELDS, desk(None, "hidden")),
    ] {
        let (status, body) = user.post(path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, "accessdenied");
    }

    // Other people's service accounts don't exist for the user.
    rsclient
        .idm_service_account_create("backup", "Nightly Backup", "idm_admins")
        .await
        .expect("Failed to create the service account");
    let account = || async {
        rsclient
            .idm_service_account_get("backup")
            .await
            .expect("Failed to read the service account")
            .expect("No service account")
    };
    let before = account().await;
    let id = &before.attrs["uuid"][0];
    assert_eq!(
        user.list(SERVICE_ACCOUNTS, "name pr").await,
        Vec::<String>::new()
    );
    for (status, _) in [
        user.get(&format!("{SERVICE_ACCOUNTS}/{id}")).await,
        user.put(json!({ "id": id, "displayname": "Mine" })).await,
        user.delete(&format!("/scim/v1/Entry/{id}")).await,
        user.post(
            &format!("/v1/service_account/{id}/_api_token"),
            token("mine"),
        )
        .await,
    ] {
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert_eq!(account().await, before);

    // Nobody can use these without an account.
    for path in [
        "/v1/self/_administration",
        "/scim/v1/Person",
        "/scim/v1/Group",
        "/scim/v1/Group/idm_admins",
        "/scim/v1/OAuth2Service",
        "/scim/v1/OAuth2Service/wiki",
        SERVICE_ACCOUNTS,
        "/scim/v1/ServiceAccount/anonymous",
        PERSON_FIELDS,
    ] {
        let response = user.browser.send(Method::GET, path, None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[kanidmd_testkit::test]
async fn test_administration_of_people(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &["idm_people_admins"]).await;
    let lena = json!({
        "name": "lena",
        "displayname": "Lena Fischer",
        "mail": [{ "value": "lena@example.com", "primary": true }]
    });

    // What is offered does not depend on whether editing is unlocked, but what is permitted does.
    assert_eq!(user.access().await["person"]["create"], true);
    let (status, _) = user.post("/scim/v1/Person", lena.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        user.get("/scim/v1/Person/lena").await.0,
        StatusCode::NOT_FOUND
    );

    user.unlock().await;
    let (status, created) = user.post("/scim/v1/Person", lena.clone()).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["displayname"], "Lena Fischer");
    assert_eq!(
        created["class"],
        json!(["account", "memberof", "object", "person"])
    );
    assert_eq!(
        user.access().await,
        access(ALL_ACCESS, NO_ACCESS, NO_ACCESS, NO_ACCESS)
    );

    let path = format!("/scim/v1/Person/{}", created["id"].as_str().expect("No id"));
    let (status, person) = user.get(&path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(person["mail"][0]["value"], "lena@example.com");

    // The classes can't be chosen.
    let (status, robot) = user
        .post(
            "/scim/v1/Person",
            json!({ "name": "robot", "displayname": "Robot", "class": ["service_account"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{robot}");
    assert_eq!(robot["class"], created["class"]);
    let (status, body) = user.post("/scim/v1/Entry", lena.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, "sc0027classsetinvalid");

    let (status, body) = user.post("/scim/v1/Person", lena).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["conflicting_attributes"]
        .as_array()
        .expect("No attributes")
        .contains(&json!("name")));

    // Dates are stored in UTC.
    let id = &created["id"];
    let (status, person) = user
        .put(json!({ "id": id, "account_expire": "2031-03-01T11:00:00+10:30" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{person}");
    assert_eq!(person["account_expire"], "2031-03-01T00:30:00Z");
    for date in ["", "tomorrow", "9999-12-31T23:59:59-01:00"] {
        let (status, body) = user.put(json!({ "id": id, "account_expire": date })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{date}");
        assert_eq!(body, "sc0010datetimesyntaxinvalid");
    }
    let (_, person) = user.get(&path).await;
    assert_eq!(person["account_expire"], "2031-03-01T00:30:00Z");

    // This user can't see groups, and a group is not a person.
    assert_eq!(
        user.list("/scim/v1/Group", "name pr").await,
        Vec::<String>::new()
    );
    for path in [
        "/scim/v1/Group/test_group",
        "/scim/v1/Person/test_group",
        "/scim/v1/Group/lena",
    ] {
        assert_eq!(user.get(path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    let (status, _) = user.post("/scim/v1/Group", json!({ "name": "team" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = user.get("/scim/v1/Person?count=5&startIndex=999").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, "sc0029paginationoutofbounds");

    // A deleted person is gone from the list.
    let (status, _) = user
        .delete(&format!("/scim/v1/Entry/{}", id.as_str().expect("No id")))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(user.get(&path).await.0, StatusCode::NOT_FOUND);
    assert!(!user
        .list("/scim/v1/Person", "name pr")
        .await
        .contains(&"lena".to_string()));
}

#[kanidmd_testkit::test]
async fn test_administration_of_groups(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &["idm_group_admins"]).await;
    assert_eq!(
        user.access().await,
        access(NO_ACCESS, ALL_ACCESS, NO_ACCESS, NO_ACCESS)
    );

    let ops = json!({ "name": "operations", "description": "Runs the Servers" });
    assert_eq!(
        user.post("/scim/v1/Group", ops.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    user.unlock().await;
    let (status, created) = user.post("/scim/v1/Group", ops).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["description"], "Runs the Servers");
    let (status, _) = user
        .post(
            "/scim/v1/Group",
            json!({ "name": "server_owners", "description": "Decides" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, group) = user.get("/scim/v1/Group/operations").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(group["id"], created["id"]);

    // Search the name and description, with and without the built-in groups.
    let own = ["operations", "server_owners", "test_group"];
    assert_eq!(
        user.list("/scim/v1/Group", r#"not (class eq "builtin")"#)
            .await,
        own
    );
    assert!(user.list("/scim/v1/Group", "name pr").await.len() > own.len());
    let search = r#"(name co "server" or description co "server")"#;
    assert_eq!(
        user.list("/scim/v1/Group", search).await,
        ["idm_mail_servers", "operations", "server_owners"]
    );
    let without = format!(r#"{search} and not (class eq "builtin")"#);
    assert_eq!(user.list("/scim/v1/Group", &without).await, own[..2]);
    assert_eq!(
        user.list(
            "/scim/v1/Group",
            r#"(name co "idm" or description co "idm") and not (class eq "builtin")"#
        )
        .await,
        Vec::<String>::new()
    );

    // This user can't see other people, but can add them.
    let members = "/v1/group/operations/_attr/member";
    let add = |name: &'static str| user.post(members, json!([name]));
    assert_eq!(add(NOT_ADMIN_TEST_USERNAME).await.0, StatusCode::OK);
    assert_eq!(add("server_owners").await.0, StatusCode::OK);
    let (status, body) = add("nobody_has_this_name").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["plugin"]["referentialintegrity"].is_string(), "{body}");
    let (_, group) = user.get("/scim/v1/Group/operations").await;
    assert_eq!(group["member"].as_array().map(Vec::len), Some(2));

    let (status, body) = user
        .put(json!({ "id": created["id"], "entry_managed_by": "nobody_has_this_name" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["plugin"]["referentialintegrity"].is_string(), "{body}");
    let (status, group) = user
        .put(json!({ "id": created["id"], "entry_managed_by": "server_owners" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{group}");
}

#[kanidmd_testkit::test]
async fn test_administration_credential_reset(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &["idm_service_desk"]).await;
    rsclient
        .idm_person_account_create("lena", "Lena")
        .await
        .expect("Failed to create the person");
    assert_eq!(
        user.access().await,
        access((true, false), NO_ACCESS, NO_ACCESS, NO_ACCESS)
    );

    let reset = "/v1/person/lena/_credential/_update_intent/3600";
    let (status, body) = user.get(reset).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "accessdenied");

    user.unlock().await;
    let (status, link) = user.get(reset).await;
    assert_eq!(status, StatusCode::OK);
    assert!(link["token"].is_string());

    // The service desk has no access to the credentials of an administrator.
    rsclient
        .idm_group_add_members("idm_people_admins", &["lena"])
        .await
        .expect("Failed to add the member");
    let (status, body) = user.get(reset).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "notauthorised");
}

#[kanidmd_testkit::test]
async fn test_administration_of_oauth2_resource_indicators(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &["idm_oauth2_admins"]).await;
    user.unlock().await;
    let create = "/scim/v1/OAuth2Service/_basic";
    let (status, client) = user.post(create, wiki()).await;
    assert_eq!(status, StatusCode::OK, "{client}");

    let attribute = "oauth2_rs_resource_indicators";
    let api = "/v1/oauth2/wiki";
    let resources = format!("{api}/_attr/{attribute}");
    let jmap = "https://mail.example.test/JMAP";
    let imap = "imaps://mail.example.test:993";
    let host = "mail.example.test";
    let discovery = [
        "/oauth2/openid/wiki/.well-known/oauth-authorization-server",
        "/oauth2/openid/wiki/.well-known/openid-configuration",
    ];
    for path in discovery {
        let (status, metadata) = user.get(path).await;
        assert_eq!(status, StatusCode::OK, "{metadata}");
        assert!(metadata.get("protected_resources").is_none());
    }

    for invalid in [
        "Mail.example.test",
        "*.example.test",
        "bücher.example.test",
        "192.0.2.1",
        "https://mail.example.test/#fragment",
    ] {
        let (status, body) = user.post(&resources, json!([jmap, invalid])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(user.get(api).await.1["attrs"].get(attribute).is_none());
    }

    let (status, body) = user.post(&resources, json!([jmap, imap, host])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        user.get(api).await.1["attrs"][attribute],
        json!([jmap, imap, host])
    );
    for path in discovery {
        let (status, metadata) = user.get(path).await;
        assert_eq!(status, StatusCode::OK, "{metadata}");
        assert_eq!(metadata["protected_resources"], json!([jmap, host]));
    }

    let locked = user
        .browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let unlocked = std::mem::replace(&mut user.bearer, locked);
    let (status, _) = user
        .send(Method::DELETE, &resources, Some(json!([jmap])))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The address is checked after the permission.
    let (status, _) = user.post(&resources, json!(["Mail.example.test"])).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        user.get(api).await.1["attrs"][attribute],
        json!([jmap, imap, host])
    );
    user.bearer = unlocked;

    let (status, body) = user
        .send(Method::DELETE, &resources, Some(json!([jmap, host])))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(user.get(api).await.1["attrs"][attribute], json!([imap]));
    for path in discovery {
        let (status, metadata) = user.get(path).await;
        assert_eq!(status, StatusCode::OK, "{metadata}");
        assert!(metadata.get("protected_resources").is_none());
    }
}

#[kanidmd_testkit::test]
async fn test_administration_of_adfs_compatibility(rsclient: &KanidmClient) {
    const OUTLOOK: &str = "d3590ed6-52b3-4102-aeff-aad2292ab01c";
    const APPLE_MAIL: &str = "f8d98a96-0999-43f5-8af3-69971c7bb423";
    let mut user = Administrator::new(rsclient, &["idm_oauth2_admins"]).await;
    user.unlock().await;
    for (kind, name) in [("_public", "mail"), ("_basic", "wiki")] {
        let mut client = wiki();
        client["name"] = json!(name);
        let (status, client) = user
            .post(&format!("/scim/v1/OAuth2Service/{kind}"), client)
            .await;
        assert_eq!(status, StatusCode::OK, "{client}");
    }
    let api = "/v1/oauth2/mail";
    let ids = format!("{api}/_attr/oauth2_rs_adfs_client_id");
    let compat = |enabled: &str| json!({ "attrs": { "oauth2_rs_adfs_compat": [enabled] } });
    let discovery = "/adfs/.well-known/openid-configuration";

    // Only a session that is unlocked can change this.
    let locked = user
        .browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let unlocked = std::mem::replace(&mut user.bearer, locked);
    let (status, _) = user.send(Method::PATCH, api, Some(compat("true"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        user.post(&ids, json!([OUTLOOK])).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = user.get(api).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let attrs = &body["attrs"];
    assert_eq!(attrs["name"], json!(["mail"]));
    assert!(attrs.get("oauth2_rs_adfs_compat").is_none());
    assert!(attrs.get("oauth2_rs_adfs_client_id").is_none());
    assert_eq!(user.get(discovery).await.0, StatusCode::NOT_FOUND);
    user.bearer = unlocked;

    // A client with a secret can't have this.
    let (status, _) = user
        .send(Method::PATCH, "/v1/oauth2/wiki", Some(compat("true")))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(user.get(discovery).await.0, StatusCode::NOT_FOUND);

    let (status, body) = user.send(Method::PATCH, api, Some(compat("true"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(user.get(discovery).await.0, StatusCode::OK);

    let (status, _) = user.post(&ids, json!(["Outlook"])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for id in [OUTLOOK, APPLE_MAIL] {
        let (status, body) = user.post(&ids, json!([id])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(
        user.get(api).await.1["attrs"]["oauth2_rs_adfs_client_id"],
        json!([OUTLOOK, APPLE_MAIL])
    );
    let (status, body) = user
        .send(Method::DELETE, &ids, Some(json!([OUTLOOK])))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        user.get(api).await.1["attrs"]["oauth2_rs_adfs_client_id"],
        json!([APPLE_MAIL])
    );

    // The access tokens can be those of another client, but not of the client itself or a group.
    let token_client = |name: &str| json!({ "attrs": { "oauth2_rs_adfs_token_client": [name] } });
    for name in ["mail", "idm_oauth2_admins", "missing"] {
        let (status, body) = user
            .send(Method::PATCH, api, Some(token_client(name)))
            .await;
        assert!(status.is_client_error(), "{name}: {body}");
    }
    let has_token_client = async |user: &Administrator<'_>| {
        let (status, body) = user.get(api).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["attrs"].get("oauth2_rs_adfs_token_client").cloned()
    };
    assert!(has_token_client(&user).await.is_none());
    let (status, body) = user
        .send(Method::PATCH, api, Some(token_client("wiki")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let value = has_token_client(&user).await.expect("No token client");
    let (_, wiki) = user.get("/v1/oauth2/wiki").await;
    assert_eq!(value, wiki["attrs"]["uuid"]);
    let (_, client) = user.get("/scim/v1/OAuth2Service/mail").await;
    assert_eq!(
        client["oauth2_rs_adfs_token_client"]["value"],
        "wiki@localhost"
    );

    // Neither a locked session nor another person can change it.
    let locked = user
        .browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let unlocked = std::mem::replace(&mut user.bearer, locked);
    let attribute = format!("{api}/_attr/oauth2_rs_adfs_token_client");
    assert_eq!(user.delete(&attribute).await.0, StatusCode::FORBIDDEN);
    assert_eq!(has_token_client(&user).await, Some(value.clone()));
    user.bearer = unlocked;
    rsclient
        .idm_group_remove_members("idm_oauth2_admins", &[NOT_ADMIN_TEST_USERNAME])
        .await
        .expect("Failed to remove the member");
    assert!(user.delete(&attribute).await.0.is_client_error());
    rsclient
        .idm_group_add_members("idm_oauth2_admins", &[NOT_ADMIN_TEST_USERNAME])
        .await
        .expect("Failed to add the member");
    assert_eq!(has_token_client(&user).await, Some(value));
    let (status, body) = user.delete(&attribute).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(has_token_client(&user).await.is_none());

    let (status, body) = user.send(Method::PATCH, api, Some(compat("false"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(user.get(discovery).await.0, StatusCode::NOT_FOUND);
}

#[kanidmd_testkit::test]
async fn test_administration_of_oauth2_clients(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &["idm_oauth2_admins"]).await;
    // There are none yet.
    assert_eq!(
        user.access().await,
        access(NO_ACCESS, NO_ACCESS, (false, true), NO_ACCESS)
    );
    let create = "/scim/v1/OAuth2Service/_basic";
    assert_eq!(
        user.post(create, wiki()).await.0,
        StatusCode::FORBIDDEN,
        "Editing is locked"
    );

    user.unlock().await;
    let (status, created) = user.post(create, wiki()).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(
        created["oauth2_rs_origin_landing"],
        "https://wiki.example.com/"
    );
    let has_class = |entry: &Value, class: &str| {
        entry["class"]
            .as_array()
            .expect("No classes")
            .contains(&json!(class))
    };
    assert!(has_class(&created, "oauth2_resource_server_basic"));
    let (status, app) = user
        .post(
            "/scim/v1/OAuth2Service/_public",
            json!({
                "name": "notes",
                "displayname": "Notes",
                "oauth2_rs_origin_landing": "https://notes.example.com"
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{app}");
    assert!(has_class(&app, "oauth2_resource_server_public"));
    assert_eq!(
        user.access().await,
        access(NO_ACCESS, NO_ACCESS, ALL_ACCESS, NO_ACCESS)
    );
    assert_eq!(
        user.list(
            "/scim/v1/OAuth2Service",
            r#"name co "wiki" or displayname co "TEAM""#
        )
        .await,
        ["wiki"]
    );

    let (status, body) = user.post(create, wiki()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["conflicting_attributes"]
        .as_array()
        .expect("No attributes")
        .contains(&json!("name")));
    let mut invalid = wiki();
    invalid["oauth2_rs_origin_landing"] = json!("wiki");
    let (status, body) = user.post(create, invalid).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, "sc0007urlsyntaxinvalid");

    let id = created["id"].as_str().expect("No id");
    let path = format!("/scim/v1/OAuth2Service/{id}");
    let api = format!("/v1/oauth2/{id}");
    let (status, client) = user.get(&format!("{path}?extAccessCheck=true")).await;
    assert_eq!(status, StatusCode::OK);
    for (allowed, attribute) in [
        ("modifyPresent", "oauth2_rs_scope_map"),
        ("modifyPresent", "oauth2_consent_prompt_enable"),
        ("modifyPresent", "key_action_rotate"),
        ("modifyPresent", "key_action_revoke"),
        ("modifyRemove", "oauth2_rs_basic_secret"),
        ("search", "oauth2_rs_basic_secret"),
        ("search", "key_internal_data"),
    ] {
        assert!(
            client["extAccessCheck"][allowed]["Allow"]
                .as_array()
                .expect("Not a list")
                .contains(&json!(attribute)),
            "{allowed} {attribute}"
        );
    }
    // The secret is only in the answer to a request for it.
    assert!(client.get("oauth2_rs_basic_secret").is_none());

    // A person is not a client.
    let person = format!("/scim/v1/OAuth2Service/{NOT_ADMIN_TEST_USERNAME}");
    assert_eq!(user.get(&person).await.0, StatusCode::NOT_FOUND);

    // Settings.
    let (status, client) = user
        .put(json!({
            "id": id,
            "oauth2_prefer_short_username": true,
            "oauth2_consent_prompt_enable": false,
            "oauth2_refresh_token_expiry": 7200,
            "oauth2_grant_lifetime": 7776000,
            "oauth2_refresh_token_reuse": 604800
        }))
        .await;
    assert_eq!(status, StatusCode::OK, "{client}");
    assert_eq!(client["oauth2_prefer_short_username"], true);
    assert_eq!(client["oauth2_consent_prompt_enable"], false);
    assert_eq!(client["oauth2_refresh_token_expiry"], 7200);
    assert_eq!(client["oauth2_grant_lifetime"], 7776000);
    assert_eq!(client["oauth2_refresh_token_reuse"], 604800);
    for (attribute, value, error) in [
        (
            "oauth2_prefer_short_username",
            json!("yes"),
            "sc0005boolsyntaxinvalid",
        ),
        (
            "oauth2_refresh_token_expiry",
            json!(-1),
            "sc0006uint32syntaxinvalid",
        ),
        (
            "oauth2_grant_lifetime",
            json!("90 days"),
            "sc0006uint32syntaxinvalid",
        ),
        (
            "oauth2_refresh_token_reuse",
            json!("a day"),
            "sc0006uint32syntaxinvalid",
        ),
    ] {
        let (status, body) = user.put(json!({ "id": id, attribute: value })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, error);
    }
    // The server has a maximum for this one, and no value turns it off.
    let reuse = "oauth2_refresh_token_reuse";
    for seconds in [0, 604801] {
        let (status, body) = user.put(json!({ "id": id, reuse: seconds })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error = body["invalidattribute"].as_str().expect("No error");
        assert!(error.contains(reuse), "{error}");
    }
    assert_eq!(user.get(&path).await.1[reuse], 604800);
    let (status, client) = user.put(json!({ "id": id, reuse: null })).await;
    assert_eq!(status, StatusCode::OK, "{client}");
    assert!(client.get(reuse).is_none());

    // The other endpoints accept the UUID.
    let ok = |(status, body): (StatusCode, Value)| assert_eq!(status, StatusCode::OK, "{body}");
    let address = json!(["https://wiki.example.com/callback"]);
    ok(user
        .post(&format!("{api}/_attr/oauth2_rs_origin"), address)
        .await);
    ok(user
        .post(&format!("{api}/_scopemap/test_group"), json!(["openid"]))
        .await);
    ok(user
        .post(&format!("{api}/_sup_scopemap/test_group"), json!(["admin"]))
        .await);
    // The format is set before the first value.
    ok(user
        .post(&format!("{api}/_claimmap/role"), json!("csv"))
        .await);
    assert!(user
        .get(&path)
        .await
        .1
        .get("oauth2_rs_claim_map")
        .is_none_or(|claims| claims == &json!([])));
    ok(user
        .post(
            &format!("{api}/_claimmap/role/test_group"),
            json!(["editor"]),
        )
        .await);
    let (_, client) = user.get(&path).await;
    assert_eq!(
        client["oauth2_rs_origin"],
        json!(["https://wiki.example.com/callback"])
    );
    // This user can't see the group itself.
    let group = &client["oauth2_rs_scope_map"][0];
    assert_eq!(group["group"], "test_group@localhost");
    assert_eq!(group["scopes"], json!(["openid"]));
    let group = group["groupUuid"].as_str().expect("No group");
    assert_eq!(
        client["oauth2_rs_sup_scope_map"][0]["scopes"],
        json!(["admin"])
    );
    let claim = &client["oauth2_rs_claim_map"][0];
    assert_eq!(claim["claim"], "role");
    assert_eq!(claim["joinChar"], ",");
    assert_eq!(claim["values"], json!(["editor"]));
    let (status, _) = user
        .post(&format!("{api}/_scopemap/no_such_group"), json!(["openid"]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Only a group has members to give access to.
    for (map, value) in [
        ("_scopemap", "openid"),
        ("_sup_scopemap", "admin"),
        ("_claimmap/role", "editor"),
    ] {
        let (status, body) = user
            .post(&format!("{api}/{map}/{id}"), json!([value]))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, "nomatchingentries");
    }
    assert_eq!(user.get(&path).await.1, client);
    // A user who can't change the client does not learn which entries are groups.
    let locked = user
        .browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let unlocked = std::mem::replace(&mut user.bearer, locked);
    for target in ["test_group", id] {
        let (status, _) = user
            .post(&format!("{api}/_scopemap/{target}"), json!(["openid"]))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _) = user.put(json!({ "id": id, reuse: 3600 })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    user.bearer = unlocked;
    assert!(user.get(&path).await.1.get(reuse).is_none());
    ok(user.delete(&format!("{api}/_scopemap/{group}")).await);
    assert!(user.get(&path).await.1.get("oauth2_rs_scope_map").is_none());

    // The secret.
    let secret = format!("{api}/_basic_secret");
    let (status, before) = user.get(&secret).await;
    assert_eq!(status, StatusCode::OK);
    assert!(before.is_string());
    ok(user
        .delete(&format!("{api}/_attr/oauth2_rs_basic_secret"))
        .await);
    let (_, after) = user.get(&secret).await;
    assert!(after.is_string());
    assert_ne!(before, after);

    // Keys.
    let keys = client["key_internal_data"].as_array().expect("No keys");
    let key = keys[0]["keyId"].as_str().expect("No ID");
    ok(user
        .post(&format!("{api}/_attr/key_action_revoke"), json!([key]))
        .await);
    ok(user
        .post(
            &format!("{api}/_attr/key_action_rotate"),
            json!(["2099-01-01T00:00:00Z"]),
        )
        .await);
    let (_, client) = user.get(&path).await;
    let new_keys = client["key_internal_data"].as_array().expect("No keys");
    let status_of = |id: &str| {
        new_keys
            .iter()
            .find(|key| key["keyId"] == id)
            .expect("The key is gone")["status"]
            .clone()
    };
    assert_eq!(status_of(key), "revoked");
    assert!(new_keys
        .iter()
        .any(|key| key["validFrom"] == "2099-01-01T00:00:00Z" && key["status"] == "valid"));

    // An image that is not one.
    let form = reqwest::multipart::Form::new().part(
        "image",
        reqwest::multipart::Part::text("not an image")
            .file_name("image.png")
            .mime_str("image/png")
            .expect("Invalid type"),
    );
    let response = user
        .browser
        .bare(Method::POST, &format!("{api}/_image"), Some(&user.bearer))
        .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
        .multipart(form)
        .send()
        .await
        .expect("Failed to send the image");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value = response.json().await.expect("Not JSON");
    assert_eq!(body, json!({ "invalidattribute": "image" }));

    ok(user.delete(&format!("/scim/v1/Entry/{id}")).await);
    assert_eq!(user.get(&path).await.0, StatusCode::NOT_FOUND);
}

#[kanidmd_testkit::test]
async fn test_administration_of_service_accounts(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &["idm_service_account_admins"]).await;
    // One came with the server. The accounts of the administrators can't be seen.
    let expected = access(NO_ACCESS, NO_ACCESS, NO_ACCESS, ALL_ACCESS);
    assert_eq!(user.access().await, expected);
    let (status, _) = user.post(SERVICE_ACCOUNTS, backup("idm_admins")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "Editing is locked");
    assert_eq!(user.list(SERVICE_ACCOUNTS, "name pr").await, ["anonymous"]);

    user.unlock().await;
    assert_eq!(user.access().await, expected);
    let (status, body) = user
        .post(SERVICE_ACCOUNTS, backup("nobody_has_this_name"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["plugin"]["referentialintegrity"].is_string(), "{body}");

    // The classes can't be chosen.
    let mut body = backup("idm_admins");
    body["class"] = json!(["person"]);
    let (status, created) = user.post(SERVICE_ACCOUNTS, body).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["displayname"], "Nightly Backup");
    assert_eq!(created["entry_managed_by"]["value"], "idm_admins@localhost");
    assert_eq!(
        created["class"],
        json!(["account", "memberof", "object", "service_account"])
    );
    let (status, body) = user.post(SERVICE_ACCOUNTS, backup("idm_admins")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["conflicting_attributes"]
        .as_array()
        .expect("No attributes")
        .contains(&json!("name")));

    let id = created["id"].as_str().expect("No id");
    for name in [id, "backup", "backup@localhost"] {
        let (status, account) = user.get(&format!("{SERVICE_ACCOUNTS}/{name}")).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert_eq!(account["id"], id);
    }
    // A person is not a service account.
    for path in [
        format!("{SERVICE_ACCOUNTS}/{NOT_ADMIN_TEST_USERNAME}"),
        format!("/scim/v1/Person/{id}"),
        format!("{SERVICE_ACCOUNTS}/idm_admin"),
    ] {
        assert_eq!(user.get(&path).await.0, StatusCode::NOT_FOUND, "{path}");
    }

    // Tokens and validity are up to the manager, but an administrator can revoke a token.
    let path = format!("{SERVICE_ACCOUNTS}/{id}");
    let tokens = format!("/v1/service_account/{id}/_api_token");
    let expire = json!({ "id": id, "account_expire": "2099-01-01T00:00:00Z" });
    for (status, body) in [
        user.post(&tokens, token("mine")).await,
        user.put(expire).await,
    ] {
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, "accessdenied");
    }
    assert!(user.get(&path).await.1.get("api_token_session").is_none());
    rsclient
        .idm_service_account_generate_api_token(id, "nas", None, false, false)
        .await
        .expect("Failed to create the token");
    let (_, account) = user.get(&path).await;
    let session = &account["api_token_session"][0];
    assert_eq!(session["label"], "nas");
    let token_id = session["id"].as_str().expect("No id");
    let (status, body) = user.delete(&format!("{tokens}/{token_id}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(user.get(&path).await.1.get("api_token_session").is_none());

    // The user becomes the manager.
    let (status, account) = user
        .put(json!({ "id": id, "name": "archive", "entry_managed_by": "test_group" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{account}");
    assert_eq!(account["name"], "archive");
    assert_eq!(account["entry_managed_by"]["value"], "test_group@localhost");
    let (status, _) = user.post(&tokens, token("mine")).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = user.delete(&format!("/scim/v1/Entry/{id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(user.get(&path).await.0, StatusCode::NOT_FOUND);
}

/// The status of a request that software sends with its token.
async fn token_status(user: &Administrator<'_>, token: &str) -> StatusCode {
    user.browser
        .bare(Method::GET, "/v1/self", None)
        .bearer_auth(token)
        .send()
        .await
        .expect("Failed to send request")
        .status()
}

#[kanidmd_testkit::test]
async fn test_administration_of_api_tokens(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &[]).await;
    rsclient
        .idm_service_account_create("backup", "Nightly Backup", "test_group")
        .await
        .expect("Failed to create the service account");
    assert_eq!(
        user.access().await,
        access(NO_ACCESS, NO_ACCESS, NO_ACCESS, (true, false))
    );
    assert_eq!(user.list(SERVICE_ACCOUNTS, "name pr").await, ["backup"]);
    let (_, account) = user.get("/scim/v1/ServiceAccount/backup").await;
    let id = account["id"].as_str().expect("No id");
    let path = format!("{SERVICE_ACCOUNTS}/{id}");
    let tokens = format!("/v1/service_account/{id}/_api_token");

    let (status, _) = user.post(&tokens, token("nas")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "Editing is locked");
    assert!(user.get(&path).await.1.get("api_token_session").is_none());

    user.unlock().await;
    let mut read_only = token("nas");
    read_only["expiry"] = json!(4070908800_u32);
    let read_write =
        json!({ "label": "printer", "expiry": null, "read_write": true, "compact": true });
    let mut created = Vec::new();
    for body in [read_only, read_write] {
        let (status, token) = user.post(&tokens, body).await;
        assert_eq!(status, StatusCode::OK, "{token}");
        created.push(token.as_str().expect("Not a string").to_string());
    }
    let [standard, compact] = &created[..] else {
        panic!("Not two tokens");
    };
    assert!(compact.len() <= 128);
    for token in &created {
        assert_eq!(token_status(&user, token).await, StatusCode::OK);
    }

    // The summary has nothing else.
    let (_, account) = user.get(&path).await;
    let sessions = account["api_token_session"].as_array().expect("No tokens");
    assert_eq!(sessions.len(), 2);
    let session = |label: &str| {
        sessions
            .iter()
            .find(|session| session["label"] == label)
            .expect("The token is missing")
    };
    let (_, person) = user
        .get(&format!("/scim/v1/Person/{NOT_ADMIN_TEST_USERNAME}"))
        .await;
    for (label, scope, expires) in [
        ("nas", "read_only", Some("2099-01-01T00:00:00Z")),
        ("printer", "read_write", None),
    ] {
        let session = session(label);
        let mut expected = json!({
            "id": session["id"],
            "label": label,
            "issuedBy": person["id"],
            "issuedAt": session["issuedAt"],
            "scope": scope
        });
        if let Some(expires) = expires {
            expected["expires"] = json!(expires);
        }
        assert_eq!(session, &expected);
        let issued_at = session["issuedAt"].as_str().expect("Not a string");
        assert!(OffsetDateTime::parse(issued_at, &Rfc3339).is_ok());
    }
    for token in &created {
        assert!(!account.to_string().contains(token));
    }

    // Only a compact token stops at once. For the first five minutes after it was created, a
    // server accepts a standard token that it has no record of.
    let revoke = format!(
        "{tokens}/{}",
        session("printer")["id"].as_str().expect("No id")
    );
    let (status, body) = user.delete(&revoke).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(user.delete(&revoke).await.0, StatusCode::NOT_FOUND);
    assert_eq!(token_status(&user, compact).await, StatusCode::UNAUTHORIZED);
    let (_, account) = user.get(&path).await;
    assert_eq!(account["api_token_session"], json!([session("nas")]));

    // No token works outside of the time in which the account is valid.
    for (expire, expected) in [
        (json!("2001-01-01T00:00:00Z"), StatusCode::UNAUTHORIZED),
        (Value::Null, StatusCode::OK),
    ] {
        let (status, account) = user
            .put(json!({ "id": id, "account_valid_from": "2000-01-01T00:00:00Z", "account_expire": expire }))
            .await;
        assert_eq!(status, StatusCode::OK, "{account}");
        assert_eq!(account["account_valid_from"], "2000-01-01T00:00:00Z");
        assert_eq!(
            account.get("account_expire").unwrap_or(&Value::Null),
            &expire
        );
        assert_eq!(token_status(&user, standard).await, expected);
    }

    // The rest is up to an administrator.
    let (_, before) = user.get(&path).await;
    for (status, body) in [
        user.put(json!({ "id": id, "name": "archive" })).await,
        user.put(json!({ "id": id, "entry_managed_by": NOT_ADMIN_TEST_USERNAME }))
            .await,
        user.delete(&format!("/scim/v1/Entry/{id}")).await,
    ] {
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, "accessdenied");
    }
    assert_eq!(user.get(&path).await.1, before);
}

#[kanidmd_testkit::test]
async fn test_administration_of_anonymous(rsclient: &KanidmClient) {
    // The members of this group manage the account, and administer service accounts.
    let mut user = Administrator::new(rsclient, &["idm_admins"]).await;
    user.unlock().await;
    let path = format!("{SERVICE_ACCOUNTS}/anonymous");
    let (_, before) = user.get(&path).await;
    assert_eq!(before["entry_managed_by"]["value"], "idm_admins@localhost");
    let id = before["id"].as_str().expect("No id");
    for (status, body) in [
        user.put(json!({ "id": id, "name": "nobody" })).await,
        user.put(json!({ "id": id, "displayname": "Nobody" })).await,
        user.put(json!({ "id": id, "entry_managed_by": "test_group" }))
            .await,
        user.delete(&format!("/scim/v1/Entry/{id}")).await,
    ] {
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, "accessdenied");
    }
    assert_eq!(user.get(&path).await.1, before);

    let (status, token) = user
        .post(
            &format!("/v1/service_account/{id}/_api_token"),
            token("nas"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let token = token.as_str().expect("Not a string");
    assert_eq!(token_status(&user, token).await, StatusCode::OK);
}

#[kanidmd_testkit::test]
async fn test_administration_of_settings(rsclient: &KanidmClient) {
    const DOMAIN: &str = "00000000-0000-0000-0000-ffffff000025";
    const SETTING: &str = "domain_allow_email_login";
    let path = format!("/scim/v1/Entry/{DOMAIN}?extAccessCheck=true");
    let change = |value: Value| json!({ "id": DOMAIN, "extAccessCheck": true, SETTING: value });
    let mut user = Administrator::new(rsclient, &["idm_people_admins"]).await;
    let is_on = async |user: &Administrator<'_>| {
        let (status, site) = user.get("/v1/site").await;
        assert_eq!(status, StatusCode::OK);
        site["email_login_enabled"].as_bool().expect("No setting")
    };
    let can = |entry: &Value, allowed: &str| match &entry["extAccessCheck"][allowed] {
        Value::String(access) if access == "Grant" => true,
        Value::String(access) if access == "Deny" => false,
        access => access["Allow"]
            .as_array()
            .expect("Not an effective access")
            .contains(&json!(SETTING)),
    };

    // Somebody else can't see or change it, also when they have unlocked editing.
    user.unlock().await;
    assert_eq!(user.access().await["domain"], access_to(false));
    let not_found = (StatusCode::NOT_FOUND, json!("nomatchingentries"));
    assert_eq!(user.get(&path).await, not_found);
    assert_eq!(user.put(change(json!(true))).await, not_found);
    assert!(!is_on(&user).await);

    // Only `admin` can add somebody to this group.
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as admin");
    rsclient
        .idm_group_add_members("domain_admins", &[NOT_ADMIN_TEST_USERNAME])
        .await
        .expect("Failed to add the member");
    user.bearer = user
        .browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    recorded_sessions(&user.browser, &user.bearer, 2).await;
    assert_eq!(user.access().await["domain"], access_to(true));

    // They can only change it after they unlock editing.
    let (status, entry) = user.get(&path).await;
    assert_eq!(status, StatusCode::OK, "{entry}");
    assert!(can(&entry, "search") && !can(&entry, "modifyPresent"));
    assert!(entry.get(SETTING).is_none());
    let (status, body) = user.put(change(json!(true))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "accessdenied");
    assert!(!is_on(&user).await);

    user.unlock().await;
    let (_, entry) = user.get(&path).await;
    assert!(can(&entry, "modifyPresent") && can(&entry, "modifyRemove"));
    for value in [true, false] {
        let (status, entry) = user.put(change(json!(value))).await;
        assert_eq!(status, StatusCode::OK, "{entry}");
        assert_eq!(entry[SETTING], value);
        assert_eq!(is_on(&user).await, value);
    }
}

fn access_to(view: bool) -> Value {
    json!({ "view": view, "create": false })
}

#[kanidmd_testkit::test]
async fn test_administration_of_custom_fields(rsclient: &KanidmClient) {
    let mut user = Administrator::new(rsclient, &["idm_people_pii_read", "idm_group_admins"]).await;
    let nothing = json!({ "fields": [], "publication": null });
    assert_eq!(user.get(PERSON_FIELDS).await, (StatusCode::OK, nothing));

    // Two groups give the permissions, and only `admin` can add somebody to them.
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as admin");
    let mut offered = Vec::new();
    for group in ["idm_schema_admins", "idm_access_control_admins"] {
        rsclient
            .idm_group_add_members(group, &[NOT_ADMIN_TEST_USERNAME])
            .await
            .expect("Failed to add the member");
        offered.push(user.access().await["custom_field"].clone());
    }
    assert_eq!(
        offered,
        [
            json!({ "view": true, "create": false }),
            json!({ "view": true, "create": true })
        ]
    );
    let (_, fields) = user.get(PERSON_FIELDS).await;
    assert_eq!(fields["fields"], json!([]));
    assert_eq!(fields["publication"]["state"], "ready");
    assert_eq!(fields["publication"]["publisher"], "localhost");
    assert_eq!(fields["publication"]["firstLabel"], true);
    assert_eq!(fields["publication"]["canPublish"], true);
    assert_eq!(fields["publication"]["canGrant"], true);

    let (_, group) = user.get("/scim/v1/Group/idm_people_pii_read").await;
    let group = group["id"].as_str().expect("No id").to_string();
    // What is offered does not depend on whether editing is unlocked, but what is permitted does.
    let (status, body) = user.post(PERSON_FIELDS, desk(Some(&group), "shown")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, "accessdenied");

    user.unlock().await;
    let unknown = "11111111-2222-4333-8444-555555555555";
    let (status, body) = user.post(PERSON_FIELDS, desk(Some(unknown), "shown")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, "nomatchingentries");
    // Nothing was published by the requests that failed.
    assert_eq!(user.get(PERSON_FIELDS).await.1["fields"], json!([]));

    let created = user.post(PERSON_FIELDS, desk(Some(&group), "shown")).await;
    assert_eq!(created, (StatusCode::OK, Value::Null));
    let (_, fields) = user.get(PERSON_FIELDS).await;
    let field = &fields["fields"][0];
    assert_eq!(field["name"], "ext_desk");
    assert_eq!(field["label"], "Desk");
    assert_eq!(field["access"]["group"]["uuid"], group.as_str());
    assert_eq!(
        field["access"]["group"]["value"],
        "idm_people_pii_read@localhost"
    );
    assert_eq!(field["access"]["own"], "shown");
    assert_eq!(field["access"]["others"], json!([]));
    assert_eq!(fields["publication"]["firstLabel"], false);

    let (status, body) = user.post(PERSON_FIELDS, desk(None, "hidden")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body["conflicting_attributes"],
        json!(["domain_schema_manifest"])
    );
    for body in [
        json!({ "name": "desk", "label": "Desk", "access": { "group": null, "own": "hidden" } }),
        json!({ "name": "ext_room", "label": "", "access": { "group": null, "own": "hidden" } }),
    ] {
        assert_eq!(
            user.post(PERSON_FIELDS, body).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    // Leaving out the group is a mistake and not a way to take its access away.
    let incomplete = json!({ "access": { "own": "hidden" } });
    let path = format!("{PERSON_FIELDS}/ext_desk");
    let (status, _) = user.send(Method::PATCH, &path, Some(incomplete)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // The access applies at once, to the value of another person and to the own one.
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as idm_admin");
    rsclient
        .idm_person_account_create("lena", "Lena Fischer")
        .await
        .expect("Failed to create the person");
    let (_, lena) = user.get("/scim/v1/Person/lena?extAccessCheck=true").await;
    let can = |entry: &Value, allowed: &str| {
        entry["extAccessCheck"][allowed]["Allow"]
            .as_array()
            .is_some_and(|names| names.contains(&json!("ext_desk")))
    };
    assert!(can(&lena, "search") && can(&lena, "modifyPresent") && can(&lena, "modifyRemove"));
    let (status, lena) = user
        .put(json!({ "id": lena["id"], "ext_desk": "4.17" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{lena}");
    assert_eq!(lena["ext_desk"], "4.17");

    // Changing the access and label.
    let change = json!({ "label": "Desk number", "access": { "group": null, "own": "hidden" } });
    let changed = user.send(Method::PATCH, &path, Some(change)).await;
    assert_eq!(changed, (StatusCode::OK, Value::Null));
    let (_, fields) = user.get(PERSON_FIELDS).await;
    assert_eq!(fields["fields"][0]["label"], "Desk number");
    assert_eq!(fields["fields"][0]["access"]["group"], Value::Null);
    let (_, lena) = user.get("/scim/v1/Person/lena?extAccessCheck=true").await;
    assert!(!can(&lena, "search") && !can(&lena, "modifyPresent"));
    assert!(lena.get("ext_desk").is_none());

    // A group can't be deleted while it decides about the access to a field.
    let (_, team) = user.post("/scim/v1/Group", json!({ "name": "team" })).await;
    let team = team["id"].as_str().expect("No id");
    for (group, expected) in [
        (Some(team), StatusCode::BAD_REQUEST),
        (None, StatusCode::OK),
    ] {
        let access = json!({ "access": { "group": group, "own": "hidden" } });
        let (status, body) = user.send(Method::PATCH, &path, Some(access)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = user.delete(&format!("/scim/v1/Entry/{team}")).await;
        assert_eq!(status, expected, "{body}");
    }

    let unknown = format!("{PERSON_FIELDS}/ext_unknown");
    let (status, _) = user
        .send(Method::PATCH, &unknown, Some(json!({ "label": "Room" })))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_branding_delegated_access() {
    use kanidm_proto::backup::BackupCompression;
    use kanidm_proto::{
        internal::{Filter, Modify, ModifyList},
        v1::Entry,
    };
    use kanidmd_core::config::{Configuration, OnlineBackup};
    const EDIT: &str = "/v1/domain/_branding";
    const DOMAIN: &str = "00000000-0000-0000-0000-ffffff000025";
    const BRANDING: &str = "domain_ui_branding";
    const ACP: &str = "synthetic_branding_profile";
    const GROUP: &str = "synthetic_branding_delegates";
    let temp = tempfile::tempdir().unwrap();
    let mut config = Configuration::new_for_test();
    config.db_path = Some(temp.path().join("branding.db"));
    let mut env = kanidmd_testkit::setup_async_test(config.clone()).await;
    let rsclient = &env.rsclient;
    config.online_backup = Some(OnlineBackup {
        compression: BackupCompression::NoCompression,
        ..Default::default()
    });
    let snapshot_cid = |filename: &str| {
        let path = temp.path().join(filename);
        kanidmd_core::backup_server_core(&config, Some(&path));
        let backup: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        backup["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|entry| {
                entry.pointer("/ent/V3/changestate/V1Live/changes/domain_ui_branding")
            })
            .cloned()
            .unwrap()
    };
    let mut user = Administrator::new(rsclient, &[]).await;
    user.unlock().await;
    assert_eq!(user.access().await["domain"], access_to(false));

    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    rsclient.idm_group_create(GROUP, None).await.unwrap();
    rsclient
        .idm_group_add_members(GROUP, &[NOT_ADMIN_TEST_USERNAME])
        .await
        .unwrap();
    recorded_sessions(&user.browser, &user.bearer, 1).await;
    let target = json!({"eq":["uuid",DOMAIN]}).to_string();
    let profile: Entry = serde_json::from_value(json!({"attrs":{
        "class":["access_control_profile","access_control_search","access_control_modify","access_control_receiver_group","access_control_target_scope"],
        "name":[ACP],
        "description":["Synthetic branding delegation"],
        "acp_receiver_group":[GROUP],
        "acp_targetscope":[target],
        "acp_search_attr":["class","uuid",BRANDING],
        "acp_modify_presentattr":[BRANDING],
        "acp_modify_removedattr":[BRANDING],
    }})).unwrap();
    rsclient.create(vec![profile]).await.unwrap();
    let filter = Filter::And(vec![
        Filter::Eq("class".into(), "access_control_profile".into()),
        Filter::Eq("name".into(), ACP.into()),
    ]);
    let adjust = async |list: &str, attr: &str, grant| {
        let change = if grant {
            Modify::Present(list.into(), attr.into())
        } else {
            Modify::Removed(list.into(), attr.into())
        };
        rsclient
            .modify(filter.clone(), ModifyList::new_list(vec![change]))
            .await
            .unwrap();
    };

    assert_eq!(user.access().await["domain"], access_to(true));
    assert_eq!(
        user.get(EDIT).await,
        (
            StatusCode::OK,
            json!({"state":"unset","revision":"unset","theme":null})
        )
    );
    let publish = |base: &str, layout: &str| json!({"base_revision":base,"theme":{"format":1,"layout":layout}});
    let (status, ready) = user
        .send(Method::PUT, EDIT, Some(publish("unset", "split")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let revision = ready["revision"].as_str().unwrap();
    let before_denials = snapshot_cid("before.json");

    let delegate = rsclient.new_session().unwrap();
    delegate
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    let target = Filter::And(vec![
        Filter::Eq("uuid".into(), DOMAIN.into()),
        Filter::Eq("class".into(), "domain_info".into()),
    ]);
    let branding_filter = Filter::And(vec![target.clone(), Filter::Pres(BRANDING.into())]);
    assert_eq!(
        delegate
            .search(branding_filter.clone())
            .await
            .unwrap()
            .len(),
        1
    );

    for attr in ["uuid", "class", BRANDING] {
        adjust("acp_search_attr", attr, false).await;
        if attr == BRANDING {
            let entries = delegate.search(target.clone()).await.unwrap();
            assert_eq!(entries.len(), 1);
            assert!(!entries[0].attrs.contains_key(BRANDING));
            assert!(delegate
                .search(branding_filter.clone())
                .await
                .unwrap()
                .is_empty());
        }
        assert_eq!(
            user.get(EDIT).await,
            (StatusCode::FORBIDDEN, json!("accessdenied"))
        );
        assert_eq!(user.access().await["domain"], access_to(false));
        assert_eq!(
            user.send(Method::PUT, EDIT, Some(publish("unset", "centred")))
                .await,
            (StatusCode::FORBIDDEN, json!("accessdenied"))
        );
        adjust("acp_search_attr", attr, true).await;
        assert_eq!(user.get(EDIT).await, (StatusCode::OK, ready.clone()));
    }

    let purge = |base: &str| json!({"base_revision":base,"theme":null});
    for grant in ["acp_modify_presentattr", "acp_modify_removedattr"] {
        adjust(grant, BRANDING, false).await;
        assert_eq!(
            user.send(Method::PUT, EDIT, Some(publish("unset", "centred")))
                .await,
            (StatusCode::FORBIDDEN, json!("accessdenied"))
        );
        if grant == "acp_modify_removedattr" {
            assert_eq!(
                user.send(Method::PUT, EDIT, Some(purge(revision))).await,
                (StatusCode::FORBIDDEN, json!("accessdenied"))
            );
            assert_eq!(
                user.send(
                    Method::DELETE,
                    "/v1/domain/_attr/domain_ui_branding",
                    Some(Value::Null)
                )
                .await,
                (StatusCode::FORBIDDEN, json!("accessdenied"))
            );
        }
        adjust(grant, BRANDING, true).await;
        assert_eq!(user.get(EDIT).await, (StatusCode::OK, ready.clone()));
    }
    assert_eq!(
        user.send(
            Method::PUT,
            "/v1/domain/_attr/domain_display_name",
            Some(json!(["Wrong target"]))
        )
        .await,
        (StatusCode::FORBIDDEN, json!("accessdenied"))
    );

    assert_eq!(snapshot_cid("after.json"), before_denials);

    // A SCIM purge shares the brand reset semantics, and no SCIM response includes bytes.
    assert_eq!(
        user.put(json!({"id":DOMAIN, (BRANDING):"synthetic bytes"}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(user.get(EDIT).await, (StatusCode::OK, ready));
    let (status, body) = user.put(json!({"id":DOMAIN, (BRANDING):null})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get(BRANDING).is_none());
    assert_eq!(user.get(EDIT).await.1["state"], "unset");

    // A previously elevated session can still read after its edit window expires.
    rsclient
        .group_account_policy_privilege_expiry_set("idm_all_accounts", 5)
        .await
        .unwrap();
    user.unlock().await;
    let (status, ready) = user
        .send(Method::PUT, EDIT, Some(publish("unset", "centred")))
        .await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert_eq!(
        user.send(
            Method::PUT,
            EDIT,
            Some(purge(ready["revision"].as_str().unwrap()))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(user.get(EDIT).await, (StatusCode::OK, ready));
    rsclient
        .idm_group_remove_members(GROUP, &[NOT_ADMIN_TEST_USERNAME])
        .await
        .unwrap();
    assert_eq!(user.get(EDIT).await.0, StatusCode::FORBIDDEN);
    env.core_handle.shutdown().await;
}
