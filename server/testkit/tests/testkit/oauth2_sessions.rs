//! Tests of the access that people gave to OAuth2 clients, and how they end it.

use crate::testkit::{
    adfs::{encode, post, setup_mail, tokens, APPLE_MAIL, APPLE_REDIRECT, CLIENT, RESOURCE},
    authorise::Window,
    login::query,
    session::{cookie_pair, Browser, SAME_ORIGIN},
};
use kanidm_client::{KanidmClient, StatusCode};
use kanidm_proto::constants::uri::{ADFS_AUTHORISE, ADFS_TOKEN_ENDPOINT};
use kanidmd_core::config::ServerRole;
use kanidmd_testkit::{create_user, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME};
use reqwest::Method;
use serde_json::Value;
use uuid::Uuid;

const DAY: u32 = 86400;

/// The mail application of the test person. Returns its refresh token.
async fn sign_in(browser: &Browser<'_>, window: &mut Window<'_>) -> String {
    let client_id = APPLE_MAIL.to_string();
    let request = [
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", APPLE_REDIRECT),
        ("resource", RESOURCE),
    ];
    let response = window
        .open_path(&format!("{ADFS_AUTHORISE}?{}", encode(&request)))
        .await;
    // The ADFS endpoints always ask for consent.
    let (_, url) = window.consent_to(Window::begun(&response)).await;
    let answer = tokens(
        browser,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("redirect_uri", APPLE_REDIRECT),
            ("code", &query(&url, "code")),
        ],
    )
    .await;
    answer["refresh_token"].as_str().unwrap().to_string()
}

async fn assert_ended(browser: &Browser<'_>, refresh_token: &str) {
    let form = [
        ("grant_type", "refresh_token"),
        ("client_id", &APPLE_MAIL.to_string()),
        ("refresh_token", refresh_token),
    ];
    let response = post(browser, ADFS_TOKEN_ENDPOINT, &form).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let answer: Value = response.json().await.unwrap();
    assert_eq!(answer["error"], "invalid_grant");
}

/// An old refresh token works while the client has the setting for it, and ends the grant without it.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_refresh_token_reuse(rsclient: &KanidmClient) {
    setup_mail(rsclient).await;
    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, true)
        .await
        .unwrap();
    let set = async |seconds| {
        rsclient
            .idm_oauth2_rs_set_refresh_token_reuse(CLIENT, seconds)
            .await
    };
    assert!(set(Some(7 * DAY + 1)).await.is_err());
    assert!(set(Some(0)).await.is_err());
    set(Some(DAY)).await.unwrap();

    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let refresh = async |refresh_token: &str| {
        let client_id = APPLE_MAIL.to_string();
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", client_id.as_str()),
            ("refresh_token", refresh_token),
        ];
        let answer = tokens(&browser, &form).await;
        answer["refresh_token"].as_str().unwrap().to_string()
    };
    let first = sign_in(&browser, &mut window).await;
    let second = refresh(&first).await;
    let third = refresh(&second).await;
    // Without the setting, only the second one would work for a short time.
    let again = refresh(&first).await;
    let fourth = refresh(&again).await;
    refresh(&third).await;

    set(None).await.unwrap();
    assert_ended(&browser, &first).await;
    assert_ended(&browser, &fourth).await;
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_sessions(rsclient: &KanidmClient) {
    setup_mail(rsclient).await;
    // As the command line tools do.
    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, true)
        .await
        .unwrap();
    rsclient
        .idm_oauth2_rs_set_refresh_token_expiry(CLIENT, Some(30 * DAY))
        .await
        .unwrap();
    rsclient
        .idm_oauth2_rs_set_grant_lifetime(CLIENT, Some(90 * DAY))
        .await
        .unwrap();
    rsclient
        .group_account_policy_oauth2_grant_lifetime_limit_set("idm_all_accounts", 90 * DAY)
        .await
        .unwrap();
    rsclient
        .group_account_policy_oauth2_grant_lifetime_limit_reset("idm_all_accounts")
        .await
        .unwrap();

    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let path = format!("/v1/person/{NOT_ADMIN_TEST_USERNAME}/_oauth2_sessions");
    let list = async |window: &Window<'_>| -> Vec<Value> {
        let response = browser
            .send(Method::GET, &path, Some(&window.cookies()))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        response.json().await.unwrap()
    };
    assert!(list(&window).await.is_empty());
    let phone = sign_in(&browser, &mut window).await;
    let sessions = list(&window).await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["oauth_client"], CLIENT);
    assert_eq!(sessions[0]["oauth_client_display_name"], "Mail");
    assert!(sessions[0]["authorised_at"].is_string());
    let phone_id: Uuid = serde_json::from_value(sessions[0]["id"].clone()).unwrap();

    // Without the setting, there is no time of approval.
    rsclient
        .idm_oauth2_rs_set_grant_lifetime(CLIENT, None)
        .await
        .unwrap();
    let desktop = sign_in(&browser, &mut window).await;
    let sessions = list(&window).await;
    assert_eq!(sessions.len(), 2);
    let session = sessions
        .iter()
        .find(|session| session["id"] != phone_id.to_string())
        .unwrap();
    assert!(session.get("authorised_at").is_none());
    let desktop_id: Uuid = serde_json::from_value(session["id"].clone()).unwrap();

    // The person can, without a reauthentication, and only this one ends.
    let delete = async |window: &Window<'_>, id: Uuid| {
        browser
            .bare(
                Method::DELETE,
                &format!("{path}/{id}"),
                Some(&window.cookies()),
            )
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .send()
            .await
            .unwrap()
            .status()
    };
    assert_eq!(delete(&window, Uuid::new_v4()).await, StatusCode::NOT_FOUND);
    // Only the id of a session ends it, not that of the client.
    let client: Uuid = rsclient
        .idm_oauth2_rs_get(CLIENT)
        .await
        .unwrap()
        .and_then(|client| client.attrs.get("uuid")?.first()?.parse().ok())
        .unwrap();
    assert_eq!(delete(&window, client).await, StatusCode::NOT_FOUND);
    assert_eq!(list(&window).await.len(), 2);
    // Another person can't end it.
    create_user(rsclient, "other", "test_group").await;
    rsclient
        .idm_person_account_primary_credential_set_password("other", NOT_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    let mut other = Window::with_person(&browser).await;
    let bearer = browser.cookie_login("other", NOT_ADMIN_TEST_PASSWORD).await;
    other.receive(&[bearer]);
    let status = delete(&other, phone_id).await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(list(&window).await.len(), 2);
    // Nor can an administrator of people before a reauthentication.
    rsclient
        .idm_group_add_members("idm_people_admins", &["other"])
        .await
        .unwrap();
    let bearer = browser.cookie_login("other", NOT_ADMIN_TEST_PASSWORD).await;
    other.receive(&[bearer.clone()]);
    let status = delete(&other, phone_id).await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(list(&window).await.len(), 2);

    assert_eq!(delete(&window, phone_id).await, StatusCode::OK);
    assert_ended(&browser, &phone).await;
    let sessions = list(&window).await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["id"], desktop_id.to_string());

    // After it, they can.
    let sessions = rsclient
        .idm_person_oauth2_sessions(NOT_ADMIN_TEST_USERNAME)
        .await
        .unwrap();
    assert_eq!(sessions.len(), 1);
    let bearer = browser
        .cookie_reauth(cookie_pair(&bearer), NOT_ADMIN_TEST_PASSWORD)
        .await;
    other.receive(&[bearer]);
    assert_eq!(delete(&other, desktop_id).await, StatusCode::OK);
    assert_ended(&browser, &desktop).await;
    assert!(list(&window).await.is_empty());
}
