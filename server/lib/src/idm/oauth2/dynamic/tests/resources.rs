//! A mail client asks for several servers at once, some of which only have a host name.
use super::*;
use kanidm_proto::oauth2::Audience;

const JMAP: &str = "https://mail.example.com/jmap";
const CALENDARS: &str = "https://mail.example.com/dav/cal";
const CONTACTS: &str = "https://mail.example.com/dav/card";
const HOST: &str = "mail.example.com";
const ALL: [&str; 4] = [JMAP, CALENDARS, CONTACTS, HOST];

/// None of these is a resource of the client, although most are at the same server as one.
const UNKNOWN: [&str; 11] = [
    "https://mail.example.com",
    "https://mail.example.com/",
    "https://mail.example.com/jmap/",
    "https://mail.example.com/jmap/session",
    "https://mail.example.com/JMAP",
    "https://mail.example.com/jma",
    "http://mail.example.com/jmap",
    "MAIL.example.com",
    "mail.example.com.",
    "imap.mail.example.com",
    "example.com",
];

fn owned(resources: &[&str]) -> Vec<String> {
    resources.iter().map(|uri| uri.to_string()).collect()
}

fn audience(resources: &[&str]) -> Option<Audience> {
    ResourceSet::new(owned(resources)).map(Into::into)
}

async fn set_resources(idms: &IdmServer, resources: &[&str], ct: Duration) {
    let mut changes = vec![Modify::Purged(Attribute::OAuth2RsResourceIndicators)];
    changes.extend(resources.iter().map(|uri| {
        Modify::Present(
            Attribute::OAuth2RsResourceIndicators,
            Value::ResourceIndicator(uri.to_string()),
        )
    }));
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(SERVICE, &ModifyList::new_list(changes))
        .unwrap();
    tx.commit().unwrap();
}

fn request(client: &str, resources: &[&str], pkce: &PkceS256Secret) -> AuthorisationRequest {
    let mut request = authorisation(client, "read", pkce);
    if client == "service" {
        request.redirect_uri = Url::parse("https://service.example.com/cb").unwrap();
    }
    request
        .unknown_keys
        .insert("resource".to_string(), serde_json::json!(resources));
    request
}

/// Approve the resources, and give the grant that exchanges the code.
async fn code_for(
    idms: &IdmServer,
    uat: &UserAuthToken,
    client: &str,
    resources: &[&str],
    ct: Duration,
) -> GrantTypeReq {
    let pkce = PkceS256Secret::default();
    let request = request(client, resources, &pkce);
    let ident = ident(idms, uat, ct).await;
    if client != "service" {
        let response = authorise(idms, uat, &request, ct).await;
        let Ok(AuthoriseResponse::DynamicConsentRequested {
            consent_token,
            resources: shown,
            ..
        }) = response
        else {
            panic!("Expected a consent request, not {response:?}");
        };
        assert_eq!(shown, set(owned(resources)));
        let code = permit(idms, uat, &consent_token, ct).await.unwrap();
        return code_grant(&code, &pkce);
    }

    // An earlier approval of the same resources would answer this.
    let mut request = request;
    request.prompt = vec![Prompt::Consent];
    let response = idms.proxy_read().await.unwrap().check_oauth2_authorisation(
        Some(&ident),
        &request,
        &AuthorisationRequestContext::default(),
        ct,
    );
    let Ok(AuthoriseResponse::ConsentRequested {
        consent_token,
        resources: shown,
        ..
    }) = response
    else {
        panic!("Expected a consent request, not {response:?}");
    };
    assert_eq!(shown, set(owned(resources)));
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let success = tx
        .check_oauth2_authorise_permit(&ident, &consent_token, ct)
        .unwrap();
    tx.commit().unwrap();
    GrantTypeReq::AuthorizationCode {
        resource: Vec::new(),
        code: success.code,
        redirect_uri: request.redirect_uri,
        code_verifier: Some(pkce.to_verifier()),
    }
}

fn refresh_grant(tokens: &AccessTokenResponse) -> GrantTypeReq {
    GrantTypeReq::RefreshToken {
        resource: Vec::new(),
        refresh_token: tokens.refresh_token.clone().unwrap(),
        scope: None,
    }
}

/// The same request, for these resources.
fn narrowed(grant: &GrantTypeReq, resources: &[&str]) -> GrantTypeReq {
    let resource = owned(resources);
    match grant {
        GrantTypeReq::AuthorizationCode {
            code,
            redirect_uri,
            code_verifier,
            ..
        } => GrantTypeReq::AuthorizationCode {
            resource,
            code: code.clone(),
            redirect_uri: redirect_uri.clone(),
            code_verifier: code_verifier.clone(),
        },
        GrantTypeReq::RefreshToken {
            refresh_token,
            scope,
            ..
        } => GrantTypeReq::RefreshToken {
            resource,
            refresh_token: refresh_token.clone(),
            scope: scope.clone(),
        },
        _ => unreachable!(),
    }
}

async fn assert_audience(
    idms: &IdmServer,
    tokens: &AccessTokenResponse,
    resources: &[&str],
    ct: Duration,
) {
    let token = introspect(idms, tokens, ct).await;
    assert_eq!(token.active, !resources.is_empty());
    assert_eq!(token.aud, audience(resources));
}

/// Commit even though the request is refused, because the client can still use its grant.
async fn assert_invalid_target(
    idms: &IdmServer,
    client: &str,
    grant: &GrantTypeReq,
    resources: &[&str],
    ct: Duration,
) {
    let request = AccessTokenRequest {
        grant_type: narrowed(grant, resources),
        client_post_auth: (client, None).into(),
    };
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let response = tx.check_oauth2_token_exchange(&ClientAuthInfo::none(), &request, ct);
    assert_eq!(
        response.err(),
        Some(Oauth2Error::InvalidTarget),
        "{resources:?}"
    );
    tx.commit().unwrap();
}

/// Manual clients have the same rules as registered ones.
async fn clients(idms: &IdmServer, ct: Duration) -> (Logins, [String; 2]) {
    let logins = setup(idms, ct).await;
    set_resources(idms, &ALL, ct).await;
    enable(idms, &logins, SERVICE, [SAM, ROBIN], ct).await;
    let client = register(idms, ct).await;
    (logins, [client, "service".to_string()])
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn metadata_has_https_and_host_name_resources(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    setup(idms, ct).await;
    set_resources(
        idms,
        &[&ALL[..], &["imaps://mail.example.com"]].concat(),
        ct,
    )
    .await;
    let mut tx = idms.proxy_read().await.unwrap();
    let oidc = tx.oauth2_openid_discovery_effective("service").unwrap();
    let oauth = tx.oauth2_rfc8414_metadata_effective("service").unwrap();
    for published in [oidc.protected_resources, oauth.protected_resources] {
        assert_eq!(set(published.unwrap()), set(owned(&ALL)));
    }
    let other = tx.oauth2_openid_discovery_effective("other").unwrap();
    assert!(other.protected_resources.is_none());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn authorisation_needs_every_resource_to_be_allowed(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let (logins, clients) = clients(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let sam = ident(idms, &logins.sam, ct).await;
    for client in &clients {
        for unknown in UNKNOWN {
            for resources in [&[unknown][..], &[JMAP, HOST, unknown][..]] {
                let request = request(client, resources, &pkce);
                let mut tx = idms.proxy_read().await.unwrap();
                let context = AuthorisationRequestContext::default();
                let response = if client == "service" {
                    tx.check_oauth2_authorisation(Some(&sam), &request, &context, ct)
                } else {
                    tx.check_oauth2_dynamic_authorisation(Some(&sam), &request, &context, ct)
                };
                assert_eq!(
                    response.err(),
                    Some(Oauth2Error::InvalidTarget),
                    "{resources:?}"
                );
            }
        }
    }
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn tokens_have_a_subset_of_the_grant(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let (logins, clients) = clients(idms, ct).await;
    // The contacts are a resource of the client too, but not of these grants.
    let granted = [JMAP, CALENDARS, HOST];
    for client in &clients {
        let refused = async |grant: &GrantTypeReq, ct| {
            for unknown in UNKNOWN.iter().chain(&[CONTACTS, "", "not a URI#fragment"]) {
                assert_invalid_target(idms, client, grant, &[unknown], ct).await;
                assert_invalid_target(idms, client, grant, &[JMAP, unknown], ct).await;
            }
        };

        // Repeating a resource doesn't change the request.
        let code = code_for(
            idms,
            &logins.sam,
            client,
            &[JMAP, CALENDARS, HOST, JMAP],
            ct,
        )
        .await;
        refused(&code, ct).await;
        let tokens = token(idms, client, code, ct).await.unwrap();
        assert_audience(idms, &tokens, &granted, ct).await;

        let code = code_for(idms, &logins.sam, client, &granted, ct).await;
        let mut tokens = token(idms, client, narrowed(&code, &[HOST]), ct)
            .await
            .unwrap();
        assert_audience(idms, &tokens, &[HOST], ct).await;

        // A token for some of them doesn't limit the next one, and nothing adds to the grant.
        let mut ct = ct;
        for (requested, expected) in [
            (&[JMAP, CALENDARS][..], &[JMAP, CALENDARS][..]),
            (&[HOST, HOST][..], &[HOST][..]),
            (&[][..], &granted[..]),
            (&granted[..], &granted[..]),
        ] {
            ct += Duration::from_secs(2);
            let grant = refresh_grant(&tokens);
            refused(&grant, ct).await;
            tokens = token(idms, client, narrowed(&grant, requested), ct)
                .await
                .unwrap();
            assert_audience(idms, &tokens, expected, ct).await;
        }
    }
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn removed_resources_leave_the_grant(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let (logins, clients) = clients(idms, ct).await;
    for client in &clients {
        set_resources(idms, &ALL, ct).await;
        let unused = code_for(idms, &logins.sam, client, &[JMAP, HOST], ct).await;
        let late = code_for(idms, &logins.sam, client, &[JMAP, HOST], ct).await;
        let code = code_for(idms, &logins.sam, client, &[JMAP, HOST], ct).await;
        let tokens = token(idms, client, code, ct).await.unwrap();
        let code = code_for(idms, &logins.sam, client, &[JMAP, HOST], ct).await;
        let jmap = token(idms, client, narrowed(&code, &[JMAP]), ct)
            .await
            .unwrap();

        // What is left stays valid.
        set_resources(idms, &[HOST, CONTACTS], ct).await;
        assert_audience(idms, &tokens, &[HOST], ct).await;
        assert_audience(idms, &jmap, &[], ct).await;
        assert_invalid_target(idms, client, &unused, &[JMAP], ct).await;
        assert_invalid_target(idms, client, &refresh_grant(&tokens), &[JMAP], ct).await;
        let late = token(idms, client, late, ct).await.unwrap();
        assert_audience(idms, &late, &[HOST], ct).await;
        let ct = ct + Duration::from_secs(2);
        let earlier = tokens;
        let tokens = token(idms, client, refresh_grant(&earlier), ct)
            .await
            .unwrap();
        assert_audience(idms, &tokens, &[HOST], ct).await;
        assert_audience(idms, &earlier, &[HOST], ct).await;

        // A grant that was used meanwhile doesn't get the resource back.
        set_resources(idms, &ALL, ct).await;
        let ct = ct + Duration::from_secs(2);
        for (tokens, grant) in [(&late, "exchanged"), (&tokens, "refreshed")] {
            assert_audience(idms, tokens, &[HOST], ct).await;
            assert_invalid_target(idms, client, &refresh_grant(tokens), &[JMAP], ct).await;
            let renewed = token(idms, client, refresh_grant(tokens), ct)
                .await
                .unwrap();
            assert_eq!(
                introspect(idms, &renewed, ct).await.aud,
                audience(&[HOST]),
                "{grant}"
            );
        }
        let code = code_for(idms, &logins.sam, client, &[JMAP, HOST], ct).await;
        let tokens = token(idms, client, code, ct).await.unwrap();

        // Nothing is left, which is not the same as a grant without resources.
        set_resources(idms, &[CONTACTS], ct).await;
        assert_audience(idms, &tokens, &[], ct).await;
        for grant in [&unused, &refresh_grant(&tokens)] {
            for resources in [&[][..], &[HOST][..], &[CONTACTS][..]] {
                assert_invalid_target(idms, client, grant, resources, ct).await;
            }
        }
        set_resources(idms, &[], ct).await;
        assert_audience(idms, &tokens, &[], ct).await;
        assert_invalid_target(idms, client, &refresh_grant(&tokens), &[], ct).await;
    }
}

/// The grant has fewer resources than the token by then, which must not hide that it is used again.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn reuse_after_a_removal_revokes_the_grant(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let (logins, clients) = clients(idms, ct).await;
    for client in &clients {
        set_resources(idms, &ALL, ct).await;
        let code = code_for(idms, &logins.sam, client, &[JMAP, HOST], ct).await;
        let first = token(idms, client, code, ct).await.unwrap();
        set_resources(idms, &[HOST], ct).await;
        let ct = ct + Duration::from_secs(2);
        let second = token(idms, client, refresh_grant(&first), ct)
            .await
            .unwrap();
        assert_audience(idms, &second, &[HOST], ct).await;
        assert_eq!(
            token(idms, client, refresh_grant(&first), ct).await.err(),
            Some(Oauth2Error::InvalidGrant)
        );
        assert_audience(idms, &second, &[], ct).await;
    }
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn grants_do_not_share_resources(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let (logins, [first, manual]) = clients(idms, ct).await;
    let second = register(idms, ct).await;
    let code = code_for(idms, &logins.sam, &first, &[JMAP], ct).await;
    let jmap = token(idms, &first, code, ct).await.unwrap();
    let code = code_for(idms, &logins.sam, &first, &[HOST], ct).await;
    let host = token(idms, &first, code, ct).await.unwrap();

    // Another grant of the same person and client doesn't add to this one.
    assert_invalid_target(idms, &first, &refresh_grant(&jmap), &[HOST], ct).await;
    assert_invalid_target(idms, &first, &refresh_grant(&host), &[JMAP], ct).await;

    // Another client can't use the grant at all, whatever it asks for.
    let code = code_for(idms, &logins.sam, &first, &ALL, ct).await;
    for client in [&second, &manual, &"other".to_string()] {
        for grant in [&code, &refresh_grant(&host)] {
            for resources in [&[][..], &[HOST][..]] {
                let response = token(idms, client, narrowed(grant, resources), ct).await;
                assert!(response.is_err(), "{client} {resources:?}");
            }
        }
    }
    let all = token(idms, &first, code, ct).await.unwrap();
    assert_audience(idms, &all, &ALL, ct).await;
    assert_audience(idms, &jmap, &[JMAP], ct).await;
    assert_audience(idms, &host, &[HOST], ct).await;
}

/// Exchanging a token gives one for the OAuth2 client itself, so a restricted token must not be
/// accepted for that.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn restricted_tokens_can_not_be_exchanged(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let (logins, clients) = clients(idms, ct).await;
    for client in &clients {
        let code = code_for(idms, &logins.sam, client, &[JMAP, HOST], ct).await;
        let tokens = token(idms, client, code, ct).await.unwrap();
        for subject_token in [&tokens.access_token, tokens.refresh_token.as_ref().unwrap()] {
            for resource in [None, Some(JMAP), Some(HOST)] {
                let grant = GrantTypeReq::TokenExchange {
                    subject_token: subject_token.clone(),
                    subject_token_type: OAUTH2_TOKEN_TYPE_ACCESS_TOKEN.to_string(),
                    requested_token_type: None,
                    audience: None,
                    resource: resource.map(str::to_string),
                    actor_token: None,
                    actor_token_type: None,
                    scope: None,
                };
                assert!(token(idms, "service", grant, ct).await.is_err());
            }
        }
        assert_audience(idms, &tokens, &[JMAP, HOST], ct).await;
    }
}

/// Each replica accepts its half of the change, as it doesn't know of the other one.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn merged_name_is_not_a_resource(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, _logins) = replicas(server_a, server_b, ct).await;
    let other = "imap.example.com";
    set_resources(&b, &[HOST, JMAP, other], ct).await;
    // The later write, so that its SPN also wins.
    let ct = ct + Duration::from_secs(1);
    let mut tx = a.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(
            SERVICE,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname(HOST)),
        )
        .unwrap();
    tx.commit().unwrap();
    replicate(&a, &b, ct).await;
    replicate(&b, &a, ct).await;
    for server in [&a, &b] {
        let mut tx = server.proxy_read().await.unwrap();
        let metadata = tx.oauth2_rfc8414_metadata_effective(HOST).unwrap();
        assert_eq!(
            metadata.protected_resources.map(set),
            Some(set(owned(&[JMAP, other])))
        );
        drop(tx);
        // The client is still usable, for example to store its sessions, but can't get another one.
        let mut tx = server.proxy_write(ct).await.unwrap();
        assert!(matches!(
            tx.qs_write.internal_modify_uuid(
                SERVICE,
                &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname(other)),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
        drop(tx);
        let mut tx = server.proxy_write(ct).await.unwrap();
        tx.qs_write
            .internal_modify_uuid(
                SERVICE,
                &ModifyList::new_purge_and_set(Attribute::DisplayName, Value::new_utf8s("Mail")),
            )
            .unwrap();
    }
}
