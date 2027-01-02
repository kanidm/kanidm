use crate::testkit::session::{create_person, Browser, CROSS_SITE, SAME_ORIGIN};
use kanidm_client::{KanidmClient, StatusCode};
use kanidm_proto::{
    backup::BackupCompression,
    internal::{BrandingPut, BrandingState, BRANDING_MAX_REQUEST_BYTES},
};
use kanidmd_core::config::{Configuration, OnlineBackup, ServerRole};
use kanidmd_testkit::{
    assert_no_cache, login_put_admin_idm_admins, setup_async_test, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
};
use reqwest::{header, Method};
use serde_json::{json, Value};

const EDIT: &str = "/v1/domain/_branding";
const SITE: &str = "/v1/site";
const LOGO: &[u8] = include_bytes!("../../../lib/src/server/branding/fixtures/grey.png");
const ART: &[u8] =
    include_bytes!("../../../lib/src/server/branding/fixtures/compressed-alpha-trailing.webp");

fn theme(layout: &str) -> Value {
    let fixture = match layout {
        "centred" => include_str!("fixtures/branding-centred.json"),
        "split" => include_str!("fixtures/branding-split.json"),
        _ => panic!("unknown fixture"),
    };
    serde_json::from_str(fixture).unwrap()
}

#[kanidmd_testkit::test(role = ServerRole::ReadOnlyReplica)]
async fn test_branding_http_workflow(rsclient: &KanidmClient) {
    create_person(rsclient).await;
    login_put_admin_idm_admins(rsclient).await;
    rsclient
        .idm_group_add_members("domain_admins", &[NOT_ADMIN_TEST_USERNAME])
        .await
        .unwrap();
    let browser = Browser::new(rsclient);
    let set = |base: &str, layout| json!({ "base_revision": base, "theme": theme(layout) });
    let get = |path| browser.send(Method::GET, path, None);
    assert_eq!(get(EDIT).await.status(), StatusCode::UNAUTHORIZED);
    assert!(get(SITE)
        .await
        .json::<Value>()
        .await
        .unwrap()
        .get("branding")
        .is_none());

    let rw = rsclient.get_token().await.unwrap();
    let cookie = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let ro = browser
        .bare(Method::PUT, EDIT, Some(&cookie))
        .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
        .json(&set("unset", "split"))
        .send()
        .await
        .unwrap();
    assert_eq!(ro.status(), StatusCode::FORBIDDEN);
    assert_no_cache!(ro);
    assert_eq!(
        rsclient.idm_domain_branding_get().await.unwrap().state,
        BrandingState::Unset
    );

    let cookie = browser
        .cookie_reauth(&cookie, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let cross_origin = browser
        .bare(Method::PUT, EDIT, Some(&cookie))
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .json(&set("unset", "split"))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);
    assert_no_cache!(cross_origin);
    assert_eq!(
        rsclient.idm_domain_branding_get().await.unwrap().state,
        BrandingState::Unset
    );

    let first = browser
        .bare(Method::PUT, EDIT, Some(&cookie))
        .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
        .json(&set("unset", "split"))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_no_cache!(first);
    let first: Value = first.json().await.unwrap();
    assert_eq!(first["state"], "ready");
    assert_eq!(first["theme"]["palette"]["panel"], "#052C36");
    let revision = first["revision"].as_str().unwrap();

    let site = get(SITE).await;
    assert_no_cache!(site);
    let site: Value = site.json().await.unwrap();
    let public = &site["branding"];
    assert_eq!(public["revision"], revision);
    assert_eq!(public["format"], 1);
    assert_eq!(public["layout"], "split");
    assert_eq!(public.as_object().unwrap().len(), 13);
    let hash = public["logo"].as_str().unwrap();
    let path = format!("{SITE}/branding/{hash}");
    for invalid in ["missing".to_owned(), hash.to_ascii_uppercase()] {
        let invalid_path = format!("{SITE}/branding/{invalid}");
        let response = browser.send(Method::GET, &invalid_path, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_no_cache!(response);
    }
    let logo = get(&path).await;
    assert_eq!(logo.status(), StatusCode::OK);
    assert_eq!(logo.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(
        logo.headers()[header::CACHE_CONTROL],
        "private, max-age=3600, immutable"
    );
    assert_eq!(logo.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        logo.headers()[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    let etag = logo.headers()[header::ETAG].clone();
    assert_eq!(etag, format!("\"{hash}\""));
    assert_eq!(logo.bytes().await.unwrap(), LOGO);

    let webp_path = format!("{SITE}/branding/{}", public["sign_in"].as_str().unwrap());
    let webp = get(&webp_path).await;
    assert_eq!(webp.headers()[header::CONTENT_TYPE], "image/webp");
    assert_eq!(webp.bytes().await.unwrap(), ART);
    let conditional = || {
        browser
            .bare(Method::GET, &path, None)
            .header(header::IF_NONE_MATCH, etag.clone())
            .send()
    };
    assert_eq!(
        conditional().await.unwrap().status(),
        StatusCode::NOT_MODIFIED
    );

    let stale = browser
        .bare(Method::PUT, EDIT, None)
        .bearer_auth(&rw)
        .json(&set("unset", "centred"))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    assert_no_cache!(stale);
    assert_eq!(stale.json::<Value>().await.unwrap(), "invalidstate");

    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    assert!(matches!(
        rsclient.idm_domain_branding_get().await,
        Err(kanidm_client::ClientError::Http(
            StatusCode::FORBIDDEN,
            _,
            _
        ))
    ));
    assert!(matches!(
        rsclient
            .idm_domain_branding_put(&BrandingPut {
                base_revision: "unset".into(),
                theme: None
            })
            .await,
        Err(kanidm_client::ClientError::Http(
            StatusCode::FORBIDDEN,
            _,
            _
        ))
    ));
    assert_eq!(get(SITE).await.json::<Value>().await.unwrap(), site);
    rsclient.set_token(rw).await;

    let exported = rsclient
        .idm_domain_branding_get()
        .await
        .unwrap()
        .theme
        .unwrap();
    assert_eq!(exported.fields.images().count(), 7);
    let json = serde_json::to_vec(&exported).unwrap();
    let imported = serde_json::from_slice(&json).unwrap();
    rsclient.idm_domain_branding_reset().await.unwrap();
    let saved = rsclient
        .idm_domain_branding_put(&BrandingPut {
            base_revision: "unset".into(),
            theme: Some(imported),
        })
        .await
        .unwrap();
    assert_eq!(saved.revision, revision);
    assert_eq!(serde_json::to_value(saved.theme).unwrap(), first["theme"]);

    rsclient.idm_domain_branding_reset().await.unwrap();
    let missing = conditional().await.unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_no_cache!(missing);
    assert!(missing.headers().get(header::ETAG).is_none());
    assert_eq!(
        rsclient.idm_domain_branding_get().await.unwrap().state,
        BrandingState::Unset
    );
    assert!(get(SITE)
        .await
        .json::<Value>()
        .await
        .unwrap()
        .get("branding")
        .is_none());
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplicaNoUI)]
async fn test_branding_http_request_limits(rsclient: &KanidmClient) {
    login_put_admin_idm_admins(rsclient).await;
    let bearer = rsclient.get_token().await.unwrap();
    let browser = Browser::new(rsclient);
    let put = || browser.bare(Method::PUT, EDIT, None).bearer_auth(&bearer);
    let over = put()
        .header(header::CONTENT_TYPE, "application/json")
        .body(" ".repeat(BRANDING_MAX_REQUEST_BYTES + 1))
        .send()
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_no_cache!(over);
    assert_eq!(
        put().body("{}").send().await.unwrap().status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    for malformed in [
        r#"{"base_revision":"unset"}"#,
        r#"{"base_revision":"unset","theme":null,"theme":null}"#,
        r#"{"base_revision":"unset","theme":{"format":1,"layout":"centred","layout":"split"}}"#,
        r#"["unset",null]"#,
        r#"{"base_revision":"unset","theme":{"format":1,"welcome":{"unknown":"x"}}}"#,
        r#"{"base_revision":"unset","theme":{"format":1,"arbitrary":true}}"#,
    ] {
        let response = put()
            .header(header::CONTENT_TYPE, "application/json")
            .body(malformed)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{malformed}");
        assert_eq!(response.json::<Value>().await.unwrap(), "invalidvaluestate");
    }
    for (theme, expected) in [
        (
            json!({"format":2,"layout":"banner"}),
            json!({"field":"format","reason":"unsupported"}),
        ),
        (
            json!({"format":1,"layout":"banner"}),
            json!({"field":"layout","reason":"unsupported"}),
        ),
        (
            json!({"format":1,"layout":null}),
            json!({"field":"layout","reason":"invalid"}),
        ),
        (
            json!({"format":1,"surface":"canvas"}),
            json!({"field":"surface","reason":"unsupported"}),
        ),
        (
            json!({"format":1,"welcome":[]}),
            json!({"field":"welcome","reason":"invalid"}),
        ),
        (
            json!({"format":1,"palette":["#FFFFFF","#000000","#000000"]}),
            json!({"field":"palette","reason":"invalid"}),
        ),
        (
            json!({"format":1,"palette":{"panel":true,"lettering":"#FFFFFF","accent":"#AAAAAA"}}),
            json!({"field":"palette.panel","reason":"invalid"}),
        ),
        (
            json!({"format":1,"welcome":{"heading":42}}),
            json!({"field":"welcome.heading","reason":"invalid"}),
        ),
        (
            json!({"format":1,"logo":{"media_type":"image/svg+xml","data":"Zg=="}}),
            json!({"field":"logo","reason":"unsupported"}),
        ),
        (
            json!({"format":1,"logo":{"media_type":"image/png","data":"Zg"}}),
            json!({"field":"logo","reason":"invalid"}),
        ),
        (
            json!({"format":1,"palette":{"panel":"#FFFFFF","lettering":"#000000","accent":"#777777"}}),
            json!({"field":"palette.accent","reason":"contrast"}),
        ),
    ] {
        let response = put()
            .json(&json!({"base_revision":"unset","theme":theme}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"invalidbranding":expected})
        );
    }
    assert_eq!(
        rsclient.idm_domain_branding_get().await.unwrap().state,
        BrandingState::Unset
    );
}

#[tokio::test]
async fn test_branding_http_unavailable_after_restore() {
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("backup.json");
    let config = |name: &str| {
        let mut config = Configuration::new_for_test();
        config.db_path = Some(dir.path().join(name));
        config
    };
    let mut env = setup_async_test(config("first.db")).await;
    login_put_admin_idm_admins(&env.rsclient).await;
    let published = env
        .rsclient
        .idm_domain_branding_put(&BrandingPut {
            base_revision: "unset".into(),
            theme: Some(serde_json::from_value(theme("centred")).unwrap()),
        })
        .await
        .unwrap();
    let old_site = Browser::new(&env.rsclient)
        .send(Method::GET, SITE, None)
        .await
        .json::<Value>()
        .await
        .unwrap();
    let digest = old_site["branding"]["logo"].as_str().unwrap();
    let origin = env.rsclient.get_origin().clone();
    env.core_handle.shutdown().await;

    let mut first = config("first.db");
    first.online_backup = Some(OnlineBackup {
        compression: BackupCompression::NoCompression,
        ..Default::default()
    });
    kanidmd_core::backup_server_core(&first, Some(&backup));
    let original: Value = serde_json::from_slice(&std::fs::read(&backup).unwrap()).unwrap();
    for (index, payloads) in [
        vec![vec![0xff]],
        vec![vec![0x82, 2, 0xff]],
        vec![vec![
            0;
            kanidmd_lib::server::branding::MAX_BRANDING_RECORD + 1
        ]],
        vec![vec![0xff], vec![0x82, 2, 0xff]],
    ]
    .into_iter()
    .enumerate()
    {
        let mut edited = original.clone();
        let mut slots = edited["entries"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter_map(|entry| entry.pointer_mut("/ent/V3/attrs/domain_ui_branding/E2"));
        *slots.next().unwrap() = json!(payloads);
        assert!(slots.next().is_none());
        std::fs::write(&backup, serde_json::to_vec(&edited).unwrap()).unwrap();
        let mut replica = config(&format!("restore-{index}.db"));
        replica.domain = "localhost".into();
        replica.origin = origin.clone();
        kanidmd_core::restore_server_core(&replica, &backup)
            .await
            .unwrap();
        let mut restored = setup_async_test(replica.clone()).await;
        login_put_admin_idm_admins(&restored.rsclient).await;
        let browser = Browser::new(&restored.rsclient);
        let site = browser.send(Method::GET, SITE, None).await;
        assert_no_cache!(site);
        assert!(site
            .json::<Value>()
            .await
            .unwrap()
            .get("branding")
            .is_none());
        let state = restored.rsclient.idm_domain_branding_get().await.unwrap();
        assert_eq!(state.state, BrandingState::Unavailable);
        assert_ne!(state.revision, published.revision);
        assert_ne!(state.revision, "unset");
        assert!(state.theme.is_none());
        let rejected = state.revision;
        if let [payload] = payloads.as_slice() {
            assert_eq!(rejected, kanidmd_lib::server::branding::digest(payload));
        }
        for digest in [digest, rejected.as_str()] {
            let response = browser
                .send(Method::GET, &format!("{SITE}/branding/{digest}"), None)
                .await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_no_cache!(response);
        }
        // Reopen the same restored database before replacing or resetting.
        restored.core_handle.shutdown().await;
        let mut restored = setup_async_test(replica).await;
        login_put_admin_idm_admins(&restored.rsclient).await;
        let state = restored.rsclient.idm_domain_branding_get().await.unwrap();
        assert_eq!(state.state, BrandingState::Unavailable);
        assert_eq!(state.revision, rejected);
        assert!(state.theme.is_none());
        if payloads.len() > 1 {
            let client = &restored.rsclient;
            let mut put = BrandingPut {
                base_revision: kanidmd_lib::server::branding::digest(&payloads[0]),
                theme: Some(serde_json::from_value(theme("split")).unwrap()),
            };
            assert!(matches!(
                client.idm_domain_branding_put(&put).await,
                Err(kanidm_client::ClientError::Http(StatusCode::CONFLICT, _, _))
            ));
            assert_eq!(
                client.idm_domain_branding_get().await.unwrap().revision,
                rejected
            );
            put.base_revision = rejected;
            let saved = client.idm_domain_branding_put(&put).await.unwrap();
            assert_eq!(saved.state, BrandingState::Ready);
            assert_eq!(
                saved.theme.unwrap().fields.layout,
                Some(kanidm_proto::internal::BrandingLayout::Split)
            );
        }
        restored.rsclient.idm_domain_branding_reset().await.unwrap();
        assert_eq!(
            restored
                .rsclient
                .idm_domain_branding_get()
                .await
                .unwrap()
                .state,
            BrandingState::Unset
        );
        restored.core_handle.shutdown().await;
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplicaNoUI)]
async fn test_branding_http_at_image_cap(rsclient: &KanidmClient) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    const INDEXED: &[u8] = include_bytes!("../../../lib/src/server/branding/fixtures/indexed.png");
    const EMPTY_IDAT: &[u8] = b"\0\0\0\0IDAT\x35\xaf\x06\x1e";
    const SLOT: usize = 192 * 1024;
    let padded = |size| {
        assert_eq!((size - INDEXED.len()) % EMPTY_IDAT.len(), 0);
        let (prefix, iend) = INDEXED.split_at(INDEXED.len() - 12);
        [
            prefix,
            &EMPTY_IDAT.repeat((size - INDEXED.len()) / EMPTY_IDAT.len()),
            iend,
        ]
        .concat()
    };
    let image = |size| json!({ "media_type":"image/png", "data":STANDARD.encode(padded(size)) });
    let mut theme = json!({
        "format":1, "sign_in":image(SLOT + 3),
        "sign_in_compact":image(SLOT + 3), "help":image(SLOT + 3), "signed_out":image(SLOT - 9),
    });
    login_put_admin_idm_admins(rsclient).await;
    let ready = rsclient
        .idm_domain_branding_put(&BrandingPut {
            base_revision: "unset".into(),
            theme: Some(serde_json::from_value(theme.clone()).unwrap()),
        })
        .await
        .unwrap();
    assert_eq!(ready.state, BrandingState::Ready);
    theme["signed_out"] = image(SLOT + 3);
    assert!(matches!(
        rsclient
            .idm_domain_branding_put(&BrandingPut {
                base_revision: ready.revision.clone(),
                theme: Some(serde_json::from_value(theme).unwrap()),
            })
            .await,
        Err(kanidm_client::ClientError::Http(
            StatusCode::BAD_REQUEST,
            Some(kanidm_proto::internal::OperationError::InvalidBranding {
                field: kanidm_proto::internal::BrandingField::Theme,
                reason: kanidm_proto::internal::BrandingReason::Size,
            }),
            _
        ))
    ));
    assert_eq!(
        rsclient.idm_domain_branding_get().await.unwrap().revision,
        ready.revision
    );
}

#[test]
fn test_branding_http_trace_redacts_theme_bytes() {
    const CHILD: &str = "KANIDM_BRANDING_TRACE_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        kanidmd_testkit::PORT_ALLOC.store(30080, std::sync::atomic::Ordering::SeqCst);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut config = Configuration::new_for_test();
                config.role = ServerRole::ReadOnlyReplica;
                let mut env = setup_async_test(config).await;
                test_branding_http_workflow(&env.rsclient).await;
                env.core_handle.shutdown().await;
            });
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "testkit::branding::test_branding_http_trace_redacts_theme_bytes",
            "--show-output",
        ])
        .env(CHILD, "1")
        .env(
            "RUST_LOG",
            "info,kanidmd_core=trace,kanidmd_lib=debug,kanidmd_lib::server::branding=trace,kanidmd_lib::server::modify=trace",
        )
        .output()
        .unwrap();
    assert!(output.status.success(), "HTTP trace run failed");
    let log = String::from_utf8(output.stdout).unwrap();
    assert!(log.contains("Domain branding change"));
    assert!(log.contains("committed"));
    let fixture = theme("split");
    for property in fixture.as_object().unwrap().values() {
        if let Some(encoded) = property.get("data").and_then(Value::as_str) {
            assert!(!log.contains(encoded));
        }
    }
    assert!(!log.contains("Synthetic heading for trace test 83"));
    assert!(!log.contains("137, 80, 78, 71, 13, 10, 26, 10"));
}
