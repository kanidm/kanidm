use kanidm_client::KanidmClient;
use kanidm_proto::constants::ATTR_DOMAIN_DISPLAY_NAME;
use kanidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER};

#[kanidmd_testkit::test]
async fn test_idm_set_ldap_allow_unix_password_bind(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    rsclient
        .idm_set_ldap_allow_unix_password_bind(true)
        .await
        .expect("Failed to set LDAP allow unix password bind to true");
}

#[kanidmd_testkit::test]
async fn test_idm_domain_set_ldap_basedn(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");

    rsclient
        .idm_domain_set_ldap_basedn("dc=example,dc=com")
        .await
        .expect("Failed to set idm_domain_set_ldap_basedn");
}

#[kanidmd_testkit::test]
async fn test_idm_domain_set_ldap_max_queryable_attrs(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");

    rsclient
        .idm_domain_set_ldap_max_queryable_attrs(30)
        .await
        .expect("Failed to set idm_domain_set_ldap_max_queryable_attrs");
}

#[kanidmd_testkit::test]
async fn test_idm_domain_set_display_name(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");

    let new_domain_display_name = "hello kanidm 12345667";

    rsclient
        .idm_domain_set_display_name(new_domain_display_name)
        .await
        .expect("Failed to set idm_domain_set_display_name");

    let domain_after = rsclient
        .idm_domain_get()
        .await
        .expect("Failed to idm_domain_get");

    assert_eq!(
        domain_after.attrs.get(ATTR_DOMAIN_DISPLAY_NAME),
        Some(&vec![new_domain_display_name.to_string()])
    );
}

#[kanidmd_testkit::test(ldap = true)]
async fn test_branding_directory_privacy(env: &kanidmd_testkit::AsyncTestEnvironment) {
    use crate::testkit::session::{create_person, Browser, SAME_ORIGIN};
    use kanidm_client::{ClientError, StatusCode};
    use kanidm_proto::{
        constants::{ATTR_DOMAIN_UI_BRANDING, ATTR_UUID},
        internal::{BrandingPut, Filter},
    };
    use kanidmd_lib::constants::STR_UUID_DOMAIN_INFO;
    use kanidmd_testkit::{
        login_put_admin_idm_admins, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
        NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
    };
    use ldap3_client::{proto::LdapFilter, LdapClientBuilder};
    use reqwest::Method;
    use serde_json::{json, Value};

    let admin = &env.rsclient;
    create_person(admin).await;
    login_put_admin_idm_admins(admin).await;
    let fixture = include_bytes!("fixtures/branding-split.json");
    let ready = admin
        .idm_domain_branding_put(&BrandingPut {
            base_revision: "unset".into(),
            theme: Some(serde_json::from_slice(fixture).unwrap()),
        })
        .await
        .unwrap();

    let anonymous = admin.new_session().unwrap();
    let ordinary = admin.new_session().unwrap();
    ordinary
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    let filter = Filter::Pres(ATTR_DOMAIN_UI_BRANDING.into());
    assert!(matches!(
        anonymous.search(filter.clone()).await,
        Err(ClientError::Http(StatusCode::UNAUTHORIZED, _, _))
    ));
    anonymous.auth_anonymous().await.unwrap();
    for denied in [&anonymous, &ordinary] {
        assert!(denied
            .search(Filter::And(vec![
                Filter::Eq(ATTR_UUID.into(), STR_UUID_DOMAIN_INFO.into()),
                filter.clone(),
            ]))
            .await
            .unwrap()
            .is_empty());
    }
    assert!(ordinary
        .search(Filter::Eq(ATTR_UUID.into(), STR_UUID_DOMAIN_INFO.into()))
        .await
        .unwrap()
        .is_empty());

    let idm = admin.new_session().unwrap();
    idm.auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    let browser = Browser::new(admin);
    let bearer = idm.get_token().await.unwrap();
    for (method, path, body) in [
        (
            Method::DELETE,
            "/v1/domain/_attr/domain_ui_branding",
            Value::Null,
        ),
        (
            Method::PUT,
            "/scim/v1/Entry",
            json!({ "id":STR_UUID_DOMAIN_INFO, (ATTR_DOMAIN_UI_BRANDING):null }),
        ),
    ] {
        let response = browser
            .bare(method, path, None)
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .bearer_auth(&bearer)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(matches!(
            response.status(),
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ));
        assert_eq!(
            admin.idm_domain_branding_get().await.unwrap().revision,
            ready.revision
        );
    }

    admin
        .idm_group_add_members("domain_admins", &[NOT_ADMIN_TEST_USERNAME])
        .await
        .unwrap();
    ordinary
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    assert_eq!(
        ordinary.idm_domain_branding_get().await.unwrap().revision,
        ready.revision
    );
    let rest = ordinary.idm_domain_get().await.unwrap();
    assert!(rest
        .attrs
        .get(ATTR_DOMAIN_UI_BRANDING)
        .is_none_or(|placeholder| placeholder.iter().all(|value| value == "private_binary")));
    let mut ldap = LdapClientBuilder::new(env.ldap_url.as_ref().unwrap())
        .build()
        .await
        .unwrap();
    ldap.bind("dn=token".to_string(), ordinary.get_token().await.unwrap())
        .await
        .unwrap();
    let response = ldap
        .search(
            "dc=localhost",
            LdapFilter::Equality(ATTR_UUID.into(), STR_UUID_DOMAIN_INFO.into()),
        )
        .attrs([ATTR_UUID, ATTR_DOMAIN_UI_BRANDING])
        .await
        .unwrap();
    assert_eq!(response.entries.len(), 1);
    let attr = response.entries[0].attrs.get(ATTR_DOMAIN_UI_BRANDING);
    assert!(
        attr.is_none_or(|placeholder| placeholder.iter().all(|value| value == "private_binary"))
    );
}
