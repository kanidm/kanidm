/// The session endpoints are called by browsers, with a cookie or without any credentials.
#[test]
fn session_endpoints() {
    use utoipa::OpenApi;

    let doc = serde_json::to_value(super::ApiDoc::openapi()).unwrap();
    assert_eq!(
        doc["components"]["securitySchemes"]["bearer_cookie"],
        serde_json::json!({ "type": "apiKey", "in": "cookie", "name": "bearer" })
    );

    for (path, method) in [
        ("/v1/session", "get"),
        ("/v1/logout", "get"),
        ("/v1/logout", "post"),
    ] {
        let operation = &doc["paths"][path][method];
        assert_eq!(
            operation["security"],
            serde_json::json!([{}, { "token_jwt": [] }, { "bearer_cookie": [] }])
        );
        assert!(operation["responses"]["200"]["content"]["application/json"].is_object());
    }

    assert!(doc["paths"]["/v1/site"]["get"].get("security").is_none());
    let image = &doc["paths"]["/v1/site/image"]["get"]["responses"]["200"]["content"];
    assert!(image["image/png"].is_object());
    assert!(image.get("application/octet-stream").is_none());
}

/// The web client depends on these parts of the login API.
#[test]
fn login_endpoints() {
    use utoipa::OpenApi;

    let doc = serde_json::to_value(super::ApiDoc::openapi()).unwrap();
    let return_to = &doc["paths"]["/v1/auth"]["post"]["parameters"][0];
    assert_eq!(return_to["name"], "return_to");
    assert_eq!(return_to["in"], "query");
    assert_eq!(return_to["required"], false);
    // A reauthentication never continues with an external provider.
    for path in ["/v1/reauth", "/v1/reauth/_verify"] {
        let operation = &doc["paths"][path]["post"];
        assert!(operation.is_object());
        assert!(operation.get("parameters").is_none());
    }
    assert!(doc["paths"]["/oauth2/callback"]["get"].is_object());
}

/// The check of all routes finds only one handler in a line, and none with a digit in its name.
#[test]
fn adfs_endpoints() {
    use utoipa::OpenApi;

    let doc = serde_json::to_value(super::ApiDoc::openapi()).unwrap();
    for (path, method) in [
        ("/adfs/.well-known/openid-configuration", "get"),
        ("/adfs/oauth2/.well-known/openid-configuration", "get"),
        ("/adfs/v2.0/.well-known/openid-configuration", "get"),
        ("/common/v2.0/.well-known/openid-configuration", "get"),
        ("/adfs/discovery/keys", "get"),
        ("/adfs/oauth2/authorize", "get"),
        ("/adfs/oauth2/authorize", "post"),
        ("/adfs/oauth2/v2.0/authorize", "get"),
        ("/adfs/oauth2/v2.0/authorize", "post"),
        ("/adfs/oauth2/response", "get"),
        ("/adfs/oauth2/token", "post"),
        ("/adfs/oauth2/v2.0/token", "post"),
    ] {
        assert!(doc["paths"][path][method].is_object(), "{method} {path}");
    }
}

/// The web client depends on these parts of the API for OAuth2 authorisation requests.
#[test]
fn authorise_endpoints() {
    use utoipa::OpenApi;

    let doc = serde_json::to_value(super::ApiDoc::openapi()).unwrap();
    assert!(doc["paths"]["/oauth2/authorise"]["get"]["responses"]["303"].is_object());

    let step = "#/components/schemas/AuthoriseStep";
    let decision = "#/components/schemas/ConsentDecision";
    for (action, body) in [
        ("_next", None),
        ("_permit", Some(decision)),
        ("_reject", Some(decision)),
    ] {
        let operation = &doc["paths"][format!("/v1/authorise/{{tx}}/{action}")]["post"];
        assert_eq!(operation["parameters"][0]["name"], "tx");
        assert_eq!(
            operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            step
        );
        assert_eq!(
            operation["requestBody"]["content"]["application/json"]["schema"]["$ref"].as_str(),
            body
        );
    }

    let schemas = &doc["components"]["schemas"];
    assert!(schemas["ConsentDecision"]["properties"]["consent_token"].is_object());
    let steps: Vec<_> = schemas["AuthoriseStep"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["properties"]["step"]["enum"][0].as_str().unwrap())
        .collect();
    assert_eq!(
        steps,
        [
            "login",
            "verify",
            "consent",
            "dynamic_consent",
            "redirect",
            "denied"
        ]
    );
}

#[test]
fn dynamic_registration_administration_openapi() {
    use serde_json::json;
    use utoipa::OpenApi;

    let doc = serde_json::to_value(super::ApiDoc::openapi()).unwrap();
    let paths = &doc["paths"];
    for (path, request_schema) in [
        ("/v1/oauth2/{rs_name}/_registration", "Command"),
        ("/v1/oauth2/{rs_name}/_registration/_query", "Query"),
    ] {
        let operation = &paths[path]["post"];
        assert_eq!(operation["parameters"][0]["name"], "rs_name");
        assert_eq!(
            operation["security"],
            json!([{ "token_jwt": [] }, { "bearer_cookie": [] }])
        );
        assert_eq!(
            operation["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            format!("#/components/schemas/{request_schema}")
        );
        assert_eq!(
            operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/Reply"
        );
    }
    assert!(paths["/v1/oauth2/{rs_name}/_registration"]["post"]["responses"]["409"].is_object());
    assert!(paths["/oauth2/openid/{client_id}/register"].is_null());

    let schemas = &doc["components"]["schemas"];
    assert_eq!(schemas["Query"]["oneOf"][0]["enum"], json!(["status"]));
    assert!(schemas["Query"]["oneOf"][1]["properties"]["grants"].is_object());
    assert!(schemas["Command"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |variant| variant["properties"]["revoke_registration"]["properties"]["reviewed"]
                .is_object()
        ));
    for (schema, field) in [
        ("AdministrationAccess", "dynamic_registration_available"),
        ("RegistrationSummary", "can_revoke"),
    ] {
        assert_eq!(schemas[schema]["properties"][field]["type"], "boolean");
        assert!(schemas[schema]["required"]
            .as_array()
            .unwrap()
            .contains(&json!(field)));
    }
}

#[test]
/// This parses the source code trying to make sure we have API docs for every endpoint we publish.
///
/// It's not perfect, but it's a start!
fn figure_out_if_we_have_all_the_routes() {
    use std::collections::BTreeMap;

    // load this file
    let module_filename = format!("{}/src/https/apidocs/mod.rs", env!("CARGO_MANIFEST_DIR"));
    println!("trying to load apidocs source file: {module_filename}");
    let file = std::fs::read_to_string(&module_filename).unwrap();

    // find all the lines that start with super::v1:: and end with a comma
    let apidocs_function_finder = regex::Regex::new(r#"super::([a-zA-Z0-9_:]+),"#).unwrap();
    let mut apidocs_routes: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for line in file.lines() {
        if let Some(caps) = apidocs_function_finder.captures(line) {
            let route = caps.get(1).unwrap().as_str();
            println!("route: {route}");
            let mut splitter = route.split("::");

            let module = splitter.next().unwrap();
            let handler = splitter.next().unwrap();
            if !apidocs_routes.contains_key(module) {
                apidocs_routes.insert(module.to_string(), Vec::new());
            }
            apidocs_routes
                .get_mut(module)
                .unwrap()
                .push((handler.to_string(), "unset".to_string()));
        }
    }
    for (module, routes) in apidocs_routes.iter() {
        println!("API Module: {module}");
        for route in routes {
            println!(" - {} (method: {})", route.0, route.1);
        }
    }

    // this looks for method(handler) axum things
    let routedef_finder =
        regex::Regex::new(r#"(any|delete|get|head|options|patch|post|put|trace)\(([a-z:_]+)\)"#)
            .unwrap();
    // work our way through the source files in this package looking for routedefs
    let mut found_routes: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let walker = walkdir::WalkDir::new(format!("{}/src/https", env!("CARGO_MANIFEST_DIR")))
        .follow_links(false)
        .into_iter();

    for entry in walker {
        let entry = entry.unwrap();
        if entry.path().is_dir() {
            continue;
        }
        println!("checking {}", entry.path().display());
        // because nobody wants to see their project dir all over the place
        let relative_filename = entry
            .path()
            .display()
            .to_string()
            .replace(&format!("{}/", env!("CARGO_MANIFEST_DIR")), "");

        let source_module = relative_filename.split("/").last().unwrap();
        let source_module = source_module.split(".").next().unwrap();

        let file = std::fs::read_to_string(entry.path()).unwrap();
        for line in file.lines() {
            if line.contains("skip_route_check") {
                println!("Skipping this line because it contains skip_route_check");
                continue;
            }
            if let Some(caps) = routedef_finder.captures(line) {
                let method = caps.get(1).unwrap().as_str();
                let route = caps.get(2).unwrap().as_str();

                if !found_routes.contains_key(source_module) {
                    found_routes.insert(source_module.to_string(), Vec::new());
                }
                let new_route = (route.to_string(), method.to_string());
                println!("Found new route: {source_module} {new_route:?}");
                found_routes.get_mut(source_module).unwrap().push(new_route);
            }
        }
    }
    // now we check the things
    for (module, routes) in found_routes {
        if ["ui", "cookies"].contains(&module.as_str()) {
            println!("We can skip checking {module} because it's allow-listed for docs");
            continue;
        }
        if module == "mod" {
            // TODO: handle this better.
            eprintln!("Skipping module mod because ... reasons");
            continue;
        }
        if !apidocs_routes.contains_key(&module) {
            panic!("Module {module} is missing from the API docs");
        }
        // we can't handle the method yet because that's in the derive
        for (route, _method) in routes {
            let mut found_route = false;
            for (apiroute_handler, _method) in apidocs_routes[&module].iter() {
                if &route == apiroute_handler {
                    found_route = true;
                    break;
                }
            }
            if !found_route {
                panic!("couldn't find apidocs route for {module}::{route}");
            } else {
                println!("Docs OK: {module}::{route}");
            }
        }
    }
}

#[test]
fn branding_endpoints() {
    use utoipa::OpenApi;

    let doc = serde_json::to_value(super::ApiDoc::openapi()).unwrap();
    let asset = &doc["paths"]["/v1/site/branding/{digest}"]["get"];
    assert!(asset.get("security").is_none());
    assert!(asset["responses"]["200"]["content"]["image/png"].is_object());
    assert!(asset["responses"]["200"]["content"]["image/webp"].is_object());
    assert!(asset["responses"]["304"].is_object());
    let admin = &doc["paths"]["/v1/domain/_branding"];
    for method in ["get", "put"] {
        assert_eq!(
            admin[method]["security"],
            serde_json::json!([{"token_jwt":[]},{"bearer_cookie":[]}])
        );
        assert!(admin[method]["responses"]["200"]["content"]["application/json"].is_object());
        assert!(admin[method]["responses"]["403"].is_object());
    }
    for status in ["400", "409", "413", "415", "503"] {
        assert!(admin["put"]["responses"][status].is_object());
    }
    let validator = |name: &str| {
        jsonschema::validator_for(&serde_json::json!({
            "$ref":format!("#/components/schemas/{name}"),
            "components":doc["components"],
        }))
        .unwrap()
    };
    let theme_schema = validator("BrandingTheme");
    let put_schema = validator("BrandingPut");
    let public_schema = validator("SiteBranding");
    let site_schema = validator("SiteInfo");
    for fixture in [
        include_str!("../../../../testkit/tests/testkit/fixtures/branding-centred.json"),
        include_str!("../../../../testkit/tests/testkit/fixtures/branding-split.json"),
    ] {
        let theme: serde_json::Value = serde_json::from_str(fixture).unwrap();
        assert!(theme_schema.is_valid(&theme));
        assert!(put_schema.is_valid(&serde_json::json!({"base_revision":"unset","theme":theme})));
        let mut public = theme;
        public["revision"] = serde_json::json!("a".repeat(64));
        for slot in [
            "logo",
            "sidebar_mark",
            "icon",
            "sign_in",
            "sign_in_compact",
            "help",
            "signed_out",
        ] {
            if let Some(value) = public.get_mut(slot) {
                *value = serde_json::json!("b".repeat(64));
            }
        }
        assert!(public_schema.is_valid(&public));
        assert!(site_schema.is_valid(&serde_json::json!({
            "display_name":"Example", "has_image":false, "signup_enabled":false,
            "recovery_enabled":false, "email_login_enabled":false, "branding":public,
        })));
        public["layout"] = serde_json::Value::Null;
        assert!(!public_schema.is_valid(&public));
    }
    assert!(put_schema.is_valid(&serde_json::json!({"base_revision":"unset","theme":null})));
    assert!(!theme_schema.is_valid(&serde_json::json!({"format":1, "layout":null})));
    assert!(!theme_schema.is_valid(&serde_json::json!({"format":1, "welcome":{"heading":null}})));
    assert!(!theme_schema.is_valid(&serde_json::json!({"format":1, "other":true})));
    assert!(doc["components"]["schemas"]["SiteInfo"]["properties"]["branding"].is_object());
}
