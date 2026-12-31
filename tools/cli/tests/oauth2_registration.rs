use clap::{CommandFactory, Parser};
use compact_jwt::{Jws, JwsEs256Signer, JwsSigner};
use kanidm_cli::{
    DcrOpt, KanidmClientOpt, KanidmClientParser, Oauth2Commands, SystemOpt, STACK_SIZE,
};
use kanidm_proto::{
    constants::{KOPID, KVERSION},
    internal::{OperationError, UatPurpose, UserAuthToken},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use uuid::Uuid;

const SERVICE: &str = "test-service";
const MUTATION: &str = "POST /v1/oauth2/test-service/_registration HTTP/1.1";
const QUERY: &str = "POST /v1/oauth2/test-service/_registration/_query HTTP/1.1";
const GENERATION: &str = "1b82d813-1085-4a78-a5d5-d3e1a512d25a";
const REVISION: &str = "0b7d4e3a-5c1f-8a26-9d40-6e2f1c8b7a35";
const REGISTRATION: &str = "28bcacb9-04a5-45fa-838a-fd6037638e28";
const PERSON: &str = "35f0559d-4e04-44f9-99d6-27a6c63899e6";
const GRANT: &str = "472b0242-045a-41b0-a5d1-f284040f6ebe";
const OTHER_GRANT: &str = "539fe686-9141-4846-9e61-9a68445b4cac";
const OTHER_PERSON: &str = "6c0c974f-cdd0-42cb-ab0d-035f22d17af1";
const REPLICA: &str = "70105faa-0854-4871-ba54-1db2287c4281";
const OPERATION_ID: &str = "80184070-2546-47b2-b484-b18372511700";
const OBSERVED_AT: u64 = 1_800_000_000;

#[test]
fn command_tree_leaves_room_on_the_stack() {
    thread::Builder::new()
        .stack_size(STACK_SIZE / 2)
        .spawn(|| {
            // Completion generation builds every subcommand, while parsing follows the
            // selected command. Neither may come close to the stack that both have.
            KanidmClientParser::command().build();
            let parsed = KanidmClientParser::try_parse_from([
                "kanidm",
                "system",
                "oauth2",
                "dcr",
                "revoke-registration",
                SERVICE,
                "--registration",
                REGISTRATION,
                "--reviewed-grant",
                GRANT,
            ])
            .expect("parse a DCR command");
            assert!(matches!(
                parsed.commands,
                KanidmClientOpt::System {
                    commands: SystemOpt::Oauth2 {
                        commands: Oauth2Commands::Dcr(DcrOpt::RevokeRegistration { .. })
                    }
                }
            ));
        })
        .expect("start parser with half of the stack")
        .join()
        .expect("parser returned");
}

struct Cli {
    home: PathBuf,
    bearer: String,
}

impl Cli {
    fn new(purpose: UatPurpose) -> Self {
        let home = std::env::temp_dir().join(format!("kanidm-dcr-cli-{}", Uuid::new_v4()));
        fs::create_dir(&home).expect("create disposable CLI home");

        // The CLI subprocess checks expiry against its own wall clock.
        #[allow(clippy::disallowed_methods)]
        let now = OffsetDateTime::now_utc();
        let spn = "operator@example.test";
        let uat = UserAuthToken {
            session_id: Uuid::new_v4(),
            issued_at: now,
            expiry: Some(now + time::Duration::hours(1)),
            purpose,
            uuid: Uuid::new_v4(),
            displayname: "Test Operator".to_string(),
            spn: spn.to_string(),
            mail_primary: None,
            ui_hints: Default::default(),
            limit_search_max_results: None,
            limit_search_max_filter_test: None,
        };
        let mut signer = JwsEs256Signer::generate_es256().expect("generate disposable test key");
        signer.set_kid("test-key");
        let jwk = signer.public_key_as_jwk().expect("get test public key");
        let jws = Jws::into_json(&uat).expect("serialize synthetic session");
        let token = signer.sign(&jws).expect("sign synthetic session");
        let cache = json!({
            "instances": {
                "dcr-cli-test": {
                    "keys": {"test-key": jwk},
                    "tokens": {(spn): token},
                },
            },
        });
        fs::write(home.join("tokens"), cache.to_string()).expect("write synthetic token cache");
        Self {
            home,
            bearer: format!("Bearer {token}"),
        }
    }

    fn write_session() -> Self {
        #[allow(clippy::disallowed_methods)]
        Self::new(UatPurpose::ReadWrite {
            expiry: Some(OffsetDateTime::now_utc() + time::Duration::minutes(10)),
        })
    }

    fn run(&self, args: &[&str], response: Option<Response>) -> Invocation {
        self.run_oauth2(&[&["dcr"], args].concat(), response)
    }

    fn run_oauth2(&self, args: &[&str], response: Option<Response>) -> Invocation {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind local fixture");
        let address = listener.local_addr().expect("get local fixture address");
        listener.set_nonblocking(true).expect("poll local fixture");

        let mut command = if cfg!(unix) {
            // The main thread has only 1 MiB on Windows, so no command may depend on its stack.
            let mut shell = Command::new("/bin/sh");
            shell.args([
                "-c",
                "ulimit -s 256 && exec \"$@\"",
                "sh",
                env!("CARGO_BIN_EXE_kanidm"),
            ]);
            shell
        } else {
            Command::new(env!("CARGO_BIN_EXE_kanidm"))
        };
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("KANIDM_") {
                command.env_remove(name);
            }
        }
        let mut child = command
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .env_remove("RUST_LOG")
            .args(["--instance", "dcr-cli-test", "--token-cache-path"])
            .arg(self.home.join("tokens"))
            .args(["--url", &format!("http://{address}"), "--output", "json"])
            .args(["system", "oauth2"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start kanidm");

        let fallback = Response::json("500 Internal Server Error", Value::Null);
        let mut requests = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let exited = child.try_wait().expect("poll kanidm").is_some();
            match listener.accept() {
                Ok((stream, _)) => {
                    let response = response.as_ref().filter(|_| requests.is_empty());
                    requests.push(serve(stream, &self.bearer, response.unwrap_or(&fallback)));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && exited => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    // Poll the real subprocess and socket without spinning.
                    #[allow(clippy::disallowed_methods)]
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("accept fixture connection: {err}"),
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let output = child.wait_with_output().expect("reap timed-out kanidm");
                panic!("kanidm timed out for {args:?}: {output:?}");
            }
        }
        let output = child.wait_with_output().expect("collect kanidm output");
        Invocation { output, requests }
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.home);
    }
}

struct Response {
    status: Option<&'static str>,
    body: Value,
    location: Option<&'static str>,
}

impl Response {
    fn json(status: &'static str, body: Value) -> Self {
        Self {
            status: Some(status),
            body,
            location: None,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Request {
    line: String,
    body: Value,
    authenticated: bool,
}

fn serve(mut stream: TcpStream, bearer: &str, response: &Response) -> Request {
    let timeout = Some(Duration::from_secs(3));
    stream
        .set_nonblocking(false)
        .expect("read accepted connection");
    stream.set_read_timeout(timeout).expect("set read timeout");
    stream
        .set_write_timeout(timeout)
        .expect("set write timeout");
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read HTTP request line");
    let mut size = 0;
    let mut authenticated = false;
    let mut header = String::new();
    loop {
        header.clear();
        let read = reader.read_line(&mut header).expect("read HTTP header");
        if read == 0 || header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                size = value.trim().parse().expect("parse content length");
            }
            if name.eq_ignore_ascii_case("authorization") {
                authenticated = value.trim() == bearer;
            }
        }
    }
    let mut body = vec![0; size];
    reader
        .read_exact(&mut body)
        .expect("read HTTP request body");
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).expect("decode HTTP request JSON")
    };
    let request = Request {
        line: line.trim_end().to_string(),
        body,
        authenticated,
    };
    let Some(status) = response.status else {
        return request;
    };

    let version = env!("CARGO_PKG_VERSION");
    let response_body = response.body.to_string();
    write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n{KOPID}: {OPERATION_ID}\r\n",
        status,
        response_body.len(),
    )
    .expect("write HTTP response headers");
    if let Some(location) = response.location {
        write!(stream, "Location: {location}\r\n").expect("write redirect location");
    } else {
        write!(stream, "{KVERSION}: {version}\r\n").expect("write Kanidm version");
    }
    write!(stream, "\r\n{response_body}").expect("write HTTP response body");
    request
}

struct Invocation {
    output: Output,
    requests: Vec<Request>,
}

impl Invocation {
    fn expect_post(&self, line: &str, body: Value) {
        assert_eq!(
            self.requests,
            [Request {
                line: line.to_string(),
                body,
                authenticated: true,
            }],
            "kanidm output: {:?}",
            self.output
        );
    }

    fn expect_json(&self, expected: Value) {
        assert_eq!(self.json_output(), expected);
    }

    fn json_output(&self) -> Value {
        assert!(self.output.status.success(), "{:?}", self.output);
        serde_json::from_slice(&self.output.stdout).expect("decode CLI output JSON")
    }

    fn expect_error(&self, message: &str) {
        assert!(!self.output.status.success(), "{:?}", self.output);
        assert!(self.output.stdout.is_empty(), "{:?}", self.output);
        let stderr = String::from_utf8_lossy(&self.output.stderr);
        assert!(stderr.contains(message), "{stderr}");
    }
}

/// These commands need the most stack of all.
#[test]
fn client_settings_work_with_a_small_main_stack() {
    let cli = Cli::write_session();
    let response = Response::json("200 OK", Value::Null);
    let result = cli.run_oauth2(
        &["set-refresh-token-reuse", SERVICE, "86400"],
        Some(response),
    );
    assert!(result.output.status.success(), "{:?}", result.output);
    let [request] = &result.requests[..] else {
        panic!("expected one request: {:?}", result.requests);
    };
    assert_eq!(request.line, "PATCH /v1/oauth2/test-service HTTP/1.1");
    assert_eq!(
        request.body,
        json!({"attrs": {"oauth2_refresh_token_reuse": ["86400"]}})
    );
    assert!(request.authenticated);
}

#[test]
fn status_and_grants_work_with_a_read_only_session() {
    let cli = Cli::new(UatPurpose::ReadOnly);
    let mut status = json!({
        "policy": {
            "allowed_profiles": ["interactive"],
            "generation": GENERATION,
            "revision": REVISION,
            "scopes": ["read"],
            "eligible": [PERSON],
            "eligible_hidden": true,
        },
        "conflicting_generations": [],
    });
    let expected_status = status.clone();
    status["policy"]["keys"] = json!([{"id": "test-key", "status": "current", "valid_from": 1}]);
    status["introspection_requires_authentication"] = json!(true);
    status["introspection_credential_configured"] = json!(true);
    let result = cli.run(
        &["status", SERVICE],
        Some(Response::json("200 OK", json!({"status": status}))),
    );
    result.expect_post(QUERY, json!("status"));
    result.expect_json(expected_status);

    let after_cursor = json!({"registration": REGISTRATION, "person": PERSON, "grant": GRANT});
    let page = json!({
        "replica": REPLICA,
        "observed_at": OBSERVED_AT,
        "partial": true,
        "registrations": [{"registration": REGISTRATION, "people": 1, "grants": 3}],
        "grants": [{
            "registration": REGISTRATION,
            "person": PERSON,
            "grant": OTHER_GRANT,
            "scopes": ["read"],
            "state": "blocked",
            "authorised_at": 1,
            "issued_at": 2,
            "expires_at": OBSERVED_AT + 300,
        }],
        "next": {"registration": REGISTRATION, "person": PERSON, "grant": OTHER_GRANT},
    });
    let after = format!("{REGISTRATION},{PERSON},{GRANT}");
    for resources in [
        json!([]),
        json!(["https://mail.example.com/jmap", "mail.example.com"]),
    ] {
        let mut page = page.clone();
        page["grants"][0]["resources"] = resources;
        let mut server_page = page.clone();
        server_page["registrations"][0]["can_revoke"] = json!(false);
        let result = cli.run(
            &[
                "grants",
                SERVICE,
                "--registration",
                REGISTRATION,
                "--person",
                PERSON,
                "--include-inactive",
                "--after",
                &after,
                "--limit",
                "1",
            ],
            Some(Response::json("200 OK", json!({"grants": server_page}))),
        );
        result.expect_post(
            QUERY,
            json!({"grants": {
                "registration": REGISTRATION,
                "person": PERSON,
                "include_inactive": true,
                "after": after_cursor,
                "limit": 1,
            }}),
        );
        // A client can accept the additive console hint while preserving all inventory fields.
        let mut actual_page = result.json_output();
        let summary = actual_page["registrations"][0]
            .as_object_mut()
            .expect("registration summary in CLI output");
        assert!(matches!(
            summary.remove("can_revoke"),
            None | Some(Value::Bool(false))
        ));
        assert_eq!(actual_page, page);
    }

    let empty_page = json!({
        "replica": REPLICA,
        "observed_at": OBSERVED_AT,
        "partial": true,
        "registrations": [],
        "grants": [],
        "next": null,
    });
    let result = cli.run(
        &["grants", SERVICE],
        Some(Response::json("200 OK", json!({"grants": empty_page}))),
    );
    result.expect_post(
        QUERY,
        json!({"grants": {
            "registration": null,
            "person": null,
            "include_inactive": false,
            "after": null,
            "limit": 100,
        }}),
    );
    result.expect_json(empty_page);
}

#[test]
fn mutations_send_one_post_with_the_supplied_review_data() {
    let cli = Cli::write_session();
    for (args, request) in [
        (
            &[
                "enable",
                SERVICE,
                "--profile",
                "interactive",
                "--profile",
                "background_dpop",
                "--scope",
                "read",
                "--scope",
                "email",
                "--eligible",
                PERSON,
            ][..],
            json!({"enable": {
                "allowed_profiles": ["interactive", "background_dpop"],
                "scopes": ["email", "read"],
                "eligible": [PERSON],
            }}),
        ),
        (
            &[
                "set-scopes",
                SERVICE,
                "--generation",
                GENERATION,
                "--scope",
                "read",
            ],
            json!({"set_scopes": {"generation": GENERATION, "scopes": ["read"]}}),
        ),
        (
            &[
                "update-eligible",
                SERVICE,
                "--generation",
                GENERATION,
                "--add",
                PERSON,
                "--remove",
                OTHER_PERSON,
            ],
            json!({"update_eligible": {"generation": GENERATION, "add": [PERSON], "remove": [OTHER_PERSON]}}),
        ),
        (
            &[
                "set-scopes",
                SERVICE,
                "--generation",
                GENERATION,
                "--revision",
                REVISION,
                "--scope",
                "read",
            ],
            json!({"set_scopes": {"generation": GENERATION, "revision": REVISION, "scopes": ["read"]}}),
        ),
        (
            &[
                "update-eligible",
                SERVICE,
                "--generation",
                GENERATION,
                "--revision",
                REVISION,
                "--add",
                PERSON,
            ],
            json!({"update_eligible": {"generation": GENERATION, "revision": REVISION, "add": [PERSON], "remove": []}}),
        ),
    ] {
        let applied = json!({"generation": GENERATION});
        let result = cli.run(
            args,
            Some(Response::json("200 OK", json!({"applied": applied}))),
        );
        result.expect_post(MUTATION, request);
        result.expect_json(applied);
    }

    for (args, request) in [
        (
            &["disable", SERVICE, "--generation", GENERATION][..],
            json!({"disable": {"generation": GENERATION}}),
        ),
        (
            &[
                "revoke-registration",
                SERVICE,
                "--registration",
                REGISTRATION,
                "--reviewed-grant",
                OTHER_GRANT,
                "--reviewed-grant",
                GRANT,
            ],
            json!({"revoke_registration": {"registration": REGISTRATION, "reviewed": [GRANT, OTHER_GRANT]}}),
        ),
    ] {
        let revoked = json!({"grants": 2, "observed_at": OBSERVED_AT});
        let result = cli.run(
            args,
            Some(Response::json("200 OK", json!({"revoked": revoked}))),
        );
        result.expect_post(MUTATION, request);
        result.expect_json(
            json!({"grants": 2, "observed_at": OBSERVED_AT, "operation_id": OPERATION_ID}),
        );
    }
}

#[test]
fn denied_and_stale_revocations_exit_without_retry_or_refetch() {
    let cli = Cli::write_session();
    let args = [
        "revoke-registration",
        SERVICE,
        "--registration",
        REGISTRATION,
        "--reviewed-grant",
        GRANT,
    ];
    let request =
        json!({"revoke_registration": {"registration": REGISTRATION, "reviewed": [GRANT]}});
    for (status, error, message) in [
        (
            "401 Unauthorized",
            OperationError::SessionExpired,
            "401 Unauthorized",
        ),
        (
            "403 Forbidden",
            OperationError::AccessDenied,
            "403 Forbidden",
        ),
        (
            "409 Conflict",
            OperationError::InvalidState,
            "Review every page again with --include-inactive and no person filter.",
        ),
    ] {
        let result = cli.run(&args, Some(Response::json(status, json!(error))));
        result.expect_post(MUTATION, request.clone());
        result.expect_error(message);
    }
}

#[test]
fn stale_policy_requires_a_new_review() {
    let cli = Cli::write_session();
    let result = cli.run(
        &[
            "set-scopes",
            SERVICE,
            "--generation",
            GENERATION,
            "--scope",
            "read",
        ],
        Some(Response::json(
            "409 Conflict",
            json!(OperationError::InvalidState),
        )),
    );
    result.expect_post(
        MUTATION,
        json!({"set_scopes": {"generation": GENERATION, "scopes": ["read"]}}),
    );
    result.expect_error("Run status again and review the current policy before");
}

#[test]
fn inconsistent_mutation_receipts_are_unconfirmed() {
    let cli = Cli::write_session();
    let wrong_generation = json!({"applied": {"generation": OTHER_PERSON}});
    for (args, request, response) in [
        (
            &[
                "set-scopes",
                SERVICE,
                "--generation",
                GENERATION,
                "--scope",
                "read",
            ][..],
            json!({"set_scopes": {"generation": GENERATION, "scopes": ["read"]}}),
            wrong_generation.clone(),
        ),
        (
            &[
                "update-eligible",
                SERVICE,
                "--generation",
                GENERATION,
                "--add",
                PERSON,
            ][..],
            json!({"update_eligible": {"generation": GENERATION, "add": [PERSON], "remove": []}}),
            wrong_generation,
        ),
        (
            &[
                "revoke-registration",
                SERVICE,
                "--registration",
                REGISTRATION,
                "--reviewed-grant",
                GRANT,
            ][..],
            json!({"revoke_registration": {"registration": REGISTRATION, "reviewed": [GRANT]}}),
            json!({"revoked": {"grants": 2, "observed_at": OBSERVED_AT}}),
        ),
    ] {
        let result = cli.run(args, Some(Response::json("200 OK", response)));
        result.expect_post(MUTATION, request);
        result.expect_error("The mutation result is unconfirmed.");
        result.expect_error(OPERATION_ID);
    }
}

#[test]
fn zero_open_grants_is_a_valid_revocation_receipt() {
    let cli = Cli::write_session();
    let result = cli.run(
        &[
            "revoke-registration",
            SERVICE,
            "--registration",
            REGISTRATION,
            "--reviewed-grant",
            GRANT,
        ],
        Some(Response::json(
            "200 OK",
            json!({"revoked": {"grants": 0, "observed_at": OBSERVED_AT}}),
        )),
    );
    result.expect_post(
        MUTATION,
        json!({"revoke_registration": {"registration": REGISTRATION, "reviewed": [GRANT]}}),
    );
    result.expect_json(
        json!({"grants": 0, "observed_at": OBSERVED_AT, "operation_id": OPERATION_ID}),
    );
}

#[test]
fn unavailable_or_undecodable_mutation_receipts_get_review_guidance() {
    let cli = Cli::write_session();
    for (response, has_operation_id) in [
        (
            Response {
                status: None,
                body: Value::Null,
                location: None,
            },
            false,
        ),
        (Response::json("502 Bad Gateway", Value::Null), true),
        (Response::json("200 OK", json!("unexpected response")), true),
    ] {
        let result = cli.run(
            &["disable", SERVICE, "--generation", GENERATION],
            Some(response),
        );
        result.expect_post(MUTATION, json!({"disable": {"generation": GENERATION}}));
        result.expect_error("The mutation result is unconfirmed. Review the current policy status");
        if has_operation_id {
            result.expect_error(OPERATION_ID);
        }
    }
}

#[test]
fn mutation_does_not_follow_redirects() {
    let cli = Cli::write_session();
    for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
        let result = cli.run(
            &["disable", SERVICE, "--generation", GENERATION],
            Some(Response {
                status: Some(status),
                body: Value::Null,
                location: Some("/redirect-target"),
            }),
        );
        result.expect_post(MUTATION, json!({"disable": {"generation": GENERATION}}));
        result.expect_error(status);
        result.expect_error("The mutation result is unconfirmed.");
    }
}

#[test]
fn read_only_session_cannot_send_a_mutation() {
    let cli = Cli::new(UatPurpose::ReadOnly);
    let result = cli.run(&["disable", SERVICE, "--generation", GENERATION], None);
    assert!(result.requests.is_empty(), "{:?}", result.requests);
    result.expect_error("read-only");
}

#[test]
fn malformed_arguments_fail_before_any_request() {
    let cli = Cli::write_session();
    for (args, message) in [
        (&["grants", SERVICE, "--limit", "0"][..], "--limit"),
        (&["grants", SERVICE, "--limit", "101"], "--limit"),
        (&["grants", SERVICE, "--after", REGISTRATION], "--after"),
        (&["grants", SERVICE, "--person", "test-user"], "--person"),
        (&["enable", SERVICE, "--scope", "read"], "--profile"),
        (
            &["enable", SERVICE, "--profile", "unknown", "--scope", "read"],
            "--profile",
        ),
        (&["set-scopes", SERVICE, "--scope", "read"], "--generation"),
        (
            &["update-eligible", SERVICE, "--generation", GENERATION],
            "--add",
        ),
        (
            &[
                "revoke-registration",
                SERVICE,
                "--registration",
                REGISTRATION,
            ],
            "--reviewed-grant",
        ),
    ] {
        let result = cli.run(args, None);
        assert!(result.requests.is_empty(), "{:?}", result.requests);
        assert_eq!(result.output.status.code(), Some(2), "{:?}", result.output);
        result.expect_error(message);
    }
}
