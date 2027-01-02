//! PIL-01 records from the writer's HTTP requests and committed assignment history.

use super::{
    fixture::{Behaviour, Etags, Fixture},
    local, local_minimal,
    proxy::{Fault, FaultProxy},
    suite::probe_provider,
    tls::TestCa,
    STAFF_DOMAIN,
};
use hyper::{body::Bytes, Method, Request};
use kanidm_proto::scim_outbound::{
    AddressPolicy, AliasConfig, Command, EmailMode, Mapping, Mutation, Proposal, RuleConfig,
    Source, UsernameFormat,
};
use kanidmd_core::scim_outbound::{ActivationStore, Hold, Status, Stopped, Writer};
use kanidmd_lib::{
    entry::EntryInitNew,
    filter,
    idm::scim_outbound::{
        admin, assignment_id,
        storage::{self, Change, Config, Health},
    },
    prelude::*,
    testkit::{setup_test, TestConfiguration},
};
use serde_json::{json, Value as Json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command as ProcessCommand,
    sync::{Arc, Mutex},
};
use tempfile::NamedTempFile;

const DESTINATION: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce05");
const PERSON: Uuid = uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d");
const RULE: Uuid = uuid!("67c8ce9e-3668-4a84-9f9e-7164b0c877db");
const GROUP: Uuid = uuid!("5f7e7a2c-6d3c-4c43-9d65-1c1c8f0f4a01");
const ALIAS: Uuid = uuid!("5f7e7a2c-6d3c-4c43-9d65-1c1c8f0f4a02");

fn check_golden(name: &str, mut record: Json) {
    record.sort_all_objects();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/testkit/scim_outbound/golden")
        .join(name);
    let actual = format!("{}\n", serde_json::to_string_pretty(&record).unwrap());
    if std::env::var("UPDATE_SCIM_USERS_BASELINE").as_deref() == Ok("1") {
        fs::write(&path, actual).expect("Could not write SCIM Users golden record");
        return;
    }
    let expected = fs::read_to_string(&path).expect("Could not read SCIM Users golden record");
    if expected == actual {
        return;
    }
    let candidate = NamedTempFile::new().expect("Could not create diff input");
    fs::write(candidate.path(), actual).expect("Could not write diff input");
    let diff = ProcessCommand::new("diff")
        .args(["-u", "-L", name, "-L", "observed"])
        .arg(&path)
        .arg(candidate.path())
        .output()
        .expect("Could not run diff for mismatched SCIM Users golden record");
    panic!(
        "SCIM Users golden mismatch:\n{}",
        String::from_utf8_lossy(&diff.stdout)
    );
}

fn wire(request: &Request<Bytes>) -> Json {
    let headers = request.headers();
    let mut stable = BTreeMap::new();
    for name in [
        "accept",
        "cache-control",
        "content-length",
        "content-type",
        "if-match",
    ] {
        let values: Vec<_> = headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        if !values.is_empty() {
            stable.insert(name, json!(values));
        }
    }
    // The proxy only calls this observer with a valid bearer. Never copy its value.
    stable.insert("authorization", json!(["<authenticated bearer>"]));
    if let Some(value) = headers.get("x-correlation-id") {
        assert!(Uuid::parse_str(value.to_str().unwrap()).is_ok());
        stable.insert("x-correlation-id", json!(["<uuid>"]));
    }
    assert!(request.uri().authority().is_none());
    let payload = if request.body().is_empty() {
        Json::Null
    } else {
        serde_json::from_slice(request.body()).expect("Expected a JSON payload")
    };
    json!({
        "method": request.method().as_str(),
        "target": request.uri().path_and_query().unwrap().as_str(),
        "headers": stable,
        "payload": payload,
    })
}

fn normalise_record(record: &mut Json) {
    match record {
        Json::Object(fields) => {
            for (key, value) in fields {
                if value.is_null() {
                    continue;
                }
                match key.as_str() {
                    "endpoint" | "location" => {
                        let url = Url::parse(value.as_str().unwrap()).unwrap();
                        assert_eq!(url.scheme(), "https");
                        assert_eq!(url.host_str(), Some("localhost"));
                        assert!(url.username().is_empty() && url.password().is_none());
                        assert!(url.query().is_none() && url.fragment().is_none());
                        *value = json!(url.path());
                    }
                    "correlation_id" | "config_revision" => {
                        assert!(Uuid::parse_str(value.as_str().unwrap()).is_ok());
                        *value = json!("<uuid>");
                    }
                    "created" | "provider_time" | "observed_at" | "started_at" | "retry_at" => {
                        assert!(value.is_i64() || value.is_u64());
                        *value = json!("<time>");
                    }
                    _ => normalise_record(value),
                }
            }
        }
        Json::Array(elements) => elements.iter_mut().for_each(normalise_record),
        _ => {}
    }
}

fn status_record(status: &Status) -> Json {
    match status {
        Status::Settled => json!("Settled"),
        Status::Held(hold) => match hold {
            Hold::Issues(issues) => json!({"Issues": issues}),
            Hold::Refused(code) => json!({"Refused": code}),
            Hold::RateLimited(_) => json!({"RateLimited": "<time>"}),
            Hold::Storage(error) => json!({"Storage": error}),
            Hold::AttemptOutstanding => json!("AttemptOutstanding"),
            Hold::NoVersion => json!("NoVersion"),
            Hold::PendingReinstatement => json!("PendingReinstatement"),
            Hold::RecoveryRequired => json!("RecoveryRequired"),
            Hold::Unsettled => json!("Unsettled"),
        },
    }
}

fn person_and_group() -> [EntryInitNew; 2] {
    let mut person = EntryInitNew::new();
    for (attribute, value) in [
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Uuid, Value::Uuid(PERSON)),
        (Attribute::Name, Value::new_iname("sam")),
        (Attribute::DisplayName, Value::new_utf8s("Sam Example")),
    ] {
        person.add_ava(attribute, value);
    }
    let mut group = EntryInitNew::new();
    for (attribute, value) in [
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Uuid, Value::Uuid(GROUP)),
        (Attribute::Name, Value::new_iname("scim_fixture_group")),
        (Attribute::Member, Value::ReferN(PERSON)),
    ] {
        group.add_ava(attribute, value);
    }
    [person, group]
}

fn modify(tx: &mut QueryServerWriteTransaction<'_>, id: Uuid, changes: ModifyList<ModifyInvalid>) {
    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(id)));
    let event = ModifyEvent::new_internal(
        filter.validate(tx.get_schema()).unwrap(),
        changes.validate(tx.get_schema()).unwrap(),
    );
    tx.modify(&event).unwrap();
}

fn apply_rule(tx: &mut QueryServerWriteTransaction<'_>, operator: &Identity, alias: &str) {
    let revision = Config::read(tx, DESTINATION).unwrap().revision;
    let rule = RuleConfig {
        name: None,
        sources: BTreeSet::from([Source::Group(GROUP)]),
        primary: Mapping::LowercaseName {
            suffix: format!("@{STAFF_DOMAIN}"),
        },
        display_name: true,
        display_mapping: None,
        display_ownership: Default::default(),
        aliases: BTreeMap::from([(
            ALIAS,
            AliasConfig {
                value: Mapping::Fixed(alias.to_string()),
                required: true,
                sources: None,
            },
        )]),
        retired: false,
    };
    admin::mutate(
        tx,
        operator,
        Mutation {
            destination: Some(DESTINATION),
            command: Command::Apply {
                proposal: Proposal {
                    revision,
                    rules: BTreeMap::from([(RULE, rule)]),
                    loss_threshold: None,
                },
                confirmation: None,
            },
        },
        |_| None,
    )
    .unwrap();
}

struct Lab {
    server: QueryServer,
    operator: Identity,
    fixture: Arc<Fixture>,
    proxy: FaultProxy,
    writer: Writer,
    wire: Arc<Mutex<Vec<Json>>>,
    _ca: TestCa,
}

impl Lab {
    async fn new(behaviour: Behaviour) -> Self {
        Self::start(behaviour, |_, _| {}).await
    }

    async fn start(
        behaviour: Behaviour,
        before_forward: impl Fn(&Fixture, &Request<Bytes>) + Send + Sync + 'static,
    ) -> Self {
        let ca = TestCa::generate();
        let fixture = Arc::new(
            Fixture::start(
                &ca,
                Behaviour {
                    emails_are_aliases: true,
                    ..behaviour
                },
            )
            .await,
        );
        let wire_log = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&wire_log);
        let provider = Arc::clone(&fixture);
        let proxy = FaultProxy::start_observed(
            &ca,
            fixture.credential(),
            Some(&ca.certificate_path()),
            Some(Arc::new(move |request| {
                let record = wire(request);
                observed.lock().unwrap().push(record);
                before_forward(&provider, request);
            })),
        )
        .await;
        let credential = proxy.credential();

        let server = setup_test(TestConfiguration {
            domain_level: 18,
            ..Default::default()
        })
        .await;
        let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
        assert_eq!(
            (tx.get_domain_version(), tx.get_domain_patch_level()),
            (18, 10)
        );
        storage::check_schema(&tx).unwrap();
        let create = CreateEvent::new_internal(person_and_group().into());
        tx.create(&create).unwrap();
        // This operator already has directory visibility. Give it the separate outbound role.
        modify(
            &mut tx,
            UUID_IDM_SCIM_ADMINS,
            ModifyList::new_append(Attribute::Member, Value::ReferN(UUID_IDM_ADMIN)),
        );
        tx.commit().unwrap();
        let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_IDM_ADMIN)))
            .validate(tx.get_schema())
            .unwrap();
        let operator = tx
            .search(&SearchEvent {
                ident: create.ident,
                filter: filter.clone(),
                filter_orig: filter,
                attrs: None,
                effective_access_check: false,
            })
            .unwrap()
            .pop()
            .unwrap();
        let operator = Identity::from_impersonate_entry_readwrite(operator);
        let config = Config::create(
            &mut tx,
            DESTINATION,
            credential.endpoint().clone(),
            AddressPolicy {
                username_format: UsernameFormat::Email,
                email_mode: EmailMode::ManagedAliases,
                allowed_domains: BTreeSet::from([STAFF_DOMAIN.to_string()]),
                one_per_person_per_domain: false,
            },
        )
        .unwrap();
        let config = config
            .change(
                &mut tx,
                Change::Credential(Some(credential.expose().into())),
            )
            .unwrap();
        let replica = tx.scim_outbound_replica();
        let config = config.change(&mut tx, Change::Designate(replica)).unwrap();
        let designation = config.designation.unwrap();
        apply_rule(&mut tx, &operator, "fixture-old@example.org");

        // Seed the saved activation of this one disposable writer. Administration and
        // handover have their own tests. The writer still reads and checks the actual record.
        fs::write(
            ca.dir.path().join("kanidm.db.scim-outbound.json"),
            json!({"version": 1, "active": {(DESTINATION.to_string()): designation}, "restored": false, "retired": []}).to_string(),
        )
        .unwrap();
        let activation = ActivationStore::for_database(&ca.dir.path().join("kanidm.db"));
        let revision = Config::read(&mut tx, DESTINATION).unwrap().revision;
        admin::mutate(
            &mut tx,
            &operator,
            Mutation {
                destination: Some(DESTINATION),
                command: Command::Enable {
                    revision,
                    generation: designation.generation,
                },
            },
            |id| activation.get(id).unwrap(),
        )
        .unwrap();
        tx.commit().unwrap();
        let writer = Writer::new(
            server.clone(),
            activation,
            BTreeMap::from([(DESTINATION, fs::read(ca.certificate_path()).unwrap())]),
        );
        Self {
            server,
            operator,
            fixture,
            proxy,
            writer,
            wire: wire_log,
            _ca: ca,
        }
    }

    async fn modify(&self, id: Uuid, changes: ModifyList<ModifyInvalid>) {
        let mut tx = self.server.write(duration_from_epoch_now()).await.unwrap();
        modify(&mut tx, id, changes);
        tx.commit().unwrap();
    }

    async fn pass(&self) -> Json {
        let report = self.writer.reconcile(DESTINATION).await;
        let id = assignment_id(DESTINATION, PERSON, RULE);
        let mut tx = self.server.read().await.unwrap();
        let assignments = Config::assignments(&mut tx, DESTINATION).unwrap();
        let mut row = json!(assignments.get(&id).map(|row| json!({
            "revision": row.revision,
            "completed_revision": row.completed_revision,
            "desired": row.desired,
            "suspension_pending": row.pending_suspension(),
            "managed_aliases": row.managed_aliases,
            "confirmed": row.confirmed,
            "attempt_count": row.attempts.len(),
            "last_attempt": row.attempts.last(),
        })));
        normalise_record(&mut row);
        let stopped = report.stopped.map(|reason| match reason {
            Stopped::Quarantined(_) => json!({"Quarantined": "<time>"}),
            _ => json!(format!("{reason:?}")),
        });
        json!({
            "domain_level": tx.get_domain_version(),
            "patch_level": tx.get_domain_patch_level(),
            "status": report.assignments.get(&id).map(status_record),
            "stopped": stopped,
            "inventory_complete": report.complete,
            "incomplete_read": report.incomplete_read,
            "unresolved": report.unresolved,
            "assignment": row,
            "requests": std::mem::take(&mut *self.wire.lock().unwrap()),
        })
    }
}

#[tokio::test]
async fn users_baseline_lifecycle() {
    let lab = Lab::new(Behaviour::default()).await;
    let created = lab.pass().await;

    lab.modify(
        PERSON,
        ModifyList::new_purge_and_set(
            Attribute::DisplayName,
            Value::new_utf8s("Sam Example Updated"),
        ),
    )
    .await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.etags = Etags::None);
    let no_version = lab.pass().await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.etags = Etags::Strong);
    let display_name = lab.pass().await;

    let mut tx = lab.server.write(duration_from_epoch_now()).await.unwrap();
    apply_rule(&mut tx, &lab.operator, "fixture-new@example.org");
    tx.commit().unwrap();
    let aliases = lab.pass().await;

    lab.fixture
        .set_behaviour(|behaviour| behaviour.etags = Etags::None);
    lab.modify(GROUP, ModifyList::new_purge(Attribute::Member))
        .await;
    let suspended = lab.pass().await;
    lab.modify(
        GROUP,
        ModifyList::new_append(Attribute::Member, Value::ReferN(PERSON)),
    )
    .await;
    let reinstatement = lab.pass().await;

    check_golden(
        "lifecycle.json",
        json!({
            "created": created,
            "no_version": no_version,
            "display_name": display_name,
            "aliases": aliases,
            "suspended": suspended,
            "reinstatement": reinstatement,
        }),
    );
}

#[tokio::test]
async fn users_baseline_outcomes() {
    async fn pass(behaviour: Behaviour, fault: Option<Fault>) -> Json {
        let lab = Lab::new(behaviour).await;
        if let Some(fault) = fault {
            lab.proxy.inject(fault);
        }
        lab.pass().await
    }

    let default = Behaviour::default();
    let (uncertain, rejected, rate_limited, unverified, storage, issues) = tokio::join!(
        pass(default.clone(), Some(Fault::LoseRequest)),
        pass(
            Behaviour {
                domains: vec!["other.invalid".to_string()],
                ..default.clone()
            },
            None
        ),
        pass(
            Behaviour {
                rate_limit: Some(3600),
                ..default.clone()
            },
            None
        ),
        pass(
            Behaviour {
                return_created_user: false,
                fail_reads: true,
                hidden_lists: 100,
                ..default.clone()
            },
            None
        ),
        pass(
            Behaviour {
                report_date: false,
                ..default.clone()
            },
            None
        ),
        async {
            let lab = Lab::new(default.clone()).await;
            lab.fixture.add_local_user("sam@example.org", None);
            lab.pass().await
        },
    );

    let lab = Lab::new(default.clone()).await;
    let (not_sent, ()) = tokio::join!(lab.pass(), async {
        tokio::time::timeout(Duration::from_secs(10), lab.proxy.login_lookup())
            .await
            .expect("The writer did not send the login preflight");
        lab.proxy.inject(Fault::RefuseConnection);
    });
    let lab = Lab::new(default.clone()).await;
    let mut tx = lab.server.write(duration_from_epoch_now()).await.unwrap();
    let mut health = Health::read(&mut tx, DESTINATION).unwrap();
    health.restored = true;
    health.save(&mut tx, DESTINATION).unwrap();
    tx.commit().unwrap();
    let recovery_required = lab.pass().await;

    let lab = Lab::start(default, |fixture, request| {
        if request.method() == Method::PATCH {
            // A simultaneous provider edit advances the ETag without changing routing.
            let external_id = assignment_id(DESTINATION, PERSON, RULE);
            fixture.rename(
                "fixture:1",
                "sam@example.org",
                Some(&external_id.to_string()),
            );
        }
    })
    .await;
    assert_eq!(lab.pass().await["status"], "Settled");
    lab.modify(
        PERSON,
        ModifyList::new_purge_and_set(
            Attribute::DisplayName,
            Value::new_utf8s("Sam Example Updated"),
        ),
    )
    .await;
    let unsettled = lab.pass().await;

    check_golden(
        "outcomes.json",
        json!({
            "uncertain": uncertain,
            "rejected": rejected,
            "rate_limited": rate_limited,
            "unverified": unverified,
            "issues": issues,
            "storage": storage,
            "not_sent": not_sent,
            "recovery_required": recovery_required,
            "unsettled": unsettled,
        }),
    );
}

#[tokio::test]
async fn users_baseline_provider_checks() {
    let managed = local(Behaviour::default()).await;
    let minimal = local_minimal().await;
    let (managed, minimal) = tokio::join!(
        probe_provider(&managed.harness, EmailMode::ManagedAliases),
        probe_provider(&minimal.harness, EmailMode::Contacts),
    );
    check_golden(
        "provider.json",
        json!({"managed_aliases": managed, "contacts": minimal}),
    );
}
