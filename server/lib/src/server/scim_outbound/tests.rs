//! The writer from `kanidmd_core`, with the real storage and client, against the provider fixture.
//!
//! The storage only accepts its draft schema in this crate's own tests, so the writer is compiled
//! here from source. Once a release registers the schema, these can move to `kanidmd_testkit`.
//!
//! The fixture and proxy show what really happened. They aren't evidence for the writer.

// These files are shared, and nothing uses all of each.
#[allow(dead_code)]
#[path = "../../../../testkit/tests/testkit/scim_outbound/client.rs"]
mod client;
mod durability;
#[allow(dead_code, unused_imports)]
#[path = "../../../../core/src/scim_outbound/mod.rs"]
mod exporter;
#[allow(dead_code)]
#[path = "../../../../testkit/tests/testkit/scim_outbound/fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "../../../../testkit/tests/testkit/scim_outbound/proxy.rs"]
mod proxy;
#[allow(dead_code)]
#[path = "../../../../testkit/tests/testkit/scim_outbound/tls.rs"]
mod tls;
mod worker;

use super::*;
use crate::server::access::scim_outbound::{grant, ADMIN, ADMINS, READ, WRITE};
use crate::{
    be::BackendConfig,
    idm::scim_outbound::{
        admin::{self, mutate_without_writer as mutate},
        storage::{Change, Desired, Mapping, RuleConfig},
        Issue,
    },
    migration_data::scim_outbound::{attributes, classes, CONFIG},
    time::test_clock::TestClock,
};
use crypto_glue::traits::{EncodePem, LineEndingPem};
use exporter::{ActivationError, ActivationStore, Hold, Report, Status, Stopped, Writer};
use fixture::{Behaviour, Etags, Fixture, ListFault};
use kanidm_proto::scim_outbound::{
    AddressPolicy, AliasConfig, Command, EmailMode, Mutation, Proposal, Query, Reply,
    UsernameFormat,
};
use proxy::{Fault, FaultProxy};
use std::time::SystemTime;
use tls::TestCa;

/// The fixture's clock, which must be the writer's too.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + duration_from_epoch_now()
}

const DEST: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce05");
const SAM: Uuid = uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d");
const STAFF: Uuid = uuid!("67c8ce9e-3668-4a84-9f9e-7164b0c877db");
const CONSULTING: Uuid = uuid!("aeeb55b3-9dee-4222-8103-1acaf381a4fd");
/// The evaluator's vectors for Sam's assignments.
const STAFF_ID: Uuid = uuid!("0a4550af-9b12-5cc1-841f-60ba20c50cfd");
const CONSULTING_ID: Uuid = uuid!("60d7df29-56a5-58ef-815c-dc27c6bd6563");

const STAFF_GROUP: Uuid = uuid!("5f7e7a2c-6d3c-4c43-9d65-1c1c8f0f4a01");
const CONSULTING_GROUP: Uuid = uuid!("5f7e7a2c-6d3c-4c43-9d65-1c1c8f0f4a02");
const CONTRACTORS: Uuid = uuid!("5f7e7a2c-6d3c-4c43-9d65-1c1c8f0f4a03");

impl TestCa {
    /// The server's own self-signed certificate is enough for one listener.
    fn from_server(tx: &mut QueryServerWriteTransaction) -> Self {
        let (key, certificate) = tx.supplier_get_key_cert("localhost").unwrap();
        let certificate = certificate.to_pem(LineEndingPem::LF).unwrap();
        let key = key.to_pem("PRIVATE KEY", LineEndingPem::LF).unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in [
            ("ca.pem", certificate.as_str()),
            ("chain.pem", certificate.as_str()),
            ("key.pem", key.as_str()),
        ] {
            std::fs::write(dir.path().join(name), content).unwrap();
        }
        TestCa { dir }
    }
}

async fn write(server: &QueryServer) -> QueryServerWriteTransaction<'_> {
    server.write(duration_from_epoch_now()).await.unwrap()
}

fn install_schema(tx: &mut QueryServerWriteTransaction) {
    let current: Vec<_> = tx.schema.get_attributes().values().cloned().collect();
    tx.schema
        .update_attributes(current.into_iter().chain(attributes()))
        .unwrap();
    let current: Vec<_> = tx.schema.get_classes().values().cloned().collect();
    tx.schema
        .update_classes(current.into_iter().chain(classes()))
        .unwrap();
}

/// Seed states that cannot be reached through the normal administration path.
fn set_enabled(tx: &mut QueryServerWriteTransaction, enabled: bool) {
    let mut config = Config::read(tx, DEST).unwrap();
    config.enabled = enabled;
    let saved = serde_cbor::to_vec(&(1u8, config)).unwrap();
    let change = ModifyList::new_set(CONFIG.into(), ValueSetPrivateBinary::new(saved));
    tx.internal_modify_uuid(DEST, &change).unwrap();
}

/// Normal fixtures enable through the same caller and local checks as the actor.
async fn enable_if_disabled(server: &QueryServer, writer: &Writer, destination: Uuid) {
    let mut tx = write(server).await;
    let config = Config::read(&mut tx, destination).unwrap();
    if config.enabled {
        return;
    }
    let ident = Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ADMIN).unwrap());
    let request = Mutation {
        destination: Some(destination),
        command: Command::Enable {
            revision: config.revision,
            generation: config.designation.unwrap().generation,
        },
    };
    admin::mutate(&mut tx, &ident, request, |id| writer.local_activation(id)).unwrap();
    tx.commit().unwrap();
}

fn change(tx: &mut QueryServerWriteTransaction, change: Change) -> Config {
    let config = Config::read(tx, DEST).unwrap();
    config.change(tx, change).unwrap()
}

fn apply_rule(tx: &mut QueryServerWriteTransaction, id: Uuid, rule: RuleConfig) {
    apply_destination_rule(tx, DEST, id, rule);
}

fn apply_destination_rule(
    tx: &mut QueryServerWriteTransaction,
    destination: Uuid,
    id: Uuid,
    rule: RuleConfig,
) {
    let revision = Config::read(tx, destination).unwrap().revision;
    let ident = Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ADMIN).unwrap());
    mutate(
        tx,
        &ident,
        Mutation {
            destination: Some(destination),
            command: Command::Apply {
                proposal: Proposal {
                    revision,
                    rules: BTreeMap::from([(id, rule)]),
                    loss_threshold: None,
                },
                confirmation: None,
            },
        },
    )
    .unwrap();
}

fn rule(sources: impl IntoIterator<Item = Source>, suffix: &str) -> RuleConfig {
    RuleConfig {
        name: None,
        sources: sources.into_iter().collect(),
        primary: Mapping::LowercaseName {
            suffix: suffix.to_string(),
        },
        display_name: true,
        display_mapping: None,
        display_ownership: Default::default(),
        aliases: Default::default(),
        retired: false,
    }
}

fn group(id: Uuid, name: &str, member: Uuid) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Uuid, Value::Uuid(id)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Member, Value::ReferN(member))
    )
}

fn routing_policy(domains: &[&str]) -> AddressPolicy {
    AddressPolicy {
        username_format: UsernameFormat::Email,
        email_mode: EmailMode::ManagedAliases,
        allowed_domains: domains.iter().map(|domain| (*domain).into()).collect(),
        ..AddressPolicy::default()
    }
}

async fn configure(
    server: &QueryServer,
    credential: &client::Credential,
    person: Uuid,
    name: &str,
    policy: AddressPolicy,
    suffixes: [&str; 2],
) {
    let mut tx = write(server).await;
    tx.internal_create(vec![
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Uuid, Value::Uuid(person)),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s("Sam Lee"))
        ),
        crate::server::access::scim_outbound::person(ADMIN, "operator"),
        group(ADMINS, "operators", ADMIN),
        group(STAFF_GROUP, "staff_access", person),
        group(CONTRACTORS, "contractors", person),
        group(CONSULTING_GROUP, "consulting_access", CONTRACTORS),
    ])
    .unwrap();
    grant(&mut tx, READ, WRITE);
    Config::create(&mut tx, DEST, credential.endpoint().clone(), policy).unwrap();
    let sources = [Source::Person(person), Source::Group(STAFF_GROUP)];
    apply_rule(&mut tx, STAFF, rule(sources, suffixes[0]));
    let sources = [Source::Group(CONSULTING_GROUP)];
    let consulting = rule(sources, suffixes[1]);
    apply_rule(&mut tx, CONSULTING, consulting);
    change(
        &mut tx,
        Change::Credential(Some(credential.expose().to_string())),
    );
    tx.commit().unwrap();
}

mod handover;
mod host_restore;
mod live;
mod operations;
mod process;

/// One writer and its provider, which share a clock that skips the writer's delays.
struct Lab {
    clock: TestClock,
    server: QueryServer,
    ca: TestCa,
    fixture: Fixture,
    proxy: FaultProxy,
    writer: Writer,
}

impl Lab {
    /// Sam has Staff directly and through a group, and Consulting through a nested group.
    async fn start(server: &QueryServer, behaviour: Behaviour) -> Self {
        let lab = Self::start_inactive(server, behaviour).await;
        lab.designate_and_activate().await;
        lab
    }

    /// Everything is configured, but this host was never activated.
    async fn start_inactive(server: &QueryServer, behaviour: Behaviour) -> Self {
        let domains = ["example.org", "consulting.example.org"];
        let suffixes = ["@example.org", "@consulting.example.org"];
        let behaviour = Behaviour {
            domains: domains.map(str::to_owned).into(),
            emails_are_aliases: true,
            ..behaviour
        };
        let policy = AddressPolicy {
            one_per_person_per_domain: true,
            ..routing_policy(&domains)
        };
        Self::configured(server, behaviour, policy, suffixes).await
    }

    async fn configured(
        server: &QueryServer,
        behaviour: Behaviour,
        policy: AddressPolicy,
        suffixes: [&str; 2],
    ) -> Self {
        let clock = TestClock::start();
        let mut tx = write(server).await;
        if tx.get_domain_version() == DOMAIN_LEVEL_1_13 {
            install_schema(&mut tx);
        }
        let ca = TestCa::from_server(&mut tx);
        tx.commit().unwrap();

        let fixture = Fixture::start(&ca, behaviour).await;
        let proxy =
            FaultProxy::start(&ca, fixture.credential(), Some(&ca.certificate_path())).await;
        configure(server, &proxy.credential(), SAM, "sam", policy, suffixes).await;
        let writer = writer(server, &ca);
        Lab {
            clock,
            server: server.clone(),
            ca,
            fixture,
            proxy,
            writer,
        }
    }

    async fn designate(&self) -> Uuid {
        let mut tx = write(&self.server).await;
        let replica = tx.scim_outbound_replica();
        let config = change(&mut tx, Change::Designate(replica));
        tx.commit().unwrap();
        config.designation.unwrap().generation
    }

    async fn designate_and_activate(&self) {
        let generation = self.designate().await;
        self.writer.activate(DEST, generation).await.unwrap();
        enable_if_disabled(&self.server, &self.writer, DEST).await;
    }

    fn activation(&self) -> ActivationStore {
        activation(&self.ca)
    }

    /// Continue with only what was persisted.
    fn restart(&mut self) {
        self.writer = writer(&self.server, &self.ca);
    }

    async fn pass(&self) -> BTreeMap<Uuid, Status> {
        let report = self.writer.reconcile(DEST).await;
        assert_eq!(report.stopped, None);
        report.assignments
    }

    async fn row(&self, id: Uuid) -> Option<Assignment> {
        let mut tx = self.server.read().await.unwrap();
        Config::assignments(&mut tx, DEST).unwrap().remove(&id)
    }

    /// Only Sam's Staff assignment, to keep the failure cases apart.
    async fn only_staff(&self) {
        self.modify(CONTRACTORS, m_purge(Attribute::Member)).await;
    }

    async fn modify(&self, id: Uuid, modify: Modify) {
        let mut tx = write(&self.server).await;
        tx.internal_modify_uuid(id, &ModifyList::new_list(vec![modify]))
            .unwrap();
        tx.commit().unwrap();
    }

    /// Remove all of Sam's paths to Staff.
    async fn leave_staff(&self) {
        let mut tx = write(&self.server).await;
        let sources = [Source::Group(STAFF_GROUP)];
        apply_rule(&mut tx, STAFF, rule(sources, "@example.org"));
        tx.internal_modify_uuid(STAFF_GROUP, &ModifyList::new_purge(Attribute::Member))
            .unwrap();
        tx.commit().unwrap();
    }

    fn count(&self, id: Uuid) -> usize {
        self.fixture.count(&id.to_string())
    }

    /// How many requests of this method the provider processed.
    fn forwarded(&self, method: &str) -> usize {
        self.proxy
            .events()
            .iter()
            .filter(|event| {
                event.phase == proxy::Phase::Forwarded && event.method.as_deref() == Some(method)
            })
            .count()
    }

    /// Let some time pass while waiting for the background task. Its requests take real time.
    async fn tick(&self) {
        self.clock.advance(Duration::from_millis(100));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    /// Wait for the background task. This skips ten seconds at most, so that a retry, which is due
    /// after thirty, can't do what a wake-up should have done.
    async fn wait_for(&self, within: Duration, mut done: impl AsyncFnMut() -> bool) {
        let waiting = async {
            let mut ticks = 0;
            while !done().await {
                if ticks < 100 {
                    ticks += 1;
                    self.tick().await;
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };
        tokio::time::timeout(within, waiting).await.unwrap();
    }

    /// Wait until the proxy has received this many requests. This doesn't use the database.
    async fn requests(&self, count: usize) {
        while self.proxy.events().len() < count {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn activation(ca: &TestCa) -> ActivationStore {
    ActivationStore::for_database(&ca.dir.path().join("kanidm.db"))
}

fn writer(server: &QueryServer, ca: &TestCa) -> Writer {
    writer_for(server, ca, [DEST])
}

fn writer_for(
    server: &QueryServer,
    ca: &TestCa,
    destinations: impl IntoIterator<Item = Uuid>,
) -> Writer {
    let pem = std::fs::read(ca.certificate_path()).unwrap();
    let trusted_cas = destinations
        .into_iter()
        .map(|destination| (destination, pem.clone()))
        .collect();
    Writer::new(server.clone(), activation(ca), trusted_cas)
}

fn active(row: &Option<Assignment>) -> Option<bool> {
    row.as_ref()?.confirmed.as_ref()?.active
}

fn login(row: &Option<Assignment>) -> Option<&str> {
    Some(row.as_ref()?.link()?.confirmed_login)
}

fn is_pending(row: &Option<Assignment>) -> bool {
    row.as_ref().is_some_and(Assignment::pending_suspension)
}

const OUTSTANDING: Status = Status::Held(Hold::AttemptOutstanding);

// The first demonstration.

#[qs_test]
async fn both_accounts_from_creation_to_suspension(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let settled = BTreeMap::from([
        (STAFF_ID, Status::Settled),
        (CONSULTING_ID, Status::Settled),
    ]);
    assert_eq!(lab.pass().await, settled);
    let (staff, consulting) = (lab.row(STAFF_ID).await, lab.row(CONSULTING_ID).await);
    assert_eq!(login(&staff), Some("sam@example.org"));
    assert_eq!(login(&consulting), Some("sam@consulting.example.org"));
    let provider_id = |row: &Option<Assignment>| {
        let row = row.as_ref().unwrap();
        assert_eq!(row.completed_revision, Some(row.revision));
        row.link().unwrap().provider_id.to_string()
    };
    let ids = (provider_id(&staff), provider_id(&consulting));
    assert_ne!(ids.0, ids.1);
    assert_eq!((lab.count(STAFF_ID), lab.count(CONSULTING_ID)), (1, 1));

    // Nothing changed, so nothing is written.
    assert_eq!(lab.pass().await, settled);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 0));

    // The logins stay the same when Sam's name changes.
    lab.modify(
        SAM,
        Modify::Set(Attribute::Name, ValueSetIname::new("samantha")),
    )
    .await;
    lab.modify(
        SAM,
        Modify::Set(
            Attribute::DisplayName,
            ValueSetUtf8::new("Samantha Lee".into()),
        ),
    )
    .await;
    assert_eq!(lab.pass().await, settled);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
    let renamed = lab.row(STAFF_ID).await;
    assert_eq!(login(&renamed), Some("sam@example.org"));
    assert_eq!(provider_id(&renamed), ids.0);
    let confirmed = renamed.unwrap().confirmed.unwrap();
    assert_eq!(confirmed.login, "sam@example.org");
    assert_eq!(confirmed.display_name.as_deref(), Some("Samantha Lee"));

    // The group still qualifies Sam after the direct assignment ends.
    let mut tx = write(server).await;
    let sources = [Source::Group(STAFF_GROUP)];
    apply_rule(&mut tx, STAFF, rule(sources, "@example.org"));
    tx.commit().unwrap();
    assert_eq!(lab.pass().await, settled);
    assert_eq!(lab.forwarded("PATCH"), 2);

    // The last path ends, so only Staff is suspended.
    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    assert_eq!(lab.pass().await, settled);
    assert_eq!(lab.forwarded("PATCH"), 3);
    let staff = lab.row(STAFF_ID).await;
    assert_eq!(active(&staff), Some(false));
    assert!(!is_pending(&staff));
    assert_eq!(provider_id(&staff), ids.0);
    assert_eq!(active(&lab.row(CONSULTING_ID).await), Some(true));

    // Qualifying again never reactivates the User.
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    let statuses = lab.pass().await;
    assert_eq!(
        statuses.get(&STAFF_ID),
        Some(&Status::Held(Hold::PendingReinstatement))
    );
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 3));
    assert_eq!(lab.proxy.forwarded_creates().len(), 2);
}

#[qs_test]
async fn generic_user_names_are_independent_of_contact_emails(server: &QueryServer) {
    let lab = Lab::configured(
        server,
        Behaviour::default(),
        AddressPolicy::default(),
        ["", "@example.org"],
    )
    .await;
    lab.designate_and_activate().await;

    // The provider enforces unique userNames. Its contact emails are independent.
    let other = lab.fixture.add_local_user("SAM@example.org", None);
    let statuses = lab.pass().await;
    assert_eq!(
        statuses.get(&CONSULTING_ID),
        Some(&issue(Issue::LoginConflict))
    );
    assert_eq!(statuses.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(lab.forwarded("POST"), 1);
    let staff = lab.row(STAFF_ID).await;
    assert_eq!(login(&staff), Some("sam"));
    let id = provider_id(&staff);

    // Free the login and give the plain-name User that same contact address.
    lab.fixture.rename(&other, "other", None);
    lab.fixture.add_local_alias(&id, "SAM@example.org");
    let statuses = lab.pass().await;
    assert_eq!(statuses.get(&CONSULTING_ID), Some(&Status::Settled));
    assert_eq!(statuses.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(
        login(&lab.row(CONSULTING_ID).await),
        Some("sam@example.org")
    );
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 0));

    // A profile edit must neither manage nor retain the contact as an alias.
    lab.modify(
        SAM,
        Modify::Set(Attribute::DisplayName, ValueSetUtf8::new("Sam L".into())),
    )
    .await;
    assert_eq!(lab.pass().await, statuses);
    let staff = lab.row(STAFF_ID).await.unwrap();
    assert!(staff.managed_aliases.is_empty());
    let confirmed = staff.confirmed.unwrap();
    assert_eq!(confirmed.id, id);
    assert_eq!(confirmed.login, "sam");
    assert_eq!(confirmed.display_name.as_deref(), Some("Sam L"));
    assert!(confirmed.aliases.is_empty());
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
    let observer =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let remote = observer.get(&id).await.user.unwrap();
    assert_eq!(remote.aliases, BTreeSet::from(["SAM@example.org".into()]));
}

#[qs_test]
async fn email_user_names_do_not_claim_contact_emails(server: &QueryServer) {
    let consulting_login = "sam.consulting@example.org";
    let external_contact = "sam@example.net";
    let primary_contact = "sam.primary@example.net";
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: vec!["example.org".into()],
            ..Behaviour::default()
        },
        AddressPolicy {
            username_format: UsernameFormat::Email,
            allowed_domains: BTreeSet::from(["example.org".into()]),
            ..AddressPolicy::default()
        },
        ["@example.org", ".consulting@example.org"],
    )
    .await;
    lab.only_staff().await;
    lab.designate_and_activate().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let staff_id = provider_id(&lab.row(STAFF_ID).await);
    let direct =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let staff = direct.get(&staff_id).await.user.unwrap();
    assert_eq!(staff.user_name, "sam@example.org");
    assert!(!staff.lists_primary);
    let reply = direct
        .patch(
            &staff_id,
            None,
            serde_json::json!([{
                "op": "add", "path": "emails", "value": [
                    {"value": consulting_login},
                    {"value": external_contact}
                ]
            }]),
        )
        .await;
    assert_eq!(reply.status, hyper::StatusCode::OK);
    lab.fixture
        .set_local_primary_email(&staff_id, primary_contact);

    lab.modify(CONTRACTORS, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    lab.modify(
        SAM,
        Modify::Set(Attribute::DisplayName, ValueSetUtf8::new("Sam L".into())),
    )
    .await;
    assert_eq!(
        lab.pass().await,
        BTreeMap::from([
            (STAFF_ID, Status::Settled),
            (CONSULTING_ID, Status::Settled),
        ])
    );
    let staff_row = lab.row(STAFF_ID).await.unwrap();
    assert!(staff_row.managed_aliases.is_empty());
    assert!(!staff_row
        .claims()
        .any(|(value, _)| value == consulting_login));
    assert!(staff_row.confirmed.unwrap().aliases.is_empty());
    let staff = direct.get(&staff_id).await.user.unwrap();
    assert_eq!(staff.display_name.as_deref(), Some("Sam L"));
    assert!(!staff.lists_primary);
    assert_eq!(
        staff.aliases,
        BTreeSet::from([
            consulting_login.into(),
            external_contact.into(),
            primary_contact.into(),
        ])
    );
    let consulting_id = provider_id(&lab.row(CONSULTING_ID).await);
    assert_ne!(staff_id, consulting_id);
    let consulting = direct.get(&consulting_id).await.user.unwrap();
    assert_eq!(consulting.user_name, consulting_login);
    assert!(!consulting.lists_primary);
    assert!(consulting.aliases.is_empty());
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 1));
}

#[qs_test]
async fn routing_with_a_domain_cap_holds_distinct_logins_in_the_same_domain(server: &QueryServer) {
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: vec!["example.org".into()],
            emails_are_aliases: true,
            ..Behaviour::default()
        },
        AddressPolicy {
            one_per_person_per_domain: true,
            ..routing_policy(&["example.org"])
        },
        ["@example.org", ".consulting@example.org"],
    )
    .await;
    lab.designate_and_activate().await;
    assert_eq!(
        lab.pass().await,
        BTreeMap::from([
            (STAFF_ID, issue(Issue::DomainConflict)),
            (CONSULTING_ID, issue(Issue::DomainConflict)),
        ])
    );
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (0, 0));
    assert!(lab.row(STAFF_ID).await.is_none());
    assert!(lab.row(CONSULTING_ID).await.is_none());
}

#[qs_test]
async fn routing_alias_reserves_a_login(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let other = lab.fixture.add_local_user("other@example.org", None);
    lab.fixture.add_local_alias(&other, "SAM@example.org");
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&issue(Issue::AliasConflict))
    );
    assert_eq!(lab.forwarded("POST"), 0);
    assert_eq!(lab.row(STAFF_ID).await, None);
}

// The failures of a create.

#[qs_test]
async fn lost_response_links_the_original_user(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.proxy.inject(Fault::LoseResponse);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));

    let creates = lab.proxy.forwarded_creates();
    assert_eq!((creates.len(), lab.count(STAFF_ID)), (1, 1));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts.len(), 1);
    // The proxy saw the request that the storage has.
    assert_eq!(
        creates[0].correlation_id,
        Some(row.attempts[0].correlation_id)
    );
    assert_eq!(
        row.link().map(|link| link.provider_id),
        creates[0].resource_id.as_deref()
    );
}

/// The provider's `Date` can be rounded up and `meta.created` rounded down. Only the whole delay
/// always shows that the User is newer than the lookups that didn't find it.
#[qs_test]
async fn create_delay_separates_rounded_provider_times(server: &QueryServer) {
    let lab = Lab::start(
        server,
        Behaviour {
            round_date_up: true,
            ..Behaviour::default()
        },
    )
    .await;
    lab.only_staff().await;
    lab.proxy.inject(Fault::LoseResponse);
    let hold = lab.clock.hold();
    let (statuses, ()) = tokio::join!(lab.pass(), async {
        // Whether a shorter delay is enough depends on when in a second it starts.
        assert_eq!(hold.delay().await, Duration::from_secs(3));
        // The list and both lookups were before it, and the create is after it.
        assert_eq!((lab.forwarded("GET"), lab.forwarded("POST")), (3, 0));
        drop(hold);
    });
    assert_eq!(statuses.get(&STAFF_ID), Some(&Status::Settled));
    let row = lab.row(STAFF_ID).await.unwrap();
    let Request::Create { preflight, .. } = &row.attempts[0].request else {
        panic!("Expected a create")
    };
    let absent_at = preflight.by_login.provider_time.unwrap();
    assert!(row.confirmed.unwrap().created.unwrap() >= absent_at + 2);
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (1, 1));
}

#[qs_test]
async fn lost_request_is_held_without_another_create(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.proxy.inject(Fault::LoseRequest);
    for _ in 0..3 {
        assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&OUTSTANDING));
        lab.restart();
    }
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (0, 0));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts.len(), 1);
    assert!(row.attempts[0].recovery.is_some());
}

/// The request arrives after a pass found nothing, and after Sam left.
#[qs_test]
async fn late_create_is_linked_then_suspended(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.proxy.inject(Fault::DelayRequest);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&OUTSTANDING));

    lab.leave_staff().await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&OUTSTANDING));
    // The suspension is due, although nothing can be suspended yet.
    assert!(is_pending(&lab.row(STAFF_ID).await));

    assert_eq!(
        lab.proxy.release_delayed().await,
        hyper::StatusCode::CREATED
    );
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let row = lab.row(STAFF_ID).await;
    assert_eq!(active(&row), Some(false));
    assert!(!is_pending(&row));
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (1, 1));
}

/// The process stops after the provider created the User, but before it answers.
#[qs_test]
async fn stopped_process_continues_from_the_intent(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.proxy.inject(Fault::StallResponse);
    tokio::select! {
        report = lab.writer.reconcile(DEST) => panic!("The pass wasn't interrupted: {report:?}"),
        () = lab.proxy.stalled() => {}
    }
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts[0].outcome, Outcome::Uncertain);
    assert_eq!(row.attempts[0].observed_at, None);

    // An ordinary restart keeps the activation.
    lab.restart();
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (1, 1));
    assert_eq!(lab.row(STAFF_ID).await.unwrap().attempts.len(), 1);
}

#[qs_test]
async fn refused_connection_is_retried(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let hold = lab.clock.hold();
    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        hold.delay().await;
        lab.proxy.inject(Fault::RefuseConnection);
        drop(hold);
    });
    assert_eq!(report.stopped, Some(Stopped::Unreachable));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts[0].outcome, Outcome::NotSent);
    assert_eq!(lab.count(STAFF_ID), 0);

    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (1, 1));
}

/// A provider without a body in its response, which can't be read at first.
#[qs_test]
async fn created_location_is_verified_later(server: &QueryServer) {
    let lab = Lab::start(
        server,
        Behaviour {
            return_created_user: false,
            fail_reads: true,
            hidden_lists: 100,
            ..Behaviour::default()
        },
    )
    .await;
    lab.only_staff().await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&OUTSTANDING));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(matches!(
        row.attempts[0].outcome,
        Outcome::Unverified { .. }
    ));

    lab.fixture
        .set_behaviour(|behaviour| behaviour.fail_reads = false);
    assert!(lab.pass().await.contains_key(&STAFF_ID));
    assert!(lab.row(STAFF_ID).await.unwrap().link().is_some());
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (1, 1));
}

#[qs_test]
async fn refusals_are_not_repeated(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.rate_limit = Some(3600));
    for _ in 0..2 {
        let statuses = lab.pass().await;
        assert!(matches!(
            statuses.get(&STAFF_ID),
            Some(Status::Held(Hold::RateLimited(_)))
        ));
    }
    assert_eq!(lab.forwarded("POST"), 1);

    // The provider refuses the domain, which the policy here permits.
    lab.modify(CONTRACTORS, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    lab.fixture.set_behaviour(|behaviour| {
        behaviour.rate_limit = None;
        behaviour.domains = vec!["example.org".into()];
    });
    for _ in 0..2 {
        assert_eq!(
            lab.pass().await.get(&CONSULTING_ID),
            Some(&Status::Held(Hold::Refused(400)))
        );
    }
    assert_eq!(lab.forwarded("POST"), 2);
    assert_eq!(lab.count(CONSULTING_ID), 0);
}

#[qs_test]
async fn unproven_ownership_prevents_a_create(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    // One User has the assignment's identifier, and another one has the login.
    lab.fixture
        .add_local_user("someone@example.org", Some(&STAFF_ID.to_string()));
    lab.fixture
        .add_local_user("sam@consulting.example.org", None);
    let statuses = lab.pass().await;
    assert_eq!(
        statuses.get(&STAFF_ID),
        Some(&Status::Held(Hold::Issues(vec![
            Issue::UnverifiedOwnership
        ])))
    );
    assert_eq!(
        statuses.get(&CONSULTING_ID),
        Some(&Status::Held(Hold::Issues(vec![Issue::LoginConflict])))
    );
    assert_eq!(lab.forwarded("POST"), 0);
    assert_eq!(lab.row(STAFF_ID).await, None);
}

/// Sam leaves while the writer waits between the lookups and the create.
#[qs_test]
async fn lost_eligibility_prevents_a_create(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let hold = lab.clock.hold();
    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        hold.delay().await;
        lab.modify(
            SAM,
            Modify::Set(
                Attribute::AccountExpire,
                ValueSetDateTime::new(OffsetDateTime::UNIX_EPOCH),
            ),
        )
        .await;
        drop(hold);
    });
    assert_eq!(report.stopped, None);
    assert_eq!(report.assignments.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(lab.forwarded("POST"), 0);
    assert_eq!(lab.row(STAFF_ID).await, None);
}

// Suspension.

#[qs_test]
async fn suspension_needs_no_inventory(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::ShortAfter(1)));
    let statuses = lab.pass().await;
    assert_eq!(statuses.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(false));
    // Without an inventory, nothing shows whether another change is safe.
    assert!(matches!(
        statuses.get(&CONSULTING_ID),
        Some(Status::Held(Hold::Issues(_)))
    ));
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn suspension_with_lost_response_is_confirmed_by_reading(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.proxy.inject(Fault::LoseUpdateResponse);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let row = lab.row(STAFF_ID).await;
    assert_eq!(active(&row), Some(false));
    assert!(!is_pending(&row));
    assert_eq!(lab.forwarded("PATCH"), 1);
    let row = row.unwrap();
    assert_eq!(row.attempts.last().unwrap().outcome, Outcome::Uncertain);
    assert!(row.inactive_observed_at.is_some());
    assert_eq!(row.first_failure_at, None);
}

#[qs_test]
async fn suspension_retries_lost_request_and_gateway_failure_after_restart(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    let original = lab.row(STAFF_ID).await.unwrap();
    lab.leave_staff().await;
    let mut first_failure = None;
    for fault in [Fault::LoseUpdate, Fault::FailUpdate] {
        lab.proxy.inject(fault);
        assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&OUTSTANDING));
        let row = lab.row(STAFF_ID).await.unwrap();
        assert!(row.pending_suspension());
        assert_eq!(row.confirmed, original.confirmed);
        assert_eq!(row.attempts.last().unwrap().outcome, Outcome::Uncertain);
        let failed_at = row.first_failure_at.unwrap();
        assert_eq!(*first_failure.get_or_insert(failed_at), failed_at);
        assert_eq!(lab.forwarded("PATCH"), 0);
        lab.restart();
    }
    assert!(lab
        .proxy
        .events()
        .iter()
        .any(|event| { event.phase == proxy::Phase::GatewayFailure && event.status == Some(503) }));

    // An incomplete read never permits a retry.
    let pending = lab.row(STAFF_ID).await.unwrap();
    lab.fixture.set_behaviour(|b| b.fail_reads = true);
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&Status::Held(Hold::Issues(vec![Issue::IncompleteProvider])))
    );
    assert_eq!(lab.row(STAFF_ID).await.as_ref(), Some(&pending));
    assert_eq!(lab.forwarded("PATCH"), 0);

    lab.fixture.set_behaviour(|b| b.fail_reads = false);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let done = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(
        done.link().unwrap().provider_id,
        original.link().unwrap().provider_id
    );
    assert_eq!(done.attempts.len(), 4);
    assert!(done.attempts.starts_with(&pending.attempts));
    assert_eq!(done.revision, pending.revision);
    assert_eq!(done.completed_revision, Some(done.revision));
    assert_eq!(done.first_failure_at, None);
    assert!(done.inactive_observed_at.is_none());
    assert_eq!(done.confirmed.unwrap().active, Some(false));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
}

#[qs_test]
async fn suspension_retry_rechecks_eligibility(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.proxy.inject(Fault::LoseUpdate);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&OUTSTANDING));
    let pending = lab.row(STAFF_ID).await.unwrap();

    lab.restart();
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    lab.pass().await;
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts, pending.attempts);
    assert!(row.revision > pending.revision);
    assert!(matches!(row.desired, Desired::Present { .. }));
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn suspension_observes_admin_hold_without_an_attempt(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    let original = lab.row(STAFF_ID).await.unwrap();
    lab.fixture.hold(original.link().unwrap().provider_id);
    lab.leave_staff().await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let done = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(done.attempts, original.attempts);
    assert_eq!(
        done.link().unwrap().provider_id,
        original.link().unwrap().provider_id
    );
    assert_eq!(done.desired, Desired::Suspended);
    assert_eq!(done.completed_revision, Some(done.revision));
    assert!(done.inactive_observed_at.is_some());
    assert_eq!(done.confirmed.unwrap().active, Some(false));

    lab.restart();
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&Status::Held(Hold::PendingReinstatement))
    );
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn suspension_without_etag_keeps_display_changes_conditional(server: &QueryServer) {
    let lab = Lab::start(
        server,
        Behaviour {
            etags: Etags::None,
            ..Behaviour::default()
        },
    )
    .await;
    lab.only_staff().await;
    lab.pass().await;
    lab.modify(
        SAM,
        Modify::Set(Attribute::DisplayName, ValueSetUtf8::new("Sam L".into())),
    )
    .await;
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&Status::Held(Hold::NoVersion))
    );
    assert_eq!(lab.forwarded("PATCH"), 0);

    // What somebody does in the application is known, even if this can't be sent.
    let before = lab.row(STAFF_ID).await.unwrap();
    let id = before.link().unwrap().provider_id.to_owned();
    lab.fixture.hold(&id);
    let reinstate = Status::Held(Hold::PendingReinstatement);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&reinstate));
    let suspended = lab.row(STAFF_ID).await;
    assert_eq!(active(&suspended), Some(false));
    lab.fixture.reactivate(&id);
    let no_version = Status::Held(Hold::NoVersion);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&no_version));
    let after = lab.row(STAFF_ID).await.unwrap();
    assert!(after.is_active());
    assert!(after.last_observed_at() >= suspended.unwrap().last_observed_at());
    assert_eq!(after.last_observed_at(), after.change_observed_at);
    assert_eq!(after.attempts, before.attempts);
    assert_eq!(after.completed_revision, before.completed_revision);
    assert_eq!(lab.forwarded("PATCH"), 0);

    lab.leave_staff().await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    assert!(!is_pending(&lab.row(STAFF_ID).await));
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(false));
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn missing_linked_user_is_never_replaced(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    lab.fixture.remove(&STAFF_ID.to_string());
    let statuses = lab.pass().await;
    assert_eq!(
        statuses.get(&STAFF_ID),
        Some(&Status::Held(Hold::Issues(vec![Issue::MissingLinkedUser])))
    );
    assert_eq!(statuses.get(&CONSULTING_ID), Some(&Status::Settled));
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (2, 0));
}

/// An uncooperative provider refuses its own current version. A new version gets one attempt.
#[qs_test]
async fn stale_version_is_attempted_once_per_version(server: &QueryServer) {
    let lab = Lab::start(
        server,
        Behaviour {
            etags: Etags::WeakReadOnly,
            ..Behaviour::default()
        },
    )
    .await;
    lab.only_staff().await;
    lab.pass().await;
    lab.modify(
        SAM,
        Modify::Set(Attribute::DisplayName, ValueSetUtf8::new("Sam L".into())),
    )
    .await;
    let refused = Status::Held(Hold::Refused(412));
    for _ in 0..2 {
        assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&refused));
    }
    assert_eq!(lab.forwarded("PATCH"), 1);

    let id = lab.row(STAFF_ID).await.unwrap();
    let id = id.link().unwrap().provider_id;
    lab.fixture.add_local_alias(id, "other@example.org");
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&refused));
    assert_eq!(lab.forwarded("PATCH"), 2);

    // Once the provider accepts its versions, a changed one is enough.
    lab.fixture
        .set_behaviour(|behaviour| behaviour.etags = Etags::Weak);
    lab.fixture.add_local_alias(id, "another@example.org");
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(lab.forwarded("PATCH"), 3);
}

// Authority.

async fn assert_silent(lab: &Lab, expected: Stopped) {
    let requests = lab.proxy.events().len();
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, Some(expected));
    assert!(report.assignments.is_empty());
    assert_eq!(lab.proxy.events().len(), requests);
}

#[qs_test]
async fn only_an_active_writer_sends_anything(server: &QueryServer) {
    let lab = Lab::start_inactive(server, Behaviour::default()).await;
    // Even an enabled record without a designation cannot send.
    let mut tx = write(server).await;
    set_enabled(&mut tx, true);
    tx.commit().unwrap();
    assert_silent(&lab, Stopped::NotDesignated).await;

    // Another server is the writer.
    let mut tx = write(server).await;
    let config = change(&mut tx, Change::Designate(Uuid::new_v4()));
    tx.commit().unwrap();
    assert_silent(&lab, Stopped::NotDesignated).await;
    let other = config.designation.unwrap().generation;
    assert_eq!(
        lab.writer.activate(DEST, other).await,
        Err(Stopped::NotDesignated)
    );

    // A designation alone isn't enough, and an old generation can't be activated.
    let old = lab.designate().await;
    assert_silent(&lab, Stopped::NotActivated).await;
    let current = lab.designate().await;
    assert_eq!(
        lab.writer.activate(DEST, old).await,
        Err(Stopped::NotDesignated)
    );
    lab.writer.activate(DEST, current).await.unwrap();

    // A new designation of the same server needs another activation.
    let next = lab.designate().await;
    assert_silent(&lab, Stopped::NotActivated).await;
    lab.writer.activate(DEST, next).await.unwrap();

    let mut tx = write(server).await;
    set_enabled(&mut tx, false);
    tx.commit().unwrap();
    assert_silent(&lab, Stopped::Disabled).await;
    let mut tx = write(server).await;
    change(&mut tx, Change::Credential(None));
    set_enabled(&mut tx, true);
    tx.commit().unwrap();
    assert_silent(&lab, Stopped::NoCredential).await;

    let mut tx = write(server).await;
    let token = lab.proxy.credential().expose().to_string();
    change(&mut tx, Change::Credential(Some(token)));
    tx.commit().unwrap();
    lab.writer.deactivate(DEST).unwrap();
    assert_silent(&lab, Stopped::NotActivated).await;

    // Nothing above was a problem with the destination itself.
    assert!(lab.proxy.events().is_empty());
    lab.writer.activate(DEST, next).await.unwrap();
    // The other server could have been active too, so an operator has to rule that out.
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&Status::Held(Hold::RecoveryRequired))
    );
    let review = lab.writer.review_recovery(DEST).await.unwrap().unwrap();
    assert!(review.unresolved.is_empty());
    lab.writer.finish_recovery(DEST, &review).await.unwrap();
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
}

/// Authority is lost while the writer waits between the lookups and the create.
#[qs_test]
async fn authority_is_checked_before_each_request(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let hold = lab.clock.hold();
    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        hold.delay().await;
        lab.writer.deactivate(DEST).unwrap();
        drop(hold);
    });
    assert_eq!(report.stopped, Some(Stopped::NotActivated));
    assert_eq!(lab.proxy.events().len(), 3);
    // Not even an intent was committed.
    assert_eq!(lab.row(STAFF_ID).await, None);
    assert_eq!(lab.row(CONSULTING_ID).await, None);

    // A changed configuration also ends the pass, because it may have changed what to send.
    lab.designate_and_activate().await;
    let hold = lab.clock.hold();
    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        hold.delay().await;
        let mut tx = write(&lab.server).await;
        let token = lab.proxy.credential().expose().to_string();
        change(&mut tx, Change::Credential(Some(token)));
        tx.commit().unwrap();
        drop(hold);
    });
    assert_eq!(report.stopped, Some(Stopped::Changed));
    assert_eq!(lab.proxy.events().len(), 6);
    assert_eq!(lab.row(STAFF_ID).await, None);
    assert_eq!(lab.row(CONSULTING_ID).await, None);
    assert_eq!(lab.forwarded("POST"), 0);
}

/// The intent is already committed when the authority or the directory changes.
#[qs_test]
async fn committed_intent_is_checked_before_sending(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let prepared = |attempts: usize| {
        let lab = &lab;
        async move {
            while lab
                .row(STAFF_ID)
                .await
                .is_none_or(|row| row.attempts.len() < attempts)
            {
                tokio::task::yield_now().await;
            }
        }
    };

    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        prepared(1).await;
        lab.writer.deactivate(DEST).unwrap();
    });
    assert_eq!(report.stopped, Some(Stopped::NotActivated));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts[0].outcome, Outcome::NotSent);

    lab.designate_and_activate().await;
    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        prepared(2).await;
        lab.leave_staff().await;
    });
    // Removing the direct assignment also changed the configuration.
    assert_eq!(report.stopped, Some(Stopped::Changed));
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));

    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        prepared(3).await;
        lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    });
    assert_eq!(report.stopped, None);
    assert_eq!(report.assignments.get(&STAFF_ID), Some(&Status::Settled));

    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts.len(), 3);
    assert!(row
        .attempts
        .iter()
        .all(|attempt| attempt.outcome == Outcome::NotSent));
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (0, 0));
}

async fn restore_backup(lab: &mut Lab, backup: &[u8]) {
    use kanidm_proto::backup::BackupCompression;
    let replica = lab.server.read().await.unwrap().scim_outbound_replica();
    let old = lab.activation().get(DEST).unwrap().unwrap();
    // `restore_server_core` does this first.
    lab.activation().invalidate_for_restore().unwrap();
    let schema = Schema::new().unwrap();
    let idxmeta = schema.write().reload_idxmeta();
    let backend = Backend::new(
        BackendConfig::new_test("scim_outbound_restore"),
        idxmeta,
        false,
    )
    .unwrap();
    let mut tx = backend.write().unwrap();
    tx.restore(backup, BackupCompression::NoCompression)
        .unwrap();
    tx.commit().unwrap();

    // Match offline restore: build the core indexes before opening the query server.
    let mut tx = backend.write().unwrap();
    tx.reindex(true).unwrap();
    tx.commit().unwrap();
    let restored = QueryServer::new(backend, schema, "example.com".into(), Duration::ZERO).unwrap();
    restored
        .initialise_helper(duration_from_epoch_now(), DOMAIN_TGT_LEVEL)
        .await
        .unwrap();
    let mut tx = write(&restored).await;
    // Startup loads the domain schema for the second pass.
    tx.reindex(true).unwrap();
    install_schema(&mut tx);
    grant(&mut tx, READ, WRITE);
    // The server and designation are the same as before.
    assert_eq!(tx.scim_outbound_replica(), replica);
    assert_eq!(Config::read(&mut tx, DEST).unwrap().designation, Some(old));
    tx.commit().unwrap();

    lab.server = restored;
    lab.restart();
    // Retire the restored designation at startup, before making a new one.
    lab.writer.finish_restore().await.unwrap();
}

async fn purge_sam(server: &QueryServer) {
    let now = duration_from_epoch_now();
    let mut tx = server
        .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 2))
        .await
        .unwrap();
    assert_eq!(tx.purge_recycled().unwrap(), 1);
    tx.commit().unwrap();
    let mut tx = server
        .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 4))
        .await
        .unwrap();
    tx.purge_tombstones().unwrap();
    assert!(matches!(
        tx.internal_search_all_uuid(SAM),
        Err(OperationError::NoMatchingEntries)
    ));
    tx.commit().unwrap();
}

#[qs_test]
async fn outage_preserves_all_removals_through_purge_and_restore(server: &QueryServer) {
    use kanidm_proto::backup::BackupCompression;
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();

    // The first read fails before any suspension can be attempted.
    lab.proxy.inject(Fault::RefuseConnection);
    assert_eq!(
        lab.writer.reconcile(DEST).await.stopped,
        Some(Stopped::Unreachable)
    );
    for id in [STAFF_ID, CONSULTING_ID] {
        let row = lab.row(id).await.unwrap();
        assert!(row.pending_suspension() && row.confirmed_removal());
        assert_eq!(row.attempts.len(), 1);
        assert_eq!(row.confirmed.unwrap().active, Some(true));
    }
    assert_eq!(lab.forwarded("PATCH"), 0);
    purge_sam(server).await;

    let mut backup = Vec::new();
    let mut tx = server.read().await.unwrap();
    tx.get_be_txn()
        .backup(&mut backup, BackupCompression::NoCompression)
        .unwrap();
    drop(tx);
    restore_backup(&mut lab, &backup).await;
    assert_silent(&lab, Stopped::NotActivated).await;
    lab.designate_and_activate().await;
    let statuses = lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        assert_eq!(statuses.get(&id), Some(&Status::Settled));
        let row = lab.row(id).await.unwrap();
        assert!(!row.pending_suspension());
        assert_eq!(row.attempts.len(), 2);
        assert_eq!(row.confirmed.unwrap().active, Some(false));
    }
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
}

#[qs_test]
async fn rejected_credential_does_not_lose_removal_or_suspend_revived_person(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    change(
        &mut tx,
        Change::Credential(Some("synthetic-rejected".into())),
    );
    tx.commit().unwrap();
    assert_eq!(
        lab.writer.reconcile(DEST).await.stopped,
        Some(Stopped::CredentialRejected)
    );
    assert!(lab.row(STAFF_ID).await.unwrap().pending_suspension());

    let mut tx = write(server).await;
    tx.internal_revive_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.restart();
    // A restart must not bypass the persisted credential quarantine.
    let requests = lab.proxy.events().len();
    assert!(matches!(
        lab.writer.reconcile(DEST).await.stopped,
        Some(Stopped::Quarantined(_))
    ));
    assert_eq!(lab.proxy.events().len(), requests);
    assert!(!lab.row(STAFF_ID).await.unwrap().confirmed_removal());

    let mut tx = write(server).await;
    change(
        &mut tx,
        Change::Credential(Some(lab.proxy.credential().expose().to_owned())),
    );
    tx.commit().unwrap();
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(!row.pending_suspension());
    assert_eq!(row.attempts.len(), 1);
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn purge_without_prior_evidence_does_not_authorise_suspension(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    let original = lab.row(STAFF_ID).await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    purge_sam(server).await;
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&Status::Held(Hold::Issues(vec![Issue::UnknownPerson])))
    );
    assert_eq!(lab.row(STAFF_ID).await, original);
    assert_eq!(lab.forwarded("PATCH"), 0);
}

/// The backup predates the creates, and is restored on the host that sent them.
#[qs_test]
async fn restored_database_needs_a_new_designation(server: &QueryServer) {
    use kanidm_proto::backup::BackupCompression;

    let mut lab = Lab::start(server, Behaviour::default()).await;
    let mut backup = Vec::new();
    let mut tx = server.read().await.unwrap();
    tx.get_be_txn()
        .backup(&mut backup, BackupCompression::NoCompression)
        .unwrap();
    drop(tx);
    let old = lab.activation().get(DEST).unwrap().unwrap();
    // The host-local record isn't part of the backup.
    assert!(!String::from_utf8_lossy(&backup).contains("retired"));

    lab.pass().await;
    let requests = lab.proxy.events().len();
    assert_eq!((lab.count(STAFF_ID), lab.count(CONSULTING_ID)), (1, 1));

    restore_backup(&mut lab, &backup).await;
    assert_silent(&lab, Stopped::NotActivated).await;
    assert_eq!(
        lab.writer.activate(DEST, old.generation).await,
        Err(Stopped::Activation(ActivationError::Retired))
    );
    assert_silent(&lab, Stopped::NotActivated).await;
    assert_eq!(lab.proxy.events().len(), requests);

    // The restored database doesn't know the Users, so it can't prove that they are its own.
    lab.designate_and_activate().await;
    let statuses = lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        assert!(matches!(
            statuses.get(&id),
            Some(Status::Held(Hold::Issues(_)))
        ));
        assert_eq!(lab.count(id), 1);
    }
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 0));

    // If the provider doesn't show a User yet, then that doesn't permit creating it either.
    lab.fixture.remove(&STAFF_ID.to_string());
    for _ in 0..2 {
        assert_eq!(
            lab.pass().await.get(&STAFF_ID),
            Some(&Status::Held(Hold::RecoveryRequired))
        );
        lab.restart();
    }
    assert_eq!(lab.forwarded("POST"), 2);

    // An operator accepts that Consulting can't be linked, and that Staff is really gone.
    let review = lab.writer.review_recovery(DEST).await.unwrap().unwrap();
    let unresolved: Vec<_> = review.unresolved.iter().collect();
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].external_id, CONSULTING_ID);
    assert_eq!(unresolved[0].assignment, Some((SAM, CONSULTING)));
    assert_eq!(unresolved[0].qualifies, Some(true));

    // The provider changed since the review, or can't be read completely.
    let id = lab
        .fixture
        .add_local_user("late@example.org", Some(&STAFF_ID.to_string()));
    assert_eq!(
        lab.writer.finish_recovery(DEST, &review).await,
        Err(Stopped::Changed)
    );
    lab.fixture.rename(&id, "late@example.org", None);
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::ShortAfter(1)));
    assert_eq!(
        lab.writer.finish_recovery(DEST, &review).await,
        Err(Stopped::Unavailable)
    );
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = None);
    lab.writer.finish_recovery(DEST, &review).await.unwrap();
    assert_eq!(lab.writer.review_recovery(DEST).await, Ok(None));
    let statuses = lab.pass().await;
    assert_eq!(statuses.get(&STAFF_ID), Some(&Status::Settled));
    assert!(matches!(
        statuses.get(&CONSULTING_ID),
        Some(Status::Held(Hold::Issues(_)))
    ));
    assert_eq!((lab.count(STAFF_ID), lab.count(CONSULTING_ID)), (1, 1));
}

#[qs_pair_test]
async fn refresh_deactivates_the_host(server_a: &QueryServer, server_b: &QueryServer) {
    let lab = Lab::start(server_b, Behaviour::default()).await;
    let activation = lab.activation();
    assert!(activation.get(DEST).unwrap().is_some());

    let refresh = |server: QueryServer| async move {
        let data = server_a
            .read()
            .await
            .unwrap()
            .supplier_provide_refresh()
            .unwrap();
        let mut tx = write(&server).await;
        let replica = tx.scim_outbound_replica();
        let result = tx.consumer_apply_refresh(data);
        let changed = tx.scim_outbound_replica() != replica;
        if result.is_ok() {
            tx.commit().unwrap();
        }
        (result, changed)
    };

    // If the record can't be removed, then the refresh doesn't start.
    let broken = server_b
        .clone()
        .with_scim_outbound_invalidation(Arc::new(|| Err(OperationError::InvalidState)));
    let (result, changed) = refresh(broken).await;
    assert_eq!(result, Err(OperationError::InvalidState));
    assert!(!changed);
    assert!(activation.get(DEST).unwrap().is_some());

    let store = activation.clone();
    let server = server_b
        .clone()
        .with_scim_outbound_invalidation(Arc::new(move || {
            store.invalidate().map_err(|_| OperationError::InvalidState)
        }));
    let (result, changed) = refresh(server).await;
    assert_eq!(result, Ok(()));
    assert!(changed);
    assert_eq!(activation.get(DEST), Ok(None));
}

// Scheduling.

#[qs_test]
async fn only_committed_changes_wake_the_writer(server: &QueryServer) {
    async fn woken(wake: &Notify) -> bool {
        tokio::time::timeout(Duration::from_millis(50), wake.notified())
            .await
            .is_ok()
    }
    let lab = Lab::start(server, Behaviour::default()).await;
    let wake = server.scim_outbound_wake();
    assert!(woken(&wake).await);
    assert!(!woken(&wake).await);

    let rename = ModifyList::new_purge_and_set(Attribute::DisplayName, Value::new_utf8s("Sam L"));
    let mut tx = write(server).await;
    tx.internal_modify_uuid(SAM, &rename).unwrap();
    drop(tx);
    assert!(!woken(&wake).await);

    // Several commits are one wake-up.
    for _ in 0..3 {
        let mut tx = write(server).await;
        tx.internal_modify_uuid(SAM, &rename).unwrap();
        tx.commit().unwrap();
    }
    assert!(woken(&wake).await);
    assert!(!woken(&wake).await);

    // The writer's own progress would otherwise cause an endless loop.
    lab.pass().await;
    assert_eq!(lab.forwarded("POST"), 2);
    assert!(!woken(&wake).await);
}

#[qs_test]
async fn background_task_follows_commits_and_expiry(server: &QueryServer) {
    let lab = Lab::start_inactive(server, Behaviour::default()).await;
    lab.only_staff().await;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let background = writer(server, &lab.ca);
    let task = tokio::spawn(async move {
        background
            .run(async move {
                let _ = stopped.await;
            })
            .await
    });
    // It is running, but nothing is active.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(lab.proxy.events().is_empty());

    let within = Duration::from_secs(20);
    lab.designate_and_activate().await;
    lab.wait_for(within, async || lab.count(STAFF_ID) > 0).await;

    // Sam expires later, and nothing is written then.
    let now = || OffsetDateTime::UNIX_EPOCH + duration_from_epoch_now();
    let expiry = now() + Duration::from_secs(5);
    lab.modify(
        SAM,
        Modify::Set(Attribute::AccountExpire, ValueSetDateTime::new(expiry)),
    )
    .await;
    lab.wait_for(within, async || lab.forwarded("PATCH") > 0)
        .await;
    assert!(now() > expiry);

    // Let it record the outcome before stopping it.
    lab.wait_for(within, async || !is_pending(&lab.row(STAFF_ID).await))
        .await;
    // This is enough time for another pass, if one were wrongly due.
    for _ in 0..30 {
        lab.tick().await;
    }
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    let row = lab.row(STAFF_ID).await;
    assert_eq!(active(&row), Some(false));
    assert!(!is_pending(&row));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
}

/// Without the draft schema there is nothing to do, as in every release so far.
#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn unregistered_schema_is_inert(server: &QueryServer) {
    let mut tx = write(server).await;
    let admin =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(UUID_ADMIN).unwrap());
    let request = Mutation {
        destination: Some(DEST),
        command: Command::Enable {
            revision: Uuid::new_v4(),
            generation: Uuid::new_v4(),
        },
    };
    assert!(matches!(
        admin::mutate(&mut tx, &admin, request, |_| unreachable!()),
        Err(OperationError::NoMatchingEntries)
    ));
    assert_eq!(destinations(&mut tx), Ok(Vec::new()));
    drop(tx);
    let dir = tempfile::tempdir().unwrap();
    let store = ActivationStore::for_database(&dir.path().join("kanidm.db"));
    let writer = Writer::new(server.clone(), store, BTreeMap::new());
    let Report { stopped, .. } = writer.reconcile(DEST).await;
    assert_eq!(
        stopped,
        Some(Stopped::Storage(OperationError::InvalidState))
    );
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[qs_test]
async fn recycled_person_is_suspended(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        let row = lab.row(id).await;
        assert_eq!(active(&row), Some(false));
        assert_eq!(row.unwrap().desired, Desired::Suspended);
    }
    assert_eq!(lab.forwarded("PATCH"), 2);
}

#[qs_test]
async fn revalidate_after_intent_before_dispatch(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let (report, ()) = tokio::join!(lab.writer.reconcile(DEST), async {
        while lab.row(STAFF_ID).await.is_none() {
            tokio::task::yield_now().await;
        }
        // Configuration revision and membership are unchanged.
        let mut tx = write(server).await;
        grant(&mut tx, READ, &WRITE.replace("scimoutboundrouting", ""));
        tx.commit().unwrap();
    });
    assert_eq!(report.stopped, None);
    assert!(
        matches!(report.assignments.get(&STAFF_ID), Some(Status::Held(Hold::Issues(issues))) if issues.contains(&Issue::UnapprovedPrimary))
    );
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts.len(), 1);
    assert_eq!(row.attempts[0].outcome, Outcome::NotSent);
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (0, 0));
}

/// An account whose approval ended is only read, as long as another one needs an inventory.
#[qs_test]
async fn account_without_approval_is_counted_but_not_changed(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let before = lab.row(CONSULTING_ID).await.unwrap();
    let id = before.link().unwrap().provider_id.to_owned();
    let mut tx = write(server).await;
    grant(&mut tx, &READ.replace("scimoutboundgroup", ""), WRITE);
    tx.commit().unwrap();
    let held = Status::Held(Hold::Issues(vec![Issue::UnknownScope]));
    for is_active in [false, true] {
        if is_active {
            lab.fixture.reactivate(&id);
        } else {
            lab.fixture.hold(&id);
        }
        let result = lab.pass().await;
        assert_eq!(result[&STAFF_ID], Status::Settled);
        assert_eq!(result[&CONSULTING_ID], held);
        let row = lab.row(CONSULTING_ID).await.unwrap();
        assert_eq!(row.is_active(), is_active);
        assert_eq!(row.attempts, before.attempts);
        assert_eq!(row.completed_revision, before.completed_revision);
    }
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn revalidate_scope_mappings_and_independent_removal(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let mut tx = write(server).await;
    grant(&mut tx, &READ.replace("scimoutboundgroup", ""), WRITE);
    tx.commit().unwrap();
    // Only Staff also qualifies independently by direct assignment.
    let result = lab.pass().await;
    assert_eq!(result[&STAFF_ID], Status::Settled);
    assert_eq!(
        result[&CONSULTING_ID],
        Status::Held(Hold::Issues(vec![Issue::UnknownScope]))
    );
    assert_eq!(lab.forwarded("POST"), 1);
    let mut tx = write(server).await;
    grant(&mut tx, READ, WRITE);
    tx.commit().unwrap();
    assert_eq!(lab.pass().await[&CONSULTING_ID], Status::Settled);
    let staff = lab.row(STAFF_ID).await;
    let consulting = lab.row(CONSULTING_ID).await;
    assert_eq!(lab.forwarded("POST"), 2);

    let mut tx = write(server).await;
    grant(&mut tx, &READ.replace("displayname", ""), WRITE);
    tx.commit().unwrap();
    lab.modify(
        SAM,
        Modify::Set(Attribute::DisplayName, ValueSetUtf8::new("Changed".into())),
    )
    .await;
    let requests = lab.proxy.events().len();
    for status in lab.pass().await.values() {
        assert_eq!(
            status,
            &Status::Held(Hold::Issues(vec![Issue::UnapprovedDisplayName]))
        );
    }
    assert_eq!(lab.proxy.events().len(), requests);
    assert_eq!(lab.row(STAFF_ID).await, staff);
    assert_eq!(lab.row(CONSULTING_ID).await, consulting);

    lab.modify(ADMINS, m_purge(Attribute::Member)).await;
    lab.modify(CONTRACTORS, m_purge(Attribute::Member)).await;
    let result = lab.pass().await;
    assert_eq!(
        result[&STAFF_ID],
        Status::Held(Hold::Issues(vec![Issue::UnknownScope]))
    );
    assert_eq!(lab.row(STAFF_ID).await, staff);
    assert_eq!(active(&lab.row(CONSULTING_ID).await), Some(false));
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_pair_test]
async fn revalidate_replicated_delegation_change(server_a: &QueryServer, server_b: &QueryServer) {
    // Synchronise before installing the draft schema on each isolated replica.
    let refresh = server_a
        .read()
        .await
        .unwrap()
        .supplier_provide_refresh()
        .unwrap();
    let mut replica = write(server_b).await;
    replica.consumer_apply_refresh(refresh).unwrap();
    replica.commit().unwrap();
    let mut replica = write(server_b).await;
    install_schema(&mut replica);
    grant(&mut replica, READ, WRITE);
    replica.commit().unwrap();

    let lab = Lab::start(server_a, Behaviour::default()).await;
    let mut replica = write(server_b).await;
    let changes = server_a
        .read()
        .await
        .unwrap()
        .supplier_provide_changes(replica.consumer_get_state().unwrap())
        .unwrap();
    replica.consumer_apply_changes(changes).unwrap();
    replica.commit().unwrap();
    let mut replica = write(server_b).await;
    let config = Config::read(&mut replica, DEST).unwrap();
    // Attribution arrived with the configuration. This replica can validate it.
    Snapshot::read(&mut replica, DEST).unwrap().evaluate(
        duration_from_epoch_now(),
        &BTreeMap::new(),
        Some(&[]),
        |all| {
            assert_eq!(all.len(), 2);
            for result in all.values() {
                assert_eq!(result.action, crate::idm::scim_outbound::Action::Create);
            }
        },
    );
    replica
        .internal_modify_uuid(ADMINS, &ModifyList::new_purge(Attribute::Member))
        .unwrap();
    replica.commit().unwrap();

    let mut writer = write(server_a).await;
    let changes = server_b
        .read()
        .await
        .unwrap()
        .supplier_provide_changes(writer.consumer_get_state().unwrap())
        .unwrap();
    writer.consumer_apply_changes(changes).unwrap();
    writer.commit().unwrap();
    assert_eq!(
        Config::read(&mut server_a.read().await.unwrap(), DEST).unwrap(),
        config
    );
    let statuses = lab.pass().await;
    assert_eq!(statuses.len(), 2);
    for status in statuses.values() {
        assert_eq!(
            status,
            &Status::Held(Hold::Issues(vec![Issue::UnknownScope]))
        );
    }
    assert!(lab.proxy.events().is_empty());
    assert!(lab.row(STAFF_ID).await.is_none());
}

fn staff_rule_with_alias(value: Mapping) -> RuleConfig {
    let mut staff = rule([Source::Person(SAM)], "@example.org");
    staff.aliases.insert(
        STAFF_GROUP,
        AliasConfig {
            value,
            required: true,
            sources: Some(BTreeSet::from([Source::Group(STAFF_GROUP)])),
        },
    );
    staff
}

async fn set_staff_alias(server: &QueryServer, value: &str) {
    let mut tx = write(server).await;
    apply_rule(
        &mut tx,
        STAFF,
        staff_rule_with_alias(Mapping::Fixed(value.into())),
    );
    tx.commit().unwrap();
}

#[qs_test]
async fn managed_uuid_alias_uses_the_person_uuid_and_survives_rename(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let actor = lab.operator().await;
    let (before, proposal, review) = {
        let mut tx = server.read().await.unwrap();
        let before = Config::read(&mut tx, DEST).unwrap();
        let proposal = Proposal {
            revision: before.revision,
            rules: BTreeMap::from([(
                STAFF,
                staff_rule_with_alias(Mapping::Template("{uuid}@example.org".into())),
            )]),
            loss_threshold: None,
        };
        let reply = admin::query(
            &mut tx,
            &actor,
            DEST,
            Query::Preview(proposal.clone()),
            duration_from_epoch_now(),
        )
        .unwrap();
        let Reply::Impact {
            review,
            confirmation_required: false,
        } = reply
        else {
            panic!("Expected a review with no assignment loss");
        };
        (before, proposal, review)
    };
    let apply = || Command::Apply {
        proposal: proposal.clone(),
        confirmation: Some(review.clone()),
    };

    // A preview does not keep the operator's routing permission alive.
    let mut tx = write(server).await;
    grant(&mut tx, READ, &WRITE.replace("scimoutboundrouting", ""));
    tx.commit().unwrap();
    assert!(matches!(
        lab.administer(&actor, apply()).await,
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(
        Config::read(&mut server.read().await.unwrap(), DEST).unwrap(),
        before
    );
    assert!(lab.row(STAFF_ID).await.is_none());
    assert!(lab.proxy.events().is_empty());

    let mut tx = write(server).await;
    grant(&mut tx, READ, WRITE);
    tx.commit().unwrap();
    assert!(matches!(
        lab.administer(&actor, apply()).await,
        Ok(Reply::Applied {
            destination: DEST,
            ..
        })
    ));
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let expected = "4ad544d0-46bb-4a62-82cb-1bc68bb9c27d@example.org";
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.managed_aliases[&STAFF_GROUP], expected);
    let provider = row.link().unwrap().provider_id.to_owned();
    let direct =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let user = direct.get(&provider).await.user.unwrap();
    assert_eq!(user.external_id, Some(STAFF_ID.to_string()));
    assert_eq!(user.aliases, BTreeSet::from([expected.into()]));

    lab.modify(
        SAM,
        Modify::Set(Attribute::Name, ValueSetIname::new("samantha")),
    )
    .await;
    lab.modify(
        SAM,
        Modify::Set(
            Attribute::DisplayName,
            ValueSetUtf8::new("Samantha Lee".into()),
        ),
    )
    .await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let renamed = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(renamed.link().unwrap().provider_id, provider);
    assert_eq!(renamed.managed_aliases, row.managed_aliases);
    let renamed_user = direct.get(&provider).await.user.unwrap();
    assert_eq!(renamed_user.external_id, user.external_id);
    assert_eq!(renamed_user.display_name.as_deref(), Some("Samantha Lee"));
    assert_eq!(renamed_user.aliases, user.aliases);

    let requests = lab.proxy.events().len();
    let mut tx = write(server).await;
    grant(&mut tx, READ, &WRITE.replace("scimoutboundgroup", ""));
    tx.commit().unwrap();
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::UnapprovedRouting));
    assert_eq!(lab.row(STAFF_ID).await, Some(renamed));
    assert_eq!(lab.proxy.events().len(), requests);
}

#[qs_test]
async fn managed_uuid_alias_respects_an_existing_provider_claim(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let mut tx = write(server).await;
    apply_rule(
        &mut tx,
        STAFF,
        staff_rule_with_alias(Mapping::Template("{uuid}@example.org".into())),
    );
    tx.commit().unwrap();

    let provider = lab.fixture.add_local_user("other@example.org", None);
    let claimed = "4AD544D0-46BB-4A62-82CB-1BC68BB9C27D@example.org";
    lab.fixture.add_local_alias(&provider, claimed);
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::AliasConflict));
    assert!(lab.row(STAFF_ID).await.is_none());
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (0, 0));
    let direct =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let other = direct.get(&provider).await.user.unwrap();
    assert_eq!(other.aliases, BTreeSet::from([claimed.into()]));
}

#[qs_test]
async fn routing_without_a_domain_cap_supports_two_accounts_and_managed_aliases(
    server: &QueryServer,
) {
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: vec!["example.org".into()],
            emails_are_aliases: true,
            ..Behaviour::default()
        },
        routing_policy(&["example.org"]),
        ["@example.org", ".consulting@example.org"],
    )
    .await;
    let alias = "staff@example.org";
    let replacement = "new-staff@example.org";
    let local = "local@example.org";
    set_staff_alias(server, alias).await;
    lab.designate_and_activate().await;
    let settled = BTreeMap::from([
        (STAFF_ID, Status::Settled),
        (CONSULTING_ID, Status::Settled),
    ]);
    assert_eq!(lab.pass().await, settled);
    let staff = lab.row(STAFF_ID).await;
    let consulting = lab.row(CONSULTING_ID).await;
    assert_eq!(login(&staff), Some("sam@example.org"));
    assert_eq!(login(&consulting), Some("sam.consulting@example.org"));
    let staff_id = provider_id(&staff);
    let consulting_id = provider_id(&consulting);
    assert_ne!(staff_id, consulting_id);
    assert_eq!((lab.count(STAFF_ID), lab.count(CONSULTING_ID)), (1, 1));
    assert_eq!(staff.unwrap().managed_aliases[&STAFF_GROUP], alias);
    let direct =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let consulting_before = direct.get(&consulting_id).await.user.unwrap();
    let staff_before = direct.get(&staff_id).await.user.unwrap();
    assert_eq!(staff_before.aliases, BTreeSet::from([alias.into()]));
    lab.fixture.add_local_alias(&staff_id, local);

    set_staff_alias(server, replacement).await;
    assert_eq!(lab.pass().await, settled);
    assert_eq!(
        lab.row(STAFF_ID).await.unwrap().managed_aliases[&STAFF_GROUP],
        replacement
    );
    assert_eq!(
        direct.get(&staff_id).await.user.unwrap().aliases,
        BTreeSet::from([local.into(), replacement.into()])
    );

    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    assert_eq!(lab.pass().await, settled);
    assert!(lab.row(STAFF_ID).await.unwrap().managed_aliases.is_empty());
    let staff = direct.get(&staff_id).await.user.unwrap();
    assert_eq!(staff.user_name, staff_before.user_name);
    assert_eq!(staff.active, Some(true));
    assert_eq!(staff.aliases, BTreeSet::from([local.into()]));
    assert_eq!(
        direct.get(&consulting_id).await.user.unwrap(),
        consulting_before
    );
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
}

#[qs_test]
async fn aliases_follow_grants_and_preserve_concurrent_local_changes(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let cross_domain = "staff@consulting.example.org";
    set_staff_alias(server, cross_domain).await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.managed_aliases[&STAFF_GROUP], cross_domain);
    let provider = row.link().unwrap().provider_id;
    lab.fixture.add_local_alias(provider, "local@example.org");

    // A version mismatch can only be retried after a fresh read.
    lab.fixture.set_behaviour(|b| b.etags = Etags::WeakReadOnly);
    set_staff_alias(server, "replacement@example.org").await;
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&Status::Held(Hold::Refused(412)))
    );
    assert_eq!(
        lab.row(STAFF_ID).await.unwrap().managed_aliases,
        row.managed_aliases
    );
    lab.fixture.add_local_alias(provider, "other@example.org");
    lab.fixture.set_behaviour(|b| b.etags = Etags::Weak);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let changed = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(
        changed.managed_aliases[&STAFF_GROUP],
        "replacement@example.org"
    );
    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let removed = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(removed.link().unwrap().provider_id, provider);
    assert!(removed.managed_aliases.is_empty());
    assert!(removed.claims().any(|(value, _)| value == cross_domain));
    let user = removed.confirmed.unwrap();
    assert_eq!(user.active, Some(true));
    assert_eq!(
        user.aliases,
        BTreeSet::from(["local@example.org".into(), "other@example.org".into()])
    );
    assert_eq!(lab.forwarded("PATCH"), 3);
}

#[qs_test]
async fn recovered_user_does_not_prove_alias_ownership(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    set_staff_alias(server, "staff@consulting.example.org").await;
    lab.proxy.inject(Fault::LoseResponse);
    let statuses = lab.pass().await;
    assert!(
        matches!(statuses.get(&STAFF_ID), Some(Status::Held(Hold::Issues(issues))) if issues.contains(&Issue::UnmanagedAlias))
    );
    let recovered = lab.row(STAFF_ID).await.unwrap();
    assert!(recovered.managed_aliases.is_empty());
    assert_eq!(lab.count(STAFF_ID), 1);
    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn revalidate_alias_group_separately_from_direct_assignment(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    set_staff_alias(server, "staff@consulting.example.org").await;
    let mut tx = write(server).await;
    grant(&mut tx, &READ.replace("scimoutboundgroup", ""), WRITE);
    tx.commit().unwrap();
    assert_eq!(
        lab.pass().await[&STAFF_ID],
        Status::Held(Hold::Issues(vec![Issue::UnapprovedRouting]))
    );
    assert!(lab.proxy.events().is_empty());
    assert!(lab.row(STAFF_ID).await.is_none());
    let mut tx = write(server).await;
    grant(&mut tx, READ, WRITE);
    tx.commit().unwrap();
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let before = lab.row(STAFF_ID).await;
    let requests = lab.proxy.events().len();
    let mut tx = write(server).await;
    grant(&mut tx, READ, &WRITE.replace("scimoutboundgroup", ""));
    tx.commit().unwrap();
    assert_eq!(
        lab.pass().await[&STAFF_ID],
        Status::Held(Hold::Issues(vec![Issue::UnapprovedRouting]))
    );
    assert_eq!(lab.row(STAFF_ID).await, before);
    assert_eq!(lab.proxy.events().len(), requests);
}

// The account lifecycle.

fn provider_id(row: &Option<Assignment>) -> String {
    let link = row.as_ref().and_then(Assignment::link);
    link.unwrap().provider_id.to_string()
}

fn issue(issue: Issue) -> Status {
    Status::Held(Hold::Issues(vec![issue]))
}

/// The provider ID of Sam's User now names somebody else, who must not be suspended.
#[qs_test]
async fn reused_provider_id_is_never_changed(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let id = provider_id(&lab.row(STAFF_ID).await);
    for external_id in [None, Some("another-assignment")] {
        lab.fixture.rename(&id, "someone@example.org", external_id);
        assert_eq!(
            lab.pass().await.get(&STAFF_ID),
            Some(&issue(Issue::UnverifiedOwnership))
        );
    }

    lab.leave_staff().await;
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&issue(Issue::UnverifiedOwnership))
    );
    // It stays visible that a suspension is due.
    assert!(is_pending(&lab.row(STAFF_ID).await));
    assert_eq!(lab.forwarded("PATCH"), 0);
}

/// An administrator changes the login of the same User. Nothing else is written to it, but it can
/// still be suspended.
#[qs_test]
async fn changed_login_is_disputed_until_suspension(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let id = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture
        .rename(&id, "other@example.org", Some(&STAFF_ID.to_string()));
    assert_eq!(
        lab.pass().await.get(&STAFF_ID),
        Some(&issue(Issue::DisputedLogin))
    );
    assert_eq!(login(&lab.row(STAFF_ID).await), Some("sam@example.org"));
    assert_eq!(lab.forwarded("PATCH"), 0);

    lab.leave_staff().await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(false));
    assert_eq!(lab.forwarded("PATCH"), 1);
}

/// Suspend Sam's Staff User, optionally add an independent hold, then let Sam qualify again. Only
/// the provider's administrator can reactivate the User.
async fn reinstate_in_the_provider(server: &QueryServer, behaviour: Behaviour, hold: bool) {
    let lab = Lab::start(server, behaviour).await;
    lab.pass().await;
    let id = provider_id(&lab.row(STAFF_ID).await);
    lab.leave_staff().await;
    lab.pass().await;
    if hold {
        lab.fixture.hold(&id);
    }

    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    for _ in 0..2 {
        assert_eq!(
            lab.pass().await.get(&STAFF_ID),
            Some(&Status::Held(Hold::PendingReinstatement))
        );
    }
    assert_eq!(lab.forwarded("PATCH"), 1);

    lab.fixture.reactivate(&id);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let row = lab.row(STAFF_ID).await;
    assert!(!is_pending(&row));
    assert_eq!(provider_id(&row), id);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 1));
}

#[qs_test]
async fn reinstatement_waits_for_the_provider(server: &QueryServer) {
    reinstate_in_the_provider(server, Behaviour::default(), false).await;
}

/// The hold only changes the version, or nothing at all, so it can't be told apart.
#[qs_test]
async fn hidden_hold_survives_requalification(server: &QueryServer) {
    reinstate_in_the_provider(server, Behaviour::default(), true).await;
}

#[qs_test]
async fn hold_with_a_new_version_survives_requalification(server: &QueryServer) {
    let behaviour = Behaviour {
        hold_changes_version: true,
        ..Behaviour::default()
    };
    reinstate_in_the_provider(server, behaviour, true).await;
}

#[qs_test]
async fn revived_person_waits_for_reinstatement(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.pass().await;

    let mut tx = write(server).await;
    tx.internal_revive_uuid(SAM).unwrap();
    tx.commit().unwrap();
    let statuses = lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        assert_eq!(
            statuses.get(&id),
            Some(&Status::Held(Hold::PendingReinstatement))
        );
        assert_eq!(lab.count(id), 1);
    }
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
}

/// The suspended Users and their links outlive the person's entry.
#[qs_test]
async fn purged_person_stays_suspended(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.pass().await;

    let now = duration_from_epoch_now();
    let mut tx = server
        .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 2))
        .await
        .unwrap();
    assert_eq!(tx.purge_recycled().unwrap(), 1);
    tx.commit().unwrap();
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));

    let mut tx = server
        .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 4))
        .await
        .unwrap();
    tx.purge_tombstones().unwrap();
    tx.commit().unwrap();
    // This writer observed the removal before purge. Only the retained,
    // link-specific evidence allows it to keep reporting settlement.
    for id in [STAFF_ID, CONSULTING_ID] {
        assert!(lab.row(id).await.unwrap().confirmed_removal());
    }
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let row = lab.row(STAFF_ID).await;
    assert_eq!(active(&row), Some(false));
    assert_eq!(login(&row), Some("sam@example.org"));
    assert_eq!((lab.count(STAFF_ID), lab.count(CONSULTING_ID)), (1, 1));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
}
