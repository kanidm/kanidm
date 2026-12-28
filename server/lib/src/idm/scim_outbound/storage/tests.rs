use super::*;
use crate::idm::scim_outbound::{Destination, Issue, Observation, Person, Primary, Provider, Rule};
use kanidm_proto::scim_outbound::{AliasConfig, AllowedDomainsBlock, EmailMode, UsernameFormat};

const DEST: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce05");
const SAM: Uuid = uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d");
const STAFF: Uuid = uuid!("67c8ce9e-3668-4a84-9f9e-7164b0c877db");
const CONSULTING: Uuid = uuid!("aeeb55b3-9dee-4222-8103-1acaf381a4fd");
const EXTERNAL: Uuid = uuid!("0a4550af-9b12-5cc1-841f-60ba20c50cfd");
const LOGIN: &str = "sam@example.org";
const TOKEN: &str = "synthetic-only";
const ENDPOINT: &str = "https://provider.example.org/scim/v2";

pub(crate) fn install(tx: &mut QueryServerWriteTransaction) {
    let attrs: Vec<_> = tx.schema.get_attributes().values().cloned().collect();
    let existing: Vec<_> = tx.schema.get_classes().values().cloned().collect();
    tx.schema
        .update_attributes(attrs.into_iter().chain(attributes()))
        .unwrap();
    tx.schema
        .update_classes(existing.into_iter().chain(classes()))
        .unwrap();
    assert!(tx.schema.validate().is_empty());
}

pub(crate) fn managed_alias_policy(domains: &[&str]) -> AddressPolicy {
    AddressPolicy {
        username_format: UsernameFormat::Email,
        allowed_domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
        email_mode: EmailMode::ManagedAliases,
        one_per_person_per_domain: true,
    }
}

fn rule() -> RuleConfig {
    RuleConfig {
        name: None,
        sources: BTreeSet::from([Source::Person(SAM)]),
        primary: Mapping::LowercaseName {
            suffix: "@example.org".to_string(),
        },
        display_name: true,
        display_mapping: None,
        display_ownership: Default::default(),
        aliases: Default::default(),
        retired: false,
    }
}

async fn setup(server: &QueryServer) -> Config {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    install(&mut tx);
    let config = Config::create(
        &mut tx,
        DEST,
        Url::parse(ENDPOINT).unwrap(),
        managed_alias_policy(&["example.org", "consulting.example.org"]),
    )
    .unwrap();
    let config = config.change(&mut tx, Change::Rule(STAFF, rule())).unwrap();
    tx.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Uuid, Value::Uuid(SAM)),
        (Attribute::Name, Value::new_iname("sam")),
        (Attribute::DisplayName, Value::new_utf8s("Sam Lee"))
    )])
    .unwrap();
    tx.commit().unwrap();
    config
}

fn evidence(user: Option<&User>, observed_at: u64) -> Evidence {
    let lookup = Lookup {
        complete: true,
        provider_time: Some(100),
        matches: user.into_iter().cloned().collect(),
    };
    Evidence {
        observed_at,
        login: LOGIN.into(),
        by_external_id: lookup.clone(),
        by_login: Lookup {
            provider_time: Some(101),
            ..lookup
        },
    }
}

fn user() -> User {
    User {
        id: "opaque:staff".into(),
        external_id: Some(EXTERNAL.to_string()),
        login: LOGIN.into(),
        display_name: Some("Sam Lee".into()),
        active: Some(true),
        aliases: BTreeSet::from(["unmanaged@example.org".into()]),
        created: Some(103),
        version: Some("1".into()),
        etag: Some("\"1\"".into()),
    }
}

fn create_request(t: u64) -> Request {
    Request::Create {
        login: LOGIN.into(),
        display_name: Some("Sam Lee".into()),
        aliases: BTreeSet::new(),
        preflight: evidence(None, t),
    }
}

fn evaluate<'a>(
    config: &Config,
    person: &'a EntrySealedCommitted,
    id: Uuid,
    login: &str,
    claims: &'a [(&'a str, Claim<'a>)],
) -> Evaluation<'a> {
    let rule = Rule {
        id,
        sources: Some(&[Source::Person(SAM)]),
        approved_primary: Some(Primary::Fixed(login)),
        display_name_approved: true,
        display_mapping: None,
        display_ownership: Default::default(),
        aliases: None,
        restricted: Default::default(),
    };
    let external = assignment_id(config.id, SAM, id);
    let dest = Destination {
        id: config.id,
        policy: config.policy.clone(),
        observations: BTreeMap::from([(
            external,
            Observation {
                link: None,
                provider: Provider::Absent,
            },
        )]),
        claims: Some(claims),
    };
    dest.evaluate(
        duration_from_epoch_now(),
        [(Person::Committed(person), &rule)],
    )
    .remove(&external)
    .unwrap()
}

fn prepare(config: &Config, tx: &mut QueryServerWriteTransaction) -> Assignment {
    let person = tx.internal_search_uuid(SAM).unwrap();
    let evaluation = evaluate(config, &person, STAFF, LOGIN, &[]);
    config
        .prepare(tx, None, &evaluation, create_request(10), 13)
        .unwrap()
}

fn load<'a>(tx: &mut impl QueryServerTransaction<'a>) -> Assignment {
    Config::assignments(tx, DEST)
        .unwrap()
        .remove(&EXTERNAL)
        .unwrap()
}

fn domains(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|domain| (*domain).into()).collect()
}

/// What keeps the domains that this list would remove.
fn blocked_by<'a>(
    config: &Config,
    tx: &mut impl QueryServerTransaction<'a>,
    allowed: &BTreeSet<String>,
) -> std::result::Result<BTreeMap<String, BTreeSet<Uuid>>, AllowedDomainsBlock> {
    config.review_domains(tx, allowed).unwrap().1
}

fn kept(domain: &str, rules: &[Uuid]) -> BTreeMap<String, BTreeSet<Uuid>> {
    [(domain.into(), rules.iter().copied().collect())].into()
}

fn designate_local_writer(tx: &mut QueryServerWriteTransaction, config: &Config) -> Config {
    let local = tx.scim_outbound_replica();
    config.change(tx, Change::Designate(local)).unwrap()
}

#[qs_test]
async fn allowed_domains_require_designation_only_for_tightening(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(
            &mut tx,
            Change::AllowedDomains(domains(&[
                "example.org",
                "consulting.example.org",
                "new.example.org",
            ])),
        )
        .unwrap();
    let narrowed = domains(&["example.org", "consulting.example.org"]);
    assert_eq!(
        blocked_by(&config, &mut tx, &narrowed),
        Err(AllowedDomainsBlock::NotDesignated)
    );
    assert_eq!(
        config.change(&mut tx, Change::AllowedDomains(narrowed.clone())),
        Err(OperationError::InvalidState)
    );
    assert_eq!(Config::read(&mut tx, DEST).unwrap(), config);
    let designated = designate_local_writer(&mut tx, &config);
    assert!(designated
        .change(&mut tx, Change::AllowedDomains(narrowed))
        .is_ok());
}

#[qs_test]
async fn allowed_domains_keep_live_rule_domains_even_without_members(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = designate_local_writer(&mut tx, &config);
    let config = config
        .change(
            &mut tx,
            Change::AllowedDomains(domains(&[
                "example.org",
                "consulting.example.org",
                "sample.example.org",
                "unused.example.net",
            ])),
        )
        .unwrap();
    let settings = RuleConfig {
        sources: BTreeSet::new(),
        primary: Mapping::Template("{name}@{name}.example.org".into()),
        ..rule()
    };
    let config = config
        .change(&mut tx, Change::Rule(CONSULTING, settings.clone()))
        .unwrap();
    let remaining = domains(&["EXAMPLE.ORG", "sample.example.org"]);
    assert_eq!(
        blocked_by(&config, &mut tx, &remaining),
        Ok(kept("consulting.example.org", &[CONSULTING]))
    );
    assert_eq!(
        config.change(&mut tx, Change::AllowedDomains(remaining)),
        Err(OperationError::InvalidState)
    );
    assert_eq!(Config::read(&mut tx, DEST).unwrap(), config);

    let retired = RuleConfig {
        retired: true,
        ..settings
    };
    let config = config
        .change(&mut tx, Change::Rule(CONSULTING, retired.clone()))
        .unwrap()
        .change(&mut tx, Change::AllowedDomains(domains(&["EXAMPLE.ORG"])))
        .unwrap();
    assert_eq!(config.policy.allowed_domains, domains(&["example.org"]));
    assert_eq!(config.rules[&CONSULTING], retired);
    tx.commit().unwrap();
    let mut tx = server.read().await.unwrap();
    assert_eq!(Config::read(&mut tx, DEST).unwrap(), config);
}

#[qs_test]
async fn allowed_domains_uuid_alias_does_not_claim_other_labels(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = designate_local_writer(&mut tx, &config);
    let sample_domain = "00000000-0000-0000-0000-000000000000.example.org";
    let person_domain = format!("{SAM}.example.org");
    let config = config
        .change(
            &mut tx,
            Change::AllowedDomains(domains(&[
                "example.org",
                sample_domain,
                &person_domain,
                "unused.example.org",
            ])),
        )
        .unwrap();
    let settings = RuleConfig {
        sources: BTreeSet::new(),
        aliases: BTreeMap::from([(
            CONSULTING,
            AliasConfig {
                value: Mapping::Template("alias@{uuid}.example.org".into()),
                required: false,
                sources: None,
            },
        )]),
        ..rule()
    };
    let config = config
        .change(&mut tx, Change::Rule(CONSULTING, settings))
        .unwrap();
    assert_eq!(
        blocked_by(&config, &mut tx, &domains(&["example.org", sample_domain])),
        Ok(kept(&person_domain, &[CONSULTING]))
    );
    assert!(config
        .change(
            &mut tx,
            Change::AllowedDomains(domains(&["example.org", sample_domain, &person_domain])),
        )
        .is_ok());
}

#[qs_test]
async fn allowed_domains_keep_linked_addresses_and_ignore_unrelated_attempts(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = designate_local_writer(&mut tx, &config);
    let mut health = Health::default();
    health.begin(config.designation.unwrap().generation);
    health.save(&mut tx, DEST).unwrap();
    let current = domains(&["example.org", "consulting.example.org"]);
    let config = config
        .change(
            &mut tx,
            Change::AllowedDomains(domains(&[
                "example.org",
                "consulting.example.org",
                "unused.example.net",
            ])),
        )
        .unwrap();
    let pending = prepare(&config, &mut tx);
    let config = config
        .change(&mut tx, Change::AllowedDomains(current))
        .unwrap();
    assert_eq!(load(&mut tx), pending);

    let remote = User {
        aliases: BTreeSet::from(["external@Consulting.Example.Org".into()]),
        ..user()
    };
    let linked = pending
        .record(
            &mut tx,
            correlation(&pending),
            14,
            Outcome::Confirmed(remote),
        )
        .unwrap();
    assert!(linked.managed_aliases.is_empty());
    assert_eq!(
        blocked_by(&config, &mut tx, &domains(&["example.org"])),
        Ok(kept("consulting.example.org", &[]))
    );
}

#[qs_test]
async fn allowed_domains_wait_for_foreign_writer_drain(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(&mut tx, Change::Designate(Uuid::new_v4()))
        .unwrap();
    let available = domains(&["example.org"]);
    assert_eq!(
        blocked_by(&config, &mut tx, &available),
        Err(AllowedDomainsBlock::DesignatedElsewhere)
    );
    let mut health = Health::default();
    health.begin(config.designation.unwrap().generation);
    health.drained = true;
    health.save(&mut tx, DEST).unwrap();
    assert_eq!(
        blocked_by(&config, &mut tx, &available),
        Ok(BTreeMap::new())
    );
    let endpoint_changed = config
        .change(
            &mut tx,
            Change::Endpoint(Url::parse("https://other.example.org/scim/v2").unwrap()),
        )
        .unwrap();
    assert_eq!(
        blocked_by(&endpoint_changed, &mut tx, &available),
        Err(AllowedDomainsBlock::NotDesignated)
    );
    let config = endpoint_changed
        .change(&mut tx, Change::Designate(Uuid::new_v4()))
        .unwrap();
    health.begin(config.designation.unwrap().generation);
    health.drained = true;
    health.restored = true;
    health.save(&mut tx, DEST).unwrap();
    assert_eq!(
        blocked_by(&config, &mut tx, &available),
        Err(AllowedDomainsBlock::RecoveryRequired)
    );
    assert_eq!(
        config.change(&mut tx, Change::AllowedDomains(available)),
        Err(OperationError::InvalidState)
    );
}

#[qs_test]
async fn allowed_domains_contacts_empty_list_is_unrestricted(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    install(&mut tx);
    let config = Config::create(
        &mut tx,
        DEST,
        Url::parse(ENDPOINT).unwrap(),
        AddressPolicy {
            email_mode: EmailMode::Contacts,
            ..managed_alias_policy(&["example.org"])
        },
    )
    .unwrap()
    .change(&mut tx, Change::Rule(STAFF, rule()))
    .unwrap()
    .change(&mut tx, Change::AllowedDomains(BTreeSet::new()))
    .unwrap();
    let config = designate_local_writer(&mut tx, &config);
    assert_eq!(
        blocked_by(&config, &mut tx, &domains(&["consulting.example.org"])),
        Ok(kept("example.org", &[STAFF]))
    );
    let settings = RuleConfig {
        primary: Mapping::Template("{name}@{name}.example.org".into()),
        ..rule()
    };
    let dynamic = config
        .change(&mut tx, Change::Rule(CONSULTING, settings))
        .unwrap();
    assert_eq!(
        blocked_by(&dynamic, &mut tx, &domains(&["example.org"])),
        Err(AllowedDomainsBlock::DynamicDomains([CONSULTING].into()))
    );
    let settings = RuleConfig {
        retired: true,
        ..dynamic.rules[&CONSULTING].clone()
    };
    let config = dynamic
        .change(&mut tx, Change::Rule(CONSULTING, settings))
        .unwrap();
    assert!(config
        .change(&mut tx, Change::AllowedDomains(domains(&["example.org"])))
        .is_ok());
}

#[qs_test(domain_level=DOMAIN_LEVEL_1_14)]
async fn scim_outbound_fresh_domain_is_inert(server: &QueryServer) {
    let mut tx = server.read().await.unwrap();
    check_schema(&tx).unwrap();
    assert!(tx.internal_exists_uuid(UUID_ADMIN).unwrap());
    assert!(tx
        .internal_search(filter!(f_eq(
            Attribute::Class,
            PartialValue::new_iutf8(DESTINATION)
        )))
        .unwrap()
        .is_empty());
}

#[qs_test(domain_level=DOMAIN_LEVEL_1_13)]
async fn scim_outbound_upgrade_and_reload(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert_eq!(check_schema(&tx), Err(OperationError::InvalidState));
    tx.internal_apply_domain_migration(DOMAIN_LEVEL_1_14)
        .unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert_eq!(tx.get_domain_version(), DOMAIN_LEVEL_1_14);
    assert!(tx.schema.validate().is_empty());
    check_schema(&tx).unwrap();
    for class in [DESTINATION, ASSIGNMENT] {
        assert!(tx
            .internal_search(filter!(f_eq(
                Attribute::Class,
                PartialValue::new_iutf8(class)
            )))
            .unwrap()
            .is_empty());
    }
    let config = Config::create(
        &mut tx,
        DEST,
        Url::parse(ENDPOINT).unwrap(),
        AddressPolicy::default(),
    )
    .unwrap();
    assert!(!config.enabled && !config.configured() && config.designation.is_none());
    let config = config
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    // Start with the base schema to prove reload reconstructs the additions.
    tx.migrate_schema_1_13().unwrap();
    assert!(check_schema(&tx).is_err());
    tx.reload_schema().unwrap();
    assert_eq!(Config::read(&mut tx, DEST).unwrap(), config);
    tx.commit().unwrap();

    assert_eq!(
        server
            .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_13)
            .await,
        Err(OperationError::MG0010DowngradeNotAllowed)
    );
    let mut read = server.read().await.unwrap();
    assert_eq!(Config::read(&mut read, DEST).unwrap(), config);
}

#[qs_test(domain_level=DOMAIN_LEVEL_1_12)]
async fn upgrade_does_not_install_or_enable_draft(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert!(check_schema(&tx).is_err());
    tx.internal_apply_domain_migration(DOMAIN_LEVEL_1_13)
        .unwrap();
    tx.commit().unwrap();
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert_eq!(tx.get_domain_version(), DOMAIN_LEVEL_1_13);
    assert!(!tx.schema.get_classes().contains_key(DESTINATION));
    assert!(Config::create(
        &mut tx,
        DEST,
        Url::parse(ENDPOINT).unwrap(),
        AddressPolicy::default()
    )
    .is_err());
    assert!(!tx.internal_exists_uuid(DEST).unwrap());
    install(&mut tx);
    let config = Config::create(
        &mut tx,
        DEST,
        Url::parse(ENDPOINT).unwrap(),
        AddressPolicy::default(),
    )
    .unwrap();
    assert!(!config.enabled && !config.configured() && config.designation.is_none());
    assert!(Config::assignments(&mut tx, DEST).unwrap().is_empty());
    tx.commit().unwrap();
}

#[qs_test]
async fn rotation_redaction_endpoint_change_and_stale_revision(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let replica = Uuid::new_v4();
    let first = config.change(&mut tx, Change::Designate(replica)).unwrap();
    let second = first.change(&mut tx, Change::Designate(replica)).unwrap();
    assert_ne!(first.designation, second.designation);
    let current = second
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    assert!(!current.enabled && current.configured());
    assert!(second.change(&mut tx, Change::Credential(None)).is_err());
    let entry = tx.internal_search_uuid(DEST).unwrap();
    let secret = entry.get_ava_set(Attribute::from(CREDENTIAL)).unwrap();
    assert_eq!(secret.to_proto_string_single().as_deref(), Some("hidden"));
    assert!(secret.to_scim_value().is_none());
    assert!(!format!("{current:?} {entry:?} {secret:?}").contains(TOKEN));
    assert_eq!(Config::read(&mut tx, DEST).unwrap(), current);
    let (read, token) = Config::read_with_credential(&mut tx, DEST).unwrap();
    assert_eq!(read, current);
    assert!(token.is_some_and(|t| t.expose() == TOKEN));
    let rotated = current
        .change(&mut tx, Change::Credential(Some("new-secret".into())))
        .unwrap();
    let entry = tx.internal_search_uuid(DEST).unwrap();
    assert!(!entry
        .get_ava_single_secret(Attribute::from(CREDENTIAL))
        .unwrap()
        .contains(TOKEN));
    for url in [
        "http://provider.example.org",
        "https://a@provider.example.org",
        "https://:x@provider.example.org",
        "https://provider.example.org/?token=x",
        "https://provider.example.org/#x",
    ] {
        assert!(rotated
            .change(&mut tx, Change::Endpoint(Url::parse(url).unwrap()))
            .is_err());
    }
    let moved = rotated
        .change(
            &mut tx,
            Change::Endpoint(Url::parse("https://other.example.org").unwrap()),
        )
        .unwrap();
    assert!(!moved.configured() && !moved.enabled && moved.designation.is_none());
    assert!(Config::read_with_credential(&mut tx, DEST)
        .unwrap()
        .1
        .is_none());
    assert!(tx
        .internal_search_uuid(DEST)
        .unwrap()
        .get_ava_set(Attribute::from(CREDENTIAL))
        .is_none());
    tx.commit().unwrap();
}

#[qs_test]
async fn writer_rejects_misbound_credentials(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    let other = Url::parse("https://other.example.org").unwrap();
    for (destination, endpoint, revision) in [
        (Uuid::new_v4(), config.endpoint.clone(), config.revision),
        (DEST, other, config.revision),
        (DEST, config.endpoint.clone(), Uuid::new_v4()),
    ] {
        let secret = serde_json::to_string(&BoundCredential {
            destination,
            endpoint,
            revision,
            token: TOKEN.into(),
        })
        .unwrap();
        tx.internal_modify_uuid(
            DEST,
            &ModifyList::new_set(CREDENTIAL.into(), ValueSetSecret::new(secret)),
        )
        .unwrap();
        assert!(matches!(
            Config::read_with_credential(&mut tx, DEST),
            Err(OperationError::InvalidEntryState)
        ));
    }
}

#[qs_test]
async fn intent_and_reservations_are_atomic(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let pending = prepare(&config, &mut tx);
    assert_eq!(pending.external_id(), EXTERNAL);
    assert_eq!(load(&mut tx), pending);
    drop(tx);
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert!(Config::assignments(&mut tx, DEST).unwrap().is_empty());
    let pending = prepare(&config, &mut tx);
    tx.commit().unwrap();
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let row = load(&mut tx);
    assert_eq!(row, pending);
    assert_eq!(row.recovery(&evidence(None, 15), true, 15), Recovery::Hold);
    let created = user();
    assert_eq!(
        row.recovery(&evidence(Some(&created), 16), false, 16),
        Recovery::Link(&created)
    );
    let config = config
        .change(&mut tx, Change::Rule(CONSULTING, rule()))
        .unwrap();
    let person = tx.internal_search_uuid(SAM).unwrap();
    let claims = row.claims().collect::<Vec<_>>();
    let conflict = evaluate(&config, &person, CONSULTING, "other@example.org", &claims);
    assert!(conflict.issues.contains(&Issue::DomainConflict));
    let other = "other@example.org";
    let unchecked = evaluate(&config, &person, CONSULTING, other, &[]);
    let mut request = create_request(15);
    if let Request::Create {
        login, preflight, ..
    } = &mut request
    {
        *login = other.into();
        preflight.login = other.into();
    }
    assert!(config
        .prepare(&mut tx, None, &unchecked, request, 18)
        .is_err());
    let own = evaluate(&config, &person, STAFF, LOGIN, &claims);
    assert!(own.issues.is_empty());
    assert!(config
        .prepare(&mut tx, Some(&row), &own, create_request(15), 18)
        .is_err());
    let unchecked = evaluate(&config, &person, CONSULTING, LOGIN, &[]);
    assert!(config
        .prepare(&mut tx, None, &unchecked, create_request(15), 18)
        .is_err());
    assert_eq!(Config::assignments(&mut tx, DEST).unwrap().len(), 1);
    assert_eq!(load(&mut tx), pending);
    tx.commit().unwrap();
}

#[qs_test]
async fn intent_domain_cap_is_independent_of_alias_mode(server: &QueryServer) {
    setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let person = tx.internal_search_uuid(SAM).unwrap();
    for (email_mode, capped) in [
        (EmailMode::Contacts, true),
        (EmailMode::ManagedAliases, false),
    ] {
        let config = Config::create(
            &mut tx,
            Uuid::new_v4(),
            Url::parse(ENDPOINT).unwrap(),
            AddressPolicy {
                email_mode,
                one_per_person_per_domain: capped,
                ..managed_alias_policy(&["example.org"])
            },
        )
        .unwrap()
        .change(&mut tx, Change::Rule(STAFF, rule()))
        .unwrap()
        .change(&mut tx, Change::Rule(CONSULTING, rule()))
        .unwrap();
        // The evaluations predate the durable claim and cannot see it.
        let other = "other@example.org";
        let exact = evaluate(&config, &person, CONSULTING, LOGIN, &[]);
        let second = evaluate(&config, &person, CONSULTING, other, &[]);
        assert_eq!(exact.action, Action::Create);
        assert_eq!(second.action, Action::Create);
        let pending = prepare(&config, &mut tx);
        assert_eq!(
            config.prepare(&mut tx, None, &exact, create_request(15), 18),
            Err(OperationError::InvalidState)
        );
        let request = Request::Create {
            login: other.into(),
            display_name: second.create_display_name(),
            aliases: BTreeSet::new(),
            preflight: Evidence {
                login: other.into(),
                ..evidence(None, 15)
            },
        };
        let result = config.prepare(&mut tx, None, &second, request, 18);
        let assignments = Config::assignments(&mut tx, config.id).unwrap();
        assert_eq!(assignments.get(&pending.external_id()), Some(&pending));
        if capped {
            assert_eq!(result, Err(OperationError::InvalidState));
            assert_eq!(assignments.len(), 1);
        } else {
            let second = result.unwrap();
            assert_eq!(assignments.get(&second.external_id()), Some(&second));
            assert_eq!(assignments.len(), 2);
        }
    }
}

fn correlation(row: &Assignment) -> Uuid {
    row.attempts.last().unwrap().correlation_id
}

#[qs_test]
async fn lost_response_late_link_purge_and_suspension(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let row = prepare(&config, &mut tx);
    tx.commit().unwrap();

    let now = duration_from_epoch_now();
    let mut tx = server.write(now).await.unwrap();
    tx.internal_delete_uuid(SAM).unwrap();
    let config = config
        .change(
            &mut tx,
            Change::Rule(
                STAFF,
                RuleConfig {
                    retired: true,
                    ..rule()
                },
            ),
        )
        .unwrap();
    assert!(config.change(&mut tx, Change::Rule(STAFF, rule())).is_err());
    use crate::server::scim_outbound::{Observed, Snapshot};
    let (snapshot, changed) =
        Snapshot::read_and_record_removals(&mut tx, DEST, Duration::from_secs(16), None).unwrap();
    assert!(changed);
    let removed = &snapshot.assignments[&EXTERNAL];
    assert!(removed.pending_suspension());
    assert!(!removed.confirmed_removal());
    assert_eq!(load(&mut tx), *removed);
    assert!(row.revise(&mut tx, row.desired.clone(), true).is_err());
    tx.commit().unwrap();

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
    assert!(tx.internal_search_all_uuid(SAM).is_err());
    tx.commit().unwrap();

    // Recovery occurs only after both the recycled entry and tombstone are gone.
    let mut tx = server
        .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 4))
        .await
        .unwrap();
    let row = load(&mut tx);
    let empty = row
        .record_recovery(&mut tx, evidence(None, 18), 18)
        .unwrap();
    assert!(empty.confirmed.is_none());
    assert!(empty.pending_suspension());
    let mut ambiguous = evidence(Some(&user()), 19);
    ambiguous.by_login.complete = false;
    let held = empty
        .record_recovery(&mut tx, ambiguous.clone(), 19)
        .unwrap();
    assert_eq!(
        load(&mut tx).attempts.last().unwrap().recovery.as_ref(),
        Some(&ambiguous)
    );
    assert!(held.confirmed.is_none());
    assert!(!held.confirmed_removal());
    // Matching identifiers alone cannot bind removal to a pre-existing User.
    let foreign = User {
        id: "opaque:foreign".into(),
        created: Some(100),
        ..user()
    };
    let held = held
        .record_recovery(&mut tx, evidence(Some(&foreign), 20), 20)
        .unwrap();
    assert!(held.link().is_none());
    assert!(!held.confirmed_removal());
    let recovered = held
        .record_recovery(&mut tx, evidence(Some(&user()), 20), 20)
        .unwrap();
    assert_eq!(recovered.confirmed, Some(user()));
    assert!(recovered.confirmed_removal());
    assert!(recovered.managed_aliases.is_empty());
    assert!(recovered.pending_suspension());
    assert_eq!(recovered.completed_revision, None);
    assert_eq!(recovered.attempts.last().unwrap().revision, 1);
    assert_eq!(recovered.revision, 2);

    // Draft format 1 stored Removal.provider_id as a required CBOR string.
    // Reconstruct that record with the old type and decode the current row.
    #[derive(Serialize, Deserialize)]
    struct LegacyRemoval {
        observed_at: u64,
        person_revision: Cid,
        config_revision: Uuid,
        provider_id: String,
    }
    use serde_cbor::{value, Value as CborValue};
    let CborValue::Map(mut legacy) = value::to_value(&recovered).unwrap() else {
        unreachable!()
    };
    let removal = legacy.get_mut(&CborValue::Text("removal".into())).unwrap();
    let old: LegacyRemoval = value::from_value(removal.clone()).unwrap();
    assert_eq!(old.provider_id, "opaque:staff");
    *removal = value::to_value(old).unwrap();
    let bytes = serde_cbor::to_vec(&(1u8, legacy)).unwrap();
    let (version, decoded): (u8, Assignment) = serde_cbor::from_slice(&bytes).unwrap();
    assert_eq!(version, FORMAT);
    assert_eq!(decoded, recovered);
    tx.commit().unwrap();

    let mut tx = server
        .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 4))
        .await
        .unwrap();
    tx.purge_tombstones().unwrap();
    assert!(tx
        .internal_search(filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(SAM))))
        .unwrap()
        .is_empty());
    assert_eq!(load(&mut tx), recovered);
    assert_eq!(recovered.claims().next().unwrap().0, LOGIN);

    let snapshot = Snapshot::read(&mut tx, DEST).unwrap();
    let observed = BTreeMap::from([(EXTERNAL, Observed::User(user()))]);
    snapshot.evaluate(Duration::from_secs(21), &observed, None, |mut all| {
        let evaluation = all.remove(&EXTERNAL).unwrap();
        assert_eq!(evaluation.eligibility, Eligibility::ConfirmedRemoval);
        assert_eq!(evaluation.action, Action::Suspend);
        assert_eq!(evaluation.provider_id, Some("opaque:staff"));
        let suspend = |observed_at| Request::Suspend {
            id: "opaque:staff".into(),
            preflight: Some(LinkedRead {
                user: user(),
                observed_at,
            }),
        };
        let attempt = config
            .prepare(&mut tx, Some(&recovered), &evaluation, suspend(21), 21)
            .unwrap();
        let failed = attempt
            .record(&mut tx, correlation(&attempt), 22, Outcome::NotSent)
            .unwrap();
        assert!(failed.pending_suspension());
        let retry = config
            .prepare(&mut tx, Some(&failed), &evaluation, suspend(25), 25)
            .unwrap();
        let failed = retry
            .record(&mut tx, correlation(&retry), 26, Outcome::NotSent)
            .unwrap();
        assert_eq!(failed.first_failure_at, Some(22));
        let retry = config
            .prepare(&mut tx, Some(&failed), &evaluation, suspend(30), 30)
            .unwrap();
        assert!(retry
            .record(&mut tx, correlation(&retry), 31, Outcome::Confirmed(user()))
            .is_err());
        let suspended = User {
            active: Some(false),
            ..user()
        };
        let done = retry
            .record(
                &mut tx,
                correlation(&retry),
                32,
                Outcome::Confirmed(suspended),
            )
            .unwrap();
        assert_eq!(done.first_failure_at, None);
        assert_eq!(done.completed_revision, Some(done.revision));
        assert!(!done.pending_suspension());
        assert_eq!(done.claims().next().unwrap().0, LOGIN);
    });
    tx.commit().unwrap();
}

#[qs_test]
async fn recovery_requires_attribution_and_preserves_original_login(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let row = prepare(&config, &mut tx);
    let bad = Url::parse("https://other.example.org/scim/v2/Users/1").unwrap();
    assert!(row
        .record(
            &mut tx,
            correlation(&row),
            14,
            Outcome::Unverified { location: bad }
        )
        .is_err());
    let location = Url::parse("https://provider.example.org/scim/v2/Users/1").unwrap();
    let row = row
        .record(
            &mut tx,
            correlation(&row),
            14,
            Outcome::Unverified {
                location: location.clone(),
            },
        )
        .unwrap();
    let row = row
        .revise(
            &mut tx,
            Desired::Present {
                login: "new@example.org".into(),
                display_name: Some("Sam Lee".into()),
                aliases: Default::default(),
            },
            true,
        )
        .unwrap();
    tx.commit().unwrap();
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert_eq!(row, load(&mut tx));
    assert_eq!(
        row.attempts.last().unwrap().outcome,
        Outcome::Unverified { location }
    );
    assert_eq!(row.recovery(&evidence(None, 16), true, 16), Recovery::Hold);
    for bad in [
        User {
            created: None,
            ..user()
        },
        User {
            created: Some(102),
            ..user()
        },
        User {
            external_id: None,
            ..user()
        },
        User {
            login: "new@example.org".into(),
            ..user()
        },
    ] {
        assert_eq!(
            row.recovery(&evidence(Some(&bad), 17), true, 17),
            Recovery::Hold
        );
    }
    let mut conflict = evidence(Some(&user()), 18);
    conflict.by_login.matches.push(User {
        id: "other".into(),
        ..user()
    });
    assert_eq!(row.recovery(&conflict, true, 18), Recovery::Hold);
    let linked = row
        .record_recovery(&mut tx, evidence(Some(&user()), 19), 19)
        .unwrap();
    assert_eq!(linked.confirmed, Some(user()));
    assert_eq!(linked.completed_revision, None);
    assert_eq!(
        linked.recovery(&evidence(None, 20), true, 20),
        Recovery::Hold
    );
    tx.commit().unwrap();
}

#[qs_test]
async fn retry_requires_fresh_absence_eligibility_and_deadline(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let row = prepare(&config, &mut tx);
    let row = row
        .record(&mut tx, correlation(&row), 14, Outcome::NotSent)
        .unwrap();
    assert_eq!(row.recovery(&evidence(None, 13), true, 15), Recovery::Hold);
    assert_eq!(row.recovery(&evidence(None, 15), false, 15), Recovery::Hold);
    assert_eq!(row.recovery(&evidence(None, 15), true, 15), Recovery::Retry);
    let person = tx.internal_search_uuid(SAM).unwrap();
    let decision = evaluate(&config, &person, STAFF, LOGIN, &[]);
    let row = config
        .prepare(&mut tx, Some(&row), &decision, create_request(15), 18)
        .unwrap();
    let reject = |status, retry_at| Outcome::Rejected {
        status,
        retry_at,
        scim_type: None,
    };
    for bad in [reject(408, None), reject(500, None), reject(429, None)] {
        assert!(row.record(&mut tx, correlation(&row), 19, bad).is_err());
    }
    let row = row
        .record(&mut tx, correlation(&row), 19, reject(429, Some(29)))
        .unwrap();
    tx.commit().unwrap();
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    assert_eq!(load(&mut tx), row);
    let revised = row.revise(&mut tx, row.desired.clone(), true).unwrap();
    assert_eq!(
        revised.recovery(&evidence(None, 25), true, 28),
        Recovery::Hold
    );
    assert!(config
        .prepare(&mut tx, Some(&revised), &decision, create_request(25), 28)
        .is_err());
    assert_eq!(
        revised.recovery(&evidence(None, 25), true, 32),
        Recovery::Hold
    );
    let row = config
        .prepare(&mut tx, Some(&revised), &decision, create_request(29), 32)
        .unwrap();
    let row = row
        .record(&mut tx, correlation(&row), 33, reject(409, None))
        .unwrap();
    assert_eq!(row.recovery(&evidence(None, 35), true, 35), Recovery::Hold);
    let revised = row.revise(&mut tx, row.desired.clone(), true).unwrap();
    assert_eq!(
        revised.recovery(&evidence(None, 36), true, 36),
        Recovery::Retry
    );
    tx.commit().unwrap();
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn restore_keeps_the_designation_credential_and_uncertainty(server: &QueryServer) {
    assert_restored_storage(server).await;
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn restore_draft_storage_keeps_the_schema_inert(server: &QueryServer) {
    assert_restored_storage(server).await;
}

async fn assert_restored_storage(server: &QueryServer) {
    use crate::{
        be::{Backend, BackendConfig, BackendTransaction},
        schema::Schema,
    };
    use kanidm_proto::backup::BackupCompression;
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    let config = config
        .change(&mut tx, Change::Designate(Uuid::new_v4()))
        .unwrap();
    let pending = prepare(&config, &mut tx);
    tx.commit().unwrap();

    let mut read = server.read().await.unwrap();
    let domain_level = read.get_domain_version();
    let mut backup = Vec::new();
    read.get_be_txn()
        .backup(&mut backup, BackupCompression::Gzip)
        .unwrap();
    drop(read);
    let schema = Schema::new().unwrap();
    let idxmeta = schema.write().reload_idxmeta();
    let backend =
        Backend::new(BackendConfig::new_test("outbound_restore"), idxmeta, false).unwrap();
    let mut restore = backend.write().unwrap();
    restore
        .restore(backup.as_slice(), BackupCompression::Gzip)
        .unwrap();
    restore.commit().unwrap();
    let restored = QueryServer::new(backend, schema, "example.com".into(), Duration::ZERO).unwrap();
    restored
        .initialise_helper(duration_from_epoch_now(), domain_level)
        .await
        .unwrap();
    let mut tx = restored.write(duration_from_epoch_now()).await.unwrap();
    assert_eq!(tx.get_domain_version(), domain_level);
    if domain_level == DOMAIN_LEVEL_1_13 {
        // Restoring a draft backup leaves the outbound schema unavailable at level 17.
        assert!(Config::read(&mut tx, DEST).is_err());
        install(&mut tx);
    }
    check_schema(&tx).unwrap();
    let (recovered, credential) = Config::read_with_credential(&mut tx, DEST).unwrap();
    assert_eq!(recovered, config);
    assert!(credential.is_some_and(|token| token.expose() == TOKEN));
    assert!(!recovered.enabled);
    let restored_attempt = load(&mut tx);
    assert_eq!(restored_attempt, pending);
    assert_eq!(
        restored_attempt.recovery(&evidence(None, 15), true, 15),
        Recovery::Hold
    );
    let recovered = recovered.change(&mut tx, Change::Credential(None)).unwrap();
    assert!(!recovered.configured() && !recovered.enabled);
    tx.commit().unwrap();
}

#[qs_pair_test]
async fn incremental_replication_preserves_reservations_and_secret(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let mut a = server_a.read().await.unwrap();
    let mut b = server_b.write(duration_from_epoch_now()).await.unwrap();
    b.consumer_apply_refresh(a.supplier_provide_refresh().unwrap())
        .unwrap();
    b.commit().unwrap();
    drop(a);
    let config = setup(server_a).await;
    let mut a = server_a.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(&mut a, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    let config = config
        .change(&mut a, Change::Designate(Uuid::new_v4()))
        .unwrap();
    let pending = prepare(&config, &mut a);
    a.commit().unwrap();
    let mut a = server_a.read().await.unwrap();
    let mut b = server_b.write(duration_from_epoch_now()).await.unwrap();
    install(&mut b);
    let changes = a
        .supplier_provide_changes(b.consumer_get_state().unwrap())
        .unwrap();
    assert!(!format!("{changes:?}").contains(TOKEN));
    b.consumer_apply_changes(changes).unwrap();
    b.commit().unwrap();
    let mut b = server_b.read().await.unwrap();
    assert_eq!(Config::read(&mut b, DEST).unwrap(), config);
    assert!(!config.enabled);
    assert_eq!(load(&mut b), pending);
    assert_eq!(load(&mut b).claims().next().unwrap().0, LOGIN);
}

#[qs_test]
async fn suspension_needs_current_linked_evidence_and_intent(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let create = prepare(&config, &mut tx);
    let linked = create
        .record(
            &mut tx,
            correlation(&create),
            14,
            Outcome::Confirmed(user()),
        )
        .unwrap();
    let mut evaluation = Evaluation {
        destination: DEST,
        person: SAM,
        rule: STAFF,
        eligibility: Eligibility::ConfirmedRemoval,
        paths: BTreeSet::new(),
        provider_id: Some("opaque:staff"),
        login: Some(LOGIN.into()),
        primary_difference: None,
        display_name: None,
        display_ownership: Default::default(),
        aliases: Default::default(),
        warnings: Default::default(),
        issues: vec![],
        action: Action::Suspend,
    };
    let suspend = |user, observed_at| Request::Suspend {
        id: "opaque:staff".into(),
        preflight: Some(LinkedRead { user, observed_at }),
    };
    // Simulate a crash after committing intent but before recording a result.
    let first = config
        .prepare(&mut tx, Some(&linked), &evaluation, suspend(user(), 15), 15)
        .unwrap();
    for request in [
        suspend(user(), 14),
        suspend(user(), 17),
        suspend(
            User {
                id: "other".into(),
                ..user()
            },
            16,
        ),
        suspend(
            User {
                external_id: None,
                ..user()
            },
            16,
        ),
        suspend(
            User {
                active: None,
                ..user()
            },
            16,
        ),
        suspend(
            User {
                active: Some(false),
                ..user()
            },
            16,
        ),
    ] {
        assert!(config
            .prepare(&mut tx, Some(&first), &evaluation, request, 16)
            .is_err());
    }
    assert_eq!(load(&mut tx), first);
    let retry = config
        .prepare(&mut tx, Some(&first), &evaluation, suspend(user(), 16), 16)
        .unwrap();
    let inactive = User {
        active: Some(false),
        ..user()
    };
    assert!(first
        .record(
            &mut tx,
            correlation(&first),
            17,
            Outcome::Confirmed(inactive.clone())
        )
        .is_err());
    let retry = retry
        .record(&mut tx, correlation(&retry), 17, Outcome::Uncertain)
        .unwrap();
    assert!(retry
        .record(
            &mut tx,
            correlation(&retry),
            17,
            Outcome::Confirmed(inactive.clone())
        )
        .is_err());
    evaluation.action = Action::NoChange;
    let read = LinkedRead {
        user: inactive,
        observed_at: 17,
    };
    let revised = retry.revise(&mut tx, Desired::Suspended, true).unwrap();
    assert!(config
        .observe_inactive(&mut tx, &retry, &evaluation, read.clone(), 17)
        .is_err());
    for invalid in [
        LinkedRead {
            user: user(),
            observed_at: 17,
        },
        LinkedRead {
            user: User {
                external_id: Some(CONSULTING.to_string()),
                ..read.user.clone()
            },
            observed_at: 17,
        },
        LinkedRead {
            observed_at: 15,
            ..read.clone()
        },
    ] {
        assert!(config
            .observe_inactive(&mut tx, &revised, &evaluation, invalid, 17)
            .is_err());
    }
    assert_eq!(load(&mut tx), revised);
    config
        .observe_inactive(&mut tx, &revised, &evaluation, read.clone(), 17)
        .unwrap();
    assert!(retry
        .record(
            &mut tx,
            correlation(&retry),
            18,
            Outcome::Confirmed(read.user)
        )
        .is_err());
    let done = load(&mut tx);
    assert_eq!(done.attempts, revised.attempts);
    assert_eq!(done.inactive_observed_at, Some(17));
    assert_eq!(done.completed_revision, Some(revised.revision));
}

#[qs_test]
async fn late_create_never_completes_newer_work_or_adopts_provider_rename(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let pending = prepare(&config, &mut tx);
    let desired = Desired::Present {
        login: LOGIN.into(),
        display_name: Some("Sam Smith".into()),
        aliases: Default::default(),
    };
    let revised = pending.revise(&mut tx, desired.clone(), false).unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let linked = pending
        .record(
            &mut tx,
            correlation(&pending),
            14,
            Outcome::Confirmed(user()),
        )
        .unwrap();
    assert_eq!(linked.completed_revision, None);
    assert_eq!(linked.revision, revised.revision);
    assert_eq!(linked.desired, desired);
    assert_eq!(linked.link().unwrap().provider_id, "opaque:staff");
    assert!(pending
        .record(
            &mut tx,
            correlation(&pending),
            15,
            Outcome::Confirmed(user())
        )
        .is_err());
    let mut update = Evaluation {
        destination: DEST,
        person: SAM,
        rule: STAFF,
        eligibility: Eligibility::Assigned,
        paths: BTreeSet::new(),
        provider_id: Some("opaque:staff"),
        login: Some(LOGIN.into()),
        primary_difference: None,
        display_ownership: Default::default(),
        aliases: Default::default(),
        warnings: vec![],
        display_name: Some("Sam Smith".into()),
        issues: vec![],
        action: Action::UpdateDisplayName,
    };
    let request = Request::UpdateDisplayName {
        id: "opaque:staff".into(),
        display_name: "Sam Smith".into(),
        etag: "\"1\"".into(),
    };
    update.destination = Uuid::new_v4();
    assert!(config
        .prepare(&mut tx, Some(&linked), &update, request.clone(), 16)
        .is_err());
    update.destination = DEST;
    let update = config
        .prepare(&mut tx, Some(&linked), &update, request, 16)
        .unwrap();
    let changed = User {
        login: "drift@example.org".into(),
        display_name: Some("Sam Smith".into()),
        ..user()
    };
    let result = update
        .record(
            &mut tx,
            correlation(&update),
            17,
            Outcome::Confirmed(changed.clone()),
        )
        .unwrap();
    assert_eq!(result.confirmed, Some(changed));
    assert_eq!(result.link().unwrap().confirmed_login, LOGIN);
    assert_eq!(result.completed_revision, None);
    assert!(result
        .revise(
            &mut tx,
            Desired::Present {
                login: "drift@example.org".into(),
                display_name: Some("Sam Smith".into()),
                aliases: Default::default(),
            },
            false
        )
        .is_err());
    tx.commit().unwrap();
}

#[qs_test]
async fn legacy_address_policies_preserve_format_one_configuration(server: &QueryServer) {
    #[derive(Serialize)]
    enum LegacyPolicy {
        Generic,
        Stalwart { domains: BTreeSet<String> },
    }

    // Format 1 embedded this externally tagged enum in the configuration record.
    #[derive(Serialize)]
    struct LegacyConfig<'a> {
        id: Uuid,
        revision: Uuid,
        endpoint: &'a Url,
        policy: LegacyPolicy,
        rules: &'a BTreeMap<Uuid, RuleConfig>,
        approvals: &'a BTreeMap<Uuid, Approvals>,
        designation: Option<Designation>,
        predecessors: &'a [Designation],
        enabled: bool,
        paused: bool,
        credential_revision: Option<Uuid>,
        loss_threshold: u32,
    }

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    install(&mut tx);
    let mut configs = Vec::new();
    for (legacy_policy, policy) in [
        (LegacyPolicy::Generic, AddressPolicy::default()),
        (
            LegacyPolicy::Stalwart {
                domains: ["example.org".into(), "consulting.example.org".into()].into(),
            },
            managed_alias_policy(&["example.org", "consulting.example.org"]),
        ),
    ] {
        let mut settings = rule();
        if policy.manages_aliases() {
            settings.aliases.insert(
                CONSULTING,
                AliasConfig {
                    value: Mapping::Fixed("staff@consulting.example.org".into()),
                    required: true,
                    sources: Some([Source::Person(SAM)].into()),
                },
            );
        } else {
            settings.primary = Mapping::Fixed("sam".into());
        }
        let config = Config::create(
            &mut tx,
            Uuid::new_v4(),
            Url::parse(ENDPOINT).unwrap(),
            policy,
        )
        .unwrap()
        .apply_rules(&mut tx, UUID_ADMIN, [(STAFF, settings)].into(), 2)
        .unwrap()
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap()
        .change(&mut tx, Change::Designate(Uuid::new_v4()))
        .unwrap()
        .change(&mut tx, Change::Designate(Uuid::new_v4()))
        .unwrap();
        let generation = config.designation.unwrap().generation;
        let config = config
            .enable(&mut tx, generation)
            .unwrap()
            .change(&mut tx, Change::Paused(true))
            .unwrap();
        let legacy = LegacyConfig {
            id: config.id,
            revision: config.revision,
            endpoint: &config.endpoint,
            policy: legacy_policy,
            rules: &config.rules,
            approvals: &config.approvals,
            designation: config.designation,
            predecessors: &config.predecessors,
            enabled: config.enabled,
            paused: config.paused,
            credential_revision: config.credential_revision,
            loss_threshold: config.loss_threshold,
        };
        let bytes = serde_cbor::to_vec(&(1u8, legacy)).unwrap();
        tx.internal_modify_uuid(
            config.id,
            &ModifyList::new_set(CONFIG.into(), ValueSetPrivateBinary::new(bytes)),
        )
        .unwrap();
        configs.push(config);
    }
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    for config in &mut configs {
        let (decoded, credential) = Config::read_with_credential(&mut tx, config.id).unwrap();
        assert_eq!(decoded.name, None);
        assert_eq!(decoded.rules[&STAFF].name, None);
        assert_eq!(decoded, *config);
        assert!(credential.is_some_and(|token| token.expose() == TOKEN));
        let resumed = decoded.change(&mut tx, Change::Paused(false)).unwrap();
        assert_ne!(resumed.revision, config.revision);
        config.revision = resumed.revision;
        config.paused = false;
        assert_eq!(resumed, *config);
    }
    tx.commit().unwrap();

    let mut tx = server.read().await.unwrap();
    for config in configs {
        let (decoded, credential) = Config::read_with_credential(&mut tx, config.id).unwrap();
        assert_eq!(decoded, config);
        assert!(credential.is_some_and(|token| token.expose() == TOKEN));
    }
}

#[qs_test]
async fn destination_and_rule_names_are_validated_and_persisted(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let mut settings = rule();
    settings.name = Some("Employees".into());
    let config = config
        .apply_rules(&mut tx, UUID_ADMIN, [(STAFF, settings)].into(), 0)
        .unwrap()
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap()
        .change(&mut tx, Change::Designate(Uuid::new_v4()))
        .unwrap();
    let generation = config.designation.unwrap().generation;
    let config = config.enable(&mut tx, generation).unwrap();
    let assignment = prepare(&config, &mut tx);
    let original = bound_record(&mut tx);
    let too_long = "é".repeat(129);
    for name in ["", "  \u{2003}", "Mail\u{7f}", "Mail\nService", &too_long] {
        let id = Uuid::new_v4();
        assert_eq!(
            Config::create_checked(
                &mut tx,
                id,
                Url::parse(ENDPOINT).unwrap(),
                AddressPolicy::default(),
                Some(name.into()),
                None,
            ),
            Err(OperationError::InvalidValueState)
        );
        assert!(!tx.internal_exists_uuid(id).unwrap());
        assert_eq!(
            config.change(&mut tx, Change::Name(Some(name.into()))),
            Err(OperationError::InvalidValueState)
        );
        let rule = RuleConfig {
            name: Some(name.into()),
            ..config.rules[&STAFF].clone()
        };
        assert_eq!(
            config.apply_rules(&mut tx, UUID_ADMIN, [(STAFF, rule)].into(), 0),
            Err(OperationError::InvalidValueState)
        );
        assert!(bound_record(&mut tx) == original);
    }

    let name = "é".repeat(128);
    let renamed = config
        .change(&mut tx, Change::Name(Some(name.clone())))
        .unwrap();
    assert_ne!(renamed.revision, config.revision);
    assert_eq!(load(&mut tx), assignment);
    assert!(bound_record(&mut tx).1 == original.1);
    let expected = Config {
        revision: renamed.revision,
        name: Some(name),
        ..config
    };
    assert_eq!(renamed, expected);
    tx.commit().unwrap();

    let mut tx = server.read().await.unwrap();
    let (stored, credential) = Config::read_with_credential(&mut tx, DEST).unwrap();
    assert_eq!(stored, expected);
    assert_eq!(stored.rules[&STAFF].name.as_deref(), Some("Employees"));
    assert_eq!(load(&mut tx), assignment);
    assert!(credential.is_some_and(|token| token.expose() == TOKEN));
}

#[qs_test]
async fn unsupported_encoding_and_stale_credential_fail_closed(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    let stale = tx
        .internal_search_uuid(DEST)
        .unwrap()
        .get_ava_set(Attribute::from(CREDENTIAL))
        .unwrap()
        .clone();
    let moved = config
        .change(
            &mut tx,
            Change::Endpoint(Url::parse("https://other.example.org").unwrap()),
        )
        .unwrap();
    tx.internal_modify_uuid(DEST, &ModifyList::new_set(CREDENTIAL.into(), stale))
        .unwrap();
    assert!(Config::read(&mut tx, DEST).is_err());
    drop(tx);
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let bytes = serde_cbor::to_vec(&(FORMAT + 1, moved)).unwrap();
    tx.internal_modify_uuid(
        DEST,
        &ModifyList::new_set(CONFIG.into(), ValueSetPrivateBinary::new(bytes)),
    )
    .unwrap();
    assert!(Config::read(&mut tx, DEST).is_err());
}

#[qs_test]
async fn absent_alias_can_lose_ownership_without_losing_its_reservation(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = designate_local_writer(&mut tx, &config);
    let mut health = Health::default();
    health.begin(config.designation.unwrap().generation);
    health.save(&mut tx, DEST).unwrap();
    let address = "temporary@consulting.example.org".to_string();
    let mut settings = rule();
    settings.aliases.insert(
        CONSULTING,
        AliasConfig {
            value: Mapping::Fixed(address.clone()),
            required: false,
            sources: None,
        },
    );
    let config = config
        .change(&mut tx, Change::Rule(STAFF, settings.clone()))
        .unwrap();
    let person = tx.internal_search_uuid(SAM).unwrap();
    let sources = [Source::Person(SAM)];
    let create = Rule::from_config(STAFF, &settings, &sources, Default::default());
    let mut dest = Destination {
        id: DEST,
        policy: managed_alias_policy(&["example.org", "consulting.example.org"]),
        observations: BTreeMap::from([(
            EXTERNAL,
            Observation {
                link: None,
                provider: Provider::Absent,
            },
        )]),
        claims: Some(&[]),
    };
    let decision = dest
        .evaluate(tx.get_curtime(), [(Person::Committed(&person), &create)])
        .remove(&EXTERNAL)
        .unwrap();
    let mut request = create_request(10);
    if let Request::Create { aliases, .. } = &mut request {
        aliases.insert(address.clone());
    }
    let pending = config
        .prepare(&mut tx, None, &decision, request, 13)
        .unwrap();
    let mut remote = user();
    remote.aliases.insert(address.clone());
    let linked = pending
        .record(
            &mut tx,
            correlation(&pending),
            14,
            Outcome::Confirmed(remote.clone()),
        )
        .unwrap();
    assert_eq!(linked.managed_aliases[&CONSULTING], address);
    let next = rule();
    let retired = Rule::from_config(STAFF, &next, &sources, Default::default());
    let config = config
        .change(&mut tx, Change::Rule(STAFF, next.clone()))
        .unwrap();
    remote.aliases.remove(&address);
    dest.observations.insert(
        EXTERNAL,
        Observation {
            link: linked.link(),
            provider: Provider::User {
                id: &remote.id,
                login: &remote.login,
                display_name: remote.display_name.as_deref(),
                aliases: Some(&remote.aliases),
                active: true,
            },
        },
    );
    let decision = dest
        .evaluate(tx.get_curtime(), [(Person::Committed(&person), &retired)])
        .remove(&EXTERNAL)
        .unwrap();
    assert!(decision.aliases.metadata_only());
    let desired = Desired::Present {
        login: LOGIN.into(),
        display_name: remote.display_name.clone(),
        aliases: Default::default(),
    };
    let current = linked.revise(&mut tx, desired, false).unwrap();
    current
        .reconcile_alias_ownership(&mut tx, &decision, &remote)
        .unwrap();
    let row = load(&mut tx);
    assert!(row.managed_aliases.is_empty());
    assert!(row.claims().any(|(v, _)| v == address));
    assert_eq!(
        blocked_by(&config, &mut tx, &domains(&["example.org"])),
        Ok(kept("consulting.example.org", &[]))
    );
    assert_eq!(row.attempts.len(), 1);
    assert_eq!(row.completed_revision, Some(row.revision));
    assert_eq!(Config::read(&mut tx, DEST).unwrap(), config);
}

#[qs_test]
async fn present_observation_requires_current_linked_evidence(server: &QueryServer) {
    let old = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let pending = prepare(&old, &mut tx);
    let current = old
        .change(&mut tx, Change::Designate(Uuid::new_v4()))
        .unwrap();
    let linked = pending
        .record_recovery(&mut tx, evidence(Some(&user()), 15), 15)
        .unwrap();
    assert_eq!(linked.completed_revision, None);
    let mut evaluation = Evaluation {
        destination: DEST,
        person: SAM,
        rule: STAFF,
        eligibility: Eligibility::Assigned,
        paths: BTreeSet::new(),
        provider_id: Some("opaque:staff"),
        login: Some(LOGIN.into()),
        primary_difference: None,
        display_name: Some("Sam Lee".into()),
        display_ownership: Default::default(),
        aliases: Default::default(),
        warnings: vec![],
        issues: vec![],
        action: Action::NoChange,
    };
    let read = |user, observed_at| LinkedRead { user, observed_at };
    assert!(old
        .observe_present(&mut tx, &linked, &evaluation, read(user(), 16), 16)
        .is_err());
    for bad in [
        read(user(), 14),
        read(user(), 17),
        read(
            User {
                active: Some(false),
                ..user()
            },
            16,
        ),
        read(
            User {
                id: "opaque:other".into(),
                ..user()
            },
            16,
        ),
        read(
            User {
                external_id: None,
                ..user()
            },
            16,
        ),
        read(
            User {
                login: "different@example.org".into(),
                ..user()
            },
            16,
        ),
        read(
            User {
                display_name: None,
                ..user()
            },
            16,
        ),
    ] {
        assert!(current
            .observe_present(&mut tx, &linked, &evaluation, bad, 16)
            .is_err());
    }
    evaluation.eligibility = Eligibility::ConfirmedRemoval;
    assert!(current
        .observe_present(&mut tx, &linked, &evaluation, read(user(), 16), 16)
        .is_err());
    evaluation.eligibility = Eligibility::Assigned;
    assert_eq!(load(&mut tx), linked);
    current
        .observe_present(&mut tx, &linked, &evaluation, read(user(), 16), 16)
        .unwrap();
    let done = load(&mut tx);
    assert_eq!(done.completed_revision, Some(done.revision));
    assert_eq!(done.attempts, linked.attempts);
    assert_eq!(done.first_failure_at, None);
    assert!(current
        .observe_present(&mut tx, &linked, &evaluation, read(user(), 17), 17)
        .is_err());
    tx.commit().unwrap();
}

const INVALID_BINDING_ENDPOINTS: &[(&str, &str)] = &[
    ("https://provider.example.org/scim/v2/", "/scim/v2/"),
    ("https://provider.example.org/scim/..%2Fv2", "/scim/..%2Fv2"),
    (
        "https://provider.example.org/scim/%2e%2fUsers",
        "/scim/%2e%2fUsers",
    ),
    (
        "https://provider.example.org/scim/%2E%2E%5CUsers",
        "/scim/%2E%2E%5CUsers",
    ),
    (
        "https://provider.example.org/scim/v2%2f..%2fadmin",
        "/scim/v2%2f..%2fadmin",
    ),
];

#[test]
fn configuration_endpoints_match_client_binding() {
    let mut mismatches = Vec::new();
    for &(raw, path) in INVALID_BINDING_ENDPOINTS {
        let endpoint = Url::parse(raw).unwrap();
        // These mixed encoded separators/dots survive WHATWG normalization.
        assert_eq!(endpoint.path(), path);
        if validate_endpoint(&endpoint).is_ok() {
            mismatches.push(path);
        }
    }
    assert!(
        mismatches.is_empty(),
        "storage admitted unbindable paths: {mismatches:?}"
    );
    for (raw, path) in [
        ("https://provider.example.org", "/"),
        ("https://provider.example.org/", "/"),
        (ENDPOINT, "/scim/v2"),
        (
            "https://provider.example.org/scim/foo%2Ebar",
            "/scim/foo%2Ebar",
        ),
        ("https://provider.example.org/scim/%2e/v2", "/scim/v2"),
        ("https://provider.example.org/scim/../v2", "/v2"),
    ] {
        let endpoint = Url::parse(raw).unwrap();
        assert_eq!(endpoint.path(), path);
        assert!(validate_endpoint(&endpoint).is_ok());
    }
}

fn bound_record(tx: &mut QueryServerWriteTransaction) -> (Vec<u8>, String) {
    let entry = tx.internal_search_uuid(DEST).unwrap();
    (
        entry
            .get_ava_single_private_binary(Attribute::from(CONFIG))
            .unwrap()
            .to_vec(),
        entry
            .get_ava_single_secret(Attribute::from(CREDENTIAL))
            .unwrap()
            .to_string(),
    )
}

#[qs_test]
async fn rejected_binding_endpoints_leave_records_unchanged(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    let original = bound_record(&mut tx);
    for &(raw, _) in INVALID_BINDING_ENDPOINTS {
        let endpoint = Url::parse(raw).unwrap();
        let id = Uuid::new_v4();
        assert_eq!(
            Config::create(&mut tx, id, endpoint.clone(), AddressPolicy::default()),
            Err(OperationError::InvalidValueState)
        );
        assert!(!tx.internal_exists_uuid(id).unwrap());
        assert_eq!(
            config.change(&mut tx, Change::Endpoint(endpoint)),
            Err(OperationError::InvalidValueState)
        );
        assert!(bound_record(&mut tx) == original);
        assert_eq!(Config::read(&mut tx, DEST).unwrap(), config);
    }
    tx.commit().unwrap();
    let mut read = server.read().await.unwrap();
    let (current, credential) = Config::read_with_credential(&mut read, DEST).unwrap();
    assert_eq!(current, config);
    assert!(credential.is_some_and(|token| token.expose() == TOKEN));
}

#[qs_test]
async fn rejected_binding_tokens_leave_records_unchanged(server: &QueryServer) {
    let config = setup(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let config = config
        .change(&mut tx, Change::Credential(Some(TOKEN.into())))
        .unwrap();
    let original = bound_record(&mut tx);
    for token in [
        "é",
        "synthetic\u{200b}value",
        "🙂",
        "",
        "two words",
        "line\r\nbreak",
    ] {
        assert_eq!(
            config.change(&mut tx, Change::Credential(Some(token.into()))),
            Err(OperationError::InvalidValueState)
        );
        assert!(bound_record(&mut tx) == original);
        assert_eq!(Config::read(&mut tx, DEST).unwrap(), config);
    }
    // Match the client's ASCII-graphic rule without tightening its punctuation.
    let config = config
        .change(
            &mut tx,
            Change::Credential(Some("synthetic-._~+/=!".into())),
        )
        .unwrap();
    tx.commit().unwrap();
    let mut read = server.read().await.unwrap();
    let (current, credential) = Config::read_with_credential(&mut read, DEST).unwrap();
    assert_eq!(current, config);
    assert!(credential.is_some_and(|token| token.expose() == "synthetic-._~+/=!"));
}
