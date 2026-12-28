use super::*;
use fixture::Outage;
use kanidm_proto::scim_outbound::{
    AllowedDomainsBlock, AllowedDomainsChange, AllowedDomainsReview, FailureReason,
};

const STAFF_DOMAIN: &str = "example.org";
const CONSULTING_DOMAIN: &str = "consulting.example.org";
const NEW_DOMAIN: &str = "new.example.org";

async fn config(lab: &Lab) -> Config {
    Config::read(&mut lab.server.read().await.unwrap(), DEST).unwrap()
}

async fn query_domains(
    lab: &Lab,
    actor: &Identity,
    revision: Uuid,
    domains: &[&str],
) -> Result<Reply, OperationError> {
    let mut tx = lab.server.read().await.unwrap();
    admin::query(
        &mut tx,
        actor,
        DEST,
        Query::PreviewAllowedDomains(AllowedDomainsChange {
            revision,
            allowed_domains: domains.iter().map(|domain| (*domain).into()).collect(),
        }),
        duration_from_epoch_now(),
    )
}

pub(super) async fn preview_domains(
    lab: &Lab,
    actor: &Identity,
    revision: Uuid,
    domains: &[&str],
) -> Result<AllowedDomainsReview, OperationError> {
    let reply = query_domains(lab, actor, revision, domains).await?;
    let Reply::AllowedDomainsPreview(review) = reply else {
        panic!("Expected a domain change review, got {reply:?}");
    };
    Ok(review)
}

/// Why there is no review.
pub(super) async fn domains_block(
    lab: &Lab,
    actor: &Identity,
    revision: Uuid,
    domains: &[&str],
) -> AllowedDomainsBlock {
    let reply = query_domains(lab, actor, revision, domains).await;
    let Ok(Reply::AllowedDomainsBlocked(block)) = reply else {
        panic!("Expected a reason without a review, got {reply:?}");
    };
    block
}

pub(super) async fn with_extra_domain(server: &QueryServer) -> Lab {
    let domains = [STAFF_DOMAIN, CONSULTING_DOMAIN, NEW_DOMAIN];
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: domains.map(str::to_owned).into(),
            emails_are_aliases: true,
            ..Behaviour::default()
        },
        routing_policy(&domains),
        ["@example.org", "@consulting.example.org"],
    )
    .await;
    lab.only_staff().await;
    lab.designate_and_activate().await;
    lab
}

#[qs_test]
async fn scim_allowed_domains_edit_preserves_provider_accounts(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    set_staff_alias(server, "alternate@example.org").await;
    let actor = lab.operator().await;
    let settled = BTreeMap::from([
        (STAFF_ID, Status::Settled),
        (CONSULTING_ID, Status::Settled),
    ]);
    assert_eq!(lab.pass().await, settled);
    let staff = lab.row(STAFF_ID).await;
    let consulting = lab.row(CONSULTING_ID).await;
    let provider =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let staff_id = provider_id(&staff);
    let consulting_id = provider_id(&consulting);
    let staff_user = provider.get(&staff_id).await.user.unwrap();
    let consulting_user = provider.get(&consulting_id).await.user.unwrap();
    assert_eq!(staff_user.external_id, Some(STAFF_ID.to_string()));
    assert_eq!(consulting_user.external_id, Some(CONSULTING_ID.to_string()));
    assert!(staff_user.aliases.contains("alternate@example.org"));
    let writes = (lab.forwarded("POST"), lab.forwarded("PATCH"));

    let mut expected = config(&lab).await;
    for domains in [
        &[STAFF_DOMAIN, CONSULTING_DOMAIN, "NEW.Example.ORG"][..],
        &[STAFF_DOMAIN, CONSULTING_DOMAIN],
    ] {
        let staff_before_apply = lab.row(STAFF_ID).await;
        let consulting_before_apply = lab.row(CONSULTING_ID).await;
        let requests = lab.proxy.events().len();
        let review = preview_domains(&lab, &actor, expected.revision, domains)
            .await
            .unwrap();
        assert_eq!(review.actor, actor.get_uuid());
        assert_eq!(review.destination, DEST);
        assert_eq!(review.change.revision, expected.revision);
        let normalized: BTreeSet<_> = domains
            .iter()
            .map(|domain| domain.to_ascii_lowercase())
            .collect();
        assert_eq!(review.change.allowed_domains, normalized);
        assert_eq!(review.previous_domains, expected.policy.allowed_domains);
        assert!(review.blocked_removals.is_empty());
        assert!(review.assignments.is_empty());
        assert_eq!(config(&lab).await, expected);
        assert_eq!(lab.proxy.events().len(), requests);

        let Reply::Applied {
            destination: DEST,
            revision,
        } = lab
            .administer(&actor, Command::ApplyAllowedDomains { review })
            .await
            .unwrap()
        else {
            panic!("Expected domain allowlist to be applied");
        };
        assert_ne!(revision, expected.revision);
        expected.revision = revision;
        expected.policy.allowed_domains = normalized;
        // This also compares the credential binding, writer designation, rules, and approvals.
        assert_eq!(config(&lab).await, expected);
        assert_eq!(lab.row(STAFF_ID).await, staff_before_apply);
        assert_eq!(lab.row(CONSULTING_ID).await, consulting_before_apply);
        assert_eq!(lab.proxy.events().len(), requests);

        assert_eq!(lab.pass().await, settled);
        assert_eq!(provider_id(&lab.row(STAFF_ID).await), staff_id);
        assert_eq!(provider_id(&lab.row(CONSULTING_ID).await), consulting_id);
        assert_eq!(provider.get(&staff_id).await.user.unwrap(), staff_user);
        assert_eq!(
            provider.get(&consulting_id).await.user.unwrap(),
            consulting_user
        );
        assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), writes);
    }
}

#[qs_test]
async fn scim_allowed_domains_add_unblocks_an_existing_mapping(server: &QueryServer) {
    let initial = ["sample.example.org", CONSULTING_DOMAIN];
    let expanded = ["sample.example.org", CONSULTING_DOMAIN, "sam.example.org"];
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: expanded.map(str::to_owned).into(),
            emails_are_aliases: true,
            ..Behaviour::default()
        },
        routing_policy(&initial),
        ["@sample.example.org", "@consulting.example.org"],
    )
    .await;
    lab.only_staff().await;
    let mut staff = config(&lab).await.rules[&STAFF].clone();
    // The rule's validation sample renders staff@sample.example.org. Sam's input
    // renders a different domain that the provider already accepts.
    staff.primary = Mapping::Template("staff@{name|lowercase}.example.org".into());
    let mut tx = write(server).await;
    apply_rule(&mut tx, STAFF, staff);
    tx.commit().unwrap();
    lab.designate_and_activate().await;
    assert!(matches!(
        &lab.pass().await[&STAFF_ID],
        Status::Held(Hold::Issues(issues)) if issues.contains(&Issue::DomainNotAllowed)
    ));
    assert_eq!(lab.forwarded("POST"), 0);
    assert!(lab.row(STAFF_ID).await.is_none());

    let actor = lab.operator().await;
    let before = config(&lab).await;
    let requests = lab.proxy.events().len();
    let review = preview_domains(&lab, &actor, before.revision, &expanded)
        .await
        .unwrap();
    assert!(review.blocked_removals.is_empty());
    let [affected] = review.assignments.as_slice() else {
        panic!("Expected an impact for the held Staff assignment");
    };
    assert_eq!(
        (affected.assignment, affected.person, affected.rule),
        (STAFF_ID, SAM, STAFF)
    );
    assert!(affected.before_issues.contains(&Issue::DomainNotAllowed));
    assert!(!affected.after_issues.contains(&Issue::DomainNotAllowed));
    assert_eq!(config(&lab).await, before);

    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review })
            .await,
        Ok(Reply::Applied {
            destination: DEST,
            ..
        })
    ));
    assert!(lab.row(STAFF_ID).await.is_none());
    assert_eq!(lab.proxy.events().len(), requests);

    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let row = lab.row(STAFF_ID).await;
    let id = provider_id(&row);
    let provider =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let user = provider.get(&id).await.user.unwrap();
    assert_eq!(user.external_id, Some(STAFF_ID.to_string()));
    assert_eq!(user.user_name, "staff@sam.example.org");
    assert_eq!(lab.forwarded("POST"), 1);
}

#[qs_test]
async fn scim_allowed_domains_preview_warns_about_replaced_aliases(server: &QueryServer) {
    let initial = [
        STAFF_DOMAIN,
        CONSULTING_DOMAIN,
        "sample.example.org",
        "sam.example.org",
    ];
    let expanded = [initial.as_slice(), &["samantha.example.org"]].concat();
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: expanded.iter().map(|domain| (*domain).into()).collect(),
            emails_are_aliases: true,
            ..Behaviour::default()
        },
        routing_policy(&initial),
        ["@example.org", "@consulting.example.org"],
    )
    .await;
    lab.only_staff().await;
    let mut staff = staff_rule_with_alias(Mapping::Template(
        "nick@{name|lowercase}.example.org".into(),
    ));
    staff.primary = Mapping::Fixed("sam@example.org".into());
    let existing_alias = "office@example.org";
    staff.aliases.insert(
        Uuid::new_v4(),
        AliasConfig {
            value: Mapping::Fixed(existing_alias.into()),
            required: true,
            sources: None,
        },
    );
    let mut tx = write(server).await;
    apply_rule(&mut tx, STAFF, staff);
    tx.commit().unwrap();
    lab.designate_and_activate().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let original = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(
        original.managed_aliases[&STAFF_GROUP],
        "nick@sam.example.org"
    );

    lab.modify(
        SAM,
        Modify::Set(Attribute::Name, ValueSetIname::new("samantha")),
    )
    .await;
    assert!(matches!(
        &lab.pass().await[&STAFF_ID],
        Status::Held(Hold::Issues(issues)) if issues.contains(&Issue::InvalidAlias)
    ));
    assert_eq!(lab.forwarded("PATCH"), 0);

    let actor = lab.operator().await;
    let before = config(&lab).await;
    let requests = lab.proxy.events().len();
    let review = preview_domains(&lab, &actor, before.revision, &expanded)
        .await
        .unwrap();
    let [affected] = review.assignments.as_slice() else {
        panic!("Expected an impact for the Staff alias");
    };
    assert_eq!(affected.assignment, STAFF_ID);
    assert!(affected.before_issues.contains(&Issue::InvalidAlias));
    assert!(!affected.after_issues.contains(&Issue::InvalidAlias));
    assert_eq!(affected.before_alias_additions, 0);
    assert_eq!(affected.after_alias_additions, 1);
    assert_eq!(affected.possible_alias_removals, 1);
    assert_eq!(config(&lab).await, before);

    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review })
            .await,
        Ok(Reply::Applied {
            destination: DEST,
            ..
        })
    ));
    assert_eq!(lab.proxy.events().len(), requests);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let updated = lab.row(STAFF_ID).await.unwrap();
    let link = updated.link().unwrap();
    assert_eq!(link.provider_id, original.link().unwrap().provider_id);
    assert_eq!(
        link.confirmed_login,
        original.link().unwrap().confirmed_login
    );
    assert_eq!(
        updated.managed_aliases[&STAFF_GROUP],
        "nick@samantha.example.org"
    );
    let provider =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let user = provider.get(link.provider_id).await.user.unwrap();
    assert_eq!(
        user.aliases,
        BTreeSet::from(["nick@samantha.example.org".into(), existing_alias.into()])
    );
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
}

#[qs_test]
async fn scim_allowed_domains_require_complete_evidence_after_an_outage(server: &QueryServer) {
    let retained = [STAFF_DOMAIN, CONSULTING_DOMAIN];
    let lab = with_extra_domain(server).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let preview = || preview_domains(&lab, &actor, revision, &retained);
    let block = || domains_block(&lab, &actor, revision, &retained);
    let original = preview().await.unwrap();
    assert!(original.blocked_removals.is_empty());

    let id = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture
        .set_local_primary_email(&id, "different@example.org");
    let report = lab.writer.reconcile(DEST).await;
    assert!(report.incomplete_addresses);
    assert_eq!(block().await, AllowedDomainsBlock::IncompleteAddresses);

    lab.fixture
        .set_behaviour(|behaviour| behaviour.outage = Outage::Everything);
    assert_eq!(
        lab.writer.reconcile(DEST).await.stopped,
        Some(Stopped::Unavailable)
    );
    assert_eq!(
        lab.status(&actor).await.health.failure.unwrap().reason,
        FailureReason::Unavailable
    );
    assert_eq!(block().await, AllowedDomainsBlock::IncompleteAddresses);
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review: original })
            .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(lab.revision().await, revision);

    lab.leave_staff().await;
    let revision = lab.revision().await;
    let preview = || preview_domains(&lab, &actor, revision, &retained);
    let block = || domains_block(&lab, &actor, revision, &retained);
    lab.fixture.set_local_primary_email(&id, "sam@example.org");
    lab.fixture.set_behaviour(|behaviour| {
        behaviour.outage = Outage::None;
        behaviour.list_fault = Some(ListFault::Malformed);
    });
    let partial = lab.writer.reconcile(DEST).await;
    assert_eq!(partial.assignments[&STAFF_ID], Status::Settled);
    assert!(!partial.complete);
    assert_eq!(block().await, AllowedDomainsBlock::IncompleteAddresses);
    assert_eq!(
        lab.status(&actor).await.health.failure.unwrap().reason,
        FailureReason::IncompleteAddresses
    );
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = None);
    assert!(lab.writer.reconcile(DEST).await.complete);
    assert!(lab.status(&actor).await.health.failure.is_none());
    assert!(preview().await.unwrap().blocked_removals.is_empty());
}

#[qs_test]
async fn scim_allowed_domains_keep_unlinked_accounts_during_an_incomplete_scan(
    server: &QueryServer,
) {
    let retained = [STAFF_DOMAIN, CONSULTING_DOMAIN];
    let lab = with_extra_domain(server).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let preview = || preview_domains(&lab, &actor, revision, &retained);
    let block = || domains_block(&lab, &actor, revision, &retained);
    let orphan = assignment_id(DEST, Uuid::new_v4(), STAFF).to_string();
    lab.fixture
        .add_local_user("orphan@new.example.org", Some(&orphan));
    let linked = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture.add_local_alias(&linked, "office@example.org");
    lab.fixture
        .set_behaviour(|behaviour| behaviour.rejected_read_id = Some(linked));
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, Some(Stopped::CredentialRejected));
    assert_eq!(report.unresolved, 1);
    assert_eq!(lab.status(&actor).await.health.unresolved, 1);
    assert_eq!(block().await, AllowedDomainsBlock::UnlinkedAccounts(1));

    lab.fixture.set_behaviour(|behaviour| {
        behaviour.rejected_read_id = None;
        behaviour.list_fault = Some(ListFault::Malformed);
    });
    assert_eq!(lab.writer.check_destination(DEST).await, Ok(()));
    assert!(!lab.writer.reconcile(DEST).await.complete);
    assert_eq!(lab.status(&actor).await.health.unresolved, 1);
    assert_eq!(block().await, AllowedDomainsBlock::UnlinkedAccounts(1));

    lab.fixture.remove(&orphan);
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = None);
    assert!(lab.writer.reconcile(DEST).await.complete);
    assert_eq!(lab.status(&actor).await.health.unresolved, 0);
    assert!(preview().await.unwrap().blocked_removals.is_empty());
}

#[qs_test]
async fn scim_allowed_domains_keep_incomplete_address_evidence_from_recovery(server: &QueryServer) {
    let lab = with_extra_domain(server).await;
    // A one-User page can hide the recovered User from the inventory without breaking either
    // filtered lookup for it.
    lab.fixture.add_local_user("other@example.org", None);
    lab.proxy.inject(Fault::DelayRequest);
    assert_eq!(lab.pass().await[&STAFF_ID], OUTSTANDING);
    assert_eq!(
        lab.proxy.release_delayed().await,
        hyper::StatusCode::CREATED
    );
    let id = lab.proxy.forwarded_creates()[0]
        .resource_id
        .clone()
        .unwrap();
    lab.fixture
        .set_local_primary_email(&id, "different@example.org");
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::ShortAfter(1)));

    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(provider_id(&lab.row(STAFF_ID).await), id);
    assert!(report.incomplete_read);
    assert!(report.incomplete_addresses);
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    assert_eq!(
        domains_block(&lab, &actor, revision, &[STAFF_DOMAIN, CONSULTING_DOMAIN]).await,
        AllowedDomainsBlock::IncompleteAddresses
    );
}

#[qs_test]
async fn scim_allowed_domains_edit_rechecks_revision_and_authority(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let before = config(&lab).await;
    let domains = [STAFF_DOMAIN, CONSULTING_DOMAIN, NEW_DOMAIN];
    let stale = preview_domains(&lab, &actor, before.revision, &domains)
        .await
        .unwrap();

    lab.administer(
        &actor,
        Command::Reapprove {
            revision: before.revision,
            rule: STAFF,
        },
    )
    .await
    .unwrap();
    let reapproved = config(&lab).await;
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review: stale })
            .await,
        Err(OperationError::InvalidState)
    ));
    assert!(matches!(
        preview_domains(&lab, &actor, before.revision, &domains).await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(config(&lab).await, reapproved);

    let before_membership = preview_domains(&lab, &actor, reapproved.revision, &domains)
        .await
        .unwrap();
    lab.only_staff().await;
    let current = preview_domains(&lab, &actor, reapproved.revision, &domains)
        .await
        .unwrap();
    assert_eq!(before_membership.assignments, current.assignments);
    assert_ne!(before_membership.evidence, current.evidence);
    assert!(matches!(
        lab.administer(
            &actor,
            Command::ApplyAllowedDomains {
                review: before_membership,
            },
        )
        .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(config(&lab).await, reapproved);

    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        lab.administer(
            &readonly,
            Command::ApplyAllowedDomains {
                review: current.clone(),
            },
        )
        .await,
        Err(OperationError::AccessDenied)
    ));
    for (read, write_access) in [
        (READ.to_string(), WRITE.replace("scimoutboundconfigure", "")),
        (READ.to_string(), WRITE.replace("scimoutboundrouting", "")),
        (READ.replace(" name ", " "), WRITE.to_string()),
    ] {
        let mut tx = write(server).await;
        grant(&mut tx, &read, &write_access);
        tx.commit().unwrap();
        assert!(matches!(
            preview_domains(&lab, &actor, reapproved.revision, &domains).await,
            Err(OperationError::AccessDenied)
        ));
        assert!(matches!(
            lab.administer(
                &actor,
                Command::ApplyAllowedDomains {
                    review: current.clone(),
                },
            )
            .await,
            Err(OperationError::AccessDenied)
        ));
        assert_eq!(config(&lab).await, reapproved);
    }
    assert!(lab.row(STAFF_ID).await.is_none());
    assert!(lab.row(CONSULTING_ID).await.is_none());
    assert!(lab.proxy.events().is_empty());
}

#[qs_test]
async fn scim_allowed_domains_review_tracks_rendered_logins(server: &QueryServer) {
    let lab = Lab::start_inactive(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let before = config(&lab).await;
    let domains = [STAFF_DOMAIN, CONSULTING_DOMAIN, NEW_DOMAIN];
    let original = preview_domains(&lab, &actor, before.revision, &domains)
        .await
        .unwrap();

    lab.modify(
        SAM,
        Modify::Set(Attribute::Name, ValueSetIname::new("samantha")),
    )
    .await;
    let renamed = preview_domains(&lab, &actor, before.revision, &domains)
        .await
        .unwrap();
    // The rename changes the rendered logins without changing the visible impact.
    assert_eq!(original.assignments, renamed.assignments);
    assert_ne!(original.evidence, renamed.evidence);
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review: original })
            .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(config(&lab).await, before);

    lab.modify(
        SAM,
        Modify::Set(
            Attribute::Description,
            ValueSetUtf8::new("Synthetic test account".into()),
        ),
    )
    .await;
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review: renamed })
            .await,
        Ok(Reply::Applied {
            destination: DEST,
            ..
        })
    ));
}

#[qs_test]
async fn scim_allowed_domains_preview_reports_uses_and_blocks_removal(server: &QueryServer) {
    let domains = [STAFF_DOMAIN, CONSULTING_DOMAIN, NEW_DOMAIN];
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: domains.map(str::to_owned).into(),
            emails_are_aliases: true,
            ..Behaviour::default()
        },
        routing_policy(&domains),
        ["@example.org", "@consulting.example.org"],
    )
    .await;
    lab.only_staff().await;
    set_staff_alias(server, "alternate@new.example.org").await;
    lab.designate_and_activate().await;
    let actor = lab.operator().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let staff = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(
        staff.managed_aliases[&STAFF_GROUP],
        "alternate@new.example.org"
    );
    assert!(lab.row(CONSULTING_ID).await.is_none());
    let requests = lab.proxy.events().len();

    let before = config(&lab).await;
    let primary = preview_domains(
        &lab,
        &actor,
        before.revision,
        &[CONSULTING_DOMAIN, NEW_DOMAIN],
    )
    .await
    .unwrap();
    assert_eq!(
        primary.blocked_removals,
        [(STAFF_DOMAIN.into(), [STAFF].into())].into()
    );
    let [affected] = primary.assignments.as_slice() else {
        panic!("Expected an impact for the linked Staff account");
    };
    assert_eq!(
        (affected.assignment, affected.person, affected.rule),
        (STAFF_ID, SAM, STAFF)
    );
    assert!(!affected.before_issues.contains(&Issue::DomainNotAllowed));
    assert!(affected.after_issues.contains(&Issue::DomainNotAllowed));
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review: primary })
            .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(config(&lab).await, before);
    assert_eq!(lab.row(STAFF_ID).await, Some(staff));
    assert_eq!(lab.proxy.events().len(), requests);

    // Leaving Staff also removes the alias mapping. The reservation survives a confirmed
    // suspension and the provider's later deletion of the suspended User.
    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let suspended = lab.row(STAFF_ID).await.unwrap();
    assert!(suspended.is_suspended());
    lab.fixture.remove(&STAFF_ID.to_string());
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!(lab.row(STAFF_ID).await, Some(suspended.clone()));
    let saved = config(&lab).await;
    assert!(saved.rules[&STAFF].aliases.is_empty());
    let requests = lab.proxy.events().len();
    let removal = preview_domains(&lab, &actor, saved.revision, &[STAFF_DOMAIN])
        .await
        .unwrap();
    // The saved Consulting rule still names its domain, even without any assigned account.
    assert_eq!(
        removal.blocked_removals,
        [
            (CONSULTING_DOMAIN.into(), [CONSULTING].into()),
            (NEW_DOMAIN.into(), BTreeSet::new()),
        ]
        .into()
    );
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review: removal })
            .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(config(&lab).await, saved);
    assert_eq!(lab.row(STAFF_ID).await, Some(suspended));
    assert!(lab.row(CONSULTING_ID).await.is_none());
    assert_eq!(lab.proxy.events().len(), requests);
}

/// Nobody can see whom the reservation of a deleted person is about. A preview must not tell in which
/// domain it is, and it keeps the address and the suspension without the domain.
async fn deleted_person_is_never_told(server: &QueryServer, policy: AddressPolicy) {
    const ROBIN: Uuid = uuid!("a2b6cc4a-4259-4699-8439-49928631cdd1");
    const NEXT: Uuid = uuid!("a2b6cc4a-4259-4699-8439-49928631cdd2");
    let all = [STAFF_DOMAIN, CONSULTING_DOMAIN, NEW_DOMAIN];
    let is_first = policy.allowed_domains.is_empty();
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: all.map(str::to_owned).into(),
            emails_are_aliases: policy.email_mode == EmailMode::ManagedAliases,
            ..Behaviour::default()
        },
        policy,
        ["@example.org", "@consulting.example.org"],
    )
    .await;
    lab.only_staff().await;
    lab.designate_and_activate().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);

    // The account isn't suspended yet.
    lab.leave_staff().await;
    let mut tx = write(server).await;
    let retired = RuleConfig {
        retired: true,
        ..rule([Source::Group(STAFF_GROUP)], "@example.org")
    };
    apply_rule(&mut tx, STAFF, retired);
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    let actor = lab.operator().await;
    let check = async || {
        let revision = lab.revision().await;
        // Sam only had an address in the first of these.
        for removed in [STAFF_DOMAIN, NEW_DOMAIN] {
            let without = |other: &str| -> Vec<_> {
                let kept = all.into_iter();
                kept.filter(|d| *d != removed && *d != other).collect()
            };
            let review = preview_domains(&lab, &actor, revision, &without(""))
                .await
                .unwrap();
            assert!(review.blocked_removals.is_empty(), "{removed}");
            assert!(review.assignments.is_empty(), "{removed}");
            // The same goes for a list that cannot be saved for another reason.
            let review = preview_domains(&lab, &actor, revision, &without(CONSULTING_DOMAIN))
                .await
                .unwrap();
            assert_eq!(
                review.blocked_removals,
                [(CONSULTING_DOMAIN.into(), [CONSULTING].into())].into(),
                "{removed}"
            );
        }
        revision
    };
    let apply = async |domains: &[&str]| {
        let revision = lab.revision().await;
        let review = preview_domains(&lab, &actor, revision, domains)
            .await
            .unwrap();
        let reply = lab
            .administer(&actor, Command::ApplyAllowedDomains { review })
            .await;
        assert!(matches!(reply, Ok(Reply::Applied { .. })), "{reply:?}");
        assert_eq!(
            config(&lab).await.policy.allowed_domains,
            domains.iter().map(|domain| (*domain).into()).collect()
        );
    };

    check().await;
    apply(&[CONSULTING_DOMAIN, NEW_DOMAIN]).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let suspended = lab.row(STAFF_ID).await.unwrap();
    assert!(suspended.is_suspended());
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));

    purge_sam(server).await;
    apply(&all).await;
    check().await;
    if is_first {
        apply(&[]).await;
        check().await;
        apply(&all).await;
    }

    // Somebody who would get the address is told that it is reserved, whether or not the domain is
    // allowed. So the preview says nothing about it that the caller doesn't know already.
    // The rule is only saved because its sample address is allowed.
    let sample = "sample.org";
    apply(&[CONSULTING_DOMAIN, NEW_DOMAIN, sample]).await;
    let mut tx = write(server).await;
    tx.internal_create(vec![crate::server::access::scim_outbound::person(
        ROBIN, "example",
    )])
    .unwrap();
    let next = RuleConfig {
        primary: Mapping::Template("sam@{name}.org".into()),
        ..rule([Source::Person(ROBIN)], "@example.org")
    };
    apply_rule(&mut tx, NEXT, next);
    tx.commit().unwrap();
    let id = assignment_id(DEST, ROBIN, NEXT);
    let revision = lab.revision().await;
    let all = [STAFF_DOMAIN, CONSULTING_DOMAIN, NEW_DOMAIN, sample];
    let review = preview_domains(&lab, &actor, revision, &all).await.unwrap();
    let [impact] = &review.assignments.into_iter().collect::<Vec<_>>()[..] else {
        panic!("Expected only the new person");
    };
    assert_eq!(impact.assignment, id);
    assert!(impact.before_issues.contains(&Issue::DomainNotAllowed));
    assert!(!impact.after_issues.contains(&Issue::DomainNotAllowed));
    for issues in [&impact.before_issues, &impact.after_issues] {
        assert!(issues.contains(&Issue::ReservedLogin), "{issues:?}");
    }
    let reply = admin::query(
        &mut server.read().await.unwrap(),
        &actor,
        DEST,
        Query::PreviewEnable,
        duration_from_epoch_now(),
    );
    let Ok(Reply::EnablePreview(Some(known))) = reply else {
        panic!("Expected a preview, got {reply:?}");
    };
    assert_eq!(known.accounts[0].assignment, id);
    assert!(known.accounts[0].issues.contains(&Issue::ReservedLogin));

    // Nobody else gets the address after the domain was gone for a while.
    apply(&all).await;
    // The first is for the suspended account, the second for the record.
    let issues = vec![Issue::LoginConflict, Issue::ReservedLogin];
    assert_eq!(lab.pass().await[&id], Status::Held(Hold::Issues(issues)));
    assert_eq!(lab.row(STAFF_ID).await, Some(suspended));
    assert_eq!(lab.forwarded("POST"), 1);
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn scim_allowed_domains_first_list_never_tells_of_a_deleted_person(server: &QueryServer) {
    let policy = AddressPolicy {
        username_format: UsernameFormat::Email,
        ..AddressPolicy::default()
    };
    deleted_person_is_never_told(server, policy).await;
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn scim_allowed_domains_removal_never_tells_of_a_deleted_person(server: &QueryServer) {
    let policy = routing_policy(&[STAFF_DOMAIN, CONSULTING_DOMAIN, NEW_DOMAIN]);
    deleted_person_is_never_told(server, policy).await;
}
