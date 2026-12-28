use super::*;
use kanidm_proto::scim_outbound::{EmailMode, UsernameFormat};
use time::OffsetDateTime;

const DEST: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce05");
const SAM: Uuid = uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d");
const STAFF: Uuid = uuid!("67c8ce9e-3668-4a84-9f9e-7164b0c877db");
const CONSULTING: Uuid = uuid!("aeeb55b3-9dee-4222-8103-1acaf381a4fd");
const STAFF_ID: Uuid = uuid!("0a4550af-9b12-5cc1-841f-60ba20c50cfd");
const CONSULTING_ID: Uuid = uuid!("60d7df29-56a5-58ef-815c-dc27c6bd6563");
const STAFF_GROUP: Uuid = uuid!("98bfa900-bc5e-46ee-b64d-ed3e6caaa4aa");
const CONSULTING_GROUP: Uuid = uuid!("ba8cbd2f-3fa4-4a7f-8414-d9e4cbf64871");
const NOW: Duration = Duration::from_secs(100);
const ABSENT: Observation = Observation {
    link: None,
    provider: Provider::Absent,
};

fn staff() -> Rule<'static> {
    Rule {
        id: STAFF,
        sources: Some(&[Source::Person(SAM), Source::Group(STAFF_GROUP)]),
        approved_primary: Some(Primary::LowercaseName {
            suffix: "@example.org",
        }),
        display_name_approved: true,
        display_mapping: None,
        display_ownership: Default::default(),
        aliases: None,
        restricted: Default::default(),
    }
}

fn consulting() -> Rule<'static> {
    Rule {
        id: CONSULTING,
        sources: Some(&[Source::Group(CONSULTING_GROUP)]),
        approved_primary: Some(Primary::LowercaseName {
            suffix: "@consulting.example.org",
        }),
        ..staff()
    }
}

fn destination() -> Destination<'static> {
    Destination {
        id: DEST,
        policy: AddressPolicy {
            username_format: UsernameFormat::Email,
            allowed_domains: ["example.org".into(), "consulting.example.org".into()].into(),
            email_mode: EmailMode::ManagedAliases,
            one_per_person_per_domain: true,
        },
        observations: BTreeMap::from([(STAFF_ID, ABSENT), (CONSULTING_ID, ABSENT)]),
        claims: Some(&[]),
    }
}

fn linked(id: &'static str, login: &'static str) -> Observation<'static> {
    Observation {
        link: Some(Link {
            provider_id: id,
            confirmed_login: login,
            managed_aliases: None,
        }),
        provider: Provider::User {
            id,
            login,
            display_name: Some("Sam Lee"),
            active: true,
            aliases: None,
        },
    }
}

fn provisioned() -> Destination<'static> {
    Destination {
        observations: BTreeMap::from([
            (STAFF_ID, linked("opaque:staff", "sam@example.org")),
            (
                CONSULTING_ID,
                linked("opaque:consulting", "sam@consulting.example.org"),
            ),
        ]),
        ..destination()
    }
}

fn person(id: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Uuid, Value::Uuid(id)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s("Sam Lee"))
    )
}

fn evaluate_one<'a>(
    dest: &Destination<'a>,
    person: Person<'a>,
    rule: &Rule,
    now: Duration,
) -> Evaluation<'a> {
    dest.evaluate(now, [(person, rule)])
        .remove(&STAFF_ID)
        .expect("Staff assignment")
}

#[test]
fn assignment_vectors() {
    assert_eq!(assignment_id(DEST, SAM, STAFF), STAFF_ID);
    assert_eq!(assignment_id(DEST, SAM, CONSULTING), CONSULTING_ID);
    assert_eq!(
        assignment_id(SAM, DEST, STAFF),
        uuid!("55555d13-8fdd-59b0-be15-afa80abe6bce")
    );
    assert_ne!(assignment_id(CONSULTING, SAM, STAFF), STAFF_ID);
    assert_ne!(assignment_id(DEST, CONSULTING, STAFF), STAFF_ID);
}

#[qs_test]
async fn committed_paths_delegation_and_last_removal(server: &QueryServer) {
    let manager = Uuid::new_v4();
    let nested = Uuid::new_v4();
    let mut write = server.write(duration_from_epoch_now()).await.unwrap();
    write
        .internal_create(vec![
            person(SAM, "sam"),
            person(manager, "manager"),
            entry_init!(
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("staff_access")),
                (Attribute::Uuid, Value::Uuid(STAFF_GROUP)),
                (Attribute::Member, Value::ReferN(SAM))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("contractors")),
                (Attribute::Uuid, Value::Uuid(nested)),
                (Attribute::Member, Value::ReferN(SAM))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("consulting_access")),
                (Attribute::Uuid, Value::Uuid(CONSULTING_GROUP)),
                (Attribute::EntryManagedBy, Value::Refer(manager))
            ),
        ])
        .unwrap();
    write.commit().unwrap();

    let mut write = server.write(duration_from_epoch_now()).await.unwrap();
    let manager = write.internal_search_uuid(manager).unwrap();
    let manager = Identity::from_impersonate_entry_readwrite(manager);
    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(CONSULTING_GROUP)));
    let add_nested = modlist!([m_pres(Attribute::Member, &Value::ReferN(nested))]);
    write
        .impersonate_modify(&filter, &filter, &add_nested, &manager)
        .unwrap();
    write.commit().unwrap();

    let mut read = server.read().await.unwrap();
    let entry = read.internal_search_uuid(SAM).unwrap();
    assert!(!entry.attribute_equality(
        Attribute::DirectMemberOf,
        &PartialValue::Refer(CONSULTING_GROUP)
    ));
    let sam = Person::Committed(&entry);
    let mut first = staff();
    let second = consulting();
    let dest = destination();
    let results = dest.evaluate(NOW, [(sam, &first), (sam, &second)]);
    assert_eq!(results.len(), 2);
    let a = results.get(&STAFF_ID).unwrap();
    let b = results.get(&CONSULTING_ID).unwrap();
    assert_eq!(
        a.paths,
        BTreeSet::from([Source::Person(SAM), Source::Group(STAFF_GROUP)])
    );
    assert_eq!(b.paths, BTreeSet::from([Source::Group(CONSULTING_GROUP)]));
    assert_eq!(a.login.as_deref(), Some("sam@example.org"));
    assert_eq!(b.login.as_deref(), Some("sam@consulting.example.org"));
    assert!(results
        .values()
        .all(|r| r.action == Action::Create && r.provider_id.is_none()));
    assert_eq!(results, dest.evaluate(NOW, [(sam, &second), (sam, &first)]));
    assert!(dest.observations.values().all(|obs| obs.link.is_none()));
    assert_eq!(entry, read.internal_search_uuid(SAM).unwrap());
    drop(read);

    first.sources = Some(&[Source::Group(STAFF_GROUP), Source::Person(SAM)]);
    assert_eq!(evaluate_one(&dest, sam, &first, NOW), *a);
    first.sources = Some(&[Source::Group(STAFF_GROUP)]);
    let dest = provisioned();
    let remaining = evaluate_one(&dest, sam, &first, NOW);
    assert_eq!(
        remaining.paths,
        BTreeSet::from([Source::Group(STAFF_GROUP)])
    );
    assert_eq!(remaining.action, Action::NoChange);

    let mut write = server.write(duration_from_epoch_now()).await.unwrap();
    write
        .internal_modify_uuid(STAFF_GROUP, &modlist!([m_purge(Attribute::Member)]))
        .unwrap();
    write.commit().unwrap();
    let entry = server
        .read()
        .await
        .unwrap()
        .internal_search_uuid(SAM)
        .unwrap();
    let sam = Person::Committed(&entry);
    let results = dest.evaluate(NOW, [(sam, &first), (sam, &second)]);
    assert_eq!(results.get(&STAFF_ID).unwrap().action, Action::Suspend);
    assert_eq!(
        results.get(&CONSULTING_ID).unwrap().action,
        Action::NoChange
    );
}

#[test]
fn validity_uses_the_clock_without_a_write() {
    let mut entry = person(SAM, "sam");
    for (attr, seconds) in [
        (Attribute::AccountValidFrom, 99),
        (Attribute::AccountExpire, 100),
    ] {
        entry.add_ava(
            attr,
            Value::DateTime(OffsetDateTime::from_unix_timestamp(seconds).unwrap()),
        );
    }
    let entry = entry.into_sealed_committed();
    let sam = Person::Committed(&entry);
    let dest = provisioned();
    for seconds in [99, 100] {
        assert_eq!(
            evaluate_one(&dest, sam, &staff(), Duration::from_secs(seconds)).action,
            Action::NoChange
        );
    }
    for seconds in [98, 101] {
        let result = evaluate_one(&dest, sam, &staff(), Duration::from_secs(seconds));
        assert_eq!(result.eligibility, Eligibility::ConfirmedRemoval);
        assert_eq!(result.action, Action::Suspend);
    }
}

#[qs_test]
async fn dynamic_group_and_immutable_login_after_rename(server: &QueryServer) {
    let mut write = server.write(duration_from_epoch_now()).await.unwrap();
    write.internal_create(vec![person(SAM, "sam")]).unwrap();
    write
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("dynamic_staff")),
            (Attribute::Uuid, Value::Uuid(STAFF_GROUP)),
            (
                Attribute::DynGroupFilter,
                Value::JsonFilt(ProtoFilter::Eq(Attribute::Name.to_string(), "sam".into()))
            )
        )])
        .unwrap();
    write.commit().unwrap();

    let dest = provisioned();
    let rule = staff();
    let entry = server
        .read()
        .await
        .unwrap()
        .internal_search_uuid(SAM)
        .unwrap();
    let initial = evaluate_one(&dest, Person::Committed(&entry), &rule, NOW);
    assert_eq!(initial.paths.len(), 2);
    assert_eq!(initial.action, Action::NoChange);

    let mut write = server.write(duration_from_epoch_now()).await.unwrap();
    write
        .internal_modify_uuid(
            STAFF_GROUP,
            &modlist!([
                m_purge(Attribute::Name),
                m_pres(Attribute::Name, &Value::new_iname("renamed_staff"))
            ]),
        )
        .unwrap();
    write
        .internal_modify_uuid(
            SAM,
            &modlist!([
                m_purge(Attribute::Name),
                m_pres(Attribute::Name, &Value::new_iname("slee"))
            ]),
        )
        .unwrap();
    write.commit().unwrap();

    let entry = server
        .read()
        .await
        .unwrap()
        .internal_search_uuid(SAM)
        .unwrap();
    let renamed = evaluate_one(&dest, Person::Committed(&entry), &rule, NOW);
    assert_eq!(renamed.paths, BTreeSet::from([Source::Person(SAM)]));
    assert_eq!(renamed.login, initial.login);
    assert_eq!(renamed.provider_id, initial.provider_id);
    assert_eq!(
        renamed.primary_difference.as_deref(),
        Some("slee@example.org")
    );
    assert_eq!(renamed.action, Action::NoChange);

    let mut write = server.write(duration_from_epoch_now()).await.unwrap();
    write
        .internal_modify_uuid(
            SAM,
            &modlist!([
                m_purge(Attribute::DisplayName),
                m_pres(Attribute::DisplayName, &Value::new_utf8s("Sam {Smith}"))
            ]),
        )
        .unwrap();
    write.commit().unwrap();
    let entry = server
        .read()
        .await
        .unwrap()
        .internal_search_uuid(SAM)
        .unwrap();
    let renamed = evaluate_one(&dest, Person::Committed(&entry), &rule, NOW);
    assert_eq!(renamed.login, initial.login);
    assert_eq!(renamed.provider_id, initial.provider_id);
    assert_eq!(renamed.action, Action::UpdateDisplayName);
    assert_eq!(renamed.display_name.as_deref(), Some("Sam {Smith}"));
}

#[test]
fn missing_or_unauthorised_is_not_removal() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut rule = staff();
    let dest = provisioned();
    let missing = evaluate_one(&dest, Person::Unknown(SAM), &rule, NOW);
    assert_eq!(missing.eligibility, Eligibility::Unknown);
    assert_eq!(missing.action, Action::Hold);
    assert_eq!(missing.issues, [Issue::UnknownPerson]);
    rule.sources = None;
    let partial = evaluate_one(&dest, sam, &rule, NOW);
    assert_eq!(partial.eligibility, Eligibility::Unknown);
    assert_eq!(partial.action, Action::Hold);
    assert_eq!(partial.issues, [Issue::UnknownScope]);

    let mut entry = person(SAM, "sam");
    entry.remove_ava(Attribute::Name);
    entry.remove_ava(Attribute::DisplayName);
    let entry = entry.into_sealed_committed();
    let mut rule = staff();
    for dest in [destination(), provisioned()] {
        let missing = evaluate_one(&dest, Person::Committed(&entry), &rule, NOW);
        assert_eq!(missing.action, Action::Hold);
        assert_eq!(
            missing.issues,
            [Issue::MissingName, Issue::MissingDisplayName]
        );
    }
    rule.approved_primary = None;
    let result = evaluate_one(&destination(), sam, &rule, NOW);
    assert_eq!(result.action, Action::Hold);
    assert_eq!(result.issues, [Issue::UnapprovedPrimary]);
    assert_eq!(result.login, None);
    rule.display_name_approved = false;
    let result = evaluate_one(&dest, sam, &rule, NOW);
    assert_eq!(
        result.issues,
        [Issue::UnapprovedPrimary, Issue::UnapprovedDisplayName]
    );
    assert_eq!(result.display_name, None);
    assert_eq!(result.action, Action::Hold);
}

#[test]
fn alias_grant_alone_never_qualifies_or_prevents_suspension() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let rule = Rule {
        sources: Some(&[]),
        approved_primary: None,
        ..staff()
    };
    let mut dest = destination();
    dest.claims = Some(&[("sam@consulting.example.org", Claim::Alias)]);
    let result = evaluate_one(&dest, sam, &rule, NOW);
    assert_eq!(result.eligibility, Eligibility::ConfirmedRemoval);
    assert_eq!(result.action, Action::NoChange);
    let mut dest = provisioned();
    dest.claims = None;
    assert_eq!(evaluate_one(&dest, sam, &rule, NOW).action, Action::Suspend);
}

#[test]
fn primary_format_and_allowed_domains() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut dest = destination();
    for (address, issue) in [
        ("", Issue::InvalidPrimary),
        ("sam", Issue::InvalidPrimary),
        ("sam..lee@example.org", Issue::InvalidPrimary),
        ("sam lee@example.org", Issue::InvalidPrimary),
        ("sam@example.org.evil", Issue::DomainNotAllowed),
    ] {
        let rule = Rule {
            approved_primary: Some(Primary::Fixed(address)),
            ..staff()
        };
        let result = evaluate_one(&dest, sam, &rule, NOW);
        assert_eq!(result.action, Action::Hold);
        assert_eq!(result.issues, [issue]);
    }

    dest.policy = AddressPolicy::default();
    let non_mail = Rule {
        approved_primary: Some(Primary::LowercaseName { suffix: "" }),
        ..staff()
    };
    let result = evaluate_one(&dest, sam, &non_mail, NOW);
    assert_eq!(result.login.as_deref(), Some("sam"));
    assert_eq!(result.action, Action::Create);
}

#[test]
fn domain_cap_is_independent_of_email_mode() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut dest = destination();
    let first = staff();
    let second = Rule {
        sources: first.sources,
        approved_primary: Some(Primary::Fixed("another@EXAMPLE.ORG")),
        ..consulting()
    };
    let batch = [(sam, &first), (sam, &second)];
    let allowed_domains = std::mem::take(&mut dest.policy.allowed_domains);
    for mode in [EmailMode::Contacts, EmailMode::ManagedAliases] {
        dest.policy.email_mode = mode;
        if mode == EmailMode::ManagedAliases {
            dest.policy.allowed_domains.clone_from(&allowed_domains);
        }
        dest.policy.one_per_person_per_domain = true;
        for result in dest.evaluate(NOW, batch).values() {
            assert_eq!(result.action, Action::Hold);
            assert_eq!(result.issues, [Issue::DomainConflict]);
        }
        dest.policy.one_per_person_per_domain = false;
        for result in dest.evaluate(NOW, batch).values() {
            assert_eq!(result.action, Action::Create);
            assert!(result.issues.is_empty());
        }
    }
}

#[test]
fn email_contacts_do_not_manage_or_claim_aliases() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut dest = destination();
    dest.policy = AddressPolicy {
        username_format: UsernameFormat::Email,
        ..AddressPolicy::default()
    };
    let rule = Rule {
        approved_primary: Some(Primary::Fixed("sam@any.example")),
        ..staff()
    };
    let claims = [("sam@any.example", Claim::ProviderAlias("contact-owner"))];
    dest.claims = Some(&claims);
    assert_eq!(evaluate_one(&dest, sam, &rule, NOW).action, Action::Create);

    let aliases = [(STAFF_GROUP, alias(true, "staff@any.example"))].into();
    let with_alias = Rule {
        aliases: Some(&aliases),
        ..rule
    };
    let rejected = evaluate_one(&dest, sam, &with_alias, NOW);
    assert_eq!(rejected.action, Action::Hold);
    assert_eq!(rejected.issues, [Issue::InvalidAlias]);
    assert_eq!(rejected.aliases, AliasPlan::default());

    dest.policy.email_mode = EmailMode::ManagedAliases;
    dest.claims = Some(&[]);
    assert_eq!(
        evaluate_one(&dest, sam, &with_alias, NOW).issues,
        [Issue::DomainNotAllowed, Issue::InvalidAlias]
    );
    dest.policy.allowed_domains = ["ANY.EXAMPLE".into()].into();
    dest.claims = Some(&claims);
    assert_eq!(
        evaluate_one(&dest, sam, &with_alias, NOW).issues,
        [Issue::AliasConflict]
    );
    dest.claims = Some(&[]);
    let routed = evaluate_one(&dest, sam, &with_alias, NOW);
    assert_eq!(routed.action, Action::Create);
    assert_eq!(
        routed.aliases.add,
        BTreeSet::from(["staff@any.example".to_string()])
    );
}

#[test]
fn invalid_policy_holds_assigned_writes_and_allows_verified_suspension() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut dest = provisioned();
    let removed = Rule {
        sources: Some(&[]),
        ..staff()
    };
    for (policy, issue) in [
        (
            AddressPolicy {
                username_format: UsernameFormat::Email,
                email_mode: EmailMode::ManagedAliases,
                ..AddressPolicy::default()
            },
            Issue::DomainNotAllowed,
        ),
        (
            AddressPolicy {
                one_per_person_per_domain: true,
                ..AddressPolicy::default()
            },
            Issue::InvalidPrimary,
        ),
    ] {
        dest.policy = policy;
        let assigned = evaluate_one(&dest, sam, &staff(), NOW);
        assert_eq!(assigned.action, Action::Hold);
        assert_eq!(assigned.issues, [issue]);
        assert_eq!(
            evaluate_one(&dest, sam, &removed, NOW).action,
            Action::Suspend
        );
    }
}

#[test]
fn competing_people_and_rules_block_all_claimants() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let other = person(CONSULTING, "other").into_sealed_committed();
    let mut dest = destination();
    dest.observations
        .insert(assignment_id(DEST, CONSULTING, CONSULTING), ABSENT);
    let first = staff();
    let second = Rule {
        sources: Some(&[Source::Person(SAM), Source::Person(CONSULTING)]),
        approved_primary: Some(Primary::Fixed("SAM@EXAMPLE.ORG")),
        ..consulting()
    };
    for competitor in [sam, Person::Committed(&other)] {
        let results = dest.evaluate(NOW, [(sam, &first), (competitor, &second)]);
        assert_eq!(results.len(), 2);
        for result in results.values() {
            assert_eq!(result.action, Action::Hold);
            assert!(result.issues.contains(&Issue::LoginConflict));
        }
    }
}

#[test]
fn alias_reservation_and_provider_conflicts_are_local() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let first = staff();
    let second = Rule {
        sources: first.sources,
        ..consulting()
    };
    for (claim, issue) in [
        (Claim::Alias, Issue::AliasConflict),
        (
            Claim::Reservation(Some(CONSULTING_ID)),
            Issue::ReservedLogin,
        ),
        (Claim::Reservation(None), Issue::ReservedLogin),
        (Claim::ProviderLogin("finance-group"), Issue::LoginConflict),
    ] {
        let claims = [("SAM@example.org", claim)];
        let dest = Destination {
            claims: Some(&claims),
            ..destination()
        };
        let results = dest.evaluate(NOW, [(sam, &first), (sam, &second)]);
        let result = results.get(&STAFF_ID).unwrap();
        assert_eq!(result.action, Action::Hold);
        assert_eq!(result.issues, [issue]);
        assert_eq!(results.get(&CONSULTING_ID).unwrap().action, Action::Create);
    }
    let mut dest = destination();
    dest.claims = Some(&[("sam@example.org", Claim::Reservation(Some(STAFF_ID)))]);
    assert_eq!(evaluate_one(&dest, sam, &first, NOW).action, Action::Create);
    dest.claims = None;
    let result = evaluate_one(&dest, sam, &first, NOW);
    assert_eq!(result.action, Action::Hold);
    assert_eq!(result.issues, [Issue::UnknownClaims]);
}

#[test]
fn incomplete_ambiguous_missing_and_disputed_provider_evidence() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let rule = staff();
    let mut dest = provisioned();
    for (provider, issue) in [
        (Provider::Incomplete, Issue::IncompleteProvider),
        (Provider::Uncertain, Issue::UnverifiedOwnership),
        (Provider::Absent, Issue::MissingLinkedUser),
        (Provider::AbsentAfterSuspension, Issue::MissingLinkedUser),
        (
            linked("opaque:staff", "changed@example.org").provider,
            Issue::DisputedLogin,
        ),
        (
            linked("unrelated", "sam@example.org").provider,
            Issue::UnverifiedOwnership,
        ),
    ] {
        dest.observations.get_mut(&STAFF_ID).unwrap().provider = provider;
        let result = evaluate_one(&dest, sam, &rule, NOW);
        assert_eq!(result.action, Action::Hold);
        assert!(result.issues.contains(&issue));
        assert_eq!(result.provider_id, Some("opaque:staff"));
        assert_eq!(result.login.as_deref(), Some("sam@example.org"));
    }
    let mut dest = destination();
    for provider in [
        Provider::Incomplete,
        Provider::Uncertain,
        linked("other", "sam@example.org").provider,
    ] {
        dest.observations.get_mut(&STAFF_ID).unwrap().provider = provider;
        let result = evaluate_one(&dest, sam, &rule, NOW);
        assert_eq!(result.action, Action::Hold);
        assert_eq!(result.provider_id, None);
    }
    dest.observations.clear();
    assert_eq!(evaluate_one(&dest, sam, &rule, NOW).action, Action::Hold);
}

#[test]
fn do_not_lift_a_provider_suspension() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let mut dest = provisioned();
    dest.observations.get_mut(&STAFF_ID).unwrap().provider = Provider::User {
        id: "opaque:staff",
        login: "sam@example.org",
        display_name: None,
        active: false,
        aliases: None,
    };
    let sam = Person::Committed(&entry);
    assert_eq!(
        evaluate_one(&dest, sam, &staff(), NOW).action,
        Action::PendingReinstatement
    );
    let removed = Rule {
        sources: Some(&[]),
        ..staff()
    };
    assert_eq!(
        evaluate_one(&dest, sam, &removed, NOW).action,
        Action::NoChange
    );
}

#[test]
fn overlapping_links_cannot_suspend_another_assignment() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let mut dest = provisioned();
    dest.observations
        .insert(CONSULTING_ID, linked("opaque:staff", "sam@example.org"));
    let removed = Rule {
        sources: Some(&[]),
        ..staff()
    };
    let result = evaluate_one(&dest, Person::Committed(&entry), &removed, NOW);
    assert_eq!(result.eligibility, Eligibility::ConfirmedRemoval);
    assert_eq!(result.action, Action::Hold);
    assert_eq!(result.issues, [Issue::UnverifiedOwnership]);
}

#[test]
fn disputed_login_does_not_block_suspension_by_verified_id() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let removed = Rule {
        sources: Some(&[]),
        ..staff()
    };
    let mut dest = provisioned();
    for (id, expected) in [("another", Action::Hold), ("opaque:staff", Action::Suspend)] {
        dest.observations.get_mut(&STAFF_ID).unwrap().provider =
            linked(id, "changed@example.org").provider;
        let result = evaluate_one(&dest, sam, &removed, NOW);
        assert_eq!(result.action, expected);
        assert_eq!(result.login.as_deref(), Some("sam@example.org"));
        if expected == Action::Suspend {
            assert_eq!(result.issues, [Issue::DisputedLogin]);
        }
    }
}

#[test]
fn case_only_login_change_preserves_the_confirmed_spelling() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let mut dest = provisioned();
    dest.observations.get_mut(&STAFF_ID).unwrap().provider =
        linked("opaque:staff", "Sam@Example.org").provider;
    let result = evaluate_one(&dest, Person::Committed(&entry), &staff(), NOW);
    assert_eq!(result.action, Action::NoChange);
    assert!(result.issues.is_empty());
    assert_eq!(result.login.as_deref(), Some("sam@example.org"));
}

#[test]
fn retained_link_still_counts_toward_the_domain_cap() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut dest = provisioned();
    dest.observations.insert(CONSULTING_ID, ABSENT);
    let second = Rule {
        sources: Some(&[Source::Person(SAM)]),
        approved_primary: Some(Primary::Fixed("other@example.org")),
        ..consulting()
    };
    for (sources, action) in [(None, Action::Hold), (Some([].as_slice()), Action::Suspend)] {
        let first = Rule { sources, ..staff() };
        let results = dest.evaluate(NOW, [(sam, &first), (sam, &second)]);
        assert_eq!(results[&STAFF_ID].action, action);
        assert_eq!(results[&CONSULTING_ID].action, Action::Hold);
        assert_eq!(results[&CONSULTING_ID].issues, [Issue::DomainConflict]);
    }
}

#[test]
fn claim_order_does_not_change_explanations() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut dest = destination();
    let alias = ("sam@example.org", Claim::Alias);
    let reserved = ("sam@example.org", Claim::Reservation(None));
    let forward = [alias, reserved, alias];
    let reverse = [reserved, alias];
    dest.claims = Some(&forward);
    let result = evaluate_one(&dest, sam, &staff(), NOW);
    dest.claims = Some(&reverse);
    assert_eq!(result, evaluate_one(&dest, sam, &staff(), NOW));
    assert_eq!(result.issues.len(), 2);
}

#[test]
fn recycle_and_tombstone_suspend_both_links_without_membership() {
    let mut recycled = person(SAM, "sam");
    recycled.add_ava(Attribute::Class, EntryClass::Recycled.into());
    let tombstone = entry_init!(
        (Attribute::Uuid, Value::Uuid(SAM)),
        (Attribute::Class, EntryClass::Tombstone.to_value())
    );
    for entry in [recycled, tombstone] {
        let entry = entry.into_sealed_committed();
        let sam = Person::Committed(&entry);
        let results = provisioned().evaluate(NOW, [(sam, &staff()), (sam, &consulting())]);
        for id in [STAFF_ID, CONSULTING_ID] {
            assert_eq!(results[&id].eligibility, Eligibility::ConfirmedRemoval);
            assert_eq!(results[&id].action, Action::Suspend);
        }
        for (provider, action) in [
            (Provider::Absent, Action::Hold),
            (Provider::AbsentAfterSuspension, Action::NoChange),
        ] {
            let mut dest = provisioned();
            dest.observations.get_mut(&STAFF_ID).unwrap().provider = provider;
            assert_eq!(evaluate_one(&dest, sam, &staff(), NOW).action, action);
        }
    }
}

#[test]
fn invalid_new_primary_holds_profile_update_without_replacing_login() {
    let entry = person(SAM, "renamed").into_sealed_committed();
    let rule = Rule {
        approved_primary: Some(Primary::Fixed("bad value")),
        ..staff()
    };
    let result = evaluate_one(&provisioned(), Person::Committed(&entry), &rule, NOW);
    assert_eq!(result.action, Action::Hold);
    assert_eq!(result.issues, [Issue::InvalidPrimary]);
    assert_eq!(result.login.as_deref(), Some("sam@example.org"));
    assert_eq!(result.primary_difference.as_deref(), Some("bad value"));
}

#[test]
fn invalid_confirmed_login_does_not_free_the_mailbox_domain() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let mut dest = destination();
    dest.observations
        .insert(STAFF_ID, linked("opaque:staff", "sam..lee@example.org"));
    let second = Rule {
        sources: Some(&[Source::Person(SAM)]),
        approved_primary: Some(Primary::Fixed("other@example.org")),
        ..consulting()
    };
    let results = dest.evaluate(NOW, [(sam, &staff()), (sam, &second)]);
    assert!(results[&STAFF_ID].issues.contains(&Issue::InvalidPrimary));
    assert_eq!(results[&STAFF_ID].action, Action::Hold);
    assert_eq!(results[&CONSULTING_ID].action, Action::Hold);
    assert_eq!(results[&CONSULTING_ID].issues, [Issue::DomainConflict]);
}

#[test]
fn mapping_language_preserves_literals_and_rejects_unapproved_fields() {
    let render = |template| {
        mapping::render(
            Primary::Template(template),
            mapping::MappingKind::Display,
            |attr| match attr {
                Attribute::DisplayName => Ok("Straße\u{2003} {name}"),
                Attribute::Name => Ok("Sam"),
                _ => Err(Issue::InvalidMapping),
            },
        )
    };
    assert_eq!(
        render("Staff-{displayname|remove_whitespace|uppercase|lowercase}-{name}").unwrap(),
        "Staff-strasse{name}-Sam"
    );
    assert_eq!(render("{displayname}").unwrap(), "Straße\u{2003} {name}");
    for template in [
        "{",
        "}",
        "{}",
        "{{name}}",
        "{name|trim}",
        "{name|}",
        "{mail}",
        "{active}",
        "{id}",
        "{externalId}",
        "{name}foo}",
    ] {
        assert_eq!(render(template), Err(Issue::InvalidMapping));
    }
}

fn alias(required: bool, value: &str) -> AliasConfig {
    AliasConfig {
        required,
        value: Mapping::Template(value.into()),
        sources: None,
    }
}

#[test]
fn uuid_placeholder_is_alias_only() {
    let value = "staff-{uuid}-{name|lowercase}@example.org";
    let uuid = "4ad544d0-46bb-4a62-82cb-1bc68bb9c27d";
    let rendered = mapping::render(
        Primary::Template(value),
        mapping::MappingKind::Alias,
        |attr| match attr {
            Attribute::Uuid => Ok(uuid),
            Attribute::Name => Ok("Sam"),
            _ => Err(Issue::InvalidMapping),
        },
    );
    assert_eq!(rendered.unwrap(), format!("staff-{uuid}-sam@example.org"));

    for (kind, template) in [
        (mapping::MappingKind::Primary, value),
        (mapping::MappingKind::Display, value),
        (mapping::MappingKind::Alias, "{uuid|uppercase}@example.org"),
        (mapping::MappingKind::Alias, "{uuid|lowercase}@example.org"),
        (
            mapping::MappingKind::Alias,
            "{uuid|remove_whitespace}@example.org",
        ),
        (mapping::MappingKind::Alias, "{UUID}@example.org"),
    ] {
        assert_eq!(
            mapping::render(Primary::Template(template), kind, |_| Ok(uuid)),
            Err(Issue::InvalidMapping),
        );
    }
}

#[test]
fn uuid_alias_validation_requires_managed_aliases_and_counts_canonical_length() {
    let mut rule = RuleConfig {
        name: None,
        sources: BTreeSet::new(),
        primary: Mapping::Fixed("sam@example.org".into()),
        display_name: true,
        display_mapping: None,
        display_ownership: DisplayOwnership::default(),
        aliases: BTreeMap::from([(
            STAFF_GROUP,
            alias(true, &format!("{}{{uuid}}@example.org", "x".repeat(28))),
        )]),
        retired: false,
    };
    let mut dest = destination();
    dest.policy.email_mode = EmailMode::Contacts;
    assert_eq!(
        mapping::validate(&rule, &dest.policy),
        Err(Issue::InvalidAlias)
    );
    dest.policy.email_mode = EmailMode::ManagedAliases;
    assert_eq!(mapping::validate(&rule, &dest.policy), Ok(()));
    rule.aliases.get_mut(&STAFF_GROUP).unwrap().value =
        Mapping::Template(format!("{}{{uuid}}@example.org", "x".repeat(29)));
    assert_eq!(
        mapping::validate(&rule, &dest.policy),
        Err(Issue::InvalidAlias)
    );
}

#[test]
fn optional_alias_survives_missing_source_but_not_end_of_grant() {
    let mut entry = person(SAM, "sam");
    entry.remove_ava(Attribute::DisplayName);
    let entry = entry.into_sealed_committed();
    let sam = Person::Committed(&entry);
    let display = Mapping::Fixed("Staff".into());
    let aliases = BTreeMap::from([(
        STAFF_GROUP,
        alias(
            false,
            "{displayname|remove_whitespace|lowercase}@consulting.example.org",
        ),
    )]);
    let mut rule = Rule {
        aliases: Some(&aliases),
        display_mapping: Some(&display),
        ..staff()
    };
    let absent = evaluate_one(&destination(), sam, &rule, NOW);
    assert_eq!(absent.action, Action::Create);
    assert_eq!(absent.warnings, [Issue::MissingOptionalAlias]);
    assert!(absent.aliases.add.is_empty());

    let old = "samlee@consulting.example.org".to_string();
    let managed = BTreeMap::from([(STAFF_GROUP, old.clone())]);
    let observed = BTreeSet::from([old.clone(), "local@example.org".into()]);
    let mut dest = provisioned();
    let obs = dest.observations.get_mut(&STAFF_ID).unwrap();
    obs.link.as_mut().unwrap().managed_aliases = Some(&managed);
    if let Provider::User { aliases, .. } = &mut obs.provider {
        *aliases = Some(&observed);
    }
    let updated = evaluate_one(&dest, sam, &rule, NOW);
    assert_eq!(updated.action, Action::UpdateDisplayName);
    assert_eq!(updated.aliases.desired, managed);
    assert!(!updated.aliases.changed());

    let mut required = aliases.clone();
    required.get_mut(&STAFF_GROUP).unwrap().required = true;
    rule.aliases = Some(&required);
    for d in [&dest, &destination()] {
        let result = evaluate_one(d, sam, &rule, NOW);
        assert_eq!(result.action, Action::Hold);
        assert_eq!(result.issues, [Issue::MissingRequiredAlias]);
    }
    rule.sources = Some(&[]);
    assert_eq!(evaluate_one(&dest, sam, &rule, NOW).action, Action::Suspend);
    let mut ineligible = required.clone();
    ineligible.get_mut(&STAFF_GROUP).unwrap().sources = Some(BTreeSet::new());
    rule.sources = staff().sources;
    rule.aliases = Some(&ineligible);
    let removed = evaluate_one(&dest, sam, &rule, NOW);
    assert_eq!(removed.action, Action::UpdateAliases);
    assert_eq!(removed.aliases.remove, BTreeSet::from([old]));
    assert!(removed.issues.is_empty());
}

#[test]
fn transformed_alias_conflict_reservations_and_self_edit_revalidation() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let second = person(CONSULTING, "robin").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let aliases = BTreeMap::from([(
        STAFF_GROUP,
        alias(
            false,
            "{displayname|remove_whitespace|lowercase}@consulting.example.org",
        ),
    )]);
    let mut rule = Rule {
        aliases: Some(&aliases),
        sources: Some(&[Source::Person(SAM), Source::Person(CONSULTING)]),
        ..staff()
    };
    let mut dest = destination();
    dest.observations
        .insert(assignment_id(DEST, CONSULTING, STAFF), ABSENT);
    let results = dest.evaluate(NOW, [(sam, &rule), (Person::Committed(&second), &rule)]);
    assert!(results
        .values()
        .all(|row| row.action == Action::Hold && row.issues == [Issue::AliasConflict]));
    let address = "samlee@consulting.example.org";
    let created = evaluate_one(&dest, sam, &rule, NOW);
    assert_eq!(created.action, Action::Create);
    assert!(created.aliases.add.contains(address));
    for claim in [
        Claim::Reservation(None),
        Claim::Reservation(Some(STAFF_ID)),
        Claim::ProviderAlias("another"),
        Claim::AliasReservation(CONSULTING_ID),
    ] {
        let claims = [(address, claim)];
        let d = Destination {
            claims: Some(&claims),
            ..destination()
        };
        assert_eq!(evaluate_one(&d, sam, &rule, NOW).action, Action::Hold);
    }
    rule.restricted.display_name = true;
    assert_eq!(
        evaluate_one(&dest, sam, &rule, NOW).issues,
        [Issue::UnapprovedRouting]
    );
}

#[test]
fn display_ownership_controls_create_and_drift() {
    let entry = person(SAM, "sam").into_sealed_committed();
    let sam = Person::Committed(&entry);
    let display = Mapping::Template("{name|uppercase}".into());
    for (policy, expected, action) in [
        (DisplayOwnership::ReportOnly, None, Action::NoChange),
        (DisplayOwnership::InitialOnly, Some("SAM"), Action::NoChange),
        (
            DisplayOwnership::Authoritative,
            Some("SAM"),
            Action::UpdateDisplayName,
        ),
    ] {
        let rule = Rule {
            display_mapping: Some(&display),
            display_ownership: policy,
            ..staff()
        };
        let create = evaluate_one(&destination(), sam, &rule, NOW);
        assert_eq!(create.create_display_name().as_deref(), expected);
        let linked = evaluate_one(&provisioned(), sam, &rule, NOW);
        assert_eq!(linked.action, action);
        assert_eq!(
            linked.warnings.contains(&Issue::DisplayNameDifference),
            policy == DisplayOwnership::ReportOnly
        );
    }
}
