use crate::{
    credential::Credential,
    idm::{
        audit::AuditEvent,
        authentication::AuthState,
        delayed::DelayedAction,
        event::{AuthEvent, AuthResult},
        server::IdmServer,
    },
    prelude::*,
};
use kanidm_lib_crypto::CryptoPolicy;
use kanidm_proto::v1::{AuthIssueSession, AuthMech};
use time::OffsetDateTime;

const PASSWORD: &str = "synthetic password of everybody";
const NOW: Duration = Duration::from_secs(6000);

const UUID_MAYA: Uuid = uuid!("5f2c5e0e-5f0c-4b8e-9d53-1a4d3e2b0001");
const UUID_NOOR: Uuid = uuid!("5f2c5e0e-5f0c-4b8e-9d53-1a4d3e2b0002");
const UUID_SAM: Uuid = uuid!("5f2c5e0e-5f0c-4b8e-9d53-1a4d3e2b0003");
const UUID_OTHER_SAM: Uuid = uuid!("5f2c5e0e-5f0c-4b8e-9d53-1a4d3e2b0004");
const UUID_GROUP: Uuid = uuid!("5f2c5e0e-5f0c-4b8e-9d53-1a4d3e2b0005");

fn person(name: &str, uuid: Uuid, mails: &[&str]) -> EntryInitNew {
    let password = Credential::new_password_only(
        &CryptoPolicy::minimum(),
        PASSWORD,
        OffsetDateTime::UNIX_EPOCH,
    )
    .unwrap();
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::DisplayName, Value::new_utf8s(name))
    );
    entry.add_ava(
        Attribute::PrimaryCredential,
        Value::new_credential("primary", password),
    );
    for (index, mail) in mails.iter().enumerate() {
        let mail = if index == 0 {
            Value::new_email_address_primary_s(mail)
        } else {
            Value::new_email_address_s(mail)
        };
        entry.add_ava(Attribute::Mail, mail.unwrap());
    }
    entry
}

async fn modify(idms: &IdmServer, uuid: Uuid, changes: &ModifyList<ModifyInvalid>) {
    let mut write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
    write.qs_write.internal_modify_uuid(uuid, changes).unwrap();
    write.commit().unwrap();
}

async fn allow_email(idms: &IdmServer, is_allowed: bool) {
    let change =
        ModifyList::new_purge_and_set(Attribute::DomainAllowEmailLogin, Value::Bool(is_allowed));
    modify(idms, UUID_DOMAIN_INFO, &change).await;
}

/// Create people, a group and a deleted person.
async fn setup(idms: &IdmServer) {
    let deleted = Uuid::new_v4();
    let mut write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
    write
        .qs_write
        .internal_create(vec![
            person(
                "maya",
                UUID_MAYA,
                &[
                    "Maya.Okafor@mail.example.org",
                    "m.okafor@example.net",
                    "=maya@example.net",
                ],
            ),
            // The first address is the SPN of Maya, and Maya's address is a part of the second.
            person(
                "noor",
                UUID_NOOR,
                &["maya@example.com", "not.maya.okafor@mail.example.org"],
            ),
            person("sam", UUID_SAM, &["Sam.Reyes@example.org"]),
            person("other_sam", UUID_OTHER_SAM, &["sam.reyes@example.org"]),
            person("deleted", deleted, &["deleted@example.org"]),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("helpdesk")),
                (Attribute::Uuid, Value::Uuid(UUID_GROUP)),
                (
                    Attribute::Mail,
                    Value::new_email_address_s("help@example.org").unwrap()
                )
            ),
        ])
        .unwrap();
    write.qs_write.internal_delete_uuid(deleted).unwrap();
    write.commit().unwrap();
}

/// Begin a login, and return the account that the server found.
async fn found(idms: &IdmServer, entered: &str) -> Result<Uuid, OperationError> {
    let mut auth = idms.auth().await.unwrap();
    let AuthResult { sessionid, .. } = auth
        .auth(
            &AuthEvent::named_init(entered),
            NOW,
            Source::Internal.into(),
        )
        .await?;
    auth.commit().unwrap();
    let auth = idms.auth().await.unwrap();
    let sessions = auth.sessions.read();
    let session = sessions.get(&sessionid).unwrap().lock().await;
    Ok(session.account().uuid)
}

async fn sign_in(idms: &IdmServer, entered: &str, password: &str, now: Duration) -> AuthState {
    let mut auth = idms.auth().await.unwrap();
    let source = || Source::Internal.into();
    let AuthResult { sessionid, state } = auth
        .auth(&AuthEvent::named_init(entered), now, source())
        .await
        .unwrap();
    assert!(matches!(state, AuthState::Choose(mechs) if mechs == [AuthMech::Password]));
    let begin = AuthEvent::begin_mech(sessionid, AuthMech::Password);
    let AuthResult { state, .. } = auth.auth(&begin, now, source()).await.unwrap();
    if !matches!(state, AuthState::Continue(_)) {
        return state;
    }
    let step = AuthEvent::cred_step_password(sessionid, password);
    let AuthResult { state, .. } = auth.auth(&step, now, source()).await.unwrap();
    auth.commit().unwrap();
    state
}

const NOT_FOUND: Result<Uuid, OperationError> = Err(OperationError::NoMatchingEntries);

const ADDRESSES: [&str; 7] = [
    "Maya.Okafor@mail.example.org",
    "maya.okafor@mail.example.org",
    "MAYA.OKAFOR@MAIL.EXAMPLE.ORG",
    // Not the main one.
    "m.okafor@example.net",
    "M.Okafor@Example.Net",
    "m.OKAFOR@example.net",
    // This can't be a name.
    "=maya@example.net",
];

#[idm_test]
async fn test_email_login_finds_the_account(idms: &IdmServer, _delayed: &IdmServerDelayed) {
    setup(idms).await;
    let maya = UUID_MAYA.to_string();
    let names = ["maya", "MAYA", "maya@example.com", maya.as_str()];

    // It is off in a new domain, when it was turned off again, and when the setting is removed.
    let remove = ModifyList::new_purge(Attribute::DomainAllowEmailLogin);
    for is_last in [false, true] {
        for address in ADDRESSES {
            assert!(found(idms, address).await.is_err(), "{address}");
        }
        for name in names {
            assert_eq!(found(idms, name).await, Ok(UUID_MAYA), "{name}");
        }

        allow_email(idms, true).await;
        // A username always comes first, also if it is the address of somebody else.
        for entered in names.into_iter().chain(ADDRESSES) {
            assert_eq!(found(idms, entered).await, Ok(UUID_MAYA), "{entered}");
        }

        if is_last {
            modify(idms, UUID_DOMAIN_INFO, &remove).await;
        } else {
            allow_email(idms, false).await;
        }
    }
    assert_eq!(found(idms, ADDRESSES[0]).await, NOT_FOUND);
}

#[idm_test]
async fn test_email_login_refuses_other_addresses(idms: &IdmServer, _delayed: &IdmServerDelayed) {
    setup(idms).await;
    allow_email(idms, true).await;

    // An address of this length can still get mail, but no longer one.
    let longest = format!("{}@example.org", "a".repeat(254 - "@example.org".len()));
    let too_long = format!("a{longest}");
    for entered in [
        "nobody@example.org",
        // Two accounts have it, with different case. Neither can use it.
        "Sam.Reyes@example.org",
        "sam.reyes@example.org",
        "SAM.REYES@EXAMPLE.ORG",
        "help@example.org",
        "deleted@example.org",
        // Parts of an address.
        "okafor@mail.example.org",
        "maya.okafor@mail.example",
        "maya.okafor@",
        "@mail.example.org",
        "okafor",
        " maya.okafor@mail.example.org",
        "Maya <maya.okafor@mail.example.org>",
        "mail=maya.okafor@mail.example.org",
        "=nobody@example.org",
        "=",
    ] {
        assert_eq!(found(idms, entered).await, NOT_FOUND, "{entered}");
    }
    let add =
        |mail| ModifyList::new_append(Attribute::Mail, Value::new_email_address_s(mail).unwrap());
    for address in [&longest, &too_long] {
        assert_eq!(found(idms, address).await, NOT_FOUND);
        modify(idms, UUID_NOOR, &add(address)).await;
    }
    assert_eq!(found(idms, &longest).await, Ok(UUID_NOOR));
    assert_eq!(found(idms, &too_long).await, NOT_FOUND);

    // The part before the first equals sign is not a part of a name either.
    assert_eq!(found(idms, "name=maya").await, Ok(UUID_MAYA));

    // Once only one account has it, that one is found.
    let remove = ModifyList::new_purge(Attribute::Mail);
    modify(idms, UUID_OTHER_SAM, &remove).await;
    assert_eq!(found(idms, "sam.reyes@example.org").await, Ok(UUID_SAM));

    // One account can have both. A group does not count.
    modify(idms, UUID_SAM, &add("sam.reyes@example.org")).await;
    modify(idms, UUID_GROUP, &add("SAM.reyes@example.org")).await;
    assert_eq!(found(idms, "Sam.Reyes@example.org").await, Ok(UUID_SAM));
}

/// The address only finds the account. All that decides about the login stays the same.
#[idm_test(audit = 1)]
async fn test_email_login_keeps_other_rules(
    idms: &IdmServer,
    delayed: &mut IdmServerDelayed,
    audit: &mut IdmServerAudit,
) {
    setup(idms).await;
    allow_email(idms, true).await;
    let address = ADDRESSES[1];

    let AuthState::Success(_, AuthIssueSession::Token) =
        sign_in(idms, address, PASSWORD, NOW).await
    else {
        panic!("The login failed");
    };
    match delayed.try_recv() {
        Ok(DelayedAction::AuthSessionRecord(record)) => assert_eq!(record.target_uuid, UUID_MAYA),
        action => panic!("The session was not recorded: {action:?}"),
    }

    // A failure is recorded for the account, and locks it for both.
    assert!(matches!(
        sign_in(idms, address, "wrong", NOW).await,
        AuthState::Denied(_)
    ));
    match audit.audit_rx().try_recv() {
        Ok(AuditEvent::AuthenticationDenied { uuid, spn, .. }) => {
            assert_eq!((uuid, spn.as_str()), (UUID_MAYA, "maya@example.com"));
        }
        event => panic!("Not recorded: {event:?}"),
    }
    for entered in ["maya", address] {
        assert!(matches!(
            sign_in(idms, entered, PASSWORD, NOW).await,
            AuthState::Denied(reason) if reason == "Account is temporarily locked"
        ));
    }

    // An account that has expired gets the same answer as with its username.
    let expired = Value::new_datetime_epoch(NOW);
    let expire = ModifyList::new_purge_and_set(Attribute::AccountExpire, expired);
    modify(idms, UUID_MAYA, &expire).await;
    let later = NOW + Duration::from_secs(60);
    let mut answers = Vec::new();
    for entered in ["maya", address] {
        let mut auth = idms.auth().await.unwrap();
        let init = AuthEvent::named_init(entered);
        let answer = auth.auth(&init, later, Source::Internal.into()).await;
        answers.push(format!("{:?}", answer.unwrap().state));
    }
    assert!(answers[0].contains("Denied"), "{answers:?}");
    assert_eq!(answers[0], answers[1]);
}
