//! Exercise the administration decisions with the same writer and TLS fixture as a full pass.
mod addresses;
mod allowed_domains;
mod recovery;

use super::*;
use crate::idm::scim_outbound::admin::MutationResult;
use kanidm_proto::scim_outbound::{Command, LocalActivation, Mutation, Query, Reply, WriterBlock};

fn mutation(command: Command) -> Mutation {
    Mutation {
        destination: Some(DEST),
        command,
    }
}

fn retry(revision: Uuid) -> Command {
    Command::Retry {
        revision,
        person: SAM,
        rule: STAFF,
    }
}

impl Lab {
    pub(super) async fn operator(&self) -> Identity {
        let mut tx = self.server.read().await.unwrap();
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ADMIN).unwrap())
    }

    async fn revision(&self) -> Uuid {
        let mut tx = self.server.read().await.unwrap();
        Config::read(&mut tx, DEST).unwrap().revision
    }

    pub(super) async fn administer(
        &self,
        actor: &Identity,
        command: Command,
    ) -> Result<Reply, OperationError> {
        let mut tx = write(&self.server).await;
        match admin::mutate(&mut tx, actor, mutation(command), |id| {
            self.writer.local_activation(id)
        })? {
            MutationResult::Applied {
                destination,
                revision,
            } => {
                tx.commit()?;
                Ok(Reply::Applied {
                    destination,
                    revision,
                })
            }
            MutationResult::Dispatch(dispatch) => {
                drop(tx);
                let server = self.server.clone();
                let caller = actor.get_uuid();
                self.writer
                    .dispatch(dispatch, move || {
                        let server = server.clone();
                        async move {
                            let mut tx = server.read().await?;
                            Ok(Identity::from_impersonate_entry_readwrite(
                                tx.internal_search_uuid(caller)?,
                            ))
                        }
                    })
                    .await
            }
            MutationResult::Drain { destination } => self.writer.try_drain(destination, tx),
            local => self.writer.local_change(&local),
        }
    }

    pub(super) async fn status(&self, actor: &Identity) -> kanidm_proto::scim_outbound::Status {
        let mut tx = self.server.read().await.unwrap();
        let Reply::Status(mut status) = admin::query(
            &mut tx,
            actor,
            DEST,
            Query::Status,
            duration_from_epoch_now(),
        )
        .unwrap() else {
            unreachable!()
        };
        self.writer
            .local_status(tx.scim_outbound_replica(), &mut status);
        *status
    }
}

#[qs_test]
async fn activation_requires_designation_confirmation_and_authority(server: &QueryServer) {
    let lab = Lab::start_inactive(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let mut status = lab.status(&actor).await;
    let replica = lab.server.read().await.unwrap().scim_outbound_replica();
    assert_eq!(status.local_replica, Some(replica));
    status.access.designate = false;
    lab.writer.local_status(replica, &mut status);
    assert_eq!(status.local_replica, None);
    let generation = lab.designate().await;
    let revision = lab.revision().await;
    let activate = |revision, generation, previous_writer_isolated| Command::Activate {
        revision,
        generation,
        previous_writer_isolated,
    };
    assert!(matches!(
        lab.administer(&actor, activate(revision, generation, false))
            .await,
        Err(OperationError::InvalidValueState)
    ));
    assert!(matches!(
        lab.administer(&actor, activate(revision, Uuid::new_v4(), true))
            .await,
        Err(OperationError::InvalidState)
    ));
    assert!(matches!(
        lab.administer(&actor, activate(Uuid::new_v4(), generation, true))
            .await,
        Err(OperationError::InvalidState)
    ));
    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        lab.administer(&readonly, activate(revision, generation, true))
            .await,
        Err(OperationError::AccessDenied)
    ));
    {
        let mut tx = write(server).await;
        grant(&mut tx, READ, "scimoutboundretry");
        assert!(matches!(
            mutate(
                &mut tx,
                &actor,
                mutation(activate(revision, generation, true))
            ),
            Err(OperationError::AccessDenied)
        ));
    }
    assert_eq!(lab.activation().get(DEST).unwrap(), None);
    assert!(matches!(
        lab.administer(&actor, retry(revision)).await,
        Ok(Reply::WriterBlocked(WriterBlock::Disabled))
    ));
    assert!(matches!(
        lab.administer(&actor, activate(revision, generation, true))
            .await,
        Ok(Reply::Activated)
    ));
    assert_eq!(
        lab.status(&actor).await.local_activation,
        LocalActivation::Active
    );
    enable_if_disabled(server, &lab.writer, DEST).await;
    let revision = lab.revision().await;
    assert!(matches!(
        lab.administer(
            &actor,
            Command::Deactivate {
                revision,
                generation: Uuid::new_v4()
            }
        )
        .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(
        lab.activation().get(DEST).unwrap().unwrap().generation,
        generation
    );
    assert!(matches!(
        lab.administer(
            &actor,
            Command::Deactivate {
                revision,
                generation
            }
        )
        .await,
        Ok(Reply::Deactivated)
    ));
    assert_eq!(
        lab.status(&actor).await.local_activation,
        LocalActivation::Inactive
    );
    assert!(matches!(
        lab.administer(&actor, Command::TestCredential { revision })
            .await,
        Ok(Reply::WriterBlocked(WriterBlock::Inactive))
    ));
    assert_eq!(lab.revision().await, revision);
    assert!(lab.proxy.events().is_empty());
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn enable_requires_current_authority_and_local_activation(server: &QueryServer) {
    let lab = Lab::start_inactive(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let generation = lab.designate().await;
    let revision = lab.revision().await;
    let enable = || Command::Enable {
        revision,
        generation,
    };
    assert!(matches!(
        lab.administer(&actor, enable()).await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(lab.activation().get(DEST), Ok(None));
    assert!(matches!(
        lab.administer(
            &actor,
            Command::Activate {
                revision,
                generation,
                previous_writer_isolated: true,
            }
        )
        .await,
        Ok(Reply::Activated)
    ));
    let active = lab.activation().get(DEST).unwrap();
    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        lab.administer(&readonly, enable()).await,
        Err(OperationError::AccessDenied)
    ));
    assert!(matches!(
        lab.administer(
            &actor,
            Command::Enable {
                revision,
                generation: Uuid::new_v4()
            }
        )
        .await,
        Err(OperationError::InvalidState)
    ));
    {
        let mut tx = write(server).await;
        let original = Config::read(&mut tx, DEST).unwrap();
        assert!(matches!(
            mutate(&mut tx, &actor, mutation(enable())),
            Err(OperationError::InvalidState)
        ));
        // A stale local record or a drained generation cannot be revived by enable.
        let mut stale = active.unwrap();
        stale.generation = Uuid::new_v4();
        assert!(matches!(
            admin::mutate(&mut tx, &actor, mutation(enable()), |_| Some(stale)),
            Err(OperationError::InvalidState)
        ));
        Health {
            ready: Some(generation),
            drained: true,
            ..Default::default()
        }
        .save(&mut tx, DEST)
        .unwrap();
        assert!(matches!(
            admin::mutate(&mut tx, &actor, mutation(enable()), |_| active),
            Err(OperationError::InvalidState)
        ));
        assert_eq!(Config::read(&mut tx, DEST).unwrap(), original);
    }
    for (read, write_rights) in [
        (
            READ,
            "scimoutboundassign scimoutboundretry scimoutbounddesignate",
        ),
        ("uuid class scimoutboundstatus", WRITE),
    ] {
        let mut tx = write(server).await;
        grant(&mut tx, read, write_rights);
        let original = Config::read(&mut tx, DEST).unwrap();
        assert!(matches!(
            admin::mutate(&mut tx, &actor, mutation(enable()), |_| active),
            Err(OperationError::AccessDenied)
        ));
        assert_eq!(Config::read(&mut tx, DEST).unwrap(), original);
    }
    {
        let mut tx = write(server).await;
        let remote = change(&mut tx, Change::Designate(Uuid::new_v4()));
        let command = Command::Enable {
            revision: remote.revision,
            generation: remote.designation.unwrap().generation,
        };
        assert!(matches!(
            admin::mutate(&mut tx, &actor, mutation(command), |_| remote.designation),
            Err(OperationError::InvalidState)
        ));
        assert_eq!(Config::read(&mut tx, DEST).unwrap(), remote);
    }
    assert_eq!(lab.activation().get(DEST), Ok(active));
    assert_eq!(lab.revision().await, revision);
    assert_silent(&lab, Stopped::Disabled).await;
    assert!(lab.proxy.events().is_empty());
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn enable_binds_rules_and_credential_before_the_first_dispatch(server: &QueryServer) {
    let lab = Lab::start_inactive(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let generation = lab.designate().await;
    lab.writer.activate(DEST, generation).await.unwrap();
    let enable = |revision| Command::Enable {
        revision,
        generation,
    };
    let initial = lab.revision().await;
    {
        let mut tx = write(server).await;
        apply_rule(
            &mut tx,
            STAFF,
            rule([Source::Group(STAFF_GROUP)], "@example.org"),
        );
        tx.commit().unwrap();
    }
    let edited = lab.revision().await;
    assert!(matches!(
        lab.administer(&actor, enable(initial)).await,
        Err(OperationError::InvalidState)
    ));
    let Reply::Applied {
        revision: cleared, ..
    } = lab
        .administer(&actor, Command::ClearCredential { revision: edited })
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert!(matches!(
        lab.administer(&actor, enable(cleared)).await,
        Err(OperationError::InvalidState)
    ));
    let Reply::Applied {
        revision: current, ..
    } = lab
        .administer(
            &actor,
            Command::SetCredential {
                revision: cleared,
                token: lab.proxy.credential().expose().to_string(),
            },
        )
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert!(matches!(
        lab.administer(&actor, enable(edited)).await,
        Err(OperationError::InvalidState)
    ));
    let status = lab.status(&actor).await;
    assert!(status.configured && status.access.configure && !status.enabled);
    assert_eq!(status.revision, current);
    assert_silent(&lab, Stopped::Disabled).await;
    let Reply::Applied {
        destination,
        revision,
    } = lab.administer(&actor, enable(current)).await.unwrap()
    else {
        unreachable!()
    };
    assert_eq!(destination, DEST);
    assert_ne!(revision, current);
    let enabled = lab.status(&actor).await;
    assert!(enabled.enabled && !enabled.paused && enabled.configured);
    assert_eq!(enabled.rules, status.rules);
    assert_eq!(enabled.designation, status.designation);
    assert_eq!(enabled.health, status.health);
    assert!(matches!(
        lab.administer(&actor, enable(revision)).await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(lab.revision().await, revision);
    assert!(lab.proxy.events().is_empty());
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!(lab.count(STAFF_ID), 1);
}

async fn replace_cleared_credential(lab: &Lab, actor: &Identity) -> Command {
    let status = lab.status(actor).await;
    let Reply::Applied { revision, .. } = lab
        .administer(
            actor,
            Command::ClearCredential {
                revision: status.revision,
            },
        )
        .await
        .unwrap()
    else {
        unreachable!()
    };
    let Reply::Applied { revision, .. } = lab
        .administer(
            actor,
            Command::SetCredential {
                revision,
                token: lab.proxy.credential().expose().to_string(),
            },
        )
        .await
        .unwrap()
    else {
        unreachable!()
    };
    Command::Enable {
        revision,
        generation: status.designation.unwrap().generation,
    }
}

async fn remove_during_outage(lab: &Lab) {
    let mut tx = write(&lab.server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.proxy.inject(Fault::RefuseConnection);
    assert_eq!(
        lab.writer.reconcile(DEST).await.stopped,
        Some(Stopped::Unreachable)
    );
}

async fn assert_enable_denied(lab: &Lab, actor: &Identity, enable: Command, repair_visible: bool) {
    let status = lab.status(actor).await;
    assert!(status.access.configure && !status.access.enable);
    assert_eq!(status.rules.is_some(), repair_visible);
    assert!(matches!(
        lab.administer(actor, enable).await,
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(lab.revision().await, status.revision);
    assert_silent(lab, Stopped::Disabled).await;
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn enable_after_purge_recovers_confirmed_suspensions(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let original = lab.status(&actor).await;
    lab.pass().await;
    remove_during_outage(&lab).await;
    assert!(lab.row(STAFF_ID).await.unwrap().confirmed_removal());
    purge_sam(server).await;

    let enable = replace_cleared_credential(&lab, &actor).await;
    let review = lab.status(&actor).await;
    assert!(review.configured && !review.enabled);
    assert_eq!(review.pending_suspensions, 2);
    assert!(review.access.configure && review.access.enable);
    assert_eq!(review.rules, original.rules);
    assert!(review.access.rules && review.access.assign && !review.access.retry);
    assert_silent(&lab, Stopped::Disabled).await;

    let mut expected = Config::read(&mut server.read().await.unwrap(), DEST).unwrap();
    let refused = Command::Apply {
        proposal: Proposal {
            revision: review.revision,
            rules: BTreeMap::from([(
                STAFF,
                RuleConfig {
                    display_ownership: kanidm_proto::scim_outbound::DisplayOwnership::ReportOnly,
                    ..review.rules.as_ref().unwrap()[&STAFF].clone()
                },
            )]),
            loss_threshold: None,
        },
        confirmation: None,
    };
    assert!(matches!(
        lab.administer(&actor, refused).await,
        Err(OperationError::AccessDenied)
    ));
    let Reply::Applied { revision, .. } = lab.administer(&actor, enable).await.unwrap() else {
        unreachable!()
    };
    expected.revision = revision;
    expected.enabled = true;
    assert_eq!(
        Config::read(&mut server.read().await.unwrap(), DEST).unwrap(),
        expected
    );
    let results = lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        assert_eq!(results[&id], Status::Settled);
        assert_eq!(
            lab.row(id).await.unwrap().confirmed.unwrap().active,
            Some(false)
        );
    }
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn enable_after_purge_needs_prior_removal(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.pass().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    purge_sam(server).await;
    let enable = replace_cleared_credential(&lab, &actor).await;
    assert_enable_denied(&lab, &actor, enable, true).await;
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn enable_after_removal_never_reveals_a_hidden_live_source(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    // Only Sam is a source. Withhold Class so neither source can be reviewed.
    let mut tx = write(server).await;
    apply_rule(&mut tx, STAFF, rule([Source::Person(SAM)], "@example.org"));
    apply_rule(
        &mut tx,
        CONSULTING,
        rule([Source::Person(SAM)], "@consulting.example.org"),
    );
    tx.commit().unwrap();
    lab.pass().await;
    remove_during_outage(&lab).await;
    let enable = replace_cleared_credential(&lab, &actor).await;
    let status = lab.status(&actor).await;
    assert!(status.access.configure && status.rules.is_some());
    let mut tx = write(server).await;
    tx.internal_revive_uuid(SAM).unwrap();
    grant(&mut tx, "uuid scimoutboundstatus scimoutboundrules", WRITE);
    tx.commit().unwrap();
    for id in [STAFF_ID, CONSULTING_ID] {
        assert!(lab.row(id).await.unwrap().confirmed_removal());
    }
    assert_enable_denied(&lab, &actor, enable, false).await;
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn enable_after_purge_cannot_borrow_another_rules_removal(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    lab.pass().await;
    // Sam gained Consulting but was removed before that assignment was provisioned.
    let mut tx = write(server).await;
    apply_rule(
        &mut tx,
        CONSULTING,
        rule([Source::Person(SAM)], "@consulting.example.org"),
    );
    tx.commit().unwrap();
    remove_during_outage(&lab).await;
    assert!(lab.row(STAFF_ID).await.unwrap().confirmed_removal());
    assert!(lab.row(CONSULTING_ID).await.is_none());
    purge_sam(server).await;
    let enable = replace_cleared_credential(&lab, &actor).await;
    assert_enable_denied(&lab, &actor, enable, true).await;
}

#[qs_test]
async fn private_ca_is_scoped_to_its_destination(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let revision = lab.revision().await;

    // This exact CA is configured for another UUID. The active destination uses platform trust.
    lab.writer = writer_for(server, &lab.ca, [Uuid::new_v4()]);
    assert_eq!(
        lab.writer.reconcile(DEST).await.stopped,
        Some(Stopped::Unreachable)
    );
    assert!(matches!(
        lab.administer(&actor, Command::TestCredential { revision })
            .await,
        Ok(Reply::WriterBlocked(WriterBlock::Unavailable))
    ));
    assert!(lab.proxy.events().is_empty());
    assert_eq!(lab.count(STAFF_ID), 0);

    // Correct scoping verifies the credential and clears the failure for the same configuration.
    lab.restart();
    assert!(matches!(
        lab.administer(&actor, Command::TestCredential { revision })
            .await,
        Ok(Reply::CredentialVerified)
    ));
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(lab.count(STAFF_ID), 1);
}

#[qs_test]
async fn probes_and_retries_obey_pause_and_disable(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let Reply::Applied { revision, .. } = lab
        .administer(&actor, Command::Pause { revision })
        .await
        .unwrap()
    else {
        unreachable!()
    };
    let status = lab.status(&actor).await;
    assert!(status.enabled && status.paused);
    for command in [retry(revision), Command::TestCredential { revision }] {
        assert!(matches!(
            lab.administer(&actor, command).await,
            Ok(Reply::WriterBlocked(WriterBlock::Paused))
        ));
    }
    let Reply::Applied { revision, .. } = lab
        .administer(&actor, Command::Resume { revision })
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert!(lab.proxy.events().is_empty());
    assert!(matches!(
        lab.administer(&actor, Command::TestCredential { revision })
            .await,
        Ok(Reply::CredentialVerified)
    ));
    assert_eq!(lab.forwarded("GET"), 1);
    let tested = lab.status(&actor).await.last_credential_test.unwrap();
    assert!(tested.verified);
    let Reply::Applied { revision, .. } = lab
        .administer(
            &actor,
            Command::SetCredential {
                revision,
                token: "synthetic-invalid".into(),
            },
        )
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert!(lab.status(&actor).await.last_credential_test.is_none());
    assert!(matches!(
        lab.administer(&actor, Command::TestCredential { revision })
            .await,
        Ok(Reply::WriterBlocked(WriterBlock::CredentialRejected))
    ));
    let tested = lab.status(&actor).await.last_credential_test.unwrap();
    assert!(!tested.verified);
    let requests = lab.proxy.events().len();
    assert!(matches!(
        lab.administer(&actor, retry(revision)).await,
        Ok(Reply::WriterBlocked(WriterBlock::Held))
    ));
    assert_eq!(lab.proxy.events().len(), requests);
    assert!(lab
        .status(&actor)
        .await
        .health
        .failure
        .unwrap()
        .quarantined_until
        .is_some());
    let Reply::Applied { revision, .. } = lab
        .administer(&actor, Command::ClearCredential { revision })
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert!(matches!(
        lab.administer(&actor, Command::Resume { revision }).await,
        Err(OperationError::InvalidState)
    ));
    for command in [retry(revision), Command::TestCredential { revision }] {
        assert!(matches!(
            lab.administer(&actor, command).await,
            Ok(Reply::WriterBlocked(WriterBlock::Disabled))
        ));
    }
    assert_eq!(lab.forwarded("GET"), 1);
    assert_eq!(lab.forwarded("POST"), 0);
    assert!(lab.row(STAFF_ID).await.is_none());
}

#[qs_test]
async fn manual_retry_quarantines_a_rejected_credential(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let token = lab.fixture.replace_token("rotated");
    assert!(matches!(
        lab.administer(&actor, retry(revision)).await,
        Ok(Reply::WriterBlocked(WriterBlock::CredentialRejected))
    ));
    let requests = lab.proxy.events().len();
    assert!(matches!(
        lab.writer.reconcile(DEST).await.stopped,
        Some(Stopped::Quarantined(_))
    ));
    assert_eq!(lab.proxy.events().len(), requests);
    lab.fixture.replace_token(&token);
    assert!(matches!(
        lab.administer(&actor, Command::TestCredential { revision })
            .await,
        Ok(Reply::CredentialVerified)
    ));
    assert!(lab
        .status(&actor)
        .await
        .health
        .failure
        .unwrap()
        .quarantined_until
        .is_none());
    assert!(matches!(
        lab.administer(&actor, retry(revision)).await,
        Ok(Reply::Reconciled)
    ));
    assert_eq!(lab.forwarded("POST"), 1);
}

#[qs_test]
async fn retry_scopes_dispatch_and_rechecks_authority(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let mut tx = write(server).await;
    let MutationResult::Dispatch(request) =
        mutate(&mut tx, &actor, mutation(retry(revision))).unwrap()
    else {
        unreachable!()
    };
    drop(tx);
    assert!(matches!(
        lab.writer
            .dispatch(request, || async { Err(OperationError::SessionExpired) })
            .await,
        Err(OperationError::SessionExpired)
    ));
    {
        let mut tx = write(server).await;
        grant(&mut tx, &READ.replace("displayname", ""), WRITE);
        assert!(matches!(
            mutate(&mut tx, &actor, mutation(retry(revision))),
            Err(OperationError::AccessDenied)
        ));
    }
    assert!(lab.proxy.events().is_empty());
    // Both Sam and another person qualify for Staff. Sam also qualifies for Consulting.
    lab.modify(
        STAFF_GROUP,
        m_pres(Attribute::Member, &Value::ReferN(ADMIN)),
    )
    .await;
    let reply = lab.administer(&actor, retry(revision)).await.unwrap();
    assert!(matches!(reply, Reply::Reconciled), "{reply:?}");
    assert_eq!(lab.forwarded("POST"), 1);
    assert_eq!(lab.count(STAFF_ID), 1);
    assert_eq!(lab.count(CONSULTING_ID), 0);
    assert!(lab.row(CONSULTING_ID).await.is_none());
    assert!(lab.row(assignment_id(DEST, ADMIN, STAFF)).await.is_none());
    lab.leave_staff().await;
    let revision = lab.revision().await;
    assert!(matches!(
        lab.administer(&actor, retry(revision)).await,
        Ok(Reply::Reconciled)
    ));
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(false));
    assert_eq!(lab.forwarded("POST"), 1);
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn one_retry_advances_only_the_existing_refusal(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    lab.fixture
        .set_behaviour(|b| b.domains = vec!["consulting.example.org".into()]);
    for count in [1, 2] {
        assert!(matches!(
            lab.administer(&actor, retry(revision)).await,
            Ok(Reply::WriterBlocked(WriterBlock::Held))
        ));
        assert_eq!(lab.forwarded("POST"), count);
    }
    lab.fixture
        .set_behaviour(|b| b.domains = vec!["example.org".into()]);
    assert!(matches!(
        lab.administer(&actor, retry(revision)).await,
        Ok(Reply::Reconciled)
    ));
    assert_eq!(lab.forwarded("POST"), 3);
    assert_eq!(lab.count(STAFF_ID), 1);
    assert_eq!(lab.count(CONSULTING_ID), 0);
}

#[qs_test]
async fn drain_requires_current_authority_and_permanently_stops_only_this_generation(
    server: &QueryServer,
) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let current = lab.activation().get(DEST).unwrap().unwrap();
    let generation = current.generation;
    let revision = lab.revision().await;
    let drain = || Command::Drain {
        revision,
        generation,
    };
    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        lab.administer(&readonly, drain()).await,
        Err(OperationError::AccessDenied)
    ));
    {
        let mut tx = write(server).await;
        grant(&mut tx, READ, "scimoutboundretry");
        assert!(matches!(
            mutate(&mut tx, &actor, mutation(drain())),
            Err(OperationError::AccessDenied)
        ));
    }
    {
        let mut tx = write(server).await;
        let remote = change(&mut tx, Change::Designate(Uuid::new_v4()));
        let command = Command::Drain {
            revision: remote.revision,
            generation: remote.designation.unwrap().generation,
        };
        assert!(matches!(
            mutate(&mut tx, &actor, mutation(command)),
            Err(OperationError::InvalidState)
        ));
    }
    for (revision, generation) in [(Uuid::new_v4(), generation), (revision, Uuid::new_v4())] {
        assert!(matches!(
            lab.administer(
                &actor,
                Command::Drain {
                    revision,
                    generation
                }
            )
            .await,
            Err(OperationError::InvalidState)
        ));
    }
    assert_eq!(lab.revision().await, revision);
    assert_eq!(lab.activation().get(DEST), Ok(Some(current)));
    assert_eq!(
        Health::read(&mut server.read().await.unwrap(), DEST).unwrap(),
        Health::default()
    );
    assert!(lab.proxy.events().is_empty());

    assert!(matches!(
        lab.administer(&actor, drain()).await,
        Ok(Reply::Drained)
    ));
    lab.restart();
    let status = lab.status(&actor).await;
    assert!(status.health.drained);
    assert_eq!(status.local_activation, LocalActivation::Inactive);
    assert_eq!(status.revision, revision);
    assert!(matches!(
        lab.administer(
            &actor,
            Command::Activate {
                revision,
                generation,
                previous_writer_isolated: true,
            }
        )
        .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(lab.activation().get(DEST), Ok(None));
    assert!(lab.proxy.events().is_empty());
    assert_silent(&lab, Stopped::NotActivated).await;

    let Reply::Applied { revision, .. } = lab
        .administer(
            &actor,
            Command::Designate {
                revision,
                replica: current.replica,
            },
        )
        .await
        .unwrap()
    else {
        unreachable!()
    };
    let next = lab.status(&actor).await.designation.unwrap().generation;
    assert_ne!(next, generation);
    assert!(matches!(
        lab.administer(
            &actor,
            Command::Activate {
                revision,
                generation: next,
                previous_writer_isolated: true,
            }
        )
        .await,
        Ok(Reply::Activated)
    ));
    assert!(!lab.status(&actor).await.health.drained);
}

#[qs_test]
async fn drain_does_not_queue_behind_a_pass(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    let revision = lab.revision().await;
    let current = lab.activation().get(DEST).unwrap().unwrap();
    lab.proxy.inject(Fault::StallResponse);
    let pass = lab.writer.reconcile(DEST);
    tokio::pin!(pass);
    tokio::select! {
        report = &mut pass => panic!("The pass wasn't interrupted: {report:?}"),
        () = lab.proxy.stalled() => {}
    }
    let drain = Command::Drain {
        revision,
        generation: current.generation,
    };
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), lab.administer(&actor, drain))
            .await
            .unwrap(),
        Ok(Reply::WriterBlocked(WriterBlock::Busy))
    ));
    assert_eq!(lab.activation().get(DEST), Ok(Some(current)));
    assert!(!lab.status(&actor).await.health.drained);
}

#[qs_test]
async fn drain_survives_a_failed_local_write(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let current = lab.activation().get(DEST).unwrap().unwrap();
    let revision = lab.revision().await;
    let drain = || Command::Drain {
        revision,
        generation: current.generation,
    };

    // Leave the activation readable but prevent the atomic replacement of its file.
    let temporary = lab.ca.dir.path().join("kanidm.db.scim-outbound.json.tmp");
    std::fs::create_dir(&temporary).unwrap();
    assert!(matches!(
        lab.administer(&actor, drain()).await,
        Ok(Reply::WriterBlocked(WriterBlock::Unavailable))
    ));
    assert!(lab.status(&actor).await.health.drained);
    assert_eq!(lab.activation().get(DEST), Ok(Some(current)));
    assert_silent(&lab, Stopped::Drained).await;

    std::fs::remove_dir(temporary).unwrap();
    assert!(matches!(
        lab.administer(&actor, drain()).await,
        Ok(Reply::Drained)
    ));
    assert_eq!(lab.activation().get(DEST), Ok(None));
    assert!(lab.proxy.events().is_empty());
}

/// The same application gets another address.
async fn move_endpoint(lab: &Lab) -> FaultProxy {
    lab.writer.drain(DEST).await.unwrap();
    let certificate = lab.ca.certificate_path();
    let moved = FaultProxy::start(&lab.ca, lab.fixture.credential(), Some(&certificate)).await;
    let credential = moved.credential();
    let mut tx = write(&lab.server).await;
    change(&mut tx, Change::Endpoint(credential.endpoint().clone()));
    let token = credential.expose().to_string();
    change(&mut tx, Change::Credential(Some(token)));
    tx.commit().unwrap();
    lab.designate_and_activate().await;
    moved
}

/// The numbers of the status follow what somebody does in the application, no matter what the
/// writer can do about it.
#[qs_test]
async fn activation_in_the_application_is_always_counted(server: &QueryServer) {
    use kanidm_proto::scim_outbound::Issue;

    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let check = async |active: usize, pending: usize| {
        let status = lab.status(&actor).await;
        assert_eq!(
            (status.active_people, status.pending_suspensions),
            (active, pending)
        );
    };
    lab.only_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(1, 0).await;
    let created = lab.row(STAFF_ID).await.unwrap();
    let id = created.link().unwrap().provider_id.to_owned();
    let login = created.link().unwrap().confirmed_login.to_owned();

    // The account waits for somebody, because its username changed too.
    let assignment = STAFF_ID.to_string();
    lab.fixture
        .rename(&id, "other@example.org", Some(&assignment));
    lab.fixture.hold(&id);
    let Status::Held(Hold::Issues(issues)) = &lab.pass().await[&STAFF_ID] else {
        panic!("Expected a disputed login")
    };
    assert!(issues.contains(&Issue::DisputedLogin));
    check(0, 0).await;
    // Nobody is told to turn the account back on before that is resolved.
    let mut tx = lab.server.read().await.unwrap();
    let query = Query::Explain { person: SAM };
    let now = duration_from_epoch_now();
    let Ok(Reply::Explanation(Some(rows))) = admin::query(&mut tx, &actor, DEST, query, now) else {
        panic!("Expected an assignment explanation")
    };
    drop(tx);
    let staff = rows.iter().find(|row| row.assignment == STAFF_ID).unwrap();
    assert_eq!(staff.action, kanidm_proto::scim_outbound::Action::Hold);
    assert!(staff.issues.contains(&Issue::DisputedLogin));
    let seen = lab.row(STAFF_ID).await;
    lab.pass().await;
    assert_eq!(lab.row(STAFF_ID).await, seen);
    lab.fixture.reactivate(&id);
    lab.pass().await;
    check(1, 0).await;
    lab.fixture.rename(&id, &login, Some(&assignment));
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!(lab.forwarded("PATCH"), 0);

    // Somebody undoes a suspension, and it can't be repeated at once.
    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(0, 0).await;
    lab.fixture.reactivate(&id);
    lab.proxy.inject(Fault::FailUpdate);
    assert_eq!(lab.pass().await[&STAFF_ID], OUTSTANDING);
    check(1, 1).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(0, 0).await;

    // The application gets another address, and the person an account again.
    let moved = move_endpoint(&lab).await;
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    assert_eq!(
        lab.pass().await[&STAFF_ID],
        Status::Held(Hold::PendingReinstatement)
    );
    lab.fixture.reactivate(&id);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(1, 0).await;
    let done = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(done.completed_revision, Some(done.revision));
    let reads = |event: &proxy::Event| event.method.as_deref() == Some("GET");
    assert!(moved.events().iter().all(reads));
}

/// Retry agrees with a pass about a suspended User that was deleted. After the endpoint changed,
/// the User may only be absent because this is another provider.
#[qs_test]
async fn deletion_is_settled_by_retry_but_not_at_another_endpoint(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.pass().await;
    lab.fixture.remove(&STAFF_ID.to_string());
    let command = retry(lab.revision().await);
    let reply = lab.administer(&actor, command).await.unwrap();
    assert!(matches!(reply, Reply::Reconciled), "{reply:?}");
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);

    let _moved = move_endpoint(&lab).await;
    let missing = Status::Held(Hold::Issues(vec![Issue::MissingLinkedUser]));
    assert_eq!(lab.pass().await[&STAFF_ID], missing);
    let command = retry(lab.revision().await);
    let reply = lab.administer(&actor, command).await.unwrap();
    assert!(
        matches!(reply, Reply::WriterBlocked(WriterBlock::Held)),
        "{reply:?}"
    );
}

/// The provider refused the suspension, then an administrator suspended and deleted the User. There
/// is nothing left that Retry could send again.
#[qs_test]
async fn retry_keeps_a_confirmed_suspension_after_a_refusal(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.proxy.inject(Fault::RefuseUpdate);
    assert_eq!(
        lab.pass().await[&STAFF_ID],
        Status::Held(Hold::Refused(403))
    );
    let id = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture.hold(&id);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let done = lab.row(STAFF_ID).await;
    assert!(!is_pending(&done));

    lab.fixture.remove(&STAFF_ID.to_string());
    let command = retry(lab.revision().await);
    let reply = lab.administer(&actor, command).await.unwrap();
    assert!(matches!(reply, Reply::Reconciled), "{reply:?}");
    assert_eq!(lab.row(STAFF_ID).await, done);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
}

/// An administrator undid the suspension. Retry repeats it even if there is no inventory.
#[qs_test]
async fn retry_suspends_again_without_an_inventory(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.pass().await;
    let id = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture.reactivate(&id);
    let lists = || {
        let events = lab.proxy.events();
        let list = |event: &&proxy::Event| {
            event.method.as_deref() == Some("GET") && event.resource_id.is_none()
        };
        events.iter().filter(list).count()
    };
    let before = lists();
    let command = retry(lab.revision().await);
    let reply = lab.administer(&actor, command).await.unwrap();
    assert!(matches!(reply, Reply::Reconciled), "{reply:?}");
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(false));
    assert_eq!((lab.forwarded("PATCH"), lists()), (2, before));
}

/// The User was deleted before it was suspended. An inventory can't change that, so Retry must not
/// read one, and can't quarantine the destination because of it.
#[qs_test]
async fn retry_of_an_unconfirmed_suspension_reads_no_inventory(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.fixture.remove(&STAFF_ID.to_string());
    let before = lab.forwarded("GET");
    let command = retry(lab.revision().await);
    let reply = lab.administer(&actor, command).await.unwrap();
    assert!(
        matches!(reply, Reply::WriterBlocked(WriterBlock::Held)),
        "{reply:?}"
    );
    assert_eq!(lab.forwarded("GET"), before + 1);
    assert!(is_pending(&lab.row(STAFF_ID).await));
}

/// Retry reads the User first. It must not forget that it was active, even if its externalId has
/// another spelling, or if the person qualifies again during the read.
#[qs_test]
async fn retry_records_a_reactivation_that_it_cannot_act_on(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.pass().await;
    let id = provider_id(&lab.row(STAFF_ID).await);
    let missing = Status::Held(Hold::Issues(vec![Issue::MissingLinkedUser]));

    let spelling = STAFF_ID.to_string().to_uppercase();
    lab.fixture.reactivate(&id);
    lab.fixture.rename(&id, "sam@example.org", Some(&spelling));
    let command = retry(lab.revision().await);
    let reply = lab.administer(&actor, command).await.unwrap();
    assert!(
        matches!(reply, Reply::WriterBlocked(WriterBlock::Held)),
        "{reply:?}"
    );
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(true));
    lab.fixture.remove(&spelling);
    assert_eq!(lab.pass().await[&STAFF_ID], missing);
}

/// Sam qualifies again while Retry reads the active User, and then the User disappears.
#[qs_test]
async fn retry_records_a_reactivation_if_the_person_qualifies_again(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    lab.pass().await;
    let id = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture.reactivate(&id);
    let reads = || {
        let events = lab.proxy.events();
        let linked = |event: &&proxy::Event| {
            event.method.as_deref() == Some("GET")
                && event.resource_id.as_deref() == Some(id.as_str())
        };
        events.iter().filter(linked).count()
    };
    let before = reads();
    let join = async {
        while reads() == before {
            tokio::task::yield_now().await;
        }
        lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
            .await;
        lab.fixture.remove(&STAFF_ID.to_string());
    };
    let command = retry(lab.revision().await);
    // Look for the read first, so that its response can't have been used before.
    let ((), reply) = tokio::join!(biased; join, lab.administer(&actor, command));
    let reply = reply.unwrap();
    assert!(
        matches!(reply, Reply::WriterBlocked(WriterBlock::Held)),
        "{reply:?}"
    );
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(true));
    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    let missing = Status::Held(Hold::Issues(vec![Issue::MissingLinkedUser]));
    assert_eq!(lab.pass().await[&STAFF_ID], missing);
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn explanation_says_what_a_linked_account_needs(server: &QueryServer) {
    use kanidm_proto::scim_outbound::{Action, Issue};

    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    let check = async |action: Action, active: usize| {
        let mut tx = lab.server.read().await.unwrap();
        let query = Query::Explain { person: SAM };
        let Reply::Explanation(Some(rows)) =
            admin::query(&mut tx, &actor, DEST, query, duration_from_epoch_now()).unwrap()
        else {
            panic!("Expected an assignment explanation")
        };
        drop(tx);
        let staff = rows.iter().find(|row| row.assignment == STAFF_ID).unwrap();
        assert_eq!(staff.action, action);
        // Only the writer compares the account with the rest of the provider.
        assert_eq!(
            staff.issues.contains(&Issue::UnknownClaims),
            staff.eligibility == Eligibility::Assigned
        );
        let status = lab.status(&actor).await;
        assert_eq!(status.active_people, active);
        assert_eq!(status.active_accounts.unwrap()[&STAFF], active);
    };
    lab.only_staff().await;
    check(Action::Hold, 0).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(Action::NoChange, 1).await;
    lab.leave_staff().await;
    check(Action::Suspend, 1).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(Action::NoChange, 0).await;
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    check(Action::PendingReinstatement, 0).await;
    assert_eq!(
        lab.pass().await[&STAFF_ID],
        Status::Held(Hold::PendingReinstatement)
    );
    check(Action::PendingReinstatement, 0).await;

    // Somebody activates the account in the application, and suspends it there.
    let id = lab
        .row(STAFF_ID)
        .await
        .unwrap()
        .link()
        .unwrap()
        .provider_id
        .to_owned();
    lab.fixture.reactivate(&id);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(Action::NoChange, 1).await;
    lab.fixture.hold(&id);
    let held = Status::Held(Hold::PendingReinstatement);
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    check(Action::PendingReinstatement, 0).await;
    let seen = lab.row(STAFF_ID).await;
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    assert_eq!(lab.row(STAFF_ID).await, seen);
    lab.fixture.reactivate(&id);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(Action::NoChange, 1).await;
    // Only the first suspension was sent.
    assert_eq!(lab.forwarded("PATCH"), 1);

    // The same application gets another address while the account is suspended there.
    lab.fixture.hold(&id);
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    let moved = move_endpoint(&lab).await;
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    check(Action::PendingReinstatement, 0).await;
    lab.fixture.reactivate(&id);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    check(Action::NoChange, 1).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let reads = |event: &proxy::Event| event.method.as_deref() == Some("GET");
    assert!(moved.events().iter().all(reads));
}
