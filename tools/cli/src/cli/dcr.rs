use crate::{handle_client_error, DcrOpt, KanidmClientParser, OpType, OutputMode};
use kanidm_client::{ClientError, KanidmClient, StatusCode};
use kanidm_proto::oauth2_registration::{DynamicProfile, GrantPage, Status};
use serde::Serialize;
use std::collections::BTreeSet;
use uuid::Uuid;

// Limit CLI status output to DCR policy and eligibility. The HTTP reply also covers keys
// and authenticated introspection, which have separate administration workflows.
#[derive(Debug, Serialize)]
struct DcrStatus {
    policy: Option<DcrPolicyStatus>,
    conflicting_generations: BTreeSet<Uuid>,
}

#[derive(Debug, Serialize)]
struct DcrPolicyStatus {
    allowed_profiles: Option<BTreeSet<DynamicProfile>>,
    generation: Uuid,
    revision: Option<Uuid>,
    scopes: BTreeSet<String>,
    eligible: BTreeSet<Uuid>,
    eligible_hidden: bool,
}

#[derive(Debug, Serialize)]
struct Applied {
    generation: Uuid,
}

impl DcrOpt {
    pub async fn exec(&self, opt: &KanidmClientParser) {
        let op_type = match self {
            Self::Status { .. } | Self::Grants { .. } => OpType::Read,
            Self::Enable { .. }
            | Self::SetScopes { .. }
            | Self::UpdateEligible { .. }
            | Self::Disable { .. }
            | Self::RevokeRegistration { .. } => OpType::Write,
        };
        let client = opt.to_client(op_type).await;
        let output = opt.output_mode;
        if let Err(error) = self.request(&client, output).await {
            let uncertain = match &error {
                ClientError::Transport(_) | ClientError::InvalidResponseFormat(_) => true,
                ClientError::Http(status, _, _) => {
                    status.is_server_error() || status.is_redirection()
                }
                _ => false,
            };
            if matches!(op_type, OpType::Write) && uncertain {
                let review = if matches!(self, Self::RevokeRegistration { .. }) {
                    "Review the current grant inventory"
                } else {
                    "Review the current policy status"
                };
                eprintln!("The mutation result is unconfirmed. {review} before submitting another change.");
            }
            match (&error, self) {
                (
                    ClientError::Http(StatusCode::CONFLICT, _, _),
                    Self::RevokeRegistration { .. },
                ) => {
                    eprintln!("The open grant set changed. Review every page again with --include-inactive and no person filter.");
                }
                (ClientError::Http(StatusCode::CONFLICT, _, _), _) => {
                    eprintln!("Run status again and review the current policy before submitting a change.");
                }
                (ClientError::Http(StatusCode::NOT_FOUND, _, _), _) => {
                    eprintln!("The resource server could not be found or dynamic client registration is unavailable.");
                }
                _ => {}
            }
            handle_client_error(error, output);
        }
    }

    async fn request(&self, client: &KanidmClient, output: OutputMode) -> Result<(), ClientError> {
        match self {
            Self::Status { resource_server } => {
                let status = client
                    .idm_oauth2_registration_status(resource_server)
                    .await?;
                print_status(output, status);
            }
            Self::Grants {
                resource_server,
                registration,
                person,
                include_inactive,
                after,
                limit,
            } => {
                let page = client
                    .idm_oauth2_registration_grants(
                        resource_server,
                        *registration,
                        *person,
                        *include_inactive,
                        *after,
                        usize::from(*limit),
                    )
                    .await?;
                print_grants(output, page);
            }
            Self::Enable {
                resource_server,
                profiles,
                scopes,
                eligible,
            } => {
                let generation = client
                    .idm_oauth2_registration_enable(
                        resource_server,
                        profiles.iter().copied().collect(),
                        scopes.iter().cloned().collect(),
                        eligible.iter().copied().collect(),
                    )
                    .await?;
                output.print_struct(Applied { generation });
            }
            Self::SetScopes {
                resource_server,
                generation,
                revision,
                scopes,
            } => {
                let generation = client
                    .idm_oauth2_registration_set_scopes(
                        resource_server,
                        *generation,
                        *revision,
                        scopes.iter().cloned().collect(),
                    )
                    .await?;
                output.print_struct(Applied { generation });
            }
            Self::UpdateEligible {
                resource_server,
                generation,
                revision,
                add,
                remove,
            } => {
                let generation = client
                    .idm_oauth2_registration_update_eligible(
                        resource_server,
                        *generation,
                        *revision,
                        add.iter().copied().collect(),
                        remove.iter().copied().collect(),
                    )
                    .await?;
                output.print_struct(Applied { generation });
            }
            Self::Disable {
                resource_server,
                generation,
            } => {
                let revocation = client
                    .idm_oauth2_registration_disable(resource_server, *generation)
                    .await?;
                output.print_struct(revocation);
            }
            Self::RevokeRegistration {
                resource_server,
                registration,
                reviewed_grants,
            } => {
                let revocation = client
                    .idm_oauth2_registration_revoke(
                        resource_server,
                        *registration,
                        reviewed_grants.iter().copied().collect(),
                    )
                    .await?;
                output.print_struct(revocation);
            }
        }
        Ok(())
    }
}

fn print_status(output: OutputMode, status: Status) {
    let policy = status.policy.map(|policy| DcrPolicyStatus {
        allowed_profiles: policy.allowed_profiles,
        generation: policy.generation,
        revision: policy.revision,
        scopes: policy.scopes,
        eligible: policy.eligible,
        eligible_hidden: policy.eligible_hidden,
    });
    if matches!(output, OutputMode::Text) {
        if !status.conflicting_generations.is_empty() {
            println!("Conflicting policy generations are inactive.");
        } else if let Some(policy) = &policy {
            if policy.allowed_profiles.is_none() {
                println!("This historical policy has no explicit allowed profiles.");
            }
            if policy.eligible_hidden {
                println!("The policy includes eligible entries outside your access.");
            }
        } else {
            println!("Dynamic client registration is disabled for this resource server.");
        }
    }
    output.print_struct(DcrStatus {
        policy,
        conflicting_generations: status.conflicting_generations,
    });
}

fn print_grants(output: OutputMode, page: GrantPage) {
    if matches!(output, OutputMode::Text) {
        if page.partial {
            println!("This view may omit grants outside your access.");
        }
        if let Some(next) = page.next {
            println!(
                "Next page --after {},{},{}",
                next.registration, next.person, next.grant
            );
        }
    }
    output.print_struct(page);
}
