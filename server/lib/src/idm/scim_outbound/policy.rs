use crate::value::VALIDATE_EMAIL_RE;
use kanidm_proto::scim_outbound::{AddressPolicy, Issue, UsernameFormat};

fn unrestricted(policy: &AddressPolicy) -> bool {
    policy.allowed_domains.is_empty()
        && !policy.one_per_person_per_domain
        && !policy.manages_aliases()
}

/// Creation-time validation. Accept old records with extraneous domain
/// entries so their history can still be reconciled and suspended.
pub(super) fn valid_configuration(policy: &AddressPolicy) -> bool {
    if policy.username_format == UsernameFormat::Unrestricted {
        return unrestricted(policy);
    }
    if policy.manages_aliases() && policy.allowed_domains.is_empty() {
        return false;
    }
    // Use the same DNS-label syntax as email validation, with a fixed local
    // part. Enforce the total DNS name length separately.
    policy
        .allowed_domains
        .iter()
        .all(|domain| domain.len() <= 253 && VALIDATE_EMAIL_RE.is_match(&format!("x@{domain}")))
}

pub(super) fn validate_login(policy: &AddressPolicy, login: &str) -> Result<(), Issue> {
    if validated_domain(policy, login)?.is_some_and(|domain| !allows_domain(policy, domain)) {
        return Err(Issue::DomainNotAllowed);
    }
    Ok(())
}

pub(super) fn validate_login_format(policy: &AddressPolicy, login: &str) -> Result<(), Issue> {
    validated_domain(policy, login).map(|_| ())
}

fn validated_domain<'a>(policy: &AddressPolicy, login: &'a str) -> Result<Option<&'a str>, Issue> {
    if login.trim().is_empty() || login.chars().any(char::is_control) {
        return Err(Issue::InvalidPrimary);
    }
    if policy.username_format == UsernameFormat::Unrestricted {
        return unrestricted(policy)
            .then_some(None)
            .ok_or(Issue::InvalidPrimary);
    }
    let Some((local, domain)) = login.split_once('@') else {
        return Err(Issue::InvalidPrimary);
    };
    if !VALIDATE_EMAIL_RE.is_match(login)
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || local.len() > 64
        || login.len() > 254
    {
        return Err(Issue::InvalidPrimary);
    }
    Ok(Some(domain))
}

pub(super) fn allows_domain(policy: &AddressPolicy, domain: &str) -> bool {
    (!policy.manages_aliases() && policy.allowed_domains.is_empty())
        || policy
            .allowed_domains
            .iter()
            .any(|allowed| domain.eq_ignore_ascii_case(allowed))
}

pub(super) fn validate_alias(policy: &AddressPolicy, alias: &str) -> Result<(), Issue> {
    if !policy.manages_aliases() {
        return Err(Issue::InvalidAlias);
    }
    validate_login(policy, alias).map_err(|_| Issue::InvalidAlias)
}

/// A recorded claim can still occupy a domain when its login fails validation.
pub(super) fn capped_domain<'a>(policy: &AddressPolicy, login: &'a str) -> Option<&'a str> {
    if policy.one_per_person_per_domain {
        login.rsplit_once('@').map(|(_, domain)| domain)
    } else {
        None
    }
}
