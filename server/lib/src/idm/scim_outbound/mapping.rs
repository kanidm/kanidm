//! One parser for rule validation, access checks and rendering. Substituted
//! values are opaque strings, never parsed as templates or SCIM syntax.
use super::*;
use crate::schema::manifest::DomainSchemaManifest;
use regex::Regex;
use std::sync::Arc;

pub(super) type Published = Arc<BTreeSet<Attribute>>;

/// Resolve once per transaction. Missing or inconsistent schema must not
/// disable unrelated rules or independently confirmed suspensions.
pub(super) fn published<'a>(tx: &mut impl QueryServerTransaction<'a>) -> Published {
    tx.domain_schema_manifest()
        .ok()
        .flatten()
        .map(|manifest| Arc::new(manifest.person_strings(tx.get_schema())))
        .unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MappingKind {
    Primary,
    Display,
    Alias,
}

pub(super) fn extensions_permitted(
    mapping: &Mapping,
    kind: MappingKind,
    allows: impl Fn(&Attribute) -> bool,
) -> bool {
    render(mapping.into(), kind, |attr| {
        if !DomainSchemaManifest::is_extension(&attr) || allows(&attr) {
            Ok("sample")
        } else {
            Err(Issue::InvalidMapping)
        }
    })
    .is_ok()
}

pub(super) fn mappings(config: &RuleConfig) -> impl Iterator<Item = (&Mapping, MappingKind)> {
    std::iter::once((&config.primary, MappingKind::Primary))
        .chain(
            config
                .display_mapping
                .iter()
                .map(|value| (value, MappingKind::Display)),
        )
        .chain(
            config
                .aliases
                .values()
                .map(|alias| (&alias.value, MappingKind::Alias)),
        )
}

pub(super) fn check_published(
    config: &RuleConfig,
    fields: &Published,
) -> Result<(), OperationError> {
    if mappings(config)
        .all(|(value, kind)| extensions_permitted(value, kind, |attr| fields.contains(attr)))
    {
        Ok(())
    } else {
        Err(OperationError::InvalidValueState)
    }
}

#[derive(Clone, Default)]
pub struct AliasRestrictions {
    pub(super) denied: bool,
    pub(super) published: Published,
    pub(super) editable: BTreeSet<Attribute>,
    pub name: bool,
    pub display_name: bool,
}

impl AliasRestrictions {
    pub(super) fn routable(&self, attr: &Attribute) -> bool {
        self.published.contains(attr) && !self.editable.contains(attr)
    }

    pub(super) fn permits(&self, mapping: &Mapping) -> bool {
        !self.denied
            && render(mapping.into(), MappingKind::Alias, |attr| match attr {
                // The committed UUID cannot be edited, even with an ACP grant.
                Attribute::Uuid => Ok("sample"),
                Attribute::Name if !self.name => Ok("sample"),
                Attribute::DisplayName if !self.display_name => Ok("sample"),
                _ if self.routable(&attr) => Ok("sample"),
                _ => Err(Issue::UnapprovedRouting),
            })
            .is_ok()
    }
}

impl<'a> From<&'a Mapping> for Primary<'a> {
    fn from(mapping: &'a Mapping) -> Self {
        match mapping {
            Mapping::Fixed(value) => Self::Fixed(value),
            Mapping::LowercaseName { suffix } => Self::LowercaseName { suffix },
            Mapping::Template(value) => Self::Template(value),
        }
    }
}

pub(super) fn render<'a>(
    mapping: Primary,
    kind: MappingKind,
    mut read: impl FnMut(Attribute) -> Result<&'a str, Issue>,
) -> Result<String, Issue> {
    let mut template = match mapping {
        Primary::Fixed(value) => return Ok(value.to_owned()),
        Primary::LowercaseName { suffix } => {
            return Ok(format!("{}{suffix}", read(Attribute::Name)?.to_lowercase()));
        }
        Primary::Template(value) => value,
    };
    let mut result = String::new();
    while let Some((literal, rest)) = template.split_once('{') {
        if literal.contains('}') {
            return Err(Issue::InvalidMapping);
        }
        result.push_str(literal);
        let (expression, remaining) = rest.split_once('}').ok_or(Issue::InvalidMapping)?;
        let mut parts = expression.split('|');
        let mut value = match parts.next() {
            Some("name") => read(Attribute::Name)?,
            Some("displayname") => read(Attribute::DisplayName)?,
            Some("uuid") if kind == MappingKind::Alias && parts.clone().next().is_none() => {
                read(Attribute::Uuid)?
            }
            Some(name) if DomainSchemaManifest::valid_name(name) => read(Attribute::from(name))?,
            _ => return Err(Issue::InvalidMapping),
        }
        .to_owned();
        for transform in parts {
            match transform {
                "lowercase" => value = value.to_lowercase(),
                "uppercase" => value = value.to_uppercase(),
                "remove_whitespace" => value.retain(|c| !c.is_whitespace()),
                _ => return Err(Issue::InvalidMapping),
            }
        }
        if value.trim().is_empty() {
            return Err(Issue::InvalidMapping);
        }
        result.push_str(&value);
        template = remaining;
    }
    if template.contains('}') {
        return Err(Issue::InvalidMapping);
    }
    result.push_str(template);
    Ok(result)
}

impl AliasRestrictions {
    pub(super) fn input<'a>(
        &self,
        entry: &'a EntrySealedCommitted,
        attr: Attribute,
    ) -> Result<&'a str, Issue> {
        match attr {
            Attribute::Name => entry
                .get_ava_single_iname(attr)
                .filter(|s| !s.trim().is_empty())
                .ok_or(Issue::MissingName),
            Attribute::DisplayName => entry
                .get_ava_single_utf8(attr)
                .filter(|s| !s.trim().is_empty())
                .ok_or(Issue::MissingDisplayName),
            _ if self.published.contains(&attr) => {
                let values = entry.get_ava_set(&attr).ok_or(Issue::MissingExtension)?;
                let value = values.to_utf8_single().ok_or(Issue::InvalidMapping)?;
                if value.trim().is_empty() {
                    Err(Issue::MissingExtension)
                } else {
                    Ok(value)
                }
            }
            _ => Err(Issue::InvalidMapping),
        }
    }
}

pub(super) fn validate(config: &RuleConfig, policy: &AddressPolicy) -> Result<(), Issue> {
    let sample = render((&config.primary).into(), MappingKind::Primary, |attr| {
        if attr == Attribute::Name || DomainSchemaManifest::is_extension(&attr) {
            Ok("sample")
        } else {
            Err(Issue::UnapprovedRouting)
        }
    })?;
    let validate_login = if config.retired {
        // Retired mappings remain in history for suspension and recovery.
        // Their rendered values cannot create a new address.
        policy::validate_login_format
    } else {
        policy::validate_login
    };
    validate_login(policy, &sample)?;
    if !config.display_name {
        return Err(Issue::UnapprovedDisplayName);
    }
    if let Some(display) = &config.display_mapping {
        let sample = render(display.into(), MappingKind::Display, |_| Ok("sample"))?;
        if sample.trim().is_empty() || sample.chars().any(char::is_control) {
            return Err(Issue::InvalidMapping);
        }
    }
    for (id, alias) in &config.aliases {
        if id.is_nil() {
            return Err(Issue::InvalidAlias);
        }
        let sample = render((&alias.value).into(), MappingKind::Alias, |attr| {
            Ok(match attr {
                Attribute::Uuid => "00000000-0000-0000-0000-000000000000",
                _ => "sample",
            })
        })?;
        if !policy.manages_aliases() {
            return Err(Issue::InvalidAlias);
        }
        validate_login(policy, &sample).map_err(|_| Issue::InvalidAlias)?;
    }
    Ok(())
}

pub(super) enum DomainPattern {
    Fixed(String),
    Dynamic(Regex),
}

/// Domains a live mapping can generate, independent of its current members.
/// Render with markers that cannot occur in a valid address. UUID substitutions
/// have a fixed shape. Other substitutions may render any nonempty DNS text.
pub(super) fn domain_patterns(
    config: &RuleConfig,
) -> impl Iterator<Item = Result<DomainPattern, OperationError>> + '_ {
    const FIELD_MARKER: &str = "\0";
    const UUID_MARKER: &str = "\x01";
    const HYPHENATED_UUID: &str = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}";

    mappings(config)
        .filter(|(_, kind)| *kind != MappingKind::Display)
        .map(|(mapping, kind)| {
            let address = render(mapping.into(), kind, |attr| match attr {
                Attribute::Uuid => Ok(UUID_MARKER),
                _ => Ok(FIELD_MARKER),
            })
            .map_err(|_| OperationError::InvalidEntryState)?;
            let domain = address
                .rsplit_once('@')
                .map(|(_, domain)| domain.to_ascii_lowercase())
                .ok_or(OperationError::InvalidEntryState)?;
            if !domain.contains(FIELD_MARKER) && !domain.contains(UUID_MARKER) {
                return Ok(DomainPattern::Fixed(domain));
            }
            let pattern = regex::escape(&domain)
                .replace(FIELD_MARKER, ".+")
                .replace(UUID_MARKER, HYPHENATED_UUID);
            Regex::new(&format!(r"\A{pattern}\z"))
                .map(DomainPattern::Dynamic)
                .map_err(|_| OperationError::InvalidEntryState)
        })
}

pub(super) fn matches(entry: &EntrySealedCommitted, source: &Source) -> bool {
    match source {
        Source::Person(id) => *id == entry.get_uuid(),
        Source::Group(id) => {
            entry.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(*id))
        }
    }
}

impl<'a> Rule<'a> {
    pub(crate) fn unknown(id: Uuid) -> Self {
        Self {
            id,
            sources: None,
            approved_primary: None,
            display_name_approved: false,
            display_mapping: None,
            display_ownership: DisplayOwnership::default(),
            aliases: None,
            restricted: AliasRestrictions {
                denied: true,
                name: true,
                display_name: true,
                ..Default::default()
            },
        }
    }

    pub(crate) fn from_config(
        id: Uuid,
        config: &'a RuleConfig,
        sources: &'a [Source],
        restricted: AliasRestrictions,
    ) -> Self {
        Self {
            id,
            sources: Some(if config.retired { &[] } else { sources }),
            approved_primary: Some((&config.primary).into()),
            display_name_approved: config.display_name,
            display_mapping: config.display_mapping.as_ref(),
            display_ownership: config.display_ownership,
            aliases: Some(&config.aliases),
            restricted,
        }
    }
}
