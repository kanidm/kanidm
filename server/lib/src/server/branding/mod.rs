//! Version 1 domain branding storage and presentation.
use crate::prelude::*;
use crypto_glue::{s256::Sha256, traits::Digest};
use kanidm_proto::internal::{
    BrandingField, BrandingFields, BrandingMediaType, BrandingReason, BRANDING_FORMAT_V1,
};
use serde::{Deserialize, Serialize};
use serde_with::{serde_as, Bytes};
use std::{
    collections::BTreeSet,
    convert::Infallible,
    fmt,
    sync::{Arc, Mutex, PoisonError},
};
use unicode_general_category::{get_general_category, GeneralCategory};

mod admin;
mod image;
pub use admin::valid_digest;
#[cfg(test)]
mod tests;

pub const MAX_BRANDING_RECORD: usize = 784 * 1024;
const MAX_IMAGES: usize = 768 * 1024;

#[serde_as]
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrandingImage {
    pub media_type: BrandingMediaType,
    #[serde_as(as = "Bytes")]
    pub data: Vec<u8>,
}

pub fn image_limit(field: BrandingField) -> usize {
    match field {
        BrandingField::Logo => 64 * 1024,
        BrandingField::SidebarMark | BrandingField::Icon => 32 * 1024,
        _ => 256 * 1024,
    }
}

pub fn invalid(field: BrandingField, reason: BrandingReason) -> OperationError {
    OperationError::InvalidBranding { field, reason }
}

pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Revisions also identify malformed private-binary sets so an operator can
/// replace or reset exactly the unusable value they read.
fn stored_revision(value: Option<&ValueSet>) -> (String, usize) {
    let Some(value) = value else {
        return ("unset".into(), 0);
    };
    if let Some(bytes) = value.to_private_binary_single() {
        return (digest(bytes), bytes.len());
    }
    let mut parts: Vec<_> = value
        .as_private_binary_set()
        .into_iter()
        .flatten()
        .collect();
    parts.sort_unstable();
    let mut hash = Sha256::new();
    // 0xff cannot begin a supported record. Frame each value so ordering
    // and concatenation cannot conflate different sets.
    hash.update(b"\xffinvalid-branding-set");
    let mut size = 0;
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
        size += part.len();
    }
    (hex::encode(hash.finalize()), size)
}

/// Prepare the canonical record. Call inside the authorised write transaction.
/// The domain plugin checks the complete stored representation, including pixels.
pub fn encode_theme(theme: BrandingFields<BrandingImage>) -> Result<Vec<u8>, OperationError> {
    let mut theme = check_fields(theme)?;
    theme = theme.try_map_images(|slot, image| check_image(slot, image, false))?;
    let bytes = encode_record(&theme)?;
    if bytes.len() > MAX_BRANDING_RECORD {
        return Err(invalid(BrandingField::Theme, BrandingReason::Size));
    }
    Ok(bytes)
}

fn encode_record(theme: &BrandingFields<BrandingImage>) -> Result<Vec<u8>, OperationError> {
    serde_cbor::to_vec(&(BRANDING_FORMAT_V1, theme))
        .map_err(|_| invalid(BrandingField::Theme, BrandingReason::Invalid))
}

fn check_fields(
    mut theme: BrandingFields<BrandingImage>,
) -> Result<BrandingFields<BrandingImage>, OperationError> {
    if theme.palette.is_none()
        && theme.layout.is_none()
        && theme.surface.is_none()
        && theme.welcome.is_none()
        && theme.images().next().is_none()
    {
        return Err(invalid(BrandingField::Theme, BrandingReason::Invalid));
    }

    if let Some(palette) = theme.palette.as_mut() {
        let panel = colour(&mut palette.panel, BrandingField::Panel)?;
        for (field, value) in [
            (BrandingField::Lettering, &mut palette.lettering),
            (BrandingField::Accent, &mut palette.accent),
        ] {
            let other = colour(value, field)?;
            if (panel.max(other) + 0.05) / (panel.min(other) + 0.05) < 4.5 {
                return Err(invalid(field, BrandingReason::Contrast));
            }
        }
    }

    if let Some(heading) = theme
        .welcome
        .as_ref()
        .and_then(|welcome| welcome.heading.as_ref())
    {
        if !valid_heading(heading) {
            return Err(invalid(BrandingField::Heading, BrandingReason::Invalid));
        }
    }

    let mut total = 0;
    for (field, image) in theme.images() {
        if image.data.len() > image_limit(field) {
            return Err(invalid(field, BrandingReason::Size));
        }
        total += image.data.len();
    }
    if total > MAX_IMAGES {
        return Err(invalid(BrandingField::Theme, BrandingReason::Size));
    }
    Ok(theme)
}

fn colour(value: &mut str, field: BrandingField) -> Result<f64, OperationError> {
    let Some(hex) = value.strip_prefix('#').filter(|hex| hex.len() == 6) else {
        return Err(invalid(field, BrandingReason::Invalid));
    };
    let mut channels = [0; 3];
    hex::decode_to_slice(hex, &mut channels)
        .map_err(|_| invalid(field, BrandingReason::Invalid))?;
    value.make_ascii_uppercase();

    let [r, g, b] = channels.map(|channel| {
        let srgb = f64::from(channel) / 255.0;
        if srgb <= 0.04045 {
            srgb / 12.92
        } else {
            ((srgb + 0.055) / 1.055).powf(2.4)
        }
    });
    Ok(r * 0.2126 + g * 0.7152 + b * 0.0722)
}

fn valid_heading(heading: &str) -> bool {
    use GeneralCategory::*;
    if heading.len() > 256 || heading.starts_with(' ') || heading.ends_with(' ') {
        return false;
    }
    let mut has_letter_or_digit = false;
    for (position, ch) in heading.chars().enumerate() {
        if position >= 64 || default_ignorable(ch) {
            return false;
        }
        match get_general_category(ch) {
            UppercaseLetter | LowercaseLetter | TitlecaseLetter | ModifierLetter | OtherLetter
            | DecimalNumber => has_letter_or_digit = true,
            NonspacingMark | SpacingMark | EnclosingMark => {}
            _ if " .,!?'’&():-".contains(ch) => {}
            _ => return false,
        }
    }
    has_letter_or_digit
}

// Unicode 16.0 Default_Ignorable_Code_Point. This table and the general
// category data are part of the version 1 heading grammar.
fn default_ignorable(ch: char) -> bool {
    matches!(ch as u32,
        0x00ad | 0x034f | 0x061c | 0x115f..=0x1160 | 0x17b4..=0x17b5 |
        0x180b..=0x180f | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f |
        0x3164 | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xfff0..=0xfff8 |
        0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0000..=0xe0fff)
}

fn check_image(
    slot: BrandingField,
    image: &BrandingImage,
    decode: bool,
) -> Result<BrandingImage, OperationError> {
    let is_mark = matches!(
        slot,
        BrandingField::Logo | BrandingField::SidebarMark | BrandingField::Icon
    );
    let data = match image.media_type {
        BrandingMediaType::Png => image::png(
            &image.data,
            |width, height| {
                let valid = match slot {
                    BrandingField::Icon => width == 180 && height == 180,
                    BrandingField::SidebarMark => width == height && (32..=256).contains(&width),
                    BrandingField::Logo => {
                        (1..=512).contains(&width) && (1..=512).contains(&height)
                    }
                    _ => (1..=1024).contains(&width) && (1..=1024).contains(&height),
                };
                valid.then_some(()).ok_or(BrandingReason::Dimensions)
            },
            decode,
        ),
        BrandingMediaType::Webp if !is_mark => {
            image::webp(&image.data, decode).map(|()| image.data.clone())
        }
        BrandingMediaType::Webp => Err(BrandingReason::Unsupported),
    }
    .map_err(|reason| invalid(slot, reason))?;
    // Stripping can only decrease the per-slot and aggregate lengths.
    Ok(BrandingImage {
        media_type: image.media_type,
        data,
    })
}

#[derive(Debug)]
pub(crate) enum StoredBrandingError {
    UnknownVersion(u64),
    Invalid(OperationError),
}

impl StoredBrandingError {
    pub(crate) fn into_operation_error(self) -> OperationError {
        match self {
            Self::UnknownVersion(_) => invalid(BrandingField::Format, BrandingReason::Unsupported),
            Self::Invalid(error) => error,
        }
    }
}

fn parse_record(bytes: &[u8]) -> Result<BrandingFields<BrandingImage>, StoredBrandingError> {
    let invalid_record =
        |reason| StoredBrandingError::Invalid(invalid(BrandingField::Theme, reason));
    if bytes.len() > MAX_BRANDING_RECORD {
        return Err(invalid_record(BrandingReason::Size));
    }
    // A canonical CBOR pair begins with array(2). Read the format before
    // asking Serde to interpret any part of the record.
    let payload = bytes
        .strip_prefix(&[0x82])
        .ok_or_else(|| invalid_record(BrandingReason::Invalid))?;
    let mut deserializer = serde_cbor::Deserializer::from_slice(payload);
    let version =
        u64::deserialize(&mut deserializer).map_err(|_| invalid_record(BrandingReason::Invalid))?;
    if version != BRANDING_FORMAT_V1 {
        return Err(StoredBrandingError::UnknownVersion(version));
    }
    let theme = BrandingFields::deserialize(&mut deserializer)
        .map_err(|_| invalid_record(BrandingReason::Invalid))?;
    deserializer
        .end()
        .map_err(|_| invalid_record(BrandingReason::Invalid))?;
    let theme = check_fields(theme).map_err(StoredBrandingError::Invalid)?;
    if encode_record(&theme).map_err(StoredBrandingError::Invalid)? != bytes {
        return Err(invalid_record(BrandingReason::Invalid));
    }
    for (slot, image) in theme.images() {
        let stripped = check_image(slot, image, true).map_err(StoredBrandingError::Invalid)?;
        if stripped.data != image.data {
            return Err(StoredBrandingError::Invalid(invalid(
                slot,
                BrandingReason::Invalid,
            )));
        }
    }
    Ok(theme)
}

pub(crate) fn validate_record(bytes: &[u8]) -> Result<(), OperationError> {
    parse_record(bytes)
        .map(|_| ())
        .map_err(StoredBrandingError::into_operation_error)
}

/// Remember diagnostics for opaque rejected revisions across reset and refresh.
#[derive(Default)]
pub(super) struct BrandingDiagnostics {
    rejected: Mutex<BTreeSet<(Uuid, String)>>,
}

impl BrandingDiagnostics {
    fn rejected(
        &self,
        domain: Uuid,
        replica: Uuid,
        revision: &str,
        bytes: usize,
        error: StoredBrandingError,
    ) {
        let first = {
            let mut rejected = self.rejected.lock().unwrap_or_else(PoisonError::into_inner);
            let key = (domain, revision.into());
            if rejected.contains(&key) {
                false
            } else {
                if rejected.len() >= 128 {
                    rejected.pop_first();
                }
                rejected.insert(key)
            }
        };
        if first {
            match error {
                StoredBrandingError::UnknownVersion(version) => {
                    admin_error!(%domain, %replica, %revision, bytes, %version, "Unknown domain branding format");
                }
                StoredBrandingError::Invalid(reason) => {
                    admin_error!(%domain, %replica, %revision, bytes, ?reason, "Invalid stored domain branding");
                }
            }
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub enum BrandingSnapshot {
    #[default]
    Unset,
    Ready(Arc<ReadyBranding>),
    Unavailable {
        revision: String,
        bytes: usize,
    },
}

#[derive(PartialEq, Eq)]
pub struct BrandingAsset {
    pub media_type: BrandingMediaType,
    pub data: bytes::Bytes,
}

#[derive(PartialEq, Eq)]
pub struct ReadyBranding {
    revision: String,
    bytes: usize,
    theme: BrandingFields<BrandingAsset>,
    public: BrandingFields<String>,
}

impl ReadyBranding {
    pub fn theme(&self) -> &BrandingFields<BrandingAsset> {
        &self.theme
    }

    pub fn public(&self) -> &BrandingFields<String> {
        &self.public
    }

    pub fn asset(&self, hash: &str) -> Option<&BrandingAsset> {
        self.public
            .images()
            .zip(self.theme.images())
            .find_map(|((_, expected), (_, image))| (expected == hash).then_some(image))
    }
}

impl BrandingSnapshot {
    pub fn revision(&self) -> &str {
        match self {
            Self::Unset => "unset",
            Self::Ready(ready) => &ready.revision,
            Self::Unavailable { revision, .. } => revision,
        }
    }

    pub fn state(&self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::Ready(_) => "ready",
            Self::Unavailable { .. } => "unavailable",
        }
    }

    fn bytes(&self) -> usize {
        match self {
            Self::Unset => 0,
            Self::Ready(ready) => ready.bytes,
            Self::Unavailable { bytes, .. } => *bytes,
        }
    }

    pub(super) fn reload(
        &self,
        value: Option<&ValueSet>,
        same_domain: bool,
        domain: Uuid,
        replica: Uuid,
        diagnostics: &BrandingDiagnostics,
    ) -> Self {
        let Some(value) = value else {
            return Self::Unset;
        };
        let (revision, bytes) = stored_revision(Some(value));
        if same_domain && self.revision() == revision {
            return self.clone();
        }
        let parsed = value
            .to_private_binary_single()
            .ok_or_else(|| {
                StoredBrandingError::Invalid(invalid(BrandingField::Theme, BrandingReason::Invalid))
            })
            .and_then(parse_record);
        match parsed {
            Ok(theme) => {
                let Ok(public) =
                    theme.try_map_images(|_, image| Ok::<_, Infallible>(digest(&image.data)));
                let Ok(theme) = theme.try_map_images(|_, image| {
                    Ok::<_, Infallible>(BrandingAsset {
                        media_type: image.media_type,
                        data: bytes::Bytes::copy_from_slice(&image.data),
                    })
                });
                Self::Ready(Arc::new(ReadyBranding {
                    revision,
                    bytes,
                    theme,
                    public,
                }))
            }
            Err(error) => {
                diagnostics.rejected(domain, replica, &revision, bytes, error);
                Self::Unavailable { revision, bytes }
            }
        }
    }
}

impl fmt::Debug for BrandingSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrandingSnapshot")
            .field("state", &self.state())
            .field("revision", &self.revision())
            .field("bytes", &self.bytes())
            .finish()
    }
}

pub(crate) fn check_schema(qs: &QueryServerWriteTransaction<'_>) -> Result<(), OperationError> {
    use crate::schema::SchemaTransaction;
    let schema = qs.get_schema();
    let installed = schema
        .get_attributes()
        .get(&Attribute::DomainUiBranding)
        .is_some_and(|attribute| {
            attribute.uuid == UUID_SCHEMA_ATTR_DOMAIN_UI_BRANDING
                && attribute.syntax == SyntaxType::PrivateBinary
                && bool::from(attribute.replicated)
                && !attribute.indexed
                && !attribute.unique
                && !attribute.sync_allowed
                && !attribute.phantom
                && !attribute.multivalue
        })
        && schema
            .get_classes()
            .get(EntryClass::DomainInfo.as_str())
            .is_some_and(|class| class.systemmay.contains(&Attribute::DomainUiBranding));
    if qs.get_domain_version() != DOMAIN_LEVEL_1_14
        || qs.get_domain_patch_level() < PATCH_LEVEL_11
        || !installed
    {
        return Err(OperationError::InvalidState);
    }
    Ok(())
}

pub(super) struct BrandingChange {
    caller: Uuid,
    actor: &'static str,
    replica: Uuid,
    old_revision: String,
    new_revision: String,
    old_bytes: usize,
    new_bytes: usize,
    reset: bool,
    outcome: &'static str,
}

impl BrandingChange {
    fn log(&self, outcome: &'static str) {
        admin_info!(
            caller = %self.caller,
            actor = self.actor,
            target = %UUID_DOMAIN_INFO,
            replica = %self.replica,
            action = if self.reset { "reset" } else { "publish" },
            old_revision = %self.old_revision,
            new_revision = %self.new_revision,
            old_bytes = self.old_bytes,
            new_bytes = self.new_bytes,
            outcome,
            "Domain branding change"
        );
    }
}

impl Drop for BrandingChange {
    fn drop(&mut self) {
        self.log(self.outcome);
    }
}

impl BrandingChange {
    pub(super) fn finish(mut self, committed: bool) {
        self.outcome = if committed { "committed" } else { "failed" };
    }
}

impl QueryServerWriteTransaction<'_> {
    pub(super) fn record_branding_change(
        &mut self,
        ident: &Identity,
        actor: &'static str,
        before: &[Arc<EntrySealedCommitted>],
        after: &[EntrySealedCommitted],
    ) -> bool {
        let Some((before, after)) = before
            .iter()
            .zip(after)
            .find(|(entry, _)| entry.get_uuid() == UUID_DOMAIN_INFO)
        else {
            return false;
        };
        let old = before.get_ava_set(Attribute::DomainUiBranding);
        let new = after.get_ava_set(Attribute::DomainUiBranding);
        if new == old {
            return false;
        }
        let (old_revision, old_bytes) = stored_revision(old);
        let (new_revision, new_bytes) = stored_revision(new);
        let change = BrandingChange {
            caller: ident.get_uuid(),
            actor,
            replica: self.get_server_uuid(),
            old_revision,
            new_revision,
            old_bytes,
            new_bytes,
            reset: new.is_none(),
            outcome: "aborted",
        };
        change.log("pending");
        self.branding_changes.push(change);
        true
    }
}
