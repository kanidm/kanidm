use serde::{Deserialize, Deserializer, Serialize};
use utoipa::{
    openapi::{
        schema::{AdditionalProperties, ObjectBuilder, Type},
        RefOr, Schema,
    },
    PartialSchema, ToSchema,
};

pub const BRANDING_FORMAT_V1: u64 = 1;
pub const BRANDING_MAX_REQUEST_BYTES: usize = 1100 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrandingLayout {
    Centred,
    Split,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrandingSurface {
    Plain,
    Paper,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BrandingPalette {
    pub panel: String,
    pub lettering: String,
    pub accent: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BrandingWelcome {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    #[schema(value_type = String, required = false)]
    pub heading: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
pub enum BrandingMediaType {
    #[serde(rename = "image/png")]
    Png,
    #[serde(rename = "image/webp")]
    Webp,
}

impl BrandingMediaType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrandingField {
    Theme,
    Format,
    Palette,
    #[serde(rename = "palette.panel")]
    Panel,
    #[serde(rename = "palette.lettering")]
    Lettering,
    #[serde(rename = "palette.accent")]
    Accent,
    Layout,
    Surface,
    Welcome,
    #[serde(rename = "welcome.heading")]
    Heading,
    Logo,
    SidebarMark,
    Icon,
    SignIn,
    SignInCompact,
    Help,
    SignedOut,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrandingReason {
    Invalid,
    Unsupported,
    Contrast,
    Dimensions,
    Size,
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Field order is part of the version 1 stored format. The admin and public
/// projections share those fields, with their own image representation.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
pub struct BrandingFields<T> {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub palette: Option<BrandingPalette>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub layout: Option<BrandingLayout>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub surface: Option<BrandingSurface>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub welcome: Option<BrandingWelcome>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub logo: Option<T>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub sidebar_mark: Option<T>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub icon: Option<T>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub sign_in: Option<T>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub sign_in_compact: Option<T>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub help: Option<T>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub signed_out: Option<T>,
}

impl<T> Default for BrandingFields<T> {
    fn default() -> Self {
        Self {
            palette: None,
            layout: None,
            surface: None,
            welcome: None,
            logo: None,
            sidebar_mark: None,
            icon: None,
            sign_in: None,
            sign_in_compact: None,
            help: None,
            signed_out: None,
        }
    }
}

impl<T> BrandingFields<T> {
    pub fn images(&self) -> impl Iterator<Item = (BrandingField, &T)> {
        [
            (BrandingField::Logo, self.logo.as_ref()),
            (BrandingField::SidebarMark, self.sidebar_mark.as_ref()),
            (BrandingField::Icon, self.icon.as_ref()),
            (BrandingField::SignIn, self.sign_in.as_ref()),
            (BrandingField::SignInCompact, self.sign_in_compact.as_ref()),
            (BrandingField::Help, self.help.as_ref()),
            (BrandingField::SignedOut, self.signed_out.as_ref()),
        ]
        .into_iter()
        .filter_map(|(slot, image)| image.map(|image| (slot, image)))
    }

    pub fn try_map_images<U, E>(
        &self,
        mut map: impl FnMut(BrandingField, &T) -> Result<U, E>,
    ) -> Result<BrandingFields<U>, E> {
        Ok(BrandingFields {
            palette: self.palette.clone(),
            layout: self.layout,
            surface: self.surface,
            welcome: self.welcome.clone(),
            logo: self
                .logo
                .as_ref()
                .map(|i| map(BrandingField::Logo, i))
                .transpose()?,
            sidebar_mark: self
                .sidebar_mark
                .as_ref()
                .map(|i| map(BrandingField::SidebarMark, i))
                .transpose()?,
            icon: self
                .icon
                .as_ref()
                .map(|i| map(BrandingField::Icon, i))
                .transpose()?,
            sign_in: self
                .sign_in
                .as_ref()
                .map(|i| map(BrandingField::SignIn, i))
                .transpose()?,
            sign_in_compact: self
                .sign_in_compact
                .as_ref()
                .map(|i| map(BrandingField::SignInCompact, i))
                .transpose()?,
            help: self
                .help
                .as_ref()
                .map(|i| map(BrandingField::Help, i))
                .transpose()?,
            signed_out: self
                .signed_out
                .as_ref()
                .map(|i| map(BrandingField::SignedOut, i))
                .transpose()?,
        })
    }
}

/// Editable image uses padded standard base64. The server validates the media type and bytes.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BrandingImageData {
    pub media_type: String,
    pub data: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrandingTheme {
    pub format: u64,
    #[serde(flatten)]
    pub fields: BrandingFields<BrandingImageData>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SiteBranding {
    pub revision: String,
    pub format: u64,
    #[serde(flatten)]
    pub fields: BrandingFields<String>,
}

// Flatten the field definitions in the schema as well as in Serde. Composing
// separately closed objects via allOf would reject the format and revision.
fn branding_schema<T: PartialSchema>() -> ObjectBuilder {
    let mut schema = ObjectBuilder::new()
        .additional_properties(Some(AdditionalProperties::FreeForm(false)))
        .property(
            "format",
            ObjectBuilder::new()
                .schema_type(Type::Integer)
                .enum_values(Some([BRANDING_FORMAT_V1])),
        )
        .required("format")
        .property("palette", BrandingPalette::schema())
        .property("layout", BrandingLayout::schema())
        .property("surface", BrandingSurface::schema())
        .property("welcome", BrandingWelcome::schema());
    for slot in [
        "logo",
        "sidebar_mark",
        "icon",
        "sign_in",
        "sign_in_compact",
        "help",
        "signed_out",
    ] {
        schema = schema.property(slot, T::schema());
    }
    schema
}

impl PartialSchema for BrandingTheme {
    fn schema() -> RefOr<Schema> {
        branding_schema::<BrandingImageData>().into()
    }
}

impl ToSchema for BrandingTheme {}

impl PartialSchema for SiteBranding {
    fn schema() -> RefOr<Schema> {
        branding_schema::<String>()
            .property("revision", String::schema())
            .required("revision")
            .into()
    }
}

impl ToSchema for SiteBranding {}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrandingState {
    Unset,
    Ready,
    Unavailable,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
pub struct BrandingAdminInfo {
    pub state: BrandingState,
    pub revision: String,
    #[schema(required = true)]
    pub theme: Option<BrandingTheme>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BrandingPut {
    pub base_revision: String,
    #[serde(deserialize_with = "required_nullable")]
    #[schema(required = true)]
    pub theme: Option<BrandingTheme>,
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}
