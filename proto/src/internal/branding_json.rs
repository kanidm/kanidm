//! Strict object parsing for editable branding. Keep the fields raw until the
//! format is known, and never put request values or unknown keys in an error.
use super::{
    BrandingField, BrandingFields, BrandingImageData, BrandingPalette, BrandingPut, BrandingReason,
    BrandingTheme, BrandingWelcome, OperationError, BRANDING_FORMAT_V1,
};
use serde::{
    de::{DeserializeOwned, Error, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::value::RawValue;
use std::{collections::BTreeMap, fmt};

struct RawObject {
    fields: BTreeMap<String, Box<RawValue>>,
    excess_keys: bool,
}

impl<'de> Deserialize<'de> for RawObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = RawObject;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a branding JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<RawObject, M::Error> {
                let mut fields = BTreeMap::new();
                let mut excess_keys = false;
                while let Some(key) = map.next_key::<String>()? {
                    if fields.contains_key(&key) {
                        return Err(M::Error::custom("invalid branding object key"));
                    }
                    // Version 1 has at most 12 fields. Keep space bounded
                    // while allowing a future format to appear after them.
                    if fields.len() >= 12 && key != "format" {
                        let _: &RawValue = map.next_value()?;
                        excess_keys = true;
                    } else {
                        fields.insert(key, map.next_value()?);
                    }
                }
                Ok(RawObject {
                    fields,
                    excess_keys,
                })
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}

type Result<T, E = OperationError> = std::result::Result<T, E>;

fn invalid(field: BrandingField) -> OperationError {
    OperationError::InvalidBranding {
        field,
        reason: BrandingReason::Invalid,
    }
}

impl RawObject {
    fn parse(bytes: &[u8], wrong_shape: OperationError) -> Result<Self> {
        // serde_json can deserialize a tuple into some derived structs. A map
        // visitor plus the initial token check separates type and syntax errors.
        if bytes
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace())
            != Some(b'{')
        {
            serde_json::from_slice::<&RawValue>(bytes)
                .map_err(|_| OperationError::InvalidValueState)?;
            return Err(wrong_shape);
        }
        serde_json::from_slice(bytes).map_err(|_| OperationError::InvalidValueState)
    }

    fn allow_only(&self, names: &[&str]) -> Result<()> {
        if !self.excess_keys && self.fields.keys().all(|key| names.contains(&key.as_str())) {
            Ok(())
        } else {
            Err(OperationError::InvalidValueState)
        }
    }

    fn finish(self) -> Result<()> {
        if !self.excess_keys && self.fields.is_empty() {
            Ok(())
        } else {
            Err(OperationError::InvalidValueState)
        }
    }

    fn field(&mut self, name: &str) -> Option<Box<RawValue>> {
        self.fields.remove(name)
    }

    fn required<T: DeserializeOwned>(&mut self, name: &str, field: BrandingField) -> Result<T> {
        self.field(name)
            .ok_or_else(|| invalid(field))
            .and_then(|value| decode(value.get(), field))
    }

    fn optional<T: DeserializeOwned>(
        &mut self,
        name: &str,
        field: BrandingField,
    ) -> Result<Option<T>> {
        self.field(name)
            .map(|value| decode(value.get(), field))
            .transpose()
    }

    fn subobject(&mut self, name: &str, field: BrandingField) -> Result<Option<Self>> {
        self.field(name)
            .map(|value| Self::parse(value.get().as_bytes(), invalid(field)))
            .transpose()
    }

    fn image(&mut self, name: &str, field: BrandingField) -> Result<Option<BrandingImageData>> {
        self.subobject(name, field)?
            .map(|mut image| {
                image.allow_only(&["media_type", "data"])?;
                let media_type = image.required("media_type", field)?;
                let data = image.required("data", field)?;
                image.finish()?;
                Ok(BrandingImageData { media_type, data })
            })
            .transpose()
    }
}

fn decode<T: DeserializeOwned>(input: &str, field: BrandingField) -> Result<T> {
    serde_json::from_str(input).map_err(|_| invalid(field))
}

fn choice<T: DeserializeOwned>(
    object: &mut RawObject,
    name: &str,
    field: BrandingField,
) -> Result<Option<T>> {
    let Some(value) = object.field(name) else {
        return Ok(None);
    };
    // A well-typed but unknown choice is unsupported. Null, number and
    // other JSON types are invalid for this field.
    let _: String = decode(value.get(), field)?;
    serde_json::from_str(value.get())
        .map(Some)
        .map_err(|_| OperationError::InvalidBranding {
            field,
            reason: BrandingReason::Unsupported,
        })
}

impl BrandingTheme {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        use BrandingField as Field;

        let mut theme = RawObject::parse(bytes, invalid(Field::Theme))?;
        let format = theme.required("format", Field::Format)?;
        if format != BRANDING_FORMAT_V1 {
            return Err(OperationError::InvalidBranding {
                field: Field::Format,
                reason: BrandingReason::Unsupported,
            });
        }
        theme.allow_only(&[
            "palette",
            "layout",
            "surface",
            "welcome",
            "logo",
            "sidebar_mark",
            "icon",
            "sign_in",
            "sign_in_compact",
            "help",
            "signed_out",
        ])?;
        let palette = theme
            .subobject("palette", Field::Palette)?
            .map(|mut palette| {
                palette.allow_only(&["panel", "lettering", "accent"])?;
                let panel = palette.required("panel", Field::Panel)?;
                let lettering = palette.required("lettering", Field::Lettering)?;
                let accent = palette.required("accent", Field::Accent)?;
                palette.finish()?;
                Ok(BrandingPalette {
                    panel,
                    lettering,
                    accent,
                })
            })
            .transpose()?;
        let layout = choice(&mut theme, "layout", Field::Layout)?;
        let surface = choice(&mut theme, "surface", Field::Surface)?;
        let welcome = theme
            .subobject("welcome", Field::Welcome)?
            .map(|mut welcome| {
                welcome.allow_only(&["heading"])?;
                let heading = welcome.optional("heading", Field::Heading)?;
                welcome.finish()?;
                Ok(BrandingWelcome { heading })
            })
            .transpose()?;
        let fields = BrandingFields {
            palette,
            layout,
            surface,
            welcome,
            logo: theme.image("logo", Field::Logo)?,
            sidebar_mark: theme.image("sidebar_mark", Field::SidebarMark)?,
            icon: theme.image("icon", Field::Icon)?,
            sign_in: theme.image("sign_in", Field::SignIn)?,
            sign_in_compact: theme.image("sign_in_compact", Field::SignInCompact)?,
            help: theme.image("help", Field::Help)?,
            signed_out: theme.image("signed_out", Field::SignedOut)?,
        };
        theme.finish()?;
        Ok(Self { format, fields })
    }
}

impl BrandingPut {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let malformed = || OperationError::InvalidValueState;
        let mut object = RawObject::parse(bytes, malformed())?;
        let base_revision = object.field("base_revision").ok_or_else(malformed)?;
        let base_revision = serde_json::from_str(base_revision.get()).map_err(|_| malformed())?;
        let theme = object.field("theme").ok_or_else(malformed)?;
        object.finish()?;
        let theme = if theme.get() == "null" {
            None
        } else {
            Some(BrandingTheme::from_json(theme.get().as_bytes())?)
        };
        Ok(Self {
            base_revision,
            theme,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BrandingField as Field;

    #[test]
    fn branding_json_rejects_escaped_duplicates() {
        for input in [
            br#"{"base_revision":"unset","theme":null,"th\u0065me":null}"#.as_slice(),
            br#"{"base_revision":"unset","theme":{"format":1,"logo":{"data":"Zg==","d\u0061ta":"Zg==","media_type":"image/png"}}}"#,
        ] {
            assert!(matches!(
                BrandingPut::from_json(input),
                Err(OperationError::InvalidValueState)
            ));
        }
    }

    #[test]
    fn branding_json_bounds_and_types() {
        let deep = format!(
            r#"{{"format":1,"welcome":{}0{}}}"#,
            "[".repeat(256),
            "]".repeat(256)
        );
        assert!(BrandingTheme::from_json(deep.as_bytes()).is_err());
        for (input, field) in [
            (br#"[]"#.as_slice(), Field::Theme),
            (br#"{"format":1,"welcome":[]}"#, Field::Welcome),
            (br#"{"format":1,"logo":["image/png","Zg=="]}"#, Field::Logo),
            (br#"{"format":18446744073709551616}"#, Field::Format),
            (
                br#"{"format":1,"welcome":{"heading":1e9999}}"#,
                Field::Heading,
            ),
        ] {
            assert!(matches!(
                BrandingTheme::from_json(input),
                Err(OperationError::InvalidBranding {
                    field: actual,
                    reason: BrandingReason::Invalid,
                }) if actual == field
            ));
        }
        assert!(matches!(
            BrandingPut::from_json(br#"["unset",null]"#),
            Err(OperationError::InvalidValueState)
        ));
    }

    #[test]
    fn branding_json_checks_format_before_unknown_fields() {
        let mut fields = (0..16)
            .map(|i| format!(r#""extra{i}":null"#))
            .collect::<Vec<_>>();
        fields.push(r#""format":2"#.into());
        let future = format!("{{{}}}", fields.join(","));
        assert!(matches!(
            BrandingTheme::from_json(future.as_bytes()),
            Err(OperationError::InvalidBranding {
                field: Field::Format,
                reason: BrandingReason::Unsupported,
            })
        ));
        assert!(matches!(
            BrandingTheme::from_json(
                future
                    .replace(r#""format":2"#, r#""format":null"#)
                    .as_bytes()
            ),
            Err(OperationError::InvalidBranding {
                field: Field::Format,
                reason: BrandingReason::Invalid,
            })
        ));
        assert!(matches!(
            BrandingTheme::from_json(future.replace(r#""format":2"#, r#""format":1"#).as_bytes()),
            Err(OperationError::InvalidValueState)
        ));
    }
}
