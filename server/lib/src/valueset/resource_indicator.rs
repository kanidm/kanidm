use crate::{
    prelude::*,
    schema::SchemaAttribute,
    utils::valid_resource_identifier,
    valueset::{DbValueSetV2, ScimResolveStatus, ValueSet, ValueSetResolveStatus, ValueSetScimPut},
};
use kanidm_proto::scim_v1::{client::ScimStrings, JsonValue};
use std::collections::BTreeSet;

/// RFC 8707 resource indicators, and host names in their place. These are compared character by character, so unlike a
/// [`Url`], they are never normalised.
#[derive(Debug, Clone)]
pub struct ValueSetResourceIndicator {
    set: BTreeSet<String>,
}

impl ValueSetResourceIndicator {
    pub fn new(uri: String) -> Box<Self> {
        Box::new(ValueSetResourceIndicator {
            set: BTreeSet::from([uri]),
        })
    }

    pub fn from_dbvs2(data: Vec<String>) -> Result<ValueSet, OperationError> {
        Ok(Box::new(ValueSetResourceIndicator {
            set: data.into_iter().collect(),
        }))
    }

    /// Searches for a part of a value ignore case, as LDAP and similar expect.
    fn any_insensitive(&self, pv: &PartialValue, matches: fn(&str, &str) -> bool) -> bool {
        match pv {
            PartialValue::Utf8(part) => {
                let part = part.to_lowercase();
                self.set
                    .iter()
                    .any(|uri| matches(&uri.to_lowercase(), &part))
            }
            _ => {
                debug_assert!(false);
                false
            }
        }
    }
}

impl ValueSetScimPut for ValueSetResourceIndicator {
    fn from_scim_json_put(value: JsonValue) -> Result<ValueSetResolveStatus, OperationError> {
        let ScimStrings(values) = serde_json::from_value(value).map_err(|err| {
            error!(?err, "SCIM resource indicator syntax invalid");
            OperationError::SC0026Utf8SyntaxInvalid
        })?;

        Ok(ValueSetResolveStatus::Resolved(Box::new(
            ValueSetResourceIndicator {
                set: values.into_iter().collect(),
            },
        )))
    }
}

impl ValueSetT for ValueSetResourceIndicator {
    fn insert_checked(&mut self, value: Value) -> Result<bool, OperationError> {
        match value {
            Value::ResourceIndicator(uri) => Ok(self.set.insert(uri)),
            _ => {
                debug_assert!(false);
                Err(OperationError::InvalidValueState)
            }
        }
    }

    fn clear(&mut self) {
        self.set.clear();
    }

    fn remove(&mut self, pv: &PartialValue, _cid: &Cid) -> bool {
        match pv {
            PartialValue::Utf8(uri) => {
                self.set.remove(uri);
            }
            _ => {
                debug_assert!(false);
            }
        };
        self.set.is_empty()
    }

    fn contains(&self, pv: &PartialValue) -> bool {
        match pv {
            PartialValue::Utf8(uri) => self.set.contains(uri),
            _ => false,
        }
    }

    fn substring(&self, pv: &PartialValue) -> bool {
        self.any_insensitive(pv, |uri, part| uri.contains(part))
    }

    fn startswith(&self, pv: &PartialValue) -> bool {
        self.any_insensitive(pv, |uri, part| uri.starts_with(part))
    }

    fn endswith(&self, pv: &PartialValue) -> bool {
        self.any_insensitive(pv, |uri, part| uri.ends_with(part))
    }

    fn lessthan(&self, _pv: &PartialValue) -> bool {
        false
    }

    fn len(&self) -> usize {
        self.set.len()
    }

    fn generate_idx_eq_keys(&self) -> Vec<String> {
        self.set.iter().cloned().collect()
    }

    fn syntax(&self) -> SyntaxType {
        SyntaxType::ResourceIndicator
    }

    fn validate(&self, _schema_attr: &SchemaAttribute) -> bool {
        self.set.iter().all(|uri| valid_resource_identifier(uri))
    }

    fn to_proto_string_clone_iter(&self) -> Box<dyn Iterator<Item = String> + '_> {
        Box::new(self.set.iter().cloned())
    }

    fn to_scim_value(&self) -> Option<ScimResolveStatus> {
        let mut iter = self.set.iter().cloned();
        if self.len() == 1 {
            let v = iter.next().unwrap_or_default();
            Some(v.into())
        } else {
            let arr = iter.collect::<Vec<_>>();
            Some(arr.into())
        }
    }

    fn to_db_valueset_v2(&self) -> DbValueSetV2 {
        DbValueSetV2::ResourceIndicator(self.set.iter().cloned().collect())
    }

    fn to_partialvalue_iter(&self) -> Box<dyn Iterator<Item = PartialValue> + '_> {
        Box::new(self.set.iter().cloned().map(PartialValue::Utf8))
    }

    fn to_value_iter(&self) -> Box<dyn Iterator<Item = Value> + '_> {
        Box::new(self.set.iter().cloned().map(Value::ResourceIndicator))
    }

    fn equal(&self, other: &ValueSet) -> bool {
        if let Some(other) = other.as_resource_indicator_set() {
            &self.set == other
        } else {
            debug_assert!(false);
            false
        }
    }

    fn merge(&mut self, other: &ValueSet) -> Result<(), OperationError> {
        if let Some(b) = other.as_resource_indicator_set() {
            mergesets!(self.set, b)
        } else {
            debug_assert!(false);
            Err(OperationError::InvalidValueState)
        }
    }

    fn as_resource_indicator_set(&self) -> Option<&BTreeSet<String>> {
        Some(&self.set)
    }
}

#[cfg(test)]
mod tests {
    use super::ValueSetResourceIndicator;
    use crate::{
        prelude::*,
        schema::SchemaAttribute,
        valueset::{from_db_valueset_v2, scim_json_put_reflexive, scim_json_reflexive},
    };

    // A URL parser would change the case, the port and the end of these.
    const ROOT: &str = "https://Mail.example.test:443";
    const PATH: &str = "https://mail.example.test/JMAP?tenant=Example%2fTest";

    #[test]
    fn test_resource_indicator_is_kept_exactly() {
        let mut vs: ValueSet = ValueSetResourceIndicator::new(ROOT.to_string());
        scim_json_reflexive(&vs, &format!(r#""{ROOT}""#));
        scim_json_put_reflexive::<ValueSetResourceIndicator>(&vs, &[]);

        vs.insert_checked(Value::ResourceIndicator(PATH.to_string()))
            .unwrap();
        scim_json_reflexive(&vs, &format!(r#"["{ROOT}", "{PATH}"]"#));
        scim_json_put_reflexive::<ValueSetResourceIndicator>(&vs, &[]);

        let stored = serde_json::to_string(&vs.to_db_valueset_v2()).unwrap();
        assert_eq!(stored, format!(r#"{{"RI":["{ROOT}","{PATH}"]}}"#));
        let loaded = from_db_valueset_v2(serde_json::from_str(&stored).unwrap()).unwrap();
        assert!(loaded.equal(&vs));
        assert_eq!(loaded.syntax(), SyntaxType::ResourceIndicator);

        assert!(vs.contains(&PartialValue::new_utf8s(ROOT)));
        assert!(!vs.contains(&PartialValue::new_utf8s("https://mail.example.test/")));
        assert!(!vs.contains(&PartialValue::new_utf8s(&PATH.to_lowercase())));

        // Only a search for a part ignores case.
        assert!(vs.substring(&PartialValue::new_utf8s("/jmap")));
        assert!(!vs.substring(&PartialValue::new_utf8s("/imap")));
        assert!(vs.startswith(&PartialValue::new_utf8s("HTTPS://")));
        assert!(!vs.startswith(&PartialValue::new_utf8s("mail")));
        assert!(vs.endswith(&PartialValue::new_utf8s(":443")));
        assert!(!vs.endswith(&PartialValue::new_utf8s("/jmap")));
    }

    #[test]
    fn test_resource_indicator_validation() {
        let schema_attr = SchemaAttribute::default();
        for (uri, valid) in [
            (ROOT, true),
            ("mail.example.test", true),
            ("Mail.example.test", false),
            ("", false),
        ] {
            let vs = ValueSetResourceIndicator::new(uri.to_string());
            assert_eq!(vs.validate(&schema_attr), valid, "{uri}");
        }
    }
}
