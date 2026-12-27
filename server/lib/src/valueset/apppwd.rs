use crate::{
    be::dbvalue::{DbValueApplicationPassword, DbValueSetV2},
    credential::{apppwd::ApplicationPassword, Password},
    prelude::*,
    schema::SchemaAttribute,
    valueset::{RevokedIds, ScimResolveStatus},
};
use std::collections::BTreeMap;

use kanidm_proto::scim_v1::server::ScimApplicationPasswordReference;

#[derive(Debug, Clone)]
pub struct ValueSetApplicationPassword {
    // The map key is application's UUID
    // The value is a vector instead of BTreeSet to use
    // PartialValue::Refer instead of having to implement
    // PartialValue::ApplicationPassword. For example
    // btreeset.remove takes a full ApplicationPassword
    // struct.
    map: BTreeMap<Uuid, Vec<ApplicationPassword>>,
    // By the id of the password.
    revoked: RevokedIds,
}

impl ValueSetApplicationPassword {
    pub fn new(ap: ApplicationPassword) -> Box<Self> {
        let mut map: BTreeMap<Uuid, Vec<ApplicationPassword>> = BTreeMap::new();
        map.entry(ap.application).or_default().push(ap);
        Box::new(ValueSetApplicationPassword {
            map,
            revoked: RevokedIds::default(),
        })
    }

    fn from_dbv_iter(
        data: impl Iterator<Item = DbValueApplicationPassword>,
    ) -> Result<ValueSet, OperationError> {
        let mut map: BTreeMap<Uuid, Vec<ApplicationPassword>> = BTreeMap::new();
        let mut revoked = RevokedIds::default();
        for ap in data {
            let ap = match ap {
                DbValueApplicationPassword::V1 {
                    refer,
                    application_refer,
                    label,
                    password,
                } => {
                    let password = Password::try_from(password)
                        .map_err(|()| OperationError::InvalidValueState)?;
                    ApplicationPassword {
                        uuid: refer,
                        application: application_refer,
                        label,
                        password,
                    }
                }
                DbValueApplicationPassword::RevokedV1 { refer, revoked_at } => {
                    revoked.insert(refer, revoked_at.into());
                    continue;
                }
            };
            map.entry(ap.application).or_default().push(ap);
        }
        let mut vs = ValueSetApplicationPassword { map, revoked };
        vs.drop_revoked();
        Ok(Box::new(vs))
    }

    pub fn from_dbvs2(data: Vec<DbValueApplicationPassword>) -> Result<ValueSet, OperationError> {
        Self::from_dbv_iter(data.into_iter())
    }

    fn to_vec_dbvs(&self) -> Vec<DbValueApplicationPassword> {
        self.map
            .values()
            .flat_map(|v| {
                v.iter().map(|ap| DbValueApplicationPassword::V1 {
                    refer: ap.uuid,
                    application_refer: ap.application,
                    label: ap.label.clone(),
                    password: ap.password.to_dbpasswordv1(),
                })
            })
            .chain(
                self.revoked
                    .iter()
                    .map(|(u, cid)| DbValueApplicationPassword::RevokedV1 {
                        refer: *u,
                        revoked_at: cid.into(),
                    }),
            )
            .collect()
    }

    fn drop_revoked(&mut self) {
        self.map.retain(|_, passwords| {
            passwords.retain(|ap| !self.revoked.contains(&ap.uuid));
            !passwords.is_empty()
        });
    }

    /// Keep the passwords of both sets, except for those that either of them has revoked. If
    /// passwords with the same label were added on different servers, both are kept.
    fn merge_passwords(
        &mut self,
        other: &BTreeMap<Uuid, Vec<ApplicationPassword>>,
        revoked: Option<&RevokedIds>,
    ) {
        for (application, passwords) in other {
            let existing = self.map.entry(*application).or_default();
            for ap in passwords {
                if !existing.iter().any(|e| e.uuid == ap.uuid) {
                    existing.push(ap.clone());
                }
            }
        }
        if let Some(revoked) = revoked {
            self.revoked.merge(revoked);
        }
        self.drop_revoked();
    }

    /// Revoke the passwords that match.
    fn revoke(&mut self, cid: &Cid, matches: impl Fn(&ApplicationPassword) -> bool) {
        for ap in self.map.values().flatten().filter(|ap| matches(ap)) {
            self.revoked.insert(ap.uuid, *cid);
        }
        self.drop_revoked();
    }
}

impl ValueSetT for ValueSetApplicationPassword {
    fn insert_checked(&mut self, value: Value) -> Result<bool, OperationError> {
        match value {
            // A revoked password must remain revoked.
            Value::ApplicationPassword(ap) if self.revoked.contains(&ap.uuid) => Ok(false),
            Value::ApplicationPassword(ap) => {
                let application_entries = self.map.entry(ap.application).or_default();

                if let Some(application_entry) = application_entries
                    .iter_mut()
                    .find(|entry_app_password| *entry_app_password == &ap)
                {
                    // Overwrite on duplicated labels for the same application. This is a new
                    // password, so it has a new uuid, which ends sessions of the previous one.
                    *application_entry = ap;
                } else {
                    // Or just add it.
                    application_entries.push(ap);
                }
                Ok(true)
            }
            _ => Err(OperationError::InvalidValueState),
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.revoked = RevokedIds::default();
    }

    fn remove(&mut self, pv: &PartialValue, cid: &Cid) -> bool {
        match pv {
            // Deletes all passwords for the referred application
            PartialValue::Refer(u) => self.revoke(cid, |ap| ap.application == *u),
            // Delete specific application password
            PartialValue::Uuid(u) => self.revoke(cid, |ap| ap.uuid == *u),
            _ => {}
        }
        self.map.is_empty() && self.revoked.is_empty()
    }

    fn purge(&mut self, cid: &Cid) -> bool {
        self.revoke(cid, |_| true);
        // The attribute must persist for as long as there are records of revoked passwords.
        self.revoked.is_empty()
    }

    fn trim(&mut self, trim_cid: &Cid) {
        self.revoked.trim(trim_cid);
    }

    fn contains(&self, pv: &PartialValue) -> bool {
        match pv {
            PartialValue::Uuid(u) => self.map.values().any(|v| v.iter().any(|ap| ap.uuid == *u)),
            PartialValue::Refer(u) => self
                .map
                .values()
                .any(|v| v.iter().any(|ap| ap.application == *u)),
            _ => false,
        }
    }

    fn substring(&self, _pv: &PartialValue) -> bool {
        false
    }

    fn startswith(&self, _pv: &PartialValue) -> bool {
        false
    }

    fn endswith(&self, _pv: &PartialValue) -> bool {
        false
    }

    fn lessthan(&self, _pv: &PartialValue) -> bool {
        false
    }

    fn len(&self) -> usize {
        let mut count = 0;
        for v in self.map.values() {
            count += v.len();
        }
        count
    }

    fn generate_idx_eq_keys(&self) -> Vec<String> {
        self.map
            .keys()
            .map(|u| u.as_hyphenated().to_string())
            .collect()
    }

    fn syntax(&self) -> SyntaxType {
        SyntaxType::ApplicationPassword
    }

    fn validate(&self, _schema_attr: &SchemaAttribute) -> bool {
        self.map.iter().all(|(_, v)| {
            v.iter().all(|ap| {
                Value::validate_str_escapes(ap.label.as_str())
                    && Value::validate_singleline(ap.label.as_str())
            })
        })
    }

    fn to_proto_string_clone_iter(&self) -> Box<dyn Iterator<Item = String> + '_> {
        Box::new(self.map.values().flat_map(|v| {
            v.iter()
                .map(|ap| format!("App: {} Label: {}", ap.application, ap.label))
        }))
    }

    fn to_scim_value(&self) -> Option<ScimResolveStatus> {
        if self.map.is_empty() {
            // Only records of revoked passwords remain.
            return None;
        }
        Some(ScimResolveStatus::Resolved(ScimValueKanidm::from(
            self.map
                .values()
                .flatten()
                .map(|app_pwd| ScimApplicationPasswordReference {
                    uuid: app_pwd.uuid,
                    application_uuid: app_pwd.application,
                    label: app_pwd.label.clone(),
                })
                .collect::<Vec<_>>(),
        )))
    }

    fn to_db_valueset_v2(&self) -> DbValueSetV2 {
        let data = self.to_vec_dbvs();
        DbValueSetV2::ApplicationPassword(data)
    }

    fn to_partialvalue_iter(&self) -> Box<dyn Iterator<Item = PartialValue> + '_> {
        Box::new(
            self.map
                .values()
                .flat_map(|v| v.iter().map(|ap| ap.uuid))
                .map(PartialValue::Refer),
        )
    }

    fn to_value_iter(&self) -> Box<dyn Iterator<Item = Value> + '_> {
        Box::new(
            self.map
                .values()
                .flat_map(|v| v.iter().map(|ap| Value::ApplicationPassword(ap.clone()))),
        )
    }

    fn equal(&self, other: &ValueSet) -> bool {
        if let Some(other_map) = other.as_application_password_map() {
            &self.map == other_map && Some(&self.revoked) == other.as_revoked_ids()
        } else {
            debug_assert!(false);
            false
        }
    }

    fn merge(&mut self, other: &ValueSet) -> Result<(), OperationError> {
        if let Some(b) = other.as_application_password_map() {
            self.merge_passwords(b, other.as_revoked_ids());
            Ok(())
        } else {
            debug_assert!(false);
            Err(OperationError::InvalidValueState)
        }
    }

    fn as_application_password_map(&self) -> Option<&BTreeMap<Uuid, Vec<ApplicationPassword>>> {
        Some(&self.map)
    }

    fn as_revoked_ids(&self) -> Option<&RevokedIds> {
        Some(&self.revoked)
    }

    fn as_ref_uuid_iter(&self) -> Option<Box<dyn Iterator<Item = Uuid> + '_>> {
        // This is what ties us as a type that can be refint checked.
        Some(Box::new(self.map.keys().copied()))
    }

    fn repl_merge_valueset(&self, older: &ValueSet, trim_cid: &Cid) -> Option<ValueSet> {
        // If the older value has a different type - return nothing, we
        // just take the newer value.
        let b = older.as_application_password_map()?;
        let mut vs = Box::new(self.clone());
        vs.merge_passwords(b, older.as_revoked_ids());
        vs.trim(trim_cid);
        Some(vs)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        credential::{apppwd::ApplicationPassword, Password},
        prelude::*,
        valueset::{from_db_valueset_v2, ValueSetApplicationPassword},
    };
    use kanidm_lib_crypto::CryptoPolicy;
    use std::collections::BTreeSet;

    fn application_password(application: Uuid, label: &str) -> ApplicationPassword {
        ApplicationPassword {
            uuid: Uuid::new_v4(),
            application,
            label: label.to_string(),
            password: Password::new_pbkdf2(&CryptoPolicy::minimum(), label)
                .expect("Failed to create password"),
        }
    }

    fn ids(vs: &ValueSet) -> BTreeSet<Uuid> {
        vs.as_application_password_map()
            .unwrap()
            .values()
            .flatten()
            .map(|ap| ap.uuid)
            .collect()
    }

    #[test]
    fn test_valueset_application_password_revoked() {
        let app = Uuid::new_v4();
        let other_app = Uuid::new_v4();
        let [ended, retained] = ["ended", "retained"].map(|l| application_password(app, l));
        let elsewhere = application_password(other_app, "elsewhere");
        let one_cid = Cid::new_count(1);
        let two_cid = Cid::new_count(2);

        let mut before: ValueSet = ValueSetApplicationPassword::new(ended.clone());
        for ap in [&retained, &elsewhere] {
            before
                .insert_checked(Value::ApplicationPassword(ap.clone()))
                .unwrap();
        }
        let mut after = before.clone();
        assert!(!after.remove(&PartialValue::Uuid(ended.uuid), &one_cid));
        let expect = BTreeSet::from([retained.uuid, elsewhere.uuid]);
        assert_eq!(ids(&after), expect);
        assert!(!before.equal(&after));

        // The removal is kept, whichever side is the latest, and can't be undone by adding it.
        for (newer, older) in [(&before, &after), (&after, &before)] {
            let merged = newer.repl_merge_valueset(older, &one_cid).unwrap();
            assert_eq!(ids(&merged), expect);
            assert!(merged.equal(&after));
        }
        assert_eq!(
            after.insert_checked(Value::ApplicationPassword(ended.clone())),
            Ok(false)
        );
        assert_eq!(ids(&after), expect);

        // It is kept in storage, without the label or the password.
        let stored = after.to_db_valueset_v2();
        let json = serde_json::to_string(&stored).unwrap();
        assert!(json.contains(&ended.uuid.to_string()));
        assert!(!json.contains("\"ended\""));
        assert!(from_db_valueset_v2(stored).unwrap().equal(&after));

        // Removing an application removes its passwords only.
        assert!(!after.remove(&PartialValue::Refer(app), &one_cid));
        assert_eq!(ids(&after), BTreeSet::from([elsewhere.uuid]));
        assert!(!after.purge(&one_cid));
        assert!(after.is_empty());
        assert!(after.to_scim_value().is_none());
        assert!(!after.to_db_valueset_v2().is_empty());

        // Once all servers have the change, nothing remains.
        after.trim(&one_cid);
        assert!(!after.to_db_valueset_v2().is_empty());
        after.trim(&two_cid);
        assert!(after.to_db_valueset_v2().is_empty());
    }

    // Test the remove operation, removing all application passwords for an
    // application should also remove the KV pair.
    #[test]
    fn test_valueset_application_password_remove() {
        let app1_uuid = Uuid::new_v4();
        let app2_uuid = Uuid::new_v4();
        let ap1_uuid = Uuid::new_v4();
        let ap2_uuid = Uuid::new_v4();
        let ap3_uuid = Uuid::new_v4();

        let ap1: ApplicationPassword = ApplicationPassword {
            uuid: ap1_uuid,
            application: app1_uuid,
            label: "apppwd1".to_string(),
            password: Password::new_pbkdf2(&CryptoPolicy::minimum(), "apppwd1")
                .expect("Failed to create password"),
        };

        let ap2: ApplicationPassword = ApplicationPassword {
            uuid: ap2_uuid,
            application: app1_uuid,
            label: "apppwd2".to_string(),
            password: Password::new_pbkdf2(&CryptoPolicy::minimum(), "apppwd2")
                .expect("Failed to create password"),
        };

        let ap3: ApplicationPassword = ApplicationPassword {
            uuid: ap3_uuid,
            application: app2_uuid,
            label: "apppwd3".to_string(),
            password: Password::new_pbkdf2(&CryptoPolicy::minimum(), "apppwd3")
                .expect("Failed to create password"),
        };

        let mut vs: ValueSet = ValueSetApplicationPassword::new(ap1);
        assert_eq!(vs.len(), 1);

        let res = vs
            .insert_checked(Value::ApplicationPassword(ap2))
            .expect("Failed to insert");
        assert!(res);
        assert_eq!(vs.len(), 2);

        let res = vs
            .insert_checked(Value::ApplicationPassword(ap3))
            .expect("Failed to insert");
        assert!(res);
        assert_eq!(vs.len(), 3);

        let res = vs.remove(&PartialValue::Uuid(Uuid::new_v4()), &Cid::new_zero());
        assert!(!res);
        assert_eq!(vs.len(), 3);

        let res = vs.remove(&PartialValue::Uuid(ap1_uuid), &Cid::new_zero());
        assert!(!res);
        assert_eq!(vs.len(), 2);

        let res = vs.remove(&PartialValue::Uuid(ap3_uuid), &Cid::new_zero());
        assert!(!res);
        assert_eq!(vs.len(), 1);

        // The records of the removed passwords remain.
        let res = vs.remove(&PartialValue::Uuid(ap2_uuid), &Cid::new_zero());
        assert!(!res);
        assert_eq!(vs.len(), 0);

        let res = vs.as_application_password_map().unwrap();
        assert_eq!(res.keys().len(), 0);
    }

    #[test]
    fn test_scim_application_password() {
        let app1_uuid = uuid::uuid!("7c3cd2b4-dc0d-43f5-999c-4912c2412405");
        let app2_uuid = uuid::uuid!("82eaeca8-4250-4b63-a94b-75a3764a9327");
        let ap1_uuid = uuid::uuid!("f36434ba-087a-4774-90ea-ebcda7f8c549");
        let ap2_uuid = uuid::uuid!("b78506c7-eb7a-45d8-a994-34e868ee1a9e");
        let ap3_uuid = uuid::uuid!("740a9d06-1188-4c48-9c5c-dbf863712c66");

        let ap1: ApplicationPassword = ApplicationPassword {
            uuid: ap1_uuid,
            application: app1_uuid,
            label: "apppwd1".to_string(),
            password: Password::new_pbkdf2(&CryptoPolicy::minimum(), "apppwd1")
                .expect("Failed to create password"),
        };

        let ap2: ApplicationPassword = ApplicationPassword {
            uuid: ap2_uuid,
            application: app1_uuid,
            label: "apppwd2".to_string(),
            password: Password::new_pbkdf2(&CryptoPolicy::minimum(), "apppwd2")
                .expect("Failed to create password"),
        };

        let ap3: ApplicationPassword = ApplicationPassword {
            uuid: ap3_uuid,
            application: app2_uuid,
            label: "apppwd3".to_string(),
            password: Password::new_pbkdf2(&CryptoPolicy::minimum(), "apppwd3")
                .expect("Failed to create password"),
        };

        let mut vs: ValueSet = ValueSetApplicationPassword::new(ap1);
        vs.insert_checked(Value::ApplicationPassword(ap2))
            .expect("Failed to insert");
        vs.insert_checked(Value::ApplicationPassword(ap3))
            .expect("Failed to insert");

        let data = r#"
[
  {
    "applicationUuid": "7c3cd2b4-dc0d-43f5-999c-4912c2412405",
    "label": "apppwd1",
    "uuid": "f36434ba-087a-4774-90ea-ebcda7f8c549"
  },
  {
    "applicationUuid": "7c3cd2b4-dc0d-43f5-999c-4912c2412405",
    "label": "apppwd2",
    "uuid": "b78506c7-eb7a-45d8-a994-34e868ee1a9e"
  },
  {
    "applicationUuid": "82eaeca8-4250-4b63-a94b-75a3764a9327",
    "label": "apppwd3",
    "uuid": "740a9d06-1188-4c48-9c5c-dbf863712c66"
  }
]
"#;
        crate::valueset::scim_json_reflexive(&vs, data);
    }
}
