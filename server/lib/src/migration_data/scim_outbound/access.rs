//! Scoped permissions for the typed outbound API. These strings in ACPs
//! are capability names only. No class permits storing values under them.
use super::{CONFIG, DESTINATION};
use crate::prelude::*;

pub(crate) const STATUS: &str = "scimoutboundstatus";
pub(crate) const CONFIGURE: &str = "scimoutboundconfigure";
pub(crate) const DESIGNATE: &str = "scimoutbounddesignate";
pub(crate) const CREDENTIAL: &str = "scimoutboundmanagecredential";
pub(crate) const RULES: &str = "scimoutboundrules";
pub(crate) const ASSIGN: &str = "scimoutboundassign";
pub(crate) const RETRY: &str = "scimoutboundretry";
pub(crate) const GROUP: &str = "scimoutboundgroup";
pub(crate) const ROUTING: &str = "scimoutboundrouting";
pub(crate) const DISPLAY: &str = "scimoutbounddisplay";

/// The only receiver of these permissions. System administrators choose its members, so
/// that `idm_admins` can't add themselves.
pub(crate) fn administrators() -> EntryInitNew {
    entry_init_fn([
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Uuid, Value::Uuid(UUID_IDM_SCIM_ADMINS)),
        (Attribute::Name, Value::new_iname("idm_scim_admins")),
        (
            Attribute::Description,
            Value::new_utf8s("Builtin Outbound SCIM Administration Group."),
        ),
        (Attribute::EntryManagedBy, Value::Refer(UUID_SYSTEM_ADMINS)),
        (Attribute::Member, Value::ReferN(UUID_SYSTEM_ADMINS)),
    ])
}

fn search_profile(
    uuid: Uuid,
    name: &str,
    description: &str,
    class: &str,
    rights: &[&str],
) -> EntryInitNew {
    let scope = ProtoFilter::And(vec![
        ProtoFilter::Eq(Attribute::Class.to_string(), class.to_string()),
        ProtoFilter::AndNot(Box::new(ProtoFilter::Or(vec![
            match_class_filter!(EntryClass::Recycled),
            match_class_filter!(EntryClass::Tombstone),
            ProtoFilter::Eq(
                Attribute::MemberOf.to_string(),
                UUID_IDM_HIGH_PRIVILEGE.to_string(),
            ),
        ]))),
    ]);
    let mut profile = entry_init_fn([
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value(),
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value(),
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value(),
        ),
        (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Description, Value::new_utf8s(description)),
        (
            Attribute::AcpReceiverGroup,
            Value::ReferN(UUID_IDM_SCIM_ADMINS),
        ),
        (Attribute::AcpTargetScope, Value::JsonFilt(scope)),
    ]);
    for right in rights {
        profile.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(right));
    }
    profile
}

pub(crate) fn profiles() -> [EntryInitNew; 3] {
    let mut destination = search_profile(
        uuid!("00000000-0000-0000-0000-9a2542639610"),
        "idm_acp_scim_outbound_destination",
        "Manage outbound SCIM destinations through the provisioning API.",
        DESTINATION,
        &[ATTR_UUID, ATTR_CLASS, STATUS, RULES],
    );
    destination.add_ava(Attribute::Class, EntryClass::AccessControlCreate.to_value());
    destination.add_ava(Attribute::Class, EntryClass::AccessControlModify.to_value());
    // The create check runs against the complete initial entry. Only the
    // typed path can create it. Never allow raw config updates or secret reads.
    for class in [EntryClass::Object.as_str(), DESTINATION] {
        destination.add_ava(Attribute::AcpCreateClass, Value::new_iutf8n(class));
    }
    for attr in [ATTR_UUID, ATTR_CLASS, CONFIG] {
        destination.add_ava(Attribute::AcpCreateAttr, Value::new_iutf8n(attr));
    }
    for right in [
        CONFIGURE, DESIGNATE, CREDENTIAL, RULES, ASSIGN, RETRY, GROUP, ROUTING, DISPLAY,
    ] {
        destination.add_ava(Attribute::AcpModifyPresentAttr, Value::new_iutf8n(right));
        destination.add_ava(Attribute::AcpModifyRemovedAttr, Value::new_iutf8n(right));
    }
    // Source use still requires independent directory visibility. These
    // profiles grant neither additional personal data nor membership rights.
    [
        destination,
        search_profile(
            uuid!("00000000-0000-0000-0000-9a2542639611"),
            "idm_acp_scim_outbound_person",
            "Approve a visible person as an outbound SCIM assignment source.",
            EntryClass::Person.as_str(),
            &[ASSIGN],
        ),
        search_profile(
            uuid!("00000000-0000-0000-0000-9a2542639612"),
            "idm_acp_scim_outbound_group",
            "Approve a visible group as an outbound SCIM assignment source.",
            EntryClass::Group.as_str(),
            &[GROUP],
        ),
    ]
}
