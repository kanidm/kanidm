//! This module contains the server's async tasks that are called from the various frontend
//! components to conduct operations. These are separated based on protocol versions and
//! if they are read or write transactions internally.

use crate::scim_outbound::Writer;
use kanidmd_lib::idm::{ldap::LdapServer, server::IdmServer};
use std::sync::Arc;

pub struct QueryServerReadV1 {
    pub(crate) idms: Arc<IdmServer>,
    outbound_writer: Option<Arc<Writer>>,
    ldap: Arc<LdapServer>,
}

impl QueryServerReadV1 {
    pub fn new(idms: Arc<IdmServer>, ldap: Arc<LdapServer>) -> Self {
        debug!("Starting query server read worker ...");
        QueryServerReadV1 {
            idms,
            ldap,
            outbound_writer: None,
        }
    }

    pub fn start_static(
        idms: Arc<IdmServer>,
        ldap: Arc<LdapServer>,
        outbound_writer: Option<Arc<Writer>>,
    ) -> &'static Self {
        Box::leak(Box::new(Self {
            outbound_writer,
            ..Self::new(idms, ldap)
        }))
    }
}

pub struct QueryServerWriteV1 {
    pub(crate) oauth_relay: Arc<crate::repl::oauth_relay::RelayState>,
    pub(crate) idms: Arc<IdmServer>,
    outbound_writer: Option<Arc<Writer>>,
}

impl QueryServerWriteV1 {
    pub fn new(idms: Arc<IdmServer>) -> Self {
        debug!("Starting a query server write worker ...");
        QueryServerWriteV1 {
            oauth_relay: Arc::default(),
            idms,
            outbound_writer: None,
        }
    }

    pub fn start_static(
        idms: Arc<IdmServer>,
        outbound_writer: Option<Arc<Writer>>,
    ) -> &'static Self {
        Box::leak(Box::new(Self {
            outbound_writer,
            ..Self::new(idms)
        }))
    }
}

pub mod internal;
pub mod read_action;
pub mod v1_authorise;
mod v1_branding;
pub mod v1_oauth2_registration;
pub mod v1_read;
pub mod v1_scim;
pub mod v1_scim_outbound;
pub mod v1_write;
pub mod write_action;
