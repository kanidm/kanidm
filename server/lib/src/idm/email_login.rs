//! Finding an account by its email address when somebody signs in, if the domain allows this.
//!
//! LDAP, UNIX and the commands that name an entry don't use this. They need the username.

use super::server::IdmServerAuthTransaction;
use crate::{event::SearchEvent, prelude::*, value::VALIDATE_EMAIL_RE};

impl IdmServerAuthTransaction<'_> {
    /// The account that has this email address, ignoring case. It is not found if several accounts
    /// do, as addresses are only unique including their case.
    ///
    /// Anybody can ask this before they sign in, so it never reads all entries. The index for parts of
    /// an address, which already ignores case, narrows it down. The address must be complete and not
    /// longer than one that can get mail (RFC 5321, section 4.5.3.1.3), as each part is looked up.
    pub(super) fn email_to_account_uuid(&mut self, address: &str) -> Result<Uuid, OperationError> {
        const MAX_LENGTH: usize = 254;

        if address.len() > MAX_LENGTH || !VALIDATE_EMAIL_RE.is_match(address) {
            return Err(OperationError::NoMatchingEntries);
        }

        let filter = filter!(f_sub(
            Attribute::Mail,
            PartialValue::new_email_address_s(address)
        ))
        .validate(self.qs_read.get_schema())
        .map_err(OperationError::SchemaViolation)?;
        let mut search = SearchEvent::new_internal(filter);
        search.ident.limits_mut().unindexed_allow = false;
        let candidates = self.qs_read.search(&search)?;

        let mut matches = candidates.iter().filter(|entry| {
            // Groups can have an address too.
            entry.attribute_equality(Attribute::Class, &EntryClass::Account.into())
                && entry
                    .get_ava_iter_mail(Attribute::Mail)
                    .is_some_and(|mut mails| mails.any(|mail| mail.eq_ignore_ascii_case(address)))
        });

        match (matches.next(), matches.next()) {
            (Some(entry), None) => Ok(entry.get_uuid()),
            (None, _) => Err(OperationError::NoMatchingEntries),
            (Some(_), Some(_)) => {
                warn!("Several accounts have this email address with different case, so none can sign in with it");
                Err(OperationError::NoMatchingEntries)
            }
        }
    }
}

#[cfg(test)]
mod tests;
