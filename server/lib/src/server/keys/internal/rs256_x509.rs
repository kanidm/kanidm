//! Certificates for clients that only accept a signing key with one.
//!
//! These prove nothing, as each is signed by its own key. A client trusts the key because it got it
//! from this server. AD FS does the same by default.

use crypto_glue::{
    rsa::{RS256PrivateKey, RS256PublicKey, RS256Signature, RS256SigningKey},
    spki::{Error as SpkiError, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef},
    traits::{EncodeDer, Pkcs1DecodeRsaPrivateKey, Pkcs8DecodePrivateKey, ToExtension},
    x509::{
        profile::BuilderProfile, uuid_to_serial, BasicConstraints, Builder, CertBuilderError,
        Certificate, CertificateBuilder, Extension, KeyUsage, KeyUsages, Name, TbsCertificate,
        Time, Validity,
    },
};
use std::{
    str::FromStr,
    time::{Duration, SystemTime},
};
use uuid::Uuid;

/// A certificate that can't sign others.
struct SelfSigned {
    name: Name,
}

impl BuilderProfile for SelfSigned {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.name.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, CertBuilderError> {
        let constraints = BasicConstraints {
            ca: false,
            path_len_constraint: None,
        };
        let key_usage = KeyUsage(KeyUsages::DigitalSignature.into());
        Ok(vec![
            constraints.to_extension(tbs.subject(), &[])?,
            key_usage.to_extension(tbs.subject(), &[])?,
        ])
    }
}

/// Everything in the certificate is from the arguments, and the signature is deterministic. So the
/// result is always the same, and doesn't have to be stored or replicated.
pub(super) fn self_signed(
    private_der: &[u8],
    valid_from: u64,
    host: &str,
) -> Result<Certificate, CertBuilderError> {
    let private_key = RS256PrivateKey::from_pkcs8_der(private_der)
        .map_err(SpkiError::from)
        .or_else(|err| RS256PrivateKey::from_pkcs1_der(private_der).map_err(|_| err))?;
    let public_key = SubjectPublicKeyInfoOwned::from_key(&RS256PublicKey::from(&private_key))?;
    let serial = Uuid::new_v5(&Uuid::NAMESPACE_OID, &public_key.to_der()?);
    let not_before = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(valid_from))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    CertificateBuilder::new(
        SelfSigned {
            name: Name::from_str(&format!("CN={host}"))?,
        },
        uuid_to_serial(serial),
        // RFC 5280 §4.1.2.5 - this has no expiry of its own, as the server decides about the key.
        Validity::new(Time::try_from(not_before)?, Time::INFINITY),
        public_key,
    )?
    .build::<RS256SigningKey, RS256Signature>(&RS256SigningKey::new(private_key))
}
