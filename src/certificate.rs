//! Certificate generation and formatting utilities exposed via the public `certificate` module.
//!
//! This module provides helpers to generate self-signed certificates suitable for DTLS,
//! compute fingerprints, and format them for display. The crypto provider generates the
//! key, draws the serial number, signs the certificate and hashes the fingerprint; rcgen
//! only encodes the certificate.

use std::cell::RefCell;
use std::fmt;

use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa};
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};
use rcgen::{PublicKeyData, SignatureAlgorithm};
use time::{Duration, OffsetDateTime};

use crate::CryptoError;
use crate::buffer::Buf;
use crate::crypto::{CryptoProvider, SigningKey};
use crate::types::{HashAlgorithm, SignatureScheme};

/// Certificate utility error types
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateError {
    /// Invalid certificate format
    InvalidFormat,
    /// Fingerprint verification failed
    FingerprintMismatch,
    /// Certificate generation failed
    GenerationFailed,
    /// The generator or the crypto provider cannot make a certificate with this signature scheme
    UnsupportedScheme(SignatureScheme),
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertificateError::InvalidFormat => write!(f, "Invalid certificate format"),
            CertificateError::FingerprintMismatch => write!(f, "Fingerprint mismatch"),
            CertificateError::GenerationFailed => write!(f, "Certificate generation failed"),
            CertificateError::UnsupportedScheme(scheme) => {
                write!(f, "Cannot generate a certificate for {scheme:?}")
            }
        }
    }
}

impl std::error::Error for CertificateError {}

pub use crate::DtlsCertificate;

/// Generate a self-signed ECDSA P-256/SHA-256 certificate for DTLS
///
/// Uses the provider [`Config::builder()`](crate::Config::builder) would: the installed
/// default, else the one compiled in by the `aws-lc-rs` or `rust-crypto` feature. Fails
/// when there is none.
///
/// This function requires the `rcgen` feature to be enabled.
pub fn generate_self_signed_certificate() -> Result<DtlsCertificate, CertificateError> {
    let provider = CryptoProvider::resolve_default().ok_or(CertificateError::GenerationFailed)?;
    generate_self_signed_certificate_with(&provider, SignatureScheme::ECDSA_SECP256R1_SHA256)
}

/// Generate a self-signed certificate for DTLS with a given crypto provider and signature scheme
///
/// The provider generates the key, draws the serial number and signs the certificate. The
/// certificate is valid from a day before it is made, so peers whose clocks run behind accept
/// it, until a year after, with the subject `CN=DTLS Peer, O=DTLS`.
///
/// The scheme is that of the certificate's key, for its own signature and for the handshake
/// signatures made with it. It is independent of the key exchange groups. Supported:
///
/// * [`SignatureScheme::ECDSA_SECP256R1_SHA256`], which WebRTC endpoints expect
/// * [`SignatureScheme::ECDSA_SECP384R1_SHA384`]
///
/// Fails with [`CertificateError::UnsupportedScheme`] for any other scheme, or one the provider
/// cannot generate a key for.
///
/// This function requires the `rcgen` feature to be enabled.
pub fn generate_self_signed_certificate_with(
    provider: &CryptoProvider,
    scheme: SignatureScheme,
) -> Result<DtlsCertificate, CertificateError> {
    let (algorithm, hash) = match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256 => (&PKCS_ECDSA_P256_SHA256, HashAlgorithm::SHA256),
        SignatureScheme::ECDSA_SECP384R1_SHA384 => (&PKCS_ECDSA_P384_SHA384, HashAlgorithm::SHA384),
        _ => return Err(CertificateError::UnsupportedScheme(scheme)),
    };
    let failed = |_| CertificateError::GenerationFailed;

    let mut generated =
        provider
            .key_provider
            .generate_signing_key(scheme)
            .map_err(|e| match e {
                CryptoError::UnsupportedSigningKeyScheme(s) => {
                    CertificateError::UnsupportedScheme(s)
                }
                _ => CertificateError::GenerationFailed,
            })?;
    let signer = ProviderSigner {
        key: RefCell::new(
            provider
                .key_provider
                .load_private_key(&generated.private_key)
                .map_err(failed)?,
        ),
        public_key: std::mem::take(&mut generated.public_key),
        algorithm,
        hash,
    };

    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| CertificateError::GenerationFailed)?;

    // Set up distinguished name
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::OrganizationName, "DTLS".to_string());
    distinguished_name.push(DnType::CommonName, "DTLS Peer".to_string());
    params.distinguished_name = distinguished_name;

    // Configure as end entity certificate (not a CA)
    params.is_ca = IsCa::NoCa;

    // Valid from a day ago, so a peer whose clock runs behind ours doesn't reject it as not yet
    // valid, until a year from now.
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(365);

    // Serial number: must be unique for Firefox compatibility, not only across all certificates
    // of this process, but also across all certificates of other processes/machines!
    // See: https://github.com/versatica/mediasoup/issues/127#issuecomment-474460153
    // and https://github.com/algesten/str0m/issues/517
    // Drawn from the provider's random source. The key pair comes from the key provider, which
    // like the key exchange groups uses its backend's own generator.
    let mut serial_buf = [0u8; 16];
    provider
        .secure_random
        .fill(&mut serial_buf)
        .map_err(failed)?;
    params.serial_number = Some(serial_buf.to_vec().into());

    let cert = params
        .self_signed(&signer)
        .map_err(|_| CertificateError::GenerationFailed)?;

    Ok(DtlsCertificate {
        certificate: cert.der().to_vec(),
        // The certificate keeps the key; what's left in `generated` is zeroed on drop.
        private_key: std::mem::take(&mut generated.private_key),
    })
}

/// Calculate a certificate fingerprint using SHA-256
///
/// Hashes with the provider [`Config::builder()`](crate::Config::builder) would use.
///
/// This function requires the `rcgen` feature to be enabled.
///
/// # Panics
///
/// Panics if there is no crypto provider: none installed as the default, and neither the
/// `aws-lc-rs` nor the `rust-crypto` feature enabled.
pub fn calculate_fingerprint(cert_der: &[u8]) -> Vec<u8> {
    let provider = CryptoProvider::resolve_default().expect(
        "No crypto provider available. Either install a default via \
         CryptoProvider::install_default(), or enable the 'aws-lc-rs' or 'rust-crypto' feature.",
    );
    let mut hash = provider.hash_provider.create_hash(HashAlgorithm::SHA256);
    hash.update(cert_der);
    let mut out = Buf::new();
    hash.clone_and_finalize(&mut out);
    out.into_vec()
}

/// Format a fingerprint as a colon-separated hex string
/// Example: "AF:12:F6:..."
pub fn format_fingerprint(fingerprint: &[u8]) -> String {
    fingerprint
        .iter()
        .map(|byte| format!("{:02X}", byte))
        .collect::<Vec<String>>()
        .join(":")
}

impl DtlsCertificate {
    /// Returns the certificate fingerprint as raw bytes.
    ///
    /// The fingerprint is computed by hashing the DER-encoded certificate
    /// with SHA-256 and is therefore 32 bytes long.
    ///
    /// This method requires the `rcgen` feature to be enabled.
    pub fn fingerprint(&self) -> Vec<u8> {
        calculate_fingerprint(&self.certificate)
    }

    /// Returns the certificate fingerprint as a human-readable string.
    ///
    /// The string is the SHA-256 fingerprint formatted as uppercase
    /// hex byte pairs separated by colons, for example "AF:12:F6:...".
    ///
    /// This method requires the `rcgen` feature to be enabled.
    pub fn fingerprint_str(&self) -> String {
        format_fingerprint(&self.fingerprint())
    }
}

/// Signs a certificate for rcgen with a key the crypto provider loaded.
struct ProviderSigner {
    key: RefCell<Box<dyn SigningKey>>,
    public_key: Vec<u8>,
    algorithm: &'static SignatureAlgorithm,
    hash: HashAlgorithm,
}

impl PublicKeyData for ProviderSigner {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

impl rcgen::SigningKey for ProviderSigner {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = Buf::new();
        self.key
            .borrow_mut()
            .sign(msg, self.hash, &mut signature)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        Ok(signature.into_vec())
    }
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use super::*;

    #[test]
    fn test_self_signed_certificate() {
        // Generate a certificate
        let cert = generate_self_signed_certificate().unwrap();

        // Check certificate format
        assert!(!cert.certificate.is_empty());
        assert!(!cert.private_key.is_empty());

        // Fingerprint should be 32 bytes (SHA-256)
        assert_eq!(cert.fingerprint().len(), 32);
    }

    #[test]
    fn test_unique_serial_numbers() {
        // Generate two certificates
        let cert1 = generate_self_signed_certificate().unwrap();
        let cert2 = generate_self_signed_certificate().unwrap();

        // Fingerprints should be different (unique serial numbers + keys)
        assert_ne!(cert1.fingerprint(), cert2.fingerprint());

        // Parse the certificates to verify serial numbers are different
        use x509_parser::prelude::*;
        let (_, parsed1) = X509Certificate::from_der(&cert1.certificate).unwrap();
        let (_, parsed2) = X509Certificate::from_der(&cert2.certificate).unwrap();
        assert_ne!(
            parsed1.serial, parsed2.serial,
            "Serial numbers must be unique for Firefox compatibility"
        );
    }

    #[test]
    fn test_fingerprint_formatting() {
        let test_fingerprint = vec![0xAF, 0x12, 0xF6, 0x38, 0x2A];
        let formatted = format_fingerprint(&test_fingerprint);
        assert_eq!(formatted, "AF:12:F6:38:2A");

        // Test with an actual generated certificate
        let cert = generate_self_signed_certificate().unwrap();
        let formatted = format_fingerprint(&cert.fingerprint());

        // Verify the format
        assert_eq!(formatted.len(), 95); // 32 bytes * 3 - 1 = 95 (32 hex pairs with : between them)
        assert!(formatted.contains(':'));

        // Each segment should be 2 hex chars
        for segment in formatted.split(':') {
            assert_eq!(segment.len(), 2);
            // Verify it's valid hex
            assert!(u8::from_str_radix(segment, 16).is_ok());
        }
    }
}
