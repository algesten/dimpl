//! Self-signed certificates made by each compiled-in provider, for each signature scheme.

#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::CryptoError;
use dimpl::certificate::{CertificateError, generate_self_signed_certificate_with};
use dimpl::crypto::{Buf, SignatureScheme, cert_named_group};
use dimpl::crypto::{CryptoProvider, HashAlgorithm, NamedGroup, SignatureAlgorithm};
use dimpl::crypto::{KeyProvider, SigningKey};
use dimpl::{Config, Dtls, DtlsCertificate, Output};
use x509_parser::prelude::{FromDer, X509Certificate};

const SCHEMES: [(SignatureScheme, HashAlgorithm, NamedGroup); 2] = [
    (
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        HashAlgorithm::SHA256,
        NamedGroup::Secp256r1,
    ),
    (
        SignatureScheme::ECDSA_SECP384R1_SHA384,
        HashAlgorithm::SHA384,
        NamedGroup::Secp384r1,
    ),
];

type NewDtls = fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls;

#[allow(unused_mut, clippy::vec_init_then_push)]
fn providers() -> Vec<(&'static str, CryptoProvider)> {
    let mut providers = Vec::new();
    #[cfg(feature = "aws-lc-rs")]
    providers.push(("aws-lc-rs", dimpl::crypto::aws_lc_rs::default_provider()));
    #[cfg(feature = "rust-crypto")]
    providers.push((
        "rust-crypto",
        dimpl::crypto::rust_crypto::default_provider(),
    ));
    providers
}

#[test]
fn generated_certificates_reload_and_verify() {
    for (name, provider) in providers() {
        for (scheme, hash, group) in SCHEMES {
            let context = format!("{name} {scheme:?}");
            let cert = generate_self_signed_certificate_with(&provider, scheme)
                .unwrap_or_else(|e| panic!("{context}: generate: {e}"));
            assert_eq!(cert_named_group(&cert.certificate), Ok(group), "{context}");

            let (_, parsed) = X509Certificate::from_der(&cert.certificate)
                .unwrap_or_else(|e| panic!("{context}: parse: {e}"));
            // 16 random bytes, and a leading zero when the top bit is set
            let serial = parsed.raw_serial();
            let serial = serial.strip_prefix(&[0]).unwrap_or(serial);
            assert!(
                !serial.is_empty() && serial.len() <= 16,
                "{context}: serial {serial:?}"
            );
            // valid from a day before it was made, until a year after
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after 1970")
                .as_secs() as i64;
            let validity = parsed.validity();
            let day = 24 * 60 * 60;
            let from = now - validity.not_before.timestamp();
            let until = validity.not_after.timestamp() - now;
            assert!(
                (day - 60..=day + 60).contains(&from),
                "{context}: from {from}"
            );
            assert!(
                (365 * day - 60..=365 * day + 60).contains(&until),
                "{context}: until {until}"
            );

            let tbs = parsed.tbs_certificate.as_ref();
            let self_signature = &parsed.signature_value.data;

            // Every compiled-in provider accepts the self-signature, against the certificate's
            // own public key.
            for (verifier, other) in providers() {
                other
                    .signature_verification
                    .verify_signature(
                        &cert.certificate,
                        tbs,
                        self_signature,
                        hash,
                        SignatureAlgorithm::ECDSA,
                    )
                    .unwrap_or_else(|e| panic!("{context}: {verifier} self-signature: {e}"));
            }

            // The private key reloads, and it is the key of the certificate.
            let mut key = provider
                .key_provider
                .load_private_key(&cert.private_key)
                .unwrap_or_else(|e| panic!("{context}: reload key: {e}"));
            assert_eq!(key.hash_algorithm(), hash, "{context}");
            let mut signature = Buf::new();
            key.sign(b"handshake", hash, &mut signature)
                .unwrap_or_else(|e| panic!("{context}: sign: {e}"));
            provider
                .signature_verification
                .verify_signature(
                    &cert.certificate,
                    b"handshake",
                    &signature,
                    hash,
                    SignatureAlgorithm::ECDSA,
                )
                .unwrap_or_else(|e| panic!("{context}: key signature: {e}"));
        }
    }
}

#[test]
fn generated_certificates_complete_a_handshake() {
    let versions: [(&str, NewDtls); 2] = [("DTLS 1.2", Dtls::new_12), ("DTLS 1.3", Dtls::new_13)];
    for (name, provider) in providers() {
        for (scheme, _, _) in SCHEMES {
            for (version, new) in versions {
                let context = format!("{name} {scheme:?} {version}");
                let client_cert = generate_self_signed_certificate_with(&provider, scheme)
                    .unwrap_or_else(|e| panic!("{context}: generate: {e}"));
                let server_cert = generate_self_signed_certificate_with(&provider, scheme)
                    .unwrap_or_else(|e| panic!("{context}: generate: {e}"));
                let config = Arc::new(
                    Config::builder()
                        .with_crypto_provider(provider.clone())
                        .build()
                        .unwrap_or_else(|e| panic!("{context}: config: {e}")),
                );
                let now = Instant::now();
                let mut client = new(config.clone(), client_cert.clone(), now);
                let mut server = new(config, server_cert.clone(), now);
                client.set_active(true);
                server.set_active(false);

                let (client_saw, server_saw) = handshake(&mut client, &mut server, now, &context);
                assert_eq!(
                    client_saw, server_cert.certificate,
                    "{context}: client's peer"
                );
                assert_eq!(
                    server_saw, client_cert.certificate,
                    "{context}: server's peer"
                );
            }
        }
    }
}

#[test]
fn unsupported_scheme_fails() {
    for (name, provider) in providers() {
        assert_eq!(
            generate_self_signed_certificate_with(&provider, SignatureScheme::ED25519)
                .expect_err(name),
            CertificateError::UnsupportedScheme(SignatureScheme::ED25519)
        );
    }
}

/// A key provider that only loads keys, so it keeps the default `generate_signing_key`.
#[derive(Debug)]
struct LoadOnly;

impl KeyProvider for LoadOnly {
    fn load_private_key(&self, _key_der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        unreachable!("generation fails before any key is loaded")
    }
}

#[test]
fn provider_without_key_generation_reports_the_scheme() {
    for (name, provider) in providers() {
        let provider = CryptoProvider {
            key_provider: &LoadOnly,
            ..provider
        };
        let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
        assert_eq!(
            generate_self_signed_certificate_with(&provider, scheme).expect_err(name),
            CertificateError::UnsupportedScheme(scheme)
        );
    }
}

/// Runs the handshake to completion and returns the certificate each side received.
fn handshake(
    client: &mut Dtls,
    server: &mut Dtls,
    mut now: Instant,
    context: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mut client_side = Side::default();
    let mut server_side = Side::default();
    for _ in 0..100 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
        let mut to_server = client_side.drain(client);
        let mut to_client = server_side.drain(server);
        while !to_server.is_empty() || !to_client.is_empty() {
            for packet in to_server.drain(..) {
                server.handle_packet(&packet).expect("server packet");
                to_client.extend(server_side.drain(server));
            }
            for packet in to_client.drain(..) {
                client.handle_packet(&packet).expect("client packet");
                to_server.extend(client_side.drain(client));
            }
        }
        if client_side.connected && server_side.connected {
            // unwrap: is ok because both sides send their certificate before they connect
            return (
                client_side.peer_cert.unwrap(),
                server_side.peer_cert.unwrap(),
            );
        }
        now += Duration::from_millis(10);
    }
    panic!("{context}: handshake did not complete");
}

#[derive(Default)]
struct Side {
    connected: bool,
    peer_cert: Option<Vec<u8>>,
}

impl Side {
    /// Polls to `Timeout`, keeping what the handshake reports and returning the packets.
    fn drain(&mut self, endpoint: &mut Dtls) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut buf = vec![0u8; 4096];
        loop {
            match endpoint.poll_output(&mut buf) {
                Output::Packet(p) => packets.push(p.to_vec()),
                Output::Connected => self.connected = true,
                Output::PeerCert(cert) => self.peer_cert = Some(cert.to_vec()),
                Output::Timeout(_) => return packets,
                _ => {}
            }
        }
    }
}
