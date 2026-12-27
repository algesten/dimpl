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
            // valid from generation until one year after
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after 1970")
                .as_secs() as i64;
            let validity = parsed.validity();
            let day = 24 * 60 * 60;
            let from = now - validity.not_before.timestamp();
            let until = validity.not_after.timestamp() - now;
            assert!((-60..=60).contains(&from), "{context}: from {from}");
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
                assert!(client_saw.intermediates.is_empty());
                assert!(server_saw.intermediates.is_empty());
                assert_eq!(
                    client_saw.peer_cert,
                    Some(server_cert.certificate),
                    "{context}: client's peer"
                );
                assert_eq!(
                    server_saw.peer_cert,
                    Some(client_cert.certificate),
                    "{context}: server's peer"
                );
            }
        }
    }
}

#[test]
fn intermediate_events_precede_the_leaf_in_reverse_wire_order() {
    let versions: [(NewDtls, NewDtls); 5] = [
        (Dtls::new_12, Dtls::new_12),
        (Dtls::new_13, Dtls::new_13),
        (Dtls::new_auto, Dtls::new_auto),
        (Dtls::new_12, Dtls::new_auto),
        (Dtls::new_auto, Dtls::new_12),
    ];
    for (name, provider) in providers() {
        // Only transport and ordering are under test. Each DER value is distinct.
        let generate =
            || generate_self_signed_certificate_with(&provider, SCHEMES[0].0).expect("certificate");
        let parent = generate().certificate;
        let grandparent = generate().certificate;
        let client_cert = generate();
        let server_cert = generate();
        let config = |chain: Vec<Vec<u8>>| {
            Arc::new(
                Config::builder()
                    .with_crypto_provider(provider.clone())
                    .intermediates([vec![1]])
                    .intermediates(chain)
                    .build()
                    .expect("valid config"),
            )
        };
        for (new_client, new_server) in versions {
            let now = Instant::now();
            let mut client = new_client(config(vec![parent.clone()]), client_cert.clone(), now);
            let mut server = new_server(
                config(vec![parent.clone(), grandparent.clone()]),
                server_cert.clone(),
                now,
            );
            client.set_active(true);
            server.set_active(false);
            let (client_saw, server_saw) = handshake(&mut client, &mut server, now, name);
            assert_eq!(
                client_saw.intermediates,
                [grandparent.clone(), parent.clone()]
            );
            assert_eq!(
                server_saw.intermediates.as_slice(),
                std::slice::from_ref(&parent)
            );
            assert_eq!(
                client_saw.peer_cert.as_ref(),
                Some(&server_cert.certificate)
            );
            assert_eq!(
                server_saw.peer_cert.as_ref(),
                Some(&client_cert.certificate)
            );
        }
    }
}

#[test]
fn intermediate_list_limits() {
    for certs in [vec![vec![]], vec![vec![1]; 32]] {
        assert!(matches!(
            Config::builder().intermediates(certs).build(),
            Err(dimpl::Error::ConfigError(
                dimpl::ConfigError::InvalidIntermediates
            ))
        ));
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
) -> (Side, Side) {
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
            return (client_side, server_side);
        }
        now += Duration::from_millis(10);
    }
    panic!("{context}: handshake did not complete");
}

#[derive(Default)]
struct Side {
    connected: bool,
    peer_cert: Option<Vec<u8>>,
    intermediates: Vec<Vec<u8>>,
}

impl Side {
    /// Polls to `Timeout`, keeping what the handshake reports and returning the packets.
    fn drain(&mut self, endpoint: &mut Dtls) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut buf = Vec::new();
        loop {
            match endpoint.poll_output(&mut buf) {
                Output::Packet(p) => packets.push(p.to_vec()),
                Output::Connected => self.connected = true,
                Output::BufferTooSmall { needed } => {
                    assert!(needed > buf.len());
                    buf.resize(needed, 0);
                    continue;
                }
                Output::Intermediate(cert) => {
                    assert!(self.peer_cert.is_none(), "intermediate after leaf");
                    self.intermediates.push(cert.to_vec());
                }
                Output::PeerCert(cert) => assert!(self.peer_cert.replace(cert.to_vec()).is_none()),
                Output::Timeout(_) => return packets,
                _ => {}
            }
            // Force each certificate through the BufferTooSmall retry path.
            buf.clear();
        }
    }
}
