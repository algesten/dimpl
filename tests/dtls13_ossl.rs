#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

// Keep OpenSSL and wolfSSL in separate test binaries.
#[path = "ossl/mod.rs"]
mod ossl_helper;

#[cfg(feature = "rcgen")]
#[path = "dtls13/common.rs"]
mod common;
#[cfg(feature = "rcgen")]
#[path = "dtls13/interop.rs"]
mod interop;
#[cfg(feature = "rcgen")]
#[path = "dtls13/openssl.rs"]
mod openssl_interop;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use dimpl::{Config, Dtls, DtlsCertificate, Output};

use crate::ossl_helper::{DtlsCertOptions, DtlsEvent, OsslDtlsCert};

#[test]
fn dimpl_client_openssl_server() {
    exchange(true);
}

#[test]
fn openssl_client_dimpl_server() {
    exchange(false);
}

fn exchange(dimpl_is_client: bool) {
    let local = OsslDtlsCert::new(DtlsCertOptions::default());
    let peer = OsslDtlsCert::new(DtlsCertOptions::default());
    let mut openssl = peer.new_dtls_impl().unwrap();
    openssl.set_active(!dimpl_is_client);
    let mut dtls = Dtls::new_13(
        Arc::new(Config::default()),
        DtlsCertificate {
            certificate: local.x509.to_der().unwrap(),
            private_key: local.pkey.private_key_to_pkcs8().unwrap(),
        },
        Instant::now(),
    );
    dtls.set_active(dimpl_is_client);

    let mut buf = [0; 2048];
    let mut events = VecDeque::new();
    let mut connected = false;
    let mut sent = false;
    let mut peer_cert = None;
    let mut dimpl_keys = None;
    let mut openssl_keys = None;
    let mut received_by_dimpl = Vec::new();
    let mut received_by_openssl = Vec::new();

    for _ in 0..40 {
        dtls.handle_timeout(Instant::now()).unwrap();
        openssl.handle_handshake(&mut events).unwrap();
        // Poll dimpl to Timeout after every packet.
        loop {
            loop {
                match dtls.poll_output(&mut buf) {
                    Output::Packet(data) => openssl.handle_receive(data, &mut events).unwrap(),
                    Output::Connected(_) => connected = true,
                    Output::PeerCert(cert) => peer_cert = Some(cert.to_vec()),
                    Output::KeyingMaterial(km, profile) => {
                        dimpl_keys = Some((km.as_ref().to_vec(), profile));
                    }
                    Output::ApplicationData(data) => received_by_dimpl.extend_from_slice(data),
                    Output::Timeout(_) => break,
                    other => panic!("unexpected output: {other:?}"),
                }
            }
            let Some(packet) = openssl.poll_datagram() else {
                break;
            };
            dtls.handle_packet(&packet).unwrap();
        }
        for event in events.drain(..) {
            match event {
                DtlsEvent::SrtpKeyingMaterial(km, profile) => openssl_keys = Some((km, profile)),
                DtlsEvent::Data(data) => received_by_openssl.extend_from_slice(&data),
                DtlsEvent::Connected | DtlsEvent::RemoteFingerprint(_) => {}
            }
        }
        // Exchange ordinary application data after both handshakes complete.
        if connected && openssl.is_connected() && !sent {
            openssl.handle_input(b"from OpenSSL").unwrap();
            dtls.send_application_data(b"from dimpl").unwrap();
            sent = true;
        }
        if !received_by_dimpl.is_empty() && !received_by_openssl.is_empty() {
            break;
        }
    }

    assert!(connected && openssl.is_connected());
    assert_eq!(peer_cert.unwrap(), peer.x509.to_der().unwrap());
    let (keys, profile) = dimpl_keys.unwrap();
    let (peer_keys, peer_profile) = openssl_keys.unwrap();
    assert_eq!(profile, peer_profile);
    assert!(!keys.is_empty() && keys == peer_keys);
    assert_eq!(received_by_dimpl, b"from OpenSSL");
    assert_eq!(received_by_openssl, b"from dimpl");
}
