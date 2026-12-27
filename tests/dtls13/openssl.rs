//! DTLS 1.3 interop tests: dimpl <-> OpenSSL
//!
//! The scenarios are shared with WolfSSL and live in `interop.rs`.

use std::collections::VecDeque;
use std::sync::Arc;

use dimpl::{Config, Dtls, NamedGroup};

use crate::interop::{Link, Peer, PeerEvent, interop_tests};
use crate::ossl_helper::{DtlsCertOptions, DtlsEvent, OsslDtlsCert, OsslDtlsImpl};

/// The random that marks a ServerHello as a HelloRetryRequest (RFC 8446 section 4.1.3).
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

interop_tests!(OsslDtlsImpl);

#[test]
fn client_hrr_flow() {
    let groups = [NamedGroup::X25519, NamedGroup::Secp384r1];
    let config = Config::builder().kx_groups(&groups).build().unwrap();
    let mut server = OsslDtlsCert::new(DtlsCertOptions::default())
        .new_dtls_impl_with_groups("P-384")
        .expect("OpenSSL server");
    server.set_active(false);

    let mut link = Link::new(Arc::new(config), Dtls::new_13, server, true);
    link.connect();
    assert!(
        link.dimpl_was_sent(&HELLO_RETRY_RANDOM),
        "server should ask for a P-384 key share"
    );
}

#[test]
fn client_small_peer_mtu() {
    check_small_peer_mtu(true);
}

#[test]
fn server_small_peer_mtu() {
    check_small_peer_mtu(false);
}

/// dimpl must reassemble the handshake messages OpenSSL fragments.
fn check_small_peer_mtu(dimpl_is_client: bool) {
    let mut peer = OsslDtlsCert::new(DtlsCertOptions::default())
        .new_dtls_impl()
        .expect("OpenSSL endpoint");
    peer.set_mtu(256).expect("OpenSSL MTU");
    peer.set_active(!dimpl_is_client);
    if !dimpl_is_client {
        let connected = peer.handle_handshake(&mut VecDeque::new());
        connected.expect("OpenSSL ClientHello");
    }

    let config = Arc::new(Config::default());
    let mut link = Link::new(config, Dtls::new_13, peer, dimpl_is_client);
    link.connect();
    assert!(link.max_peer_packet() <= 256, "{}", link.max_peer_packet());
}

impl Peer for OsslDtlsImpl {
    fn new(is_server: bool) -> Self {
        let mut openssl = OsslDtlsCert::new(DtlsCertOptions::default())
            .new_dtls_impl()
            .expect("OpenSSL endpoint");
        openssl.set_active(!is_server);
        if !is_server {
            let connected = openssl.handle_handshake(&mut VecDeque::new());
            connected.expect("OpenSSL ClientHello");
        }
        openssl
    }

    fn handle_receive(
        &mut self,
        packet: &[u8],
        events: &mut VecDeque<PeerEvent>,
    ) -> Result<(), String> {
        let mut ossl_events = VecDeque::new();
        let result = self.handle_receive(packet, &mut ossl_events);
        events.extend(ossl_events.into_iter().filter_map(|event| match event {
            DtlsEvent::Connected => Some(PeerEvent::Connected),
            DtlsEvent::Data(data) => Some(PeerEvent::Data(data)),
            DtlsEvent::SrtpKeyingMaterial(..) | DtlsEvent::RemoteFingerprint(_) => None,
        }));
        result.map_err(|e| format!("{e:?}"))
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.poll_datagram().map(|datagram| datagram.to_vec())
    }

    fn write(&mut self, data: &[u8]) -> Result<(), String> {
        self.handle_input(data).map_err(|e| format!("{e:?}"))
    }
}
