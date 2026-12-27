//! DTLS 1.3 interop tests: dimpl <-> WolfSSL
//!
//! The scenarios are shared with OpenSSL and live in `interop.rs`.
//!
//! Not covered here because WolfSSL can't do it in this setup:
//! - SRTP keying material: the server doesn't negotiate `use_srtp` by default.
//! - HelloRetryRequest for another group: the server accepts every group dimpl offers,
//!   so its retry only carries a cookie.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls};

use crate::common::collect_packets;
use crate::interop::{Peer, PeerEvent, interop_tests};
use crate::wolfssl_helper::{DtlsEvent, WolfDtlsCert, WolfDtlsImpl};

interop_tests!(WolfDtlsImpl);

#[test]
fn does_not_answer_default_fragmented_client_hello() {
    let now = Instant::now();
    let cert = generate_self_signed_certificate().expect("client certificate");
    let mut client = Dtls::new_13(Arc::new(Config::default()), cert, now);
    client.set_active(true);
    client.handle_timeout(now).expect("initial ClientHello");
    let fragments = collect_packets(&mut client);
    assert!(fragments.len() > 1);

    let mut server = <WolfDtlsImpl as Peer>::new(true);
    let mut events = VecDeque::new();
    for fragment in fragments {
        assert_eq!(fragment[13], 1, "expected ClientHello");
        Peer::handle_receive(&mut server, &fragment, &mut events).expect("deliver fragment");
        assert!(server.poll_datagram().is_none(), "unexpected response");
    }
    assert!(!server.is_connected());
}

impl Peer for WolfDtlsImpl {
    fn new(is_server: bool) -> Self {
        let cert = generate_self_signed_certificate().expect("WolfSSL certificate");
        let mut wolf = WolfDtlsCert::new(cert.certificate, cert.private_key)
            .new_dtls13_impl(is_server)
            .expect("WolfSSL endpoint");
        if !is_server {
            wolf.initiate().expect("WolfSSL ClientHello");
        }
        wolf
    }

    fn handle_receive(
        &mut self,
        packet: &[u8],
        events: &mut VecDeque<PeerEvent>,
    ) -> Result<(), String> {
        let mut wolf_events = VecDeque::new();
        let result = self.handle_receive(packet, &mut wolf_events);
        events.extend(wolf_events.into_iter().map(|event| match event {
            DtlsEvent::Connected => PeerEvent::Connected,
            DtlsEvent::Data(data) => PeerEvent::Data(data),
        }));
        result.map_err(|e| format!("{e:?}"))
    }

    fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.poll_datagram()
    }

    fn write(&mut self, data: &[u8]) -> Result<(), String> {
        self.write(data).map_err(|e| format!("{e:?}"))
    }
}
