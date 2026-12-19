//! Shared handshake driver for SRTP configuration tests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls, DtlsCertificate, SrtpProfile};

use crate::common::{DrainedOutputs, drain_outputs};

const EXT_USE_SRTP: u16 = 0x000E;

pub type Constructor = fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls;

pub const SRTP_PROFILE_CASES: [([SrtpProfile; 3], [SrtpProfile; 2], SrtpProfile); 3] = {
    use SrtpProfile::{AEAD_AES_128_GCM, AEAD_AES_256_GCM, AES128_CM_SHA1_80};

    [
        (
            [AEAD_AES_128_GCM, AEAD_AES_256_GCM, AES128_CM_SHA1_80],
            [AES128_CM_SHA1_80, AEAD_AES_256_GCM],
            AES128_CM_SHA1_80,
        ),
        (
            [AEAD_AES_128_GCM, AES128_CM_SHA1_80, AEAD_AES_256_GCM],
            [AEAD_AES_256_GCM, AES128_CM_SHA1_80],
            AEAD_AES_256_GCM,
        ),
        (
            [AEAD_AES_256_GCM, AES128_CM_SHA1_80, AEAD_AES_128_GCM],
            [AEAD_AES_128_GCM, AES128_CM_SHA1_80],
            AEAD_AES_128_GCM,
        ),
    ]
};

pub fn handshake_with_srtp(
    client_new: Constructor,
    server_new: Constructor,
    client_profiles: Option<&[SrtpProfile]>,
    server_profiles: Option<&[SrtpProfile]>,
    cookie: bool,
) -> (DrainedOutputs, DrainedOutputs) {
    let mut now = Instant::now();
    let client_cert = generate_self_signed_certificate().expect("client certificate");
    let server_cert = generate_self_signed_certificate().expect("server certificate");
    let mut client = client_new(config(client_profiles, cookie), client_cert, now);
    let mut server = server_new(config(server_profiles, cookie), server_cert, now);
    client.set_active(true);
    server.set_active(false);
    let mut client_state = DrainedOutputs::default();
    let mut server_state = DrainedOutputs::default();
    let mut client_packets = Vec::new();
    let mut server_packets = Vec::new();
    let mut client_hellos = ClientHelloCollector::default();
    let expect_use_srtp = client_profiles != Some(&[][..]);

    for _ in 0..100 {
        client.handle_timeout(now).expect("client timeout");
        client_packets.extend(collect(&mut client, &mut client_state));
        server.handle_timeout(now).expect("server timeout");
        server_packets.extend(collect(&mut server, &mut server_state));
        for packet in client_packets.drain(..) {
            client_hellos.observe(&packet);
            server
                .handle_packet(&packet)
                .expect("server receives packet");
            server_packets.extend(collect(&mut server, &mut server_state));
        }
        for packet in server_packets.drain(..) {
            client
                .handle_packet(&packet)
                .expect("client receives packet");
            client_packets.extend(collect(&mut client, &mut client_state));
        }
        if client_state.connected && server_state.connected {
            let bodies = client_hellos.completed_bodies();
            let min_hellos = if cookie { 2 } else { 1 };
            assert!(
                bodies.len() >= min_hellos,
                "expected at least {min_hellos} ClientHellos, saw {}",
                bodies.len()
            );
            for (seq, body) in bodies {
                assert_eq!(
                    client_hello_has_use_srtp(&body),
                    expect_use_srtp,
                    "ClientHello message_seq={seq} use_srtp presence mismatch"
                );
            }
            return (client_state, server_state);
        }
        now += Duration::from_millis(10);
    }
    panic!("SRTP-configured handshake did not complete");
}

#[derive(Default)]
struct ClientHelloCollector {
    fragments: BTreeMap<u16, (usize, BTreeMap<usize, Vec<u8>>)>,
}

impl ClientHelloCollector {
    fn observe(&mut self, packet: &[u8]) {
        // DTLSPlaintext epoch 0 Handshake record with ClientHello (msg_type 1).
        if packet.len() < 25 || packet[0] != 22 || packet[3..5] != [0, 0] {
            return;
        }
        let record_len = u16::from_be_bytes([packet[11], packet[12]]) as usize;
        let Some(hs) = packet.get(13..13 + record_len) else {
            return;
        };
        if hs.len() < 12 || hs[0] != 1 {
            return;
        }
        let total_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
        let message_seq = u16::from_be_bytes([hs[4], hs[5]]);
        let frag_offset = u32::from_be_bytes([0, hs[6], hs[7], hs[8]]) as usize;
        let frag_len = u32::from_be_bytes([0, hs[9], hs[10], hs[11]]) as usize;
        let Some(frag_data) = hs.get(12..12 + frag_len) else {
            return;
        };
        let entry = self
            .fragments
            .entry(message_seq)
            .or_insert_with(|| (total_len, BTreeMap::new()));
        entry.1.insert(frag_offset, frag_data.to_vec());
    }

    fn completed_bodies(&self) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        for (&seq, (total_len, frags)) in &self.fragments {
            let mut body = Vec::with_capacity(*total_len);
            for (&offset, data) in frags {
                assert_eq!(offset, body.len(), "gap in ClientHello seq={seq}");
                body.extend_from_slice(data);
            }
            assert_eq!(body.len(), *total_len, "incomplete ClientHello seq={seq}");
            out.push((seq, body));
        }
        out
    }
}

fn client_hello_has_use_srtp(body: &[u8]) -> bool {
    // version(2) + random(32)
    let mut i = 34;
    // session_id
    i += 1 + body[i] as usize;
    // cookie
    i += 1 + body[i] as usize;
    // cipher_suites
    let suites_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2 + suites_len;
    // compression_methods
    i += 1 + body[i] as usize;
    // extensions
    let exts_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    let end = i + exts_len;
    assert_eq!(end, body.len(), "ClientHello extensions length mismatch");
    while i < end {
        let ext_type = u16::from_be_bytes([body[i], body[i + 1]]);
        let ext_len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        i += 4 + ext_len;
        if ext_type == EXT_USE_SRTP {
            return true;
        }
    }
    false
}

fn config(profiles: Option<&[SrtpProfile]>, cookie: bool) -> Arc<Config> {
    let mut builder = Config::builder().use_server_cookie(cookie);
    if let Some(profiles) = profiles {
        builder = builder.srtp_profiles(profiles);
    }
    Arc::new(builder.build().expect("SRTP config"))
}

fn collect(endpoint: &mut Dtls, state: &mut DrainedOutputs) -> Vec<Vec<u8>> {
    let output = drain_outputs(endpoint);
    state.connected |= output.connected;
    if let Some(keying_material) = output.keying_material {
        state.keying_material = Some(keying_material);
    }
    output.packets
}
