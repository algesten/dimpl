//! Which side's order decides the server's cipher suite and key exchange group.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{AlgorithmPreference, Config, Dtls, Error, NamedGroup, SecurityError};

use crate::common::*;
use crate::shared::Constructor;

const CLIENT_GROUPS: [NamedGroup; 3] = [
    NamedGroup::Secp384r1,
    NamedGroup::Secp256r1,
    NamedGroup::X25519,
];
/// Leaves out the client's favorite, so following the client means its second choice.
const SERVER_GROUPS: [NamedGroup; 2] = [NamedGroup::X25519, NamedGroup::Secp256r1];

const SERVER_HELLO: u8 = 2;
const SERVER_KEY_EXCHANGE: u8 = 12;
const KEY_SHARE: u16 = 51;

#[test]
fn server_selects_by_the_configured_preference() {
    let modes: [(Constructor, Constructor, bool); 4] = [
        (Dtls::new_12, Dtls::new_12, false),
        (Dtls::new_12, Dtls::new_auto, false),
        (Dtls::new_13, Dtls::new_13, true),
        (Dtls::new_13, Dtls::new_auto, true),
    ];
    for (client_new, server_new, dtls13) in modes {
        for cookie in [false, true] {
            let client = client_config();
            for preference in [
                None,
                Some(AlgorithmPreference::PreferClient),
                Some(AlgorithmPreference::PreferServer),
            ] {
                let server = server_config(preference, cookie);
                let (suite, group) = if preference == Some(AlgorithmPreference::PreferClient) {
                    (first_suite(&client, dtls13), NamedGroup::Secp256r1)
                } else {
                    (first_suite(&server, dtls13), NamedGroup::X25519)
                };
                assert_ne!(first_suite(&server, dtls13), first_suite(&client, dtls13));
                assert_eq!(
                    negotiate(client_new, server_new, &client, &server),
                    (suite, group.as_u16()),
                    "dtls13={dtls13}, cookie={cookie}, {preference:?}"
                );
            }
        }
    }
}

/// RFC 8446 section 4.2.8 forbids key shares for groups missing from supported_groups.
#[test]
fn dtls13_server_ignores_a_key_share_for_an_unlisted_group() {
    let config = Arc::new(
        Config::builder()
            .kx_groups(&[NamedGroup::X25519])
            .use_server_cookie(false)
            .build()
            .expect("config"),
    );
    let cert = || generate_self_signed_certificate().expect("certificate");
    let now = Instant::now();
    let mut client = Dtls::new_13(Arc::clone(&config), cert(), now);
    let mut server = Dtls::new_13(config, cert(), now);
    client.set_active(true);
    client.handle_timeout(now).expect("client timeout");
    let mut packets = drain_outputs(&mut client).packets;
    let [hello] = packets.as_mut_slice() else {
        panic!("expected one ClientHello datagram");
    };

    // Replace X25519 with P-521 in supported_groups, keeping the X25519 key share.
    let groups = [0, 10, 0, 4, 0, 2, 0, 29];
    let at = hello
        .windows(groups.len())
        .position(|bytes| bytes == groups)
        .expect("supported_groups");
    hello[at + groups.len() - 1] = 25;

    assert_eq!(
        server.handle_packet(hello),
        Err(Error::SecurityError(
            SecurityError::NoCommonKeyExchangeGroup
        ))
    );
}

/// Offers cipher suites in the reverse of the provider's order.
fn client_config() -> Arc<Config> {
    let default = Config::default();
    let mut suites12: Vec<_> = default
        .dtls12_cipher_suites()
        .map(|cs| cs.suite())
        .collect();
    let mut suites13: Vec<_> = default
        .dtls13_cipher_suites()
        .map(|cs| cs.suite())
        .collect();
    suites12.reverse();
    suites13.reverse();
    Arc::new(
        Config::builder()
            .dtls12_cipher_suites(&suites12)
            .dtls13_cipher_suites(&suites13)
            .kx_groups(&CLIENT_GROUPS)
            .build()
            .expect("client config"),
    )
}

fn server_config(preference: Option<AlgorithmPreference>, cookie: bool) -> Arc<Config> {
    let mut builder = Config::builder()
        .kx_groups(&SERVER_GROUPS)
        .use_server_cookie(cookie);
    if let Some(preference) = preference {
        builder = builder.algorithm_preference(preference);
    }
    Arc::new(builder.build().expect("server config"))
}

fn first_suite(config: &Config, dtls13: bool) -> u16 {
    let suite = if dtls13 {
        config
            .dtls13_cipher_suites()
            .next()
            .map(|cs| cs.suite().as_u16())
    } else {
        config
            .dtls12_cipher_suites()
            .next()
            .map(|cs| cs.suite().as_u16())
    };
    suite.expect("cipher suite")
}

/// Completes a handshake and returns the suite and group the server selected on the wire.
fn negotiate(
    client_new: Constructor,
    server_new: Constructor,
    client_config: &Arc<Config>,
    server_config: &Arc<Config>,
) -> (u16, u16) {
    let cert = || generate_self_signed_certificate().expect("certificate");
    let mut now = Instant::now();
    let mut client = client_new(Arc::clone(client_config), cert(), now);
    let mut server = server_new(Arc::clone(server_config), cert(), now);
    client.set_active(true);

    let (mut suite, mut group) = (None, None);
    let (mut client_connected, mut server_connected) = (false, false);
    for _ in 0..40 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);
        client_connected |= client_out.connected;
        server_connected |= server_out.connected;
        for packet in &server_out.packets {
            read_selection(packet, &mut suite, &mut group);
        }
        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);
        if client_connected && server_connected {
            return (suite.expect("ServerHello"), group.expect("key exchange"));
        }
        now += Duration::from_millis(10);
    }
    panic!("handshake did not complete");
}

/// Reads the plaintext handshake messages, letting a later ServerHello replace a retry request.
fn read_selection(mut packet: &[u8], suite: &mut Option<u16>, group: &mut Option<u16>) {
    let u16_at = |bytes: &[u8], at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    // Plaintext records have a 13 byte header, with the epoch at 3 and the length at 11.
    while packet.len() > 13 && packet[0] == 22 && u16_at(packet, 3) == 0 {
        let (record, rest) = packet.split_at(13 + u16_at(packet, 11) as usize);
        packet = rest;
        // A 12 byte handshake header follows, starting with the message type.
        let body = &record[25..];
        match record[13] {
            SERVER_HELLO => {
                let at = 35 + body[34] as usize;
                *suite = Some(u16_at(body, at));
                // Skip the suite, the compression method and the extensions length.
                let mut extensions = &body[at + 5..];
                while !extensions.is_empty() {
                    if u16_at(extensions, 0) == KEY_SHARE {
                        *group = Some(u16_at(extensions, 4));
                    }
                    extensions = &extensions[4 + u16_at(extensions, 2) as usize..];
                }
            }
            // The curve type precedes the group.
            SERVER_KEY_EXCHANGE => *group = Some(u16_at(body, 1)),
            _ => {}
        }
    }
}
