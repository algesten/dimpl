#![cfg(all(feature = "rcgen", any(feature = "aws-lc-rs", feature = "rust-crypto")))]

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, Dtls, Output};

#[derive(Clone, Copy, Debug)]
enum Version {
    Dtls12,
    Dtls13,
    Auto,
}

#[derive(Default)]
struct Observed {
    packets: Vec<Vec<u8>>,
    connected: bool,
    app_data: Vec<Vec<u8>>,
}

#[test]
fn dtls12_far_ahead_fragments_do_not_block_handshake() {
    assert_handshake_completes_after(Version::Dtls12, Version::Dtls12, far_ahead_fragment);
}

/// Send the server more unauthenticated datagrams than the default queue of
/// 30 holds, then connect a real client.
fn assert_handshake_completes_after(
    server: Version,
    client: Version,
    unauthenticated: fn(u16) -> Vec<u8>,
) {
    assert_handshake_completes_with(Config::default(), server, client, unauthenticated);
}

fn assert_handshake_completes_with(
    config: Config,
    server: Version,
    client: Version,
    unauthenticated: fn(u16) -> Vec<u8>,
) {
    let now = Instant::now();
    let config = Arc::new(config);
    let mut server = new_endpoint(server, &config, now, false);
    let mut client = new_endpoint(client, &config, now, true);
    let mut client_out = Observed::default();
    let mut server_out = Observed::default();

    server.handle_timeout(now).expect("server timeout");
    drain(&mut server, &mut server_out);
    for index in 0..40 {
        server
            .handle_packet(&unauthenticated(index))
            .expect("drop what the queue cannot use or hold");
        drain(&mut server, &mut server_out);
    }
    assert!(server_out.packets.is_empty());

    complete_handshake(
        now,
        &mut client,
        &mut server,
        &mut client_out,
        &mut server_out,
    );
    assert_application_data_flows(&mut client, &mut server, &mut client_out, &mut server_out);
}

fn new_endpoint(version: Version, config: &Arc<Config>, now: Instant, active: bool) -> Dtls {
    let certificate = generate_self_signed_certificate().expect("certificate");
    let config = Arc::clone(config);
    let mut endpoint = match version {
        Version::Dtls12 => Dtls::new_12(config, certificate, now),
        Version::Dtls13 => Dtls::new_13(config, certificate, now),
        Version::Auto => Dtls::new_auto(config, certificate, now),
    };
    endpoint.set_active(active);
    endpoint
}

fn drain(endpoint: &mut Dtls, observed: &mut Observed) {
    let mut buffer = [0; 2048];
    loop {
        match endpoint.poll_output(&mut buffer) {
            Output::Packet(packet) => observed.packets.push(packet.to_vec()),
            Output::Connected(_) => observed.connected = true,
            Output::ApplicationData(data) => observed.app_data.push(data.to_vec()),
            Output::Timeout(_) => return,
            _ => {}
        }
    }
}

fn complete_handshake(
    mut now: Instant,
    client: &mut Dtls,
    server: &mut Dtls,
    client_out: &mut Observed,
    server_out: &mut Observed,
) {
    for _ in 0..20 {
        client.handle_timeout(now).expect("client timeout");
        drain(client, client_out);
        server.handle_timeout(now).expect("server timeout");
        drain(server, server_out);
        deliver_packets(client_out, server, server_out);
        deliver_packets(server_out, client, client_out);
        if client_out.connected && server_out.connected {
            return;
        }
        now += Duration::from_millis(100);
    }
    panic!("handshake must complete");
}

fn deliver_packets(source: &mut Observed, destination: &mut Dtls, observed: &mut Observed) {
    for packet in std::mem::take(&mut source.packets) {
        destination.handle_packet(&packet).expect("receive packet");
        drain(destination, observed);
    }
}

fn assert_application_data_flows(
    client: &mut Dtls,
    server: &mut Dtls,
    client_out: &mut Observed,
    server_out: &mut Observed,
) {
    client.send_application_data(b"ping").expect("client send");
    drain(client, client_out);
    deliver_packets(client_out, server, server_out);
    assert_eq!(server_out.app_data, [b"ping".to_vec()]);

    server.send_application_data(b"pong").expect("server send");
    drain(server, server_out);
    deliver_packets(server_out, client, client_out);
    assert_eq!(client_out.app_data, [b"pong".to_vec()]);
}

/// A message so far ahead of the handshake that no flight can reach it.
fn far_ahead_fragment(index: u16) -> Vec<u8> {
    handshake_fragment(index, 100 + index, 0)
}

/// A plaintext fragment of a Certificate. Anyone can send it before the
/// handshake has keys.
fn handshake_fragment(record_seq: u16, message_seq: u16, fragment_offset: u16) -> Vec<u8> {
    let mut packet = vec![22, 0xfe, 0xfd, 0, 0]; // handshake record, epoch 0
    packet.extend_from_slice(&[0, 0, 0, 0]);
    packet.extend_from_slice(&record_seq.to_be_bytes());
    packet.extend_from_slice(&[0, 22]); // record length
    packet.extend_from_slice(&[11, 0, 16, 0]); // Certificate, 4096 bytes
    packet.extend_from_slice(&message_seq.to_be_bytes());
    packet.push(0);
    packet.extend_from_slice(&fragment_offset.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 10]); // fragment length
    packet.extend_from_slice(&[0; 10]);
    packet
}

#[test]
fn dtls13_far_ahead_fragments_do_not_block_handshake() {
    assert_handshake_completes_after(Version::Dtls13, Version::Dtls13, far_ahead_fragment);
}

#[test]
fn auto_far_ahead_fragments_do_not_block_dtls13_handshake() {
    assert_handshake_completes_after(Version::Auto, Version::Dtls13, far_ahead_fragment);
}

#[test]
fn auto_far_ahead_fragments_do_not_block_dtls12_handshake() {
    assert_handshake_completes_after(Version::Auto, Version::Dtls12, far_ahead_fragment);
}

#[test]
fn dtls12_far_ahead_fragments_do_not_block_handshake_without_cookie() {
    assert_handshake_completes_with(
        without_cookie(),
        Version::Dtls12,
        Version::Dtls12,
        far_ahead_fragment,
    );
}

/// A server that asks for no cookie never resets its queue during the
/// handshake. A caller that has verified the peer's address, as ICE does,
/// runs dimpl this way.
fn without_cookie() -> Config {
    Config::builder()
        .use_server_cookie(false)
        .build()
        .expect("config")
}

#[test]
fn dtls13_far_ahead_fragments_do_not_block_handshake_without_cookie() {
    assert_handshake_completes_with(
        without_cookie(),
        Version::Dtls13,
        Version::Dtls13,
        far_ahead_fragment,
    );
}

#[test]
fn auto_far_ahead_fragments_do_not_block_handshake_without_cookie() {
    assert_handshake_completes_with(
        without_cookie(),
        Version::Auto,
        Version::Auto,
        far_ahead_fragment,
    );
}

/// The fragments stay queued, so the ClientHello has to displace one. The
/// server then empties its queue as it sends HelloVerifyRequest. A handshake
/// without that reset still fails on the fragments left behind.
#[test]
fn dtls12_handshake_completes_after_fragments_fill_queue() {
    assert_handshake_completes_after(Version::Dtls12, Version::Dtls12, next_message_fragment);
}

/// A piece of the message after the one the handshake waits for.
fn next_message_fragment(index: u16) -> Vec<u8> {
    handshake_fragment(index, 1, index * 10)
}

#[test]
fn dtls12_handshake_completes_after_records_fill_queue() {
    assert_handshake_completes_after(Version::Dtls12, Version::Dtls12, change_cipher_spec);
}

/// A plaintext ChangeCipherSpec, which DTLS 1.2 queues until it expects one.
fn change_cipher_spec(index: u16) -> Vec<u8> {
    let mut packet = vec![20, 0xfe, 0xfd, 0, 0]; // epoch 0
    packet.extend_from_slice(&[0, 0, 0, 0]);
    packet.extend_from_slice(&index.to_be_bytes());
    packet.extend_from_slice(&[0, 1, 1]);
    packet
}

#[test]
fn auto_dtls12_handshake_completes_after_records_fill_queue() {
    assert_handshake_completes_after(Version::Auto, Version::Dtls12, change_cipher_spec);
}
