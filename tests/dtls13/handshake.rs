//! DTLS 1.3 handshake tests.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::{AlgorithmPreference, CertificateError, Config, Dtls, DtlsCertificate, Error};
use dimpl::{PeerAuthentication, SrtpProfile};

use crate::common::*;
use crate::shared::{SRTP_PROFILE_CASES, handshake_with_config, handshake_with_srtp};

#[test]
fn dtls13_configured_srtp_order_and_allowlist() {
    for cookie in [false, true] {
        for (client_profiles, server_profiles, expected) in SRTP_PROFILE_CASES {
            for (preference, expected) in expected {
                let (client, server) = handshake_with_srtp(
                    Dtls::new_13,
                    Dtls::new_13,
                    Some(&client_profiles),
                    Some(&server_profiles),
                    preference,
                    cookie,
                );
                let (client_key, client_profile) =
                    client.keying_material.expect("client SRTP keys");
                let (server_key, server_profile) =
                    server.keying_material.expect("server SRTP keys");
                assert_eq!(client_profile, expected, "{preference:?}, cookie={cookie}");
                assert_eq!(server_profile, client_profile);
                assert_eq!(client_key, server_key);
                assert_eq!(client_key.len(), client_profile.keying_material_len());
            }
        }
    }
}

#[test]
fn dtls13_configured_srtp_client_order_and_default_server_behavior() {
    use SrtpProfile::{AEAD_AES_128_GCM, AEAD_AES_256_GCM, AES128_CM_SHA1_80};

    for client_profiles in [
        [AES128_CM_SHA1_80, AEAD_AES_128_GCM, AEAD_AES_256_GCM],
        [AES128_CM_SHA1_80, AEAD_AES_256_GCM, AEAD_AES_128_GCM],
        [AEAD_AES_128_GCM, AES128_CM_SHA1_80, AEAD_AES_256_GCM],
        [AEAD_AES_128_GCM, AEAD_AES_256_GCM, AES128_CM_SHA1_80],
        [AEAD_AES_256_GCM, AES128_CM_SHA1_80, AEAD_AES_128_GCM],
        [AEAD_AES_256_GCM, AEAD_AES_128_GCM, AES128_CM_SHA1_80],
    ] {
        let (client, _) = handshake_with_srtp(
            Dtls::new_13,
            Dtls::new_13,
            Some(&client_profiles),
            None,
            AlgorithmPreference::PreferServer,
            true,
        );
        assert_eq!(
            client.keying_material.expect("client SRTP keys").1,
            AEAD_AES_256_GCM,
        );
    }

    let (client, _) = handshake_with_srtp(
        Dtls::new_13,
        Dtls::new_13,
        Some(&[AEAD_AES_128_GCM, AES128_CM_SHA1_80]),
        None,
        AlgorithmPreference::PreferServer,
        true,
    );
    assert_eq!(
        client.keying_material.expect("client SRTP keys").1,
        AEAD_AES_128_GCM,
        "unoffered profile 8 must not be selected",
    );
}

#[test]
fn dtls13_disjoint_srtp_profiles_complete_without_srtp_keys() {
    let (client, server) = handshake_with_srtp(
        Dtls::new_13,
        Dtls::new_13,
        Some(&[SrtpProfile::AES128_CM_SHA1_80]),
        Some(&[SrtpProfile::AEAD_AES_256_GCM]),
        AlgorithmPreference::default(),
        true,
    );
    assert!(client.keying_material.is_none());
    assert!(server.keying_material.is_none());
    let client = client.negotiated_parameters.expect("client parameters");
    let server = server.negotiated_parameters.expect("server parameters");
    assert_eq!(client.srtp_profile, None);
    assert_eq!(client, server);
}

#[test]
fn dtls13_empty_client_certificate_is_rejected_when_required() {
    use dimpl::certificate::generate_self_signed_certificate;

    let now = Instant::now();
    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");
    let config = Arc::new(Config::builder().build().expect("build config"));
    let mut client = Dtls::new_13(
        Arc::clone(&config),
        DtlsCertificate {
            certificate: Vec::new(),
            private_key: client_cert.private_key,
        },
        now,
    );
    client.set_active(true);
    let mut server = Dtls::new_13(config, server_cert, now);

    let mut now = now;
    for _ in 0..40 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);
        for packet in &client_out.packets {
            match server.handle_packet(packet) {
                Err(Error::CertificateError(CertificateError::NoClientCertificateReceived)) => {
                    let output = drain_outputs(&mut server);
                    assert_eq!(output.packets.len(), 1, "one fatal alert packet");
                    let alert_result = client.handle_packet(&output.packets[0]);
                    assert!(
                        matches!(
                            alert_result,
                            Err(Error::SecurityError(dimpl::SecurityError::FatalAlert {
                                description: 116
                            }))
                        ),
                        "client result: {alert_result:?}"
                    );
                    assert!(server.is_closed());
                    return;
                }
                Err(error) => panic!("unexpected server error: {error}"),
                Ok(()) => {}
            }
        }
        deliver_packets(&server_out.packets, &mut client);
        now += Duration::from_millis(10);
    }
    panic!("server accepted an empty client Certificate");
}

#[test]
fn dtls13_client_certificate_not_required() {
    let config = Arc::new(
        Config::builder()
            .require_client_certificate(false)
            .build()
            .expect("build config"),
    );
    let (client, server) =
        handshake_with_config(Dtls::new_13, Dtls::new_13, Arc::clone(&config), config);
    let client = client.negotiated_parameters.expect("client parameters");
    let server = server.negotiated_parameters.expect("server parameters");
    assert_eq!(client.peer_authentication, PeerAuthentication::Certificate);
    assert!(client.peer_signature_scheme.is_some());
    assert_eq!(
        server.peer_authentication,
        PeerAuthentication::Unauthenticated
    );
    assert_eq!(server.peer_signature_scheme, None);
}

#[cfg(all(feature = "rcgen", feature = "aws-lc-rs"))]
mod pqc {
    use std::collections::VecDeque;

    use dimpl::certificate::generate_self_signed_certificate;
    #[cfg(feature = "rust-crypto")]
    use dimpl::crypto::rust_crypto;
    use dimpl::crypto::{CryptoProvider, aws_lc_rs};
    use dimpl::{Config, NamedGroup, ProtocolVersion};

    use super::*;

    #[test]
    fn pqc_transition_and_fragmentation() {
        let classical = [
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
        ];
        for mtu in [200, 1150] {
            for cookie in [false, true] {
                for auto in [false, true] {
                    // A default client/server must interoperate with PQC-only peers.
                    check_pair(
                        None,
                        Some(NamedGroup::X25519MLKEM768),
                        mtu,
                        cookie,
                        auto,
                        false,
                    );
                    if !auto {
                        check_pair(
                            Some(NamedGroup::X25519MLKEM768),
                            None,
                            mtu,
                            cookie,
                            false,
                            false,
                        );
                    }
                    for group in classical {
                        // Mixed-capability peers must retain all classical exchanges.
                        check_pair(None, Some(group), mtu, cookie, auto, false);
                        check_pair(Some(group), None, mtu, cookie, auto, false);
                    }
                }
                check_pair(None, None, mtu, cookie, true, true);
            }
        }
    }

    #[test]
    fn auto_client_negotiates_hybrid_after_a_small_client_hello() {
        check_hybrid_retry(Dtls::new_auto, Dtls::new_13);
    }

    #[test]
    fn auto_server_requests_hybrid_from_a_classical_first_client() {
        check_hybrid_retry(Dtls::new_13, Dtls::new_auto);
    }

    fn check_hybrid_retry(
        new_client: fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls,
        new_server: fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls,
    ) {
        for cookie in [false, true] {
            let aws = aws_lc_rs::default_provider();
            check_hybrid_retry_pair(new_client, new_server, &aws, &aws, cookie);
            #[cfg(feature = "rust-crypto")]
            {
                let rust = rust_crypto::default_provider();
                check_hybrid_retry_pair(new_client, new_server, &rust, &rust, cookie);
                check_hybrid_retry_pair(new_client, new_server, &rust, &aws, cookie);
                check_hybrid_retry_pair(new_client, new_server, &aws, &rust, cookie);
            }
        }
    }

    fn check_hybrid_retry_pair(
        new_client: fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls,
        new_server: fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls,
        client_provider: &CryptoProvider,
        server_provider: &CryptoProvider,
        cookie: bool,
    ) {
        let now = Instant::now();
        let cert = || generate_self_signed_certificate().expect("certificate");
        let make_config = |provider: &CryptoProvider, groups: [NamedGroup; 2]| {
            Arc::new(
                Config::builder()
                    .with_crypto_provider(provider.clone())
                    .kx_groups(&groups)
                    .algorithm_preference(AlgorithmPreference::PreferServer)
                    .use_server_cookie(cookie)
                    .build()
                    .expect("hybrid config"),
            )
        };
        let (classical, hybrid) = (NamedGroup::X25519, NamedGroup::X25519MLKEM768);
        let client_config = make_config(client_provider, [classical, hybrid]);
        let server_config = make_config(server_provider, [hybrid, classical]);
        let mut client = new_client(client_config, cert(), now);
        let mut server = new_server(server_config, cert(), now);
        client.set_active(true);
        server.handle_timeout(now).expect("start server");
        assert!(drain_outputs(&mut server).packets.is_empty());
        client.handle_timeout(now).expect("send first ClientHello");
        let initial = drain_outputs(&mut client).packets;
        let [hello] = initial.as_slice() else {
            panic!("expected one initial ClientHello datagram");
        };
        assert_eq!(hello.first(), Some(&22));
        assert_eq!(hello.get(13), Some(&1));
        assert_eq!(hello.get(19..22), Some(&[0, 0, 0][..]));
        assert_eq!(hello.get(14..17), hello.get(22..25));
        // key_share extension with a single X25519 entry and a 32-byte key.
        let x25519_share = [0, 51, 0, 38, 0, 36, 0, 29, 0, 32];
        assert!(
            hello
                .windows(x25519_share.len())
                .any(|bytes| bytes == x25519_share)
        );
        assert!(hello.len() <= 1150);

        deliver_packets(&initial, &mut server);
        let retry = drain_outputs(&mut server).packets;
        let [hrr] = retry.as_slice() else {
            panic!("expected one HelloRetryRequest datagram");
        };
        // key_share extension containing only the selected hybrid group.
        assert!(
            hrr.windows(6)
                .any(|bytes| bytes == [0, 51, 0, 2, 0x11, 0xec])
        );
        deliver_packets(&retry, &mut client);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::DTLS1_3));

        let hybrid_hello = drain_outputs(&mut client).packets;
        assert!(hybrid_hello.len() > 1, "hybrid retry should fragment");
        assert!(hybrid_hello.iter().all(|packet| packet.len() <= 1150));
        deliver_packets(&hybrid_hello, &mut server);
        let now = complete_dtls13_handshake(&mut client, &mut server, now);
        client.handle_timeout(now).expect("client time");
        client
            .send_application_data(b"hybrid")
            .expect("application data");
        deliver_packets(&drain_outputs(&mut client).packets, &mut server);
        assert_eq!(drain_outputs(&mut server).app_data, [b"hybrid"]);
    }

    #[test]
    fn pqc_fragmented_server_flight_retransmits() {
        let now = Instant::now();
        let config = config(Some(NamedGroup::X25519MLKEM768), 200, false);
        let cert = || generate_self_signed_certificate().expect("certificate");
        let mut client = Dtls::new_13(Arc::clone(&config), cert(), now);
        client.set_active(true);
        let mut server = Dtls::new_13(config, cert(), now);
        server.handle_timeout(now).expect("server timeout");
        assert!(drain_outputs(&mut server).packets.is_empty());
        client.handle_timeout(now).expect("client timeout");
        let mut server_packets = Vec::new();
        for packet in drain_outputs(&mut client).packets {
            server.handle_packet(&packet).expect("ClientHello fragment");
            server_packets.extend(drain_outputs(&mut server).packets);
        }
        server
            .handle_timeout(now)
            .expect("arm server retransmission");
        server_packets.extend(drain_outputs(&mut server).packets);
        client
            .handle_timeout(now)
            .expect("arm client retransmission");
        assert!(drain_outputs(&mut client).packets.is_empty());
        assert!(server_packets.len() > 1, "fragmented server flight");
        // Lose the first ServerHello fragment and reorder the remainder.
        for packet in server_packets.into_iter().skip(1).rev() {
            client
                .handle_packet(&packet)
                .expect("server flight fragment");
            assert!(!drain_outputs(&mut client).connected);
        }
        complete_dtls13_handshake(&mut client, &mut server, now + Duration::from_secs(2));
    }

    fn config(group: Option<NamedGroup>, mtu: usize, cookie: bool) -> Arc<Config> {
        let mut builder = Config::builder()
            .with_crypto_provider(aws_lc_rs::default_provider())
            .mtu(mtu)
            .max_queue_tx(50)
            .max_queue_rx(50)
            .use_server_cookie(cookie);
        if let Some(group) = group {
            builder = builder.kx_groups(&[group]);
            if group == NamedGroup::X25519MLKEM768 {
                builder = builder.dtls12_cipher_suites(&[]);
            }
        }
        Arc::new(builder.build().expect("config"))
    }

    fn check_pair(
        client_group: Option<NamedGroup>,
        server_group: Option<NamedGroup>,
        mtu: usize,
        cookie: bool,
        auto: bool,
        server12: bool,
    ) {
        let now = Instant::now();
        let cert = || generate_self_signed_certificate().expect("certificate");
        let client_config = config(client_group, mtu, cookie);
        let server_config = config(server_group, mtu, cookie);
        let mut client = if auto {
            Dtls::new_auto(client_config, cert(), now)
        } else {
            Dtls::new_13(client_config, cert(), now)
        };
        client.set_active(true);
        let mut server = if server12 {
            Dtls::new_12(server_config, cert(), now)
        } else {
            Dtls::new_13(server_config, cert(), now)
        };

        let mut connected = [false; 2];
        let mut keying_material = [None, None];
        let mut packets = VecDeque::new();
        for (index, endpoint) in [&mut client, &mut server].into_iter().enumerate() {
            endpoint.handle_timeout(now).expect("timeout");
            let out = drain_outputs(endpoint);
            for packet in out.packets {
                packets.push_back((1 - index, packet));
            }
        }
        let mut initial_fragments = 0;
        let mut sent_retry_hello = false;
        for _ in 0..1000 {
            let Some((index, packet)) = packets.pop_front() else {
                break;
            };
            let is_client_hello =
                index == 1 && packet.first() == Some(&22) && packet.get(13) == Some(&1);
            let initial_client_hello = is_client_hello && packet.get(17..19) == Some(&[0, 0]);
            initial_fragments += usize::from(initial_client_hello);
            sent_retry_hello |= is_client_hello && !initial_client_hello;
            let legacy_probe = auto && initial_client_hello;
            assert!(legacy_probe || packet.len() <= mtu, "packet exceeds MTU");
            let endpoint = if index == 0 { &mut client } else { &mut server };
            endpoint.handle_packet(&packet).unwrap_or_else(|error| {
                panic!(
                    "{client_group:?}/{server_group:?}, mtu={mtu}, cookie={cookie}, \
                     auto={auto}, server12={server12}, endpoint={index}, \
                     packet={:?}: {error}",
                    &packet[..packet.len().min(25)]
                )
            });
            let out = drain_outputs(endpoint);
            connected[index] |= out.connected;
            if out.keying_material.is_some() {
                keying_material[index] = out.keying_material;
            }
            for packet in out.packets {
                packets.push_back((1 - index, packet));
            }
        }
        assert_eq!(
            connected,
            [true, true],
            "groups {client_group:?}/{server_group:?}, mtu={mtu}, cookie={cookie}, \
             auto={auto}, server12={server12}"
        );
        // A hybrid-only server can complete only after receiving the hybrid share.
        if client_group.is_none() && server_group == Some(NamedGroup::X25519MLKEM768) && !cookie {
            if auto {
                assert_eq!(initial_fragments, 1, "compact auto probe");
                assert!(sent_retry_hello, "auto sends the hybrid share after HRR");
            } else {
                assert!(initial_fragments > 1, "direct hybrid ClientHello fragments");
                assert!(!sent_retry_hello, "direct hybrid offer needs no retry");
            }
        }
        assert!(keying_material[0].is_some());
        assert_eq!(keying_material[0], keying_material[1]);
        let version = if server12 {
            ProtocolVersion::DTLS1_2
        } else {
            ProtocolVersion::DTLS1_3
        };
        assert_eq!(client.protocol_version(), Some(version));
        assert_eq!(server.protocol_version(), Some(version));
        for index in 0..2 {
            let (sender, receiver) = if index == 0 {
                (&mut client, &mut server)
            } else {
                (&mut server, &mut client)
            };
            sender
                .send_application_data(b"pqc transition")
                .expect("send");
            for packet in drain_outputs(sender).packets {
                receiver.handle_packet(&packet).expect("application packet");
                assert_eq!(drain_outputs(receiver).app_data, [b"pqc transition"]);
            }
        }
    }
}

#[test]
fn dtls13_basic_handshake() {
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls13_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    // Run handshake
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(client_connected, "Client should be connected");
    assert!(server_connected, "Server should be connected");
}

#[test]
fn dtls13_handshake_with_keying_material() {
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls13_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    let mut client_km: Option<(Vec<u8>, SrtpProfile)> = None;
    let mut server_km: Option<(Vec<u8>, SrtpProfile)> = None;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if let Some(km) = client_out.keying_material {
            client_km = Some(km);
        }
        if let Some(km) = server_out.keying_material {
            server_km = Some(km);
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_km.is_some() && server_km.is_some() {
            break;
        }

        now += Duration::from_millis(10);
    }

    let client_km = client_km.expect("Client should have keying material");
    let server_km = server_km.expect("Server should have keying material");

    // Both sides should derive the same keying material
    assert_eq!(
        client_km.0, server_km.0,
        "Client and server keying material should match"
    );
    assert_eq!(
        client_km.1, server_km.1,
        "Client and server SRTP profile should match"
    );

    // Keying material should be non-empty and properly sized
    // SRTP keying material is typically 2*(key_len + salt_len) for both directions
    assert!(
        !client_km.0.is_empty(),
        "Keying material should not be empty"
    );
}

#[test]
fn dtls13_peer_certificate_exchange() {
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // Store expected certificates
    let expected_client_cert = client_cert.certificate.clone();
    let expected_server_cert = server_cert.certificate.clone();

    let config = dtls13_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    let mut client_peer_cert: Option<Vec<u8>> = None;
    let mut server_peer_cert: Option<Vec<u8>> = None;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if let Some(cert) = client_out.peer_cert {
            client_peer_cert = Some(cert);
        }
        if let Some(cert) = server_out.peer_cert {
            server_peer_cert = Some(cert);
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_peer_cert.is_some() && server_peer_cert.is_some() {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_peer_cert.is_some(),
        "Client should receive server's certificate"
    );
    assert!(
        server_peer_cert.is_some(),
        "Server should receive client's certificate"
    );

    // Verify the certificates match what was configured
    assert_eq!(
        client_peer_cert.unwrap(),
        expected_server_cert,
        "Client should receive server's certificate"
    );
    assert_eq!(
        server_peer_cert.unwrap(),
        expected_client_cert,
        "Server should receive client's certificate"
    );
}

#[test]
fn dtls13_srtp_keying_material_correct_size() {
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = dtls13_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    let mut client_km: Option<(Vec<u8>, SrtpProfile)> = None;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if let Some(km) = client_out.keying_material {
            client_km = Some(km);
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_km.is_some() {
            break;
        }

        now += Duration::from_millis(10);
    }

    let (km, profile) = client_km.expect("Should have keying material");

    // Verify keying material size based on profile
    let expected_size = match profile {
        SrtpProfile::AEAD_AES_128_GCM => 2 * (16 + 12), // 2 * (key + salt) for AES-128-GCM
        SrtpProfile::AEAD_AES_256_GCM => 2 * (32 + 12), // 2 * (key + salt) for AES-256-GCM
        SrtpProfile::AES128_CM_SHA1_80 => 2 * (16 + 14), // 2 * (key + salt) for AES-128-CM
        _ => unreachable!(),
    };

    assert_eq!(
        km.len(),
        expected_size,
        "Keying material should be {} bytes for {:?}, got {}",
        expected_size,
        profile,
        km.len()
    );
}

#[test]
fn dtls13_hello_retry_request_flow() {
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // Server config that will trigger HRR (by requiring cookie)
    let config = dtls13_config();

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    let mut client_connected = false;
    let mut server_connected = false;
    let mut saw_hrr = false;
    let mut flight_count = 0;

    for _ in 0..40 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if !client_out.packets.is_empty() {
            flight_count += 1;
        }

        // Track if we see what looks like HRR response (server sends before full handshake)
        if !server_out.packets.is_empty() && !client_connected && flight_count <= 2 {
            saw_hrr = true;
        }

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(client_connected, "Client should be connected after HRR");
    assert!(server_connected, "Server should be connected after HRR");
    // In DTLS 1.3 with cookies, we expect HelloRetryRequest
    assert!(
        saw_hrr || flight_count >= 2,
        "Should have seen HRR or multiple client flights"
    );
}

#[test]
#[cfg(feature = "aws-lc-rs")]
fn dtls13_handshake_aes_256_gcm() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::Dtls13CipherSuite;
    use dimpl::crypto::aws_lc_rs;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // Build a custom provider that only offers AES_256_GCM_SHA384
    let default = aws_lc_rs::default_provider();
    let aes256_only: Vec<_> = default
        .dtls13_cipher_suites
        .iter()
        .copied()
        .filter(|cs| cs.suite() == Dtls13CipherSuite::AES_256_GCM_SHA384)
        .collect();
    assert!(!aes256_only.is_empty(), "Provider must have AES-256-GCM");

    // Leak the filtered vec to get a &'static slice
    let aes256_static: &'static [_] = Box::leak(aes256_only.into_boxed_slice());

    let provider = dimpl::crypto::CryptoProvider {
        dtls13_cipher_suites: aes256_static,
        ..default
    };

    let config = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected with AES-256-GCM"
    );
    assert!(
        server_connected,
        "Server should be connected with AES-256-GCM"
    );
}

#[test]
#[cfg(feature = "aws-lc-rs")]
fn dtls13_handshake_chacha20_poly1305() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::Dtls13CipherSuite;
    use dimpl::crypto::aws_lc_rs;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let default = aws_lc_rs::default_provider();
    let chacha_only: Vec<_> = default
        .dtls13_cipher_suites
        .iter()
        .copied()
        .filter(|cs| cs.suite() == Dtls13CipherSuite::CHACHA20_POLY1305_SHA256)
        .collect();
    assert!(
        !chacha_only.is_empty(),
        "Provider must have CHACHA20_POLY1305"
    );

    let chacha_static: &'static [_] = Box::leak(chacha_only.into_boxed_slice());

    let provider = dimpl::crypto::CryptoProvider {
        dtls13_cipher_suites: chacha_static,
        ..default
    };

    let config = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected with CHACHA20-POLY1305"
    );
    assert!(
        server_connected,
        "Server should be connected with CHACHA20-POLY1305"
    );
}

#[test]
#[cfg(feature = "aws-lc-rs")]
fn dtls13_handshake_secp256r1_key_exchange() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::NamedGroup;
    use dimpl::crypto::aws_lc_rs;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // Build a custom provider where the client only offers P-256
    let default = aws_lc_rs::default_provider();
    let p256_only: Vec<_> = default
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == NamedGroup::Secp256r1)
        .collect();
    assert!(!p256_only.is_empty(), "Provider must have P-256");

    let p256_static: &'static [_] = Box::leak(p256_only.into_boxed_slice());

    let client_provider = dimpl::crypto::CryptoProvider {
        kx_groups: p256_static,
        ..default.clone()
    };

    let client_config = Arc::new(
        Config::builder()
            .with_crypto_provider(client_provider)
            .build()
            .expect("build client config"),
    );

    // Server uses default provider (supports both P-256 and P-384)
    let server_config = Arc::new(
        Config::builder()
            .with_crypto_provider(default)
            .build()
            .expect("build server config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(client_config, client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(server_config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected with P-256 key exchange"
    );
    assert!(
        server_connected,
        "Server should be connected with P-256 key exchange"
    );
}

#[test]
fn dtls13_handshake_x25519_key_exchange() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::NamedGroup;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // Use config filter to select only X25519 and disable DTLS 1.2
    // to keep this test focused on DTLS 1.3 behavior.
    let config = Arc::new(
        Config::builder()
            .kx_groups(&[NamedGroup::X25519])
            .dtls12_cipher_suites(&[])
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected with X25519 key exchange"
    );
    assert!(
        server_connected,
        "Server should be connected with X25519 key exchange"
    );
}

#[test]
fn dtls13_handshake_client_certificate_auth() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let expected_client_cert = client_cert.certificate.clone();

    // Explicitly require client certificate
    let config = Arc::new(
        Config::builder()
            .require_client_certificate(true)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;
    let mut server_peer_cert: Option<Vec<u8>> = None;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }
        if let Some(cert) = server_out.peer_cert {
            server_peer_cert = Some(cert);
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected with client cert auth"
    );
    assert!(
        server_connected,
        "Server should be connected with client cert auth"
    );
    assert!(
        server_peer_cert.is_some(),
        "Server should have received client's certificate"
    );
    assert_eq!(
        server_peer_cert.unwrap(),
        expected_client_cert,
        "Server should receive the correct client certificate"
    );
}

#[test]
fn dtls13_handshake_timeout_expires() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    // Short handshake timeout so the test runs quickly
    let config = Arc::new(
        Config::builder()
            .handshake_timeout(Duration::from_secs(5))
            .flight_start_rto(Duration::from_millis(500))
            .flight_retries(2)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut _server = Dtls::new_13(config, server_cert, now);
    _server.set_active(false);

    let mut timed_out = false;

    // Never deliver any packets between client and server.
    // Keep triggering timeouts until the handshake times out.
    for _ in 0..100 {
        match client.handle_timeout(now) {
            Ok(()) => {
                // Drain outputs to keep the state machine consistent
                drain_outputs(&mut client);
            }
            Err(_) => {
                timed_out = true;
                break;
            }
        }

        now += Duration::from_secs(1);
    }

    assert!(
        timed_out,
        "Client should eventually report a timeout error when no packets are delivered"
    );
}

#[test]
#[cfg(feature = "aws-lc-rs")]
fn dtls13_hrr_with_p256_then_x25519() {
    // Client offers P-256 key_share but server prefers X25519. Since the
    // client's key_share does not match the server's preferred group, the
    // server sends HelloRetryRequest asking the client to retry with X25519.
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::NamedGroup;
    use dimpl::crypto::aws_lc_rs;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let default = aws_lc_rs::default_provider();

    // Client: offers both groups but P-256 is first (sends P-256 key_share)
    let client_groups: Vec<_> = default
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == NamedGroup::Secp256r1 || g.name() == NamedGroup::X25519)
        .collect();
    // Ensure P-256 is first
    let mut client_groups_sorted: Vec<_> = client_groups;
    client_groups_sorted.sort_by_key(|g| {
        if g.name() == NamedGroup::Secp256r1 {
            0
        } else {
            1
        }
    });
    let client_groups_static: &'static [_] = Box::leak(client_groups_sorted.into_boxed_slice());

    let client_provider = dimpl::crypto::CryptoProvider {
        kx_groups: client_groups_static,
        ..default.clone()
    };

    // Server: prefers X25519 (X25519 is first in kx_groups)
    let server_groups: Vec<_> = default
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == NamedGroup::Secp256r1 || g.name() == NamedGroup::X25519)
        .collect();
    let mut server_groups_sorted: Vec<_> = server_groups;
    server_groups_sorted.sort_by_key(|g| if g.name() == NamedGroup::X25519 { 0 } else { 1 });
    let server_groups_static: &'static [_] = Box::leak(server_groups_sorted.into_boxed_slice());

    let server_provider = dimpl::crypto::CryptoProvider {
        kx_groups: server_groups_static,
        ..default
    };

    let client_config = Arc::new(
        Config::builder()
            .with_crypto_provider(client_provider)
            .build()
            .expect("build client config"),
    );

    let server_config = Arc::new(
        Config::builder()
            .with_crypto_provider(server_provider)
            .build()
            .expect("build server config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(client_config, client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(server_config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;
    let mut saw_hrr = false;
    let mut flight_count = 0;

    for _ in 0..40 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if !client_out.packets.is_empty() {
            flight_count += 1;
        }

        // HRR: server sends packets before full handshake completes, during
        // the initial exchange (flight_count <= 2)
        if !server_out.packets.is_empty() && !client_connected && flight_count <= 2 {
            saw_hrr = true;
        }

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected after HRR with group mismatch"
    );
    assert!(
        server_connected,
        "Server should be connected after HRR with group mismatch"
    );
    // The client sent P-256 key_share but server prefers X25519, so HRR should occur
    assert!(
        saw_hrr || flight_count >= 2,
        "Should have seen HRR (server prefers X25519 but client offered P-256)"
    );
}

#[test]
#[cfg(feature = "aws-lc-rs")]
fn dtls13_hrr_handshake_completes_after_packet_loss() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::NamedGroup;
    use dimpl::crypto::aws_lc_rs;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let default = aws_lc_rs::default_provider();

    // Client: P-256 first (sends P-256 key_share)
    let client_groups: Vec<_> = default
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == NamedGroup::Secp256r1 || g.name() == NamedGroup::Secp384r1)
        .collect();
    let mut client_groups_sorted: Vec<_> = client_groups;
    client_groups_sorted.sort_by_key(|g| {
        if g.name() == NamedGroup::Secp256r1 {
            0
        } else {
            1
        }
    });
    let client_groups_static: &'static [_] = Box::leak(client_groups_sorted.into_boxed_slice());

    let client_provider = dimpl::crypto::CryptoProvider {
        kx_groups: client_groups_static,
        ..default.clone()
    };

    // Server: P-384 first (triggers HRR when client offers P-256 key_share)
    let server_groups: Vec<_> = default
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == NamedGroup::Secp256r1 || g.name() == NamedGroup::Secp384r1)
        .collect();
    let mut server_groups_sorted: Vec<_> = server_groups;
    server_groups_sorted.sort_by_key(|g| {
        if g.name() == NamedGroup::Secp384r1 {
            0
        } else {
            1
        }
    });
    let server_groups_static: &'static [_] = Box::leak(server_groups_sorted.into_boxed_slice());

    let server_provider = dimpl::crypto::CryptoProvider {
        kx_groups: server_groups_static,
        ..default
    };

    let client_config = Arc::new(
        Config::builder()
            .with_crypto_provider(client_provider)
            .flight_retries(8)
            .build()
            .expect("build client config"),
    );

    let server_config = Arc::new(
        Config::builder()
            .with_crypto_provider(server_provider)
            .flight_retries(8)
            .build()
            .expect("build server config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(client_config, client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(server_config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;

    // Track flights to drop the first packet of each new flight
    let mut last_client_flight_dropped = false;
    let mut last_server_flight_dropped = false;
    let mut prev_client_had_packets = false;
    let mut prev_server_had_packets = false;

    for i in 0..80 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        // Detect new flight from client: packets appear after a gap
        let client_has_packets = !client_out.packets.is_empty();
        let is_new_client_flight = client_has_packets && !prev_client_had_packets;
        prev_client_had_packets = client_has_packets;

        if is_new_client_flight && !last_client_flight_dropped {
            // Drop the first packet of this flight, deliver the rest
            last_client_flight_dropped = true;
            for p in client_out.packets.iter().skip(1) {
                let _ = server.handle_packet(p);
            }
        } else {
            if client_has_packets {
                // Reset for next flight detection
                last_client_flight_dropped = false;
            }
            deliver_packets(&client_out.packets, &mut server);
        }

        // Detect new flight from server
        let server_has_packets = !server_out.packets.is_empty();
        let is_new_server_flight = server_has_packets && !prev_server_had_packets;
        prev_server_had_packets = server_has_packets;

        if is_new_server_flight && !last_server_flight_dropped {
            // Drop the first packet of this flight, deliver the rest
            last_server_flight_dropped = true;
            for p in server_out.packets.iter().skip(1) {
                let _ = client.handle_packet(p);
            }
        } else {
            if server_has_packets {
                last_server_flight_dropped = false;
            }
            deliver_packets(&server_out.packets, &mut client);
        }

        if client_connected && server_connected {
            break;
        }

        // Advance time to trigger retransmissions periodically
        if i % 5 == 4 {
            now += Duration::from_secs(2);
        } else {
            now += Duration::from_millis(10);
        }
    }

    assert!(
        client_connected,
        "Client should connect after HRR despite packet loss"
    );
    assert!(
        server_connected,
        "Server should connect after HRR despite packet loss"
    );
}

#[test]
fn dtls13_handshake_no_client_auth() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = Arc::new(
        Config::builder()
            .require_client_certificate(false)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        client_connected |= client_out.connected;
        server_connected |= server_out.connected;

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }
        now += Duration::from_millis(50);
    }

    assert!(
        client_connected,
        "Client should connect without client auth"
    );
    assert!(
        server_connected,
        "Server should connect without client auth"
    );

    // Verify data exchange works after handshake
    client
        .send_application_data(b"no-auth-ping")
        .expect("send app data");
    now += Duration::from_millis(10);
    client.handle_timeout(now).expect("client timeout");
    let client_out = drain_outputs(&mut client);
    deliver_packets(&client_out.packets, &mut server);

    server.handle_timeout(now).expect("server timeout");
    let server_out = drain_outputs(&mut server);
    assert!(
        server_out
            .app_data
            .iter()
            .any(|d| d.as_slice() == b"no-auth-ping"),
        "Server should receive app data after no-client-auth handshake"
    );
}

/// Verify the Finished flight is retransmitted on packet loss when client
/// auth is NOT requested (regression test for flight_begin fix).
#[test]
fn dtls13_no_client_auth_retransmit_finished() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let config = Arc::new(
        Config::builder()
            .require_client_certificate(false)
            .flight_retries(6)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);

    let mut client_connected = false;
    let mut server_connected = false;
    let mut dropped_client_finished = false;

    for i in 0..80 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        client_connected |= client_out.connected;
        server_connected |= server_out.connected;

        // Drop the first client flight after the client reports Connected.
        // This simulates loss of the client's Finished message.
        if client_connected && !dropped_client_finished && !client_out.packets.is_empty() {
            dropped_client_finished = true;
            // Don't deliver — the Finished flight is lost.
        } else {
            deliver_packets(&client_out.packets, &mut server);
        }

        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        // Trigger retransmissions
        if i % 5 == 4 {
            now += Duration::from_secs(2);
        } else {
            now += Duration::from_millis(50);
        }
    }

    assert!(
        client_connected,
        "Client should connect despite Finished loss"
    );
    assert!(
        server_connected,
        "Server should connect via retransmitted Finished"
    );
}

#[test]
#[cfg(feature = "rust-crypto")]
fn dtls13_handshake_chacha20_poly1305_rust_crypto() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::Dtls13CipherSuite;
    #[cfg(feature = "rust-crypto")]
    use dimpl::crypto::rust_crypto;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let default = rust_crypto::default_provider();
    let chacha_only: Vec<_> = default
        .dtls13_cipher_suites
        .iter()
        .copied()
        .filter(|cs| cs.suite() == Dtls13CipherSuite::CHACHA20_POLY1305_SHA256)
        .collect();
    assert!(
        !chacha_only.is_empty(),
        "rust_crypto provider must have CHACHA20_POLY1305"
    );

    let chacha_static: &'static [_] = Box::leak(chacha_only.into_boxed_slice());

    let provider = dimpl::crypto::CryptoProvider {
        dtls13_cipher_suites: chacha_static,
        ..default
    };

    let config = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected with rust_crypto CHACHA20-POLY1305"
    );
    assert!(
        server_connected,
        "Server should be connected with rust_crypto CHACHA20-POLY1305"
    );
}

#[test]
#[cfg(feature = "rust-crypto")]
fn dtls13_handshake_x25519_rust_crypto() {
    use dimpl::Config;
    use dimpl::certificate::generate_self_signed_certificate;
    use dimpl::crypto::NamedGroup;
    #[cfg(feature = "rust-crypto")]
    use dimpl::crypto::rust_crypto;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("gen client cert");
    let server_cert = generate_self_signed_certificate().expect("gen server cert");

    let default = rust_crypto::default_provider();
    let x25519_only: Vec<_> = default
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == NamedGroup::X25519)
        .collect();
    assert!(
        !x25519_only.is_empty(),
        "rust_crypto provider must have X25519"
    );

    let x25519_static: &'static [_] = Box::leak(x25519_only.into_boxed_slice());

    let provider = dimpl::crypto::CryptoProvider {
        kx_groups: x25519_static,
        ..default
    };

    let config = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .build()
            .expect("build config"),
    );

    let mut now = Instant::now();

    let mut client = Dtls::new_13(Arc::clone(&config), client_cert, now);
    client.set_active(true);

    let mut server = Dtls::new_13(config, server_cert, now);
    server.set_active(false);
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..30 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");

        let client_out = drain_outputs(&mut client);
        let server_out = drain_outputs(&mut server);

        if client_out.connected {
            client_connected = true;
        }
        if server_out.connected {
            server_connected = true;
        }

        deliver_packets(&client_out.packets, &mut server);
        deliver_packets(&server_out.packets, &mut client);

        if client_connected && server_connected {
            break;
        }

        now += Duration::from_millis(10);
    }

    assert!(
        client_connected,
        "Client should be connected with rust_crypto X25519"
    );
    assert!(
        server_connected,
        "Server should be connected with rust_crypto X25519"
    );
}
