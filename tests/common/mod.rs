//! Shared handshake driver for SRTP configuration tests.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{AlgorithmPreference, Config, Dtls, DtlsCertificate, SrtpProfile};

use crate::common::{DrainedOutputs, drain_outputs};

pub type Constructor = fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls;

/// The client's profiles, the server's profiles, and the selection for each preference.
type SrtpProfileCase = (
    [SrtpProfile; 3],
    [SrtpProfile; 2],
    [(AlgorithmPreference, SrtpProfile); 2],
);

pub const SRTP_PROFILE_CASES: [SrtpProfileCase; 3] = {
    use AlgorithmPreference::{PreferClient, PreferServer};
    use SrtpProfile::{AEAD_AES_128_GCM, AEAD_AES_256_GCM, AES128_CM_SHA1_80};

    [
        (
            [AEAD_AES_128_GCM, AEAD_AES_256_GCM, AES128_CM_SHA1_80],
            [AES128_CM_SHA1_80, AEAD_AES_256_GCM],
            [
                (PreferClient, AEAD_AES_256_GCM),
                (PreferServer, AES128_CM_SHA1_80),
            ],
        ),
        (
            [AEAD_AES_128_GCM, AES128_CM_SHA1_80, AEAD_AES_256_GCM],
            [AEAD_AES_256_GCM, AES128_CM_SHA1_80],
            [
                (PreferClient, AES128_CM_SHA1_80),
                (PreferServer, AEAD_AES_256_GCM),
            ],
        ),
        (
            [AEAD_AES_256_GCM, AES128_CM_SHA1_80, AEAD_AES_128_GCM],
            [AEAD_AES_128_GCM, AES128_CM_SHA1_80],
            [
                (PreferClient, AES128_CM_SHA1_80),
                (PreferServer, AEAD_AES_128_GCM),
            ],
        ),
    ]
};

pub fn handshake_with_srtp(
    client_new: Constructor,
    server_new: Constructor,
    client_profiles: Option<&[SrtpProfile]>,
    server_profiles: Option<&[SrtpProfile]>,
    preference: AlgorithmPreference,
    cookie: bool,
) -> (DrainedOutputs, DrainedOutputs) {
    handshake_with_config(
        client_new,
        server_new,
        config(client_profiles, cookie),
        config(server_profiles, cookie),
    )
}

pub fn handshake_with_config(
    client_new: Constructor,
    server_new: Constructor,
    client_config: Arc<Config>,
    server_config: Arc<Config>,
) -> (DrainedOutputs, DrainedOutputs) {
    let mut now = Instant::now();
    let client_cert = generate_self_signed_certificate().expect("client certificate");
    let server_cert = generate_self_signed_certificate().expect("server certificate");
    let mut client = client_new(
        config(client_profiles, preference, cookie),
        client_cert,
        now,
    );
    let mut server = server_new(
        config(server_profiles, preference, cookie),
        server_cert,
        now,
    );
    client.set_active(true);
    server.set_active(false);
    let mut client_state = DrainedOutputs::default();
    let mut server_state = DrainedOutputs::default();
    let mut client_packets = Vec::new();
    let mut server_packets = Vec::new();

    for _ in 0..100 {
        client.handle_timeout(now).expect("client timeout");
        client_packets.extend(collect(&mut client, &mut client_state));
        server.handle_timeout(now).expect("server timeout");
        server_packets.extend(collect(&mut server, &mut server_state));
        for packet in client_packets.drain(..) {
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
            return (client_state, server_state);
        }
        now += Duration::from_millis(10);
    }
    panic!("SRTP-configured handshake did not complete");
}

fn config(
    profiles: Option<&[SrtpProfile]>,
    preference: AlgorithmPreference,
    cookie: bool,
) -> Arc<Config> {
    let mut builder = Config::builder()
        .use_server_cookie(cookie)
        .algorithm_preference(preference);
    if let Some(profiles) = profiles {
        builder = builder.srtp_profiles(profiles);
    }
    Arc::new(builder.build().expect("SRTP config"))
}

fn collect(endpoint: &mut Dtls, state: &mut DrainedOutputs) -> Vec<Vec<u8>> {
    let output = drain_outputs(endpoint);
    state.connected |= output.connected;
    if let Some(parameters) = output.negotiated_parameters {
        assert!(state.negotiated_parameters.replace(parameters).is_none());
    }
    if let Some(keying_material) = output.keying_material {
        state.keying_material = Some(keying_material);
    }
    output.packets
}
