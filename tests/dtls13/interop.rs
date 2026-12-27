//! DTLS 1.3 interop scenarios shared by every external peer.
//!
//! OpenSSL and WolfSSL can't be linked into the same test binary, so this file is
//! compiled into one binary per peer. Each peer implements [`Peer`] and calls
//! `interop_tests!`, which expands to the full list of scenarios. A scenario added
//! to that list runs against all peers.
//!
//! Tests that only make sense for one peer live next to its [`Peer`] impl.

use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::{Config, ConfigBuilder, Dtls, DtlsCertificate, NamedGroup, ProtocolVersion};

use crate::common::{DrainedOutputs, drain_outputs};

/// Declares one `#[test]` per shared scenario for the given [`Peer`].
macro_rules! interop_tests {
    ($peer:ty) => {
        $crate::interop::interop_tests! { @each $peer;
            client_handshake,
            client_handshake_auto,
            client_data_exchange,
            client_bidirectional_data,
            client_multiple_messages,
            client_many_small_messages,
            client_retransmit_on_timeout,
            client_handshake_after_packet_loss,
            client_handshake_with_early_packet_loss,
            client_handles_duplicates,
            client_handles_out_of_order,
            client_recovers_from_corruption,
            client_small_mtu,
            #[ignore = "dimpl does not fragment application data by MTU"]
            client_large_data_fragmented,
            server_handshake,
            server_data_exchange,
            server_bidirectional_data,
            server_multiple_messages,
            server_many_small_messages,
            server_handshake_after_packet_loss,
            server_handshake_with_early_packet_loss,
            server_handles_duplicates,
            server_handles_out_of_order,
            server_recovers_from_corruption,
            server_small_mtu,
        }
    };
    (@each $peer:ty; $($(#[$attr:meta])* $name:ident,)*) => {
        $(
            #[test]
            $(#[$attr])*
            fn $name() {
                $crate::interop::$name::<$peer>();
            }
        )*
    };
}
pub(crate) use interop_tests;

/// A DTLS 1.3 implementation to test dimpl against.
pub trait Peer: Sized {
    /// Create the endpoint with its own certificate. A client must have its first
    /// flight ready to poll.
    fn new(is_server: bool) -> Self;

    fn handle_receive(
        &mut self,
        packet: &[u8],
        events: &mut VecDeque<PeerEvent>,
    ) -> Result<(), String>;

    fn poll_datagram(&mut self) -> Option<Vec<u8>>;

    fn write(&mut self, data: &[u8]) -> Result<(), String>;
}

#[derive(Debug)]
pub enum PeerEvent {
    Connected,
    Data(Vec<u8>),
}

/// Alters the datagrams of one tick before they are delivered.
type Filter = Box<dyn FnMut(Vec<Vec<u8>>) -> Vec<Vec<u8>>>;

/// dimpl and a peer connected by an in-memory link.
///
/// Time only advances for dimpl, so it drives all retransmissions.
pub struct Link<P> {
    dimpl: Dtls,
    peer: P,
    now: Instant,
    to_peer: Filter,
    to_dimpl: Filter,
    /// Deliver datagrams the peer is expected to reject.
    tolerate_peer_errors: bool,
    dimpl_connected: bool,
    peer_connected: bool,
    dimpl_received: Vec<u8>,
    peer_received: Vec<u8>,
    max_dimpl_packet: usize,
    /// Every datagram delivered to dimpl.
    dimpl_datagrams: Vec<Vec<u8>>,
}

impl<P: Peer> Link<P> {
    pub fn client(config: Arc<Config>) -> Self {
        Self::new(config, Dtls::new_13, P::new(true), true)
    }

    pub fn server(config: Arc<Config>) -> Self {
        Self::new(config, Dtls::new_13, P::new(false), false)
    }

    pub fn new(
        config: Arc<Config>,
        new_dimpl: fn(Arc<Config>, DtlsCertificate, Instant) -> Dtls,
        peer: P,
        dimpl_is_client: bool,
    ) -> Self {
        let _ = env_logger::try_init();

        let now = Instant::now();
        let cert = generate_self_signed_certificate().expect("dimpl certificate");
        let mut dimpl = new_dimpl(config, cert, now);
        dimpl.set_active(dimpl_is_client);

        Self {
            dimpl,
            peer,
            now,
            to_peer: Box::new(|packets| packets),
            to_dimpl: Box::new(|packets| packets),
            tolerate_peer_errors: false,
            dimpl_connected: false,
            peer_connected: false,
            dimpl_received: Vec::new(),
            peer_received: Vec::new(),
            max_dimpl_packet: 0,
            dimpl_datagrams: Vec::new(),
        }
    }

    /// Handshake without loss.
    pub fn connect(&mut self) {
        for _ in 0..50 {
            self.tick();
            if self.is_connected() {
                break;
            }
            self.now += Duration::from_millis(10);
        }
        self.assert_connected();
    }

    /// Handshake with regular jumps in time that make dimpl retransmit.
    pub fn connect_with_retransmits(&mut self) {
        for i in 0..60 {
            self.tick();
            if self.is_connected() {
                break;
            }
            self.now += match i % 5 {
                4 => Duration::from_secs(2),
                _ => Duration::from_millis(10),
            };
        }
        self.assert_connected();
    }

    /// Exchange datagrams until `done`, without triggering retransmissions.
    pub fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        for _ in 0..50 {
            self.tick();
            if done(self) {
                return;
            }
            self.now += Duration::from_millis(10);
        }
    }

    /// Deliver what the peer has sent, then what dimpl sends in response.
    pub fn tick(&mut self) {
        self.dimpl.handle_timeout(self.now).expect("dimpl timeout");

        let mut responses = self.drain_dimpl();

        let packets = std::iter::from_fn(|| self.peer.poll_datagram()).collect();
        for packet in (self.to_dimpl)(packets) {
            self.dimpl.handle_packet(&packet).expect("dimpl receive");
            self.dimpl_datagrams.push(packet);
            responses.extend(self.drain_dimpl());
        }

        let responses = (self.to_peer)(responses);
        self.deliver_to_peer(&responses);
    }

    /// Collect dimpl's outputs and return its packets undelivered.
    fn drain_dimpl(&mut self) -> Vec<Vec<u8>> {
        let DrainedOutputs {
            packets,
            connected,
            app_data,
            ..
        } = drain_outputs(&mut self.dimpl);

        self.dimpl_connected |= connected;
        self.dimpl_received.extend(app_data.into_iter().flatten());
        for packet in &packets {
            self.max_dimpl_packet = self.max_dimpl_packet.max(packet.len());
        }
        packets
    }

    fn deliver_to_peer(&mut self, packets: &[Vec<u8>]) {
        let mut events = VecDeque::new();
        for packet in packets {
            let result = self.peer.handle_receive(packet, &mut events);
            if !self.tolerate_peer_errors {
                result.expect("peer receive");
            }
        }
        for event in events {
            match event {
                PeerEvent::Connected => self.peer_connected = true,
                PeerEvent::Data(data) => self.peer_received.extend(data),
            }
        }
    }

    /// Whether a datagram delivered to dimpl contained `bytes` in plaintext.
    #[allow(unused)] // Not every peer needs it.
    pub fn dimpl_was_sent(&self, bytes: &[u8]) -> bool {
        let mut datagrams = self.dimpl_datagrams.iter();
        datagrams.any(|datagram| datagram.windows(bytes.len()).any(|window| window == bytes))
    }

    fn is_connected(&self) -> bool {
        self.dimpl_connected && self.peer_connected
    }

    fn assert_connected(&self) {
        assert!(self.dimpl_connected, "dimpl should be connected");
        assert!(self.peer_connected, "peer should be connected");
        assert_eq!(
            self.dimpl.protocol_version(),
            Some(ProtocolVersion::DTLS1_3)
        );
    }
}

/// A single classical key share, which keeps the ClientHello in one datagram.
/// WolfSSL doesn't answer a fragmented one.
pub fn config() -> ConfigBuilder {
    Config::builder().kx_groups(&[NamedGroup::X25519])
}

fn build(builder: ConfigBuilder) -> Arc<Config> {
    Arc::new(builder.build().expect("valid config"))
}

// =============================================================================
// dimpl client <-> peer server
// =============================================================================

pub fn client_handshake<P: Peer>() {
    Link::<P>::client(build(config())).connect();
}

pub fn client_handshake_auto<P: Peer>() {
    let config = Arc::new(Config::default());
    Link::new(config, Dtls::new_auto, P::new(true), true).connect();
}

pub fn client_data_exchange<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();
    check_dimpl_sends(&mut link, &[b"Hello from dimpl client!"]);
}

pub fn client_bidirectional_data<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();
    check_bidirectional_data(&mut link);
}

pub fn client_multiple_messages<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();
    check_dimpl_sends(&mut link, MESSAGES);
}

pub fn client_many_small_messages<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();

    let messages = small_messages();
    for message in &messages {
        link.dimpl.send_application_data(message).expect("send");
    }
    let expected = messages.concat();
    link.run_until(|link| link.peer_received.len() >= expected.len());

    assert_eq!(link.peer_received, expected);
}

pub fn client_retransmit_on_timeout<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));

    // Lose the initial ClientHello.
    link.dimpl.handle_timeout(link.now).expect("client start");
    let initial = link.drain_dimpl();
    assert!(!initial.is_empty(), "client should send ClientHello");

    link.now += Duration::from_secs(2);
    link.dimpl.handle_timeout(link.now).expect("client timeout");
    let retransmit = link.drain_dimpl();
    assert_eq!(initial.len(), retransmit.len(), "same flight again");

    // The retransmitted flight alone must complete the handshake.
    link.deliver_to_peer(&retransmit);
    link.connect();
}

pub fn client_handshake_after_packet_loss<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.to_peer = drop_first(1);
    link.connect_with_retransmits();
}

pub fn client_handshake_with_early_packet_loss<P: Peer>() {
    let mut link = Link::<P>::client(build(config().flight_retries(8)));
    link.to_peer = drop_first(3);
    link.connect_with_retransmits();
}

pub fn client_handles_duplicates<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.to_peer = duplicate();
    link.to_dimpl = duplicate();
    link.connect();
}

pub fn client_handles_out_of_order<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.connect();

    let mut packets = Vec::new();
    for message in [b"First ", b"Second", b"Third "] {
        link.dimpl.send_application_data(message).expect("send");
        packets.extend(link.drain_dimpl());
    }
    assert_eq!(packets.len(), 3, "one datagram per message");
    packets.reverse();
    link.deliver_to_peer(&packets);

    assert_eq!(link.peer_received, b"Third SecondFirst ");
}

pub fn client_recovers_from_corruption<P: Peer>() {
    let mut link = Link::<P>::client(build(config()));
    link.to_peer = corrupt_first();
    link.tolerate_peer_errors = true;
    link.connect_with_retransmits();
}

pub fn client_small_mtu<P: Peer>() {
    let mut link = Link::<P>::client(build(config().mtu(600)));
    link.connect();
    assert!(link.max_dimpl_packet <= 600, "{}", link.max_dimpl_packet);
}

/// dimpl only fragments handshake messages. Neither DTLS 1.2 nor 1.3 splits
/// application data into several records.
pub fn client_large_data_fragmented<P: Peer>() {
    let mut link = Link::<P>::client(build(config().mtu(300)));
    link.connect();

    let data = [0xAB; 1000];
    link.dimpl.send_application_data(&data).expect("send");
    let packets = link.drain_dimpl();
    link.deliver_to_peer(&packets);

    assert_eq!(link.peer_received, data);
    assert!(packets.len() >= 2, "data should span several packets");
}

// =============================================================================
// peer client <-> dimpl server
// =============================================================================

pub fn server_handshake<P: Peer>() {
    Link::<P>::server(build(config())).connect();
}

pub fn server_data_exchange<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();
    check_peer_sends(&mut link, &[b"Hello from the peer!"]);
}

pub fn server_bidirectional_data<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();
    check_bidirectional_data(&mut link);
}

pub fn server_multiple_messages<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();
    check_peer_sends(&mut link, MESSAGES);
}

pub fn server_many_small_messages<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.connect();

    let messages = small_messages();
    for message in &messages {
        link.peer.write(message).expect("send");
    }
    let expected = messages.concat();
    link.run_until(|link| link.dimpl_received.len() >= expected.len());

    assert_eq!(link.dimpl_received, expected);
}

pub fn server_handshake_after_packet_loss<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.to_peer = drop_first(1);
    link.connect_with_retransmits();
}

pub fn server_handshake_with_early_packet_loss<P: Peer>() {
    let mut link = Link::<P>::server(build(Config::builder().flight_retries(8)));
    link.to_peer = drop_first(3);
    link.connect_with_retransmits();
}

pub fn server_handles_duplicates<P: Peer>() {
    let mut link = Link::<P>::server(build(config()));
    link.to_peer = duplicate();
    link.to_dimpl = duplicate();
    link.connect();
}

pub fn server_handles_out_of_order<P: Peer>() {
    // A small MTU spreads the server's flight over several datagrams.
    let mut link = Link::<P>::server(build(config().mtu(300)));
    let longest_flight = Rc::new(Cell::new(0));
    let longest = longest_flight.clone();
    link.to_peer = Box::new(move |mut packets| {
        longest.set(longest.get().max(packets.len()));
        packets.reverse();
        packets
    });
    link.connect_with_retransmits();
    assert!(longest_flight.get() > 1, "nothing was reordered");
}

pub fn server_recovers_from_corruption<P: Peer>() {
    let mut link = Link::<P>::server(build(Config::builder().flight_retries(8)));
    link.to_peer = corrupt_first();
    link.tolerate_peer_errors = true;
    link.connect_with_retransmits();
}

pub fn server_small_mtu<P: Peer>() {
    let mut link = Link::<P>::server(build(config().mtu(600)));
    link.connect();
    assert!(link.max_dimpl_packet <= 600, "{}", link.max_dimpl_packet);
}

// =============================================================================
// Shared checks and filters
// =============================================================================

const MESSAGES: &[&[u8]] = &[
    b"Message 1",
    b"Message 2",
    b"Message 3 is a bit longer",
    b"Message 4",
    b"Message 5 - the final one",
];

/// Each message must arrive before the next one is sent.
fn check_dimpl_sends<P: Peer>(link: &mut Link<P>, messages: &[&[u8]]) {
    for message in messages {
        link.peer_received.clear();
        link.dimpl.send_application_data(message).expect("send");
        link.run_until(|link| !link.peer_received.is_empty());
        assert_eq!(&link.peer_received, message);
    }
}

fn check_peer_sends<P: Peer>(link: &mut Link<P>, messages: &[&[u8]]) {
    for message in messages {
        link.dimpl_received.clear();
        link.peer.write(message).expect("send");
        link.run_until(|link| !link.dimpl_received.is_empty());
        assert_eq!(&link.dimpl_received, message);
    }
}

fn check_bidirectional_data<P: Peer>(link: &mut Link<P>) {
    link.dimpl
        .send_application_data(b"Hello from dimpl!")
        .expect("dimpl send");
    link.peer.write(b"Hello from the peer!").expect("peer send");
    link.run_until(|link| !link.dimpl_received.is_empty() && !link.peer_received.is_empty());

    assert_eq!(link.dimpl_received, b"Hello from the peer!");
    assert_eq!(link.peer_received, b"Hello from dimpl!");
}

fn small_messages() -> Vec<Vec<u8>> {
    (0..100).map(|i| format!("M{i}").into_bytes()).collect()
}

fn drop_first(mut count: usize) -> Filter {
    Box::new(move |mut packets| {
        let dropped = count.min(packets.len());
        count -= dropped;
        packets.split_off(dropped)
    })
}

fn duplicate() -> Filter {
    Box::new(|packets| packets.into_iter().flat_map(|p| [p.clone(), p]).collect())
}

fn corrupt_first() -> Filter {
    let mut corrupted = false;
    Box::new(move |mut packets| {
        if corrupted {
            return packets;
        }
        if let Some(packet) = packets.iter_mut().find(|p| p.len() > 20) {
            packet[15] ^= 0xFF;
            packet[16] ^= 0xFF;
            corrupted = true;
        }
        packets
    })
}
