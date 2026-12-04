/// Version detection and hybrid ClientHello for auto-sensing DTLS endpoints.
///
/// `server_hello_version` does lightweight parsing of the first record in a
/// datagram. It looks for a `HelloVerifyRequest` or a `ServerHello` with the
/// `supported_versions` extension to decide between DTLS 1.2 and 1.3 for the
/// client auto-sense path.
///
/// [`HybridClientHello`] constructs a ClientHello compatible with both
/// DTLS 1.2 and 1.3 servers: it offers both versions cipher suites and
/// includes `supported_versions` with both versions. Once the server
/// responds, the caller inspects the reply with `server_hello_version`
/// and forks into the appropriate handshake path.
///
/// Server-side auto-sense does not use lightweight detection. Instead,
/// it starts a DTLS 1.3 server which handles fragment reassembly natively
/// and falls back to DTLS 1.2 via [`Error::Dtls12Fallback`] if the
/// reassembled ClientHello does not offer DTLS 1.3.
#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
use std::iter::from_fn;
use std::sync::Arc;
use std::time::Instant;

use arrayvec::ArrayVec;

use crate::UnexpectedMessageError;
use crate::buffer::Buf;
use crate::dtls12::message::Cookie;
#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
use crate::dtls12::message::SupportedGroupsExtension as Dtls12SupportedGroups;
use crate::dtls13::ClientKeyShares;
use crate::dtls13::message::KeyShareClientHello;
use crate::dtls13::message::Random;
use crate::dtls13::message::SignatureAlgorithmsExtension;
use crate::dtls13::message::SupportedGroupsExtension;
use crate::dtls13::message::UseSrtpExtension;
#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
use crate::dtls13::message::{Body, Dtls13Record, Handshake, Header, MessageType};
use crate::dtls13::message::{Extension, ExtensionType};
use crate::timer::HandshakeTimers;
#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
use crate::types::{ContentType, Sequence};
use crate::{Config, DtlsCertificate, Error, Output, SeededRng, TimeoutError};
// Extension type constants
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_EC_POINT_FORMATS: u16 = 0x000B;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_USE_SRTP: u16 = 0x000E;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_COOKIE: u16 = 0x002C;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_RENEGOTIATION_INFO: u16 = 0xFF01;

/// A self-contained hybrid ClientHello compatible with both DTLS 1.2 and 1.3.
///
/// Holds the offer fields, serialized transcript and crypto state needed to fork into either
/// version's handshake once the server responds:
///
/// - **DTLS 1.3 fork**: transcript bytes and ECDHE private key are injected
///   into a `Client13` via `new_from_hybrid`.
/// - **DTLS 1.2 fork**: random and transcript are injected into `Client12`.
///   Both clients retain the offer for cookie retries.
///
/// These buffers are temporary probe state created before an engine exists.
/// The selected engine copies the needed bytes into its own buffers; probe
/// buffers are retained through ServerHello and never returned to the engine's pool.
pub(crate) struct HybridClientHello {
    /// Client random used in the ClientHello.
    pub random: Random,

    /// ECDHE private key from the key_share extension, with any hybrid state.
    pub active_key_exchange: Option<ClientKeyShares>,

    cipher_suites: ArrayVec<u16, 16>,
    cookie: Cookie,
    extensions: ArrayVec<Extension, 10>,
    extension_data: Buf,
    mtu: usize,

    /// TLS-style transcript bytes: msg_type(1) + length(3) + CH body.
    /// Does not include DTLS message_seq/fragment_offset/fragment_length.
    pub transcript_bytes: Buf,

    /// DTLS handshake fragment: msg_type(1) + length(3) + message_seq(2)
    ///     + fragment_offset(3) + fragment_length(3) + CH body.
    ///     Used by [`wire_packet`](Self::wire_packet) to build the on-wire record
    ///     and by `Client12::new_from_hybrid` for transcript injection.
    pub handshake_fragment: Buf,
}

impl HybridClientHello {
    /// Build a hybrid ClientHello from the given configuration.
    ///
    /// Serializes the ClientHello body with both DTLS 1.2 and 1.3 cipher
    /// suites, `supported_versions` offering both versions, and 1.2-compat
    /// extensions (`ec_point_formats`, `extended_master_secret`,
    /// `renegotiation_info`).
    pub fn new(config: &Arc<Config>) -> Result<Self, Error> {
        let mut rng = SeededRng::new(config.rng_seed(), config.crypto_provider().secure_random);
        let random = Random::new(&mut rng)?;

        // Start key exchange with the first supported group (filtered).
        let key_exchange =
            ClientKeyShares::new(config, None, Buf::new()).map_err(Error::CryptoError)?;

        // cipher_suites: 1.3 suites first, then non-PSK DTLS 1.2 suites.
        // The DTLS 1.2 fallback (`Client12::new_from_hybrid`) is
        // certificate-auth only and cannot complete a PSK suite.
        let mut suites: ArrayVec<u16, 16> = ArrayVec::new();
        for cs in config.dtls13_cipher_suites() {
            suites.push(cs.suite().as_u16());
        }
        for cs in config
            .dtls12_cipher_suites()
            .filter(|cs| !cs.suite().is_psk())
        {
            suites.push(cs.suite().as_u16());
        }
        // ---- Extensions ----
        // Build extension data into a separate buffer, then write the
        // extensions_length + extension entries into ch_body.
        let mut ext_buf = Buf::new();
        let mut ext_entries: Vec<(u16, usize, usize)> = Vec::new();

        // 1. supported_versions: [DTLS 1.3, DTLS 1.2]
        let start = ext_buf.len();
        ext_buf.push(4); // list_len = 2 versions * 2 bytes
        ext_buf.extend_from_slice(&0xFEFCu16.to_be_bytes()); // DTLS 1.3
        ext_buf.extend_from_slice(&0xFEFDu16.to_be_bytes()); // DTLS 1.2
        ext_entries.push((EXT_SUPPORTED_VERSIONS, start, ext_buf.len()));

        // 2. supported_groups (filtered by config)
        let start = ext_buf.len();
        let groups = config.kx_groups().map(|g| g.name()).collect();
        let sg = SupportedGroupsExtension { groups };
        sg.serialize(&mut ext_buf);
        ext_entries.push((EXT_SUPPORTED_GROUPS, start, ext_buf.len()));

        // 3. key_share (ECDHE public key or hybrid share)
        let mut key_data = Buf::new();
        let ks = key_exchange.write_public_keys(&mut key_data);

        let start = ext_buf.len();
        ks.serialize(&key_data, &mut ext_buf);
        ext_entries.push((EXT_KEY_SHARE, start, ext_buf.len()));

        // 4. signature_algorithms
        let start = ext_buf.len();
        let sa = SignatureAlgorithmsExtension::default();
        sa.serialize(&mut ext_buf);
        ext_entries.push((EXT_SIGNATURE_ALGORITHMS, start, ext_buf.len()));

        // 5. use_srtp
        let start = ext_buf.len();
        let use_srtp = UseSrtpExtension::new(config.effective_srtp_profiles().iter().copied(), []);
        use_srtp.serialize(&mut ext_buf);
        ext_entries.push((EXT_USE_SRTP, start, ext_buf.len()));

        // 6. ec_point_formats (DTLS 1.2 compat: uncompressed only)
        let start = ext_buf.len();
        ext_buf.push(1); // list length
        ext_buf.push(0); // ECPointFormat::Uncompressed
        ext_entries.push((EXT_EC_POINT_FORMATS, start, ext_buf.len()));

        // 7. extended_master_secret (empty, DTLS 1.2 compat)
        ext_entries.push((EXT_EXTENDED_MASTER_SECRET, ext_buf.len(), ext_buf.len()));

        // 8. renegotiation_info (empty renegotiated_connection, DTLS 1.2 compat)
        let start = ext_buf.len();
        ext_buf.push(0); // renegotiated_connection length = 0
        ext_entries.push((EXT_RENEGOTIATION_INFO, start, ext_buf.len()));

        let mut hello = HybridClientHello {
            random,
            active_key_exchange: Some(key_exchange),
            cipher_suites: suites,
            cookie: Cookie::empty(),
            extensions: ext_entries
                .into_iter()
                .map(|(kind, start, end)| Extension {
                    extension_type: ExtensionType::from_u16(kind),
                    extension_data_range: start..end,
                })
                .collect(),
            extension_data: ext_buf,
            mtu: config.mtu(),
            transcript_bytes: Buf::new(),
            handshake_fragment: Buf::new(),
        };
        let mut ch_body = Buf::new();
        hello.serialize(&mut ch_body);

        // ---- Build transcript bytes: msg_type(1) + length(3) + body ----
        let mut transcript_bytes = Buf::new();
        transcript_bytes.push(0x01); // ClientHello msg_type
        let body_len = ch_body.len() as u32;
        transcript_bytes.extend_from_slice(&body_len.to_be_bytes()[1..]);
        transcript_bytes.extend_from_slice(&ch_body);

        // ---- Build DTLS handshake fragment ----
        // msg_type(1) + length(3) + message_seq(2) + frag_offset(3) + frag_len(3) + body
        let mut handshake_fragment = Buf::new();
        handshake_fragment.push(0x01); // msg_type = ClientHello
        handshake_fragment.extend_from_slice(&body_len.to_be_bytes()[1..]); // length (3 bytes)
        handshake_fragment.extend_from_slice(&0u16.to_be_bytes()); // message_seq = 0
        handshake_fragment.extend_from_slice(&0u32.to_be_bytes()[1..]); // fragment_offset (3 bytes)
        handshake_fragment.extend_from_slice(&body_len.to_be_bytes()[1..]); // fragment_length (3 bytes)
        handshake_fragment.extend_from_slice(&ch_body);

        hello.transcript_bytes = transcript_bytes;
        hello.handshake_fragment = handshake_fragment;
        Ok(hello)
    }

    /// Apply an HVR cookie after the server has selected DTLS 1.2.
    pub fn set_legacy_cookie(&mut self, cookie: Cookie, _config: &Config) {
        self.cookie = cookie;
        // DTLS 1.3 requires an empty legacy cookie, so stop advertising it.
        self.extensions.retain(|ext| {
            ext.extension_type != ExtensionType::SupportedVersions
                && ext.extension_type != ExtensionType::KeyShare
        });
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        if self.offers_hybrid() {
            let groups = _config
                .kx_groups()
                .filter(|group| group.supports_dtls12())
                .map(|group| group.name())
                .collect();
            let supported = Dtls12SupportedGroups { groups };
            if supported.groups.is_empty() {
                self.extensions
                    .retain(|ext| ext.extension_type != ExtensionType::SupportedGroups);
            } else {
                self.set_extension(EXT_SUPPORTED_GROUPS, |out| supported.serialize(out));
            }
        }
    }

    /// Apply an HRR cookie, including its existing u16 length prefix.
    pub fn set_retry_cookie(&mut self, cookie: &[u8]) {
        self.set_extension(EXT_COOKIE, |data| data.extend_from_slice(cookie));
    }

    /// Replace the public key share when HRR selects a different group.
    pub fn set_key_share(&mut self, key_share: &KeyShareClientHello, public_keys: &[u8]) {
        self.set_extension(EXT_KEY_SHARE, |data| {
            key_share.serialize(public_keys, data);
        });
    }

    fn set_extension(&mut self, kind: u16, write: impl FnOnce(&mut Buf)) {
        let start = self.extension_data.len();
        write(&mut self.extension_data);
        let entry = Extension {
            extension_type: ExtensionType::from_u16(kind),
            extension_data_range: start..self.extension_data.len(),
        };
        if let Some(existing) = self
            .extensions
            .iter_mut()
            .find(|ext| ext.extension_type == entry.extension_type)
        {
            *existing = entry;
        } else {
            self.extensions.push(entry);
        }
    }

    /// Serialize the retained offer, adjusting padding for the current cookie/share.
    pub fn serialize(&self, body: &mut Buf) {
        let start = body.len();
        body.extend_from_slice(&0xFEFDu16.to_be_bytes());
        self.random.serialize(body);
        body.push(0); // empty session ID
        body.push(self.cookie.len() as u8);
        body.extend_from_slice(&self.cookie);
        body.extend_from_slice(&((self.cipher_suites.len() * 2) as u16).to_be_bytes());
        for suite in &self.cipher_suites {
            body.extend_from_slice(&suite.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]); // null compression

        let extensions_len: usize = self
            .extensions
            .iter()
            .map(|ext| 4 + ext.extension_data_range.len())
            .sum();
        let deficit = self
            .mtu
            .saturating_sub(25 + body.len() - start + 2 + extensions_len);
        let padding = if deficit >= 4 { deficit } else { 0 };
        body.extend_from_slice(&((extensions_len + padding) as u16).to_be_bytes());
        for ext in &self.extensions {
            ext.serialize(&self.extension_data, body);
        }
        if padding > 0 {
            body.extend_from_slice(&EXT_PADDING.to_be_bytes());
            body.extend_from_slice(&((padding - 4) as u16).to_be_bytes());
            body.resize(body.len() + padding - 4, 0);
        }
    }

    /// Build the full wire-format DTLSPlaintext record for the hybrid CH.
    pub fn wire_packet(&self) -> Buf {
        let mut pkt = Buf::new();
        // DTLSPlaintext header: content_type(1) + version(2) + epoch(2) + seq(6) + length(2)
        pkt.push(0x16); // Handshake
        pkt.extend_from_slice(&0xFEFDu16.to_be_bytes()); // DTLS 1.2
        pkt.extend_from_slice(&0u16.to_be_bytes()); // epoch 0
        pkt.extend_from_slice(&[0u8; 6]); // sequence 0
        pkt.extend_from_slice(&(self.handshake_fragment.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&self.handshake_fragment);
        pkt
    }

    pub fn record_count(&self) -> u64 {
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        if self.offers_hybrid() {
            return client_hello_fragments(&self.handshake_fragment, self.mtu).len() as u64;
        }
        1
    }

    #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
    fn offers_hybrid(&self) -> bool {
        self.active_key_exchange
            .as_ref()
            .is_some_and(ClientKeyShares::offers_hybrid)
    }

    /// Build MTU-bounded DTLSPlaintext records for the hybrid CH.
    #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
    fn wire_packets(&self, mtu: usize) -> Vec<Buf> {
        let mut fragment_buf = Buf::new();
        client_hello_fragments(&self.handshake_fragment, mtu)
            .enumerate()
            .map(|(index, (handshake, body))| {
                fragment_buf.clear();
                handshake.serialize(body, &mut fragment_buf);
                let record = Dtls13Record {
                    content_type: ContentType::Handshake,
                    sequence: Sequence {
                        epoch: 0,
                        sequence_number: index as u64,
                    },
                    length: fragment_buf.len() as u16,
                    fragment_range: 0..fragment_buf.len(),
                };
                let mut packet = Buf::new();
                record.serialize(&fragment_buf, &mut packet);
                packet
            })
            .collect()
    }
}

#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
pub fn client_hello_fragments(
    handshake: &[u8],
    mtu: usize,
) -> impl ExactSizeIterator<Item = (Handshake, &[u8])> {
    let (body, header) = Handshake::parse_header(handshake).expect("serialized ClientHello header");
    let max_fragment = mtu - Dtls13Record::PLAINTEXT_HEADER_LEN - (handshake.len() - body.len());
    body.chunks(max_fragment)
        .enumerate()
        .map(move |(index, fragment)| {
            let handshake = Handshake {
                header: Header {
                    fragment_offset: (index * max_fragment) as u32,
                    fragment_length: fragment.len() as u32,
                    ..header
                },
                body: Body::Fragment(0..fragment.len()),
                ..Handshake::default()
            };
            (handshake, fragment)
        })
}

/// Auto-sense client that sends a hybrid ClientHello and waits for the server's response
/// to determine the DTLS version.
pub(crate) struct ClientPending {
    hybrid: HybridClientHello,
    config: Arc<Config>,
    certificate: DtlsCertificate,
    /// Pre-built wire packet (record header + handshake fragment).
    wire_packet: Buf,
    /// Whether the wire_packet hasn't been polled yet.
    needs_send: bool,
    #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
    fragmented: Option<Box<FragmentedProbe>>,
    /// Last time handle_timeout was called.
    last_now: Instant,
    timers: HandshakeTimers,
    rng: SeededRng,
    closed: bool,
}

impl ClientPending {
    pub fn new(
        config: Arc<Config>,
        certificate: DtlsCertificate,
        now: Instant,
    ) -> Result<Self, Error> {
        let hybrid = HybridClientHello::new(&config)?;
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        let fragmented = hybrid.offers_hybrid().then(|| {
            Box::new(FragmentedProbe {
                wire_packets: hybrid.wire_packets(config.mtu()),
                next_packet: 0,
                received_packets: Vec::new(),
                server_hello_body: Buf::new(),
            })
        });
        #[cfg(not(all(feature = "pqc", feature = "rust-crypto")))]
        let wire_packet = hybrid.wire_packet();
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        let wire_packet = if fragmented.is_none() {
            hybrid.wire_packet()
        } else {
            Buf::new()
        };
        let mut rng = SeededRng::new(config.rng_seed(), config.crypto_provider().secure_random);
        let mut timers = HandshakeTimers::new(&config, &mut rng);
        timers.begin_flight(&mut rng);
        Ok(ClientPending {
            hybrid,
            config,
            certificate,
            wire_packet,
            needs_send: true,
            #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
            fragmented,
            last_now: now,
            timers,
            rng,
            closed: false,
        })
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.last_now = now;
        if self.closed {
            return Ok(());
        }
        let resend = self
            .timers
            .handle_timeout(now, &mut self.rng)
            .map_err(|error| {
                Error::Timeout(match error {
                    TimeoutError::Handshake => TimeoutError::HybridClientHello,
                    other => other,
                })
            })?;
        if resend {
            self.needs_send = true;
            #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
            if let Some(probe) = &mut self.fragmented {
                probe.next_packet = 0;
            }
        }
        Ok(())
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Output<'a> {
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        if let Some(probe) = &mut self.fragmented {
            if let Some(packet) = probe.wire_packets.get(probe.next_packet) {
                let len = packet.len();
                if buf.len() < len {
                    return Output::BufferTooSmall { needed: len };
                }
                probe.next_packet += 1;
                buf[..len].copy_from_slice(packet);
                if probe.next_packet == probe.wire_packets.len() {
                    self.timers.start_handshake(self.last_now);
                    self.timers.flight_sent(self.last_now);
                }
                return Output::Packet(&buf[..len]);
            }
            return Output::Timeout(self.timers.poll_timeout(self.last_now));
        }
        if self.needs_send {
            let len = self.wire_packet.len();
            if buf.len() < len {
                // Keep needs_send armed so the packet is emitted on retry.
                return Output::BufferTooSmall { needed: len };
            }
            self.needs_send = false;
            buf[..len].copy_from_slice(&self.wire_packet);
            self.timers.start_handshake(self.last_now);
            self.timers.flight_sent(self.last_now);
            return Output::Packet(&buf[..len]);
        }
        let next = self.timers.poll_timeout(self.last_now);
        Output::Timeout(next)
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn close(&mut self) -> Result<(), Error> {
        self.closed = true;
        self.needs_send = false;
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        if let Some(probe) = &mut self.fragmented {
            probe.next_packet = probe.wire_packets.len();
        }
        self.timers.stop();
        Ok(())
    }

    pub fn handle_packet(&mut self, packet: &[u8]) -> Result<DetectedVersion, Error> {
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        if let Some(probe) = &mut self.fragmented {
            return probe.handle_packet(packet, self.config.max_queue_rx());
        }

        let version = server_hello_version(packet);
        if version == DetectedVersion::Unknown {
            return Err(Error::UnexpectedMessage(
                UnexpectedMessageError::UnrecognizedAutoServerResponse,
            ));
        }
        Ok(version)
    }

    pub fn into_parts(
        self,
    ) -> (
        HybridClientHello,
        Arc<Config>,
        DtlsCertificate,
        Instant,
        HandshakeTimers,
        Vec<Buf>,
    ) {
        // Bind the fields first: CodeQL treats a tuple holding `self.certificate`
        // directly as sensitive data and taints every element, including `config`.
        let Self {
            hybrid,
            config,
            certificate,
            last_now,
            timers,
            #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
            fragmented,
            ..
        } = self;
        let packets = Vec::new();
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        let packets = fragmented.map_or(packets, |probe| (*probe).into_packets());
        (hybrid, config, certificate, last_now, timers, packets)
    }
}

#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
struct FragmentedProbe {
    wire_packets: Vec<Buf>,
    next_packet: usize,
    received_packets: Vec<Buf>,
    server_hello_body: Buf,
}

#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
impl FragmentedProbe {
    fn into_packets(mut self) -> Vec<Buf> {
        // Complete ServerHello before replaying ciphertext, including records
        // coalesced with its final fragment.
        self.received_packets.sort_by_key(|packet| {
            let ciphertext = is_ciphertext_packet(packet);
            let offset = server_hello_fragments(packet)
                .map(|(header, _)| header.fragment_offset)
                .min()
                .unwrap_or(0);
            (ciphertext, offset)
        });
        self.received_packets
    }

    fn handle_packet(
        &mut self,
        packet: &[u8],
        max_queue_rx: usize,
    ) -> Result<DetectedVersion, Error> {
        let version = match server_hello_fragments(packet).next() {
            Some((header, _)) if header.fragment_length != header.length => {
                DetectedVersion::Unknown
            }
            _ => server_hello_version(packet),
        };
        if version != DetectedVersion::Unknown {
            self.buffer_packet(packet, max_queue_rx)?;
            return Ok(version);
        }
        if is_ciphertext_packet(packet) {
            // Reordering can deliver the encrypted flight before ServerHello.
            Dtls13Record::parse(packet, 0).map_err(|_| Error::IncompleteServerHello)?;
            self.buffer_packet(packet, max_queue_rx)?;
            return Ok(DetectedVersion::Unknown);
        }

        // A PQC ServerHello can span several records. Buffer and assemble only
        // actual ServerHello fragments; do not mistake a partial extension list
        // for a DTLS 1.2 response.
        let (header, _) = server_hello_fragments(packet)
            .next()
            .ok_or(Error::UnexpectedMessage(
                UnexpectedMessageError::UnrecognizedAutoServerResponse,
            ))?;
        self.buffer_packet(packet, max_queue_rx)?;
        let mut fragments: ArrayVec<_, 50> = ArrayVec::new();
        for (other, body) in self
            .received_packets
            .iter()
            .flat_map(|packet| server_hello_fragments(packet))
        {
            if other.message_seq != header.message_seq || other.length != header.length {
                continue;
            }
            fragments
                .try_push((other, body))
                .map_err(|_| Error::ReceiveQueueFull)?;
        }
        fragments.sort_by_key(|(header, _)| header.fragment_offset);
        let body = &mut self.server_hello_body;
        body.clear();
        for (header, fragment) in fragments {
            let start = header.fragment_offset as usize;
            if start > body.len() {
                break;
            }
            let skip = body.len() - start;
            if skip < fragment.len() {
                body.extend_from_slice(&fragment[skip..]);
            }
        }
        if body.len() != header.length as usize {
            return Ok(DetectedVersion::Unknown);
        }
        server_hello_body_version(body).ok_or(Error::IncompleteServerHello)
    }

    fn buffer_packet(&mut self, packet: &[u8], max_queue_rx: usize) -> Result<(), Error> {
        let already_buffered = self
            .received_packets
            .iter()
            .any(|buffer| same_pending_packet(buffer, packet));
        if already_buffered {
            return Ok(());
        }
        let mut buf = if self.received_packets.len() < max_queue_rx {
            Buf::new()
        } else {
            // Complete version detection before replaying protected records.
            // If we run out of room, the peer can retransmit dropped ciphertext.
            if is_ciphertext_packet(packet) {
                return Ok(());
            }
            let eviction_index = self
                .received_packets
                .iter()
                .position(|packet| is_ciphertext_packet(packet));
            let Some(index) = eviction_index else {
                return Err(Error::ReceiveQueueFull);
            };
            self.received_packets.remove(index)
        };
        buf.clear();
        buf.extend_from_slice(packet);
        self.received_packets.push(buf);
        Ok(())
    }
}

#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
fn is_ciphertext_packet(packet: &[u8]) -> bool {
    packet
        .first()
        .is_some_and(|byte| Dtls13Record::is_ciphertext_header(*byte))
}

#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
fn server_hello_fragments(mut packet: &[u8]) -> impl Iterator<Item = (Header, &[u8])> {
    let records = from_fn(move || {
        let (remaining, record) = Dtls13Record::parse(packet, 0).ok()?;
        let fragment = record.fragment(packet);
        packet = remaining;
        Some((record.content_type, fragment))
    });
    records
        .filter(|(content_type, _)| *content_type == ContentType::Handshake)
        .flat_map(|(_, mut fragment)| {
            from_fn(move || {
                let (remaining, handshake) = Handshake::parse(fragment, 0, None, true).ok()?;
                let Body::Fragment(range) = handshake.body else {
                    unreachable!("parsed as a fragment");
                };
                let body = &fragment[range];
                fragment = remaining;
                Some((handshake.header, body))
            })
        })
        .filter(|(header, _)| header.msg_type == MessageType::ServerHello)
}

#[cfg(all(feature = "pqc", feature = "rust-crypto"))]
fn same_pending_packet(buffered: &[u8], packet: &[u8]) -> bool {
    if buffered == packet {
        return true;
    }

    // Only ServerHello fragments advance version detection. A retransmission
    // can use fresh record numbers and carry a different protected tail.
    let mut fragments = server_hello_fragments(packet).peekable();
    fragments.peek().is_some() && fragments.eq(server_hello_fragments(buffered))
}

// =========================================================================
// Version detection helpers
// =========================================================================

/// Detected DTLS version from packet inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetectedVersion {
    Dtls12,
    Dtls13,
    Unknown,
}

/// Detect DTLS version from a server response (ServerHello or HelloVerifyRequest).
///
/// - HelloVerifyRequest (msg_type 3) → `Dtls12`
/// - ServerHello with `supported_versions` containing DTLS 1.3 → `Dtls13`
/// - ServerHello without `supported_versions` → `Dtls12`
/// - Anything else → `Unknown`
pub(crate) fn server_hello_version(packet: &[u8]) -> DetectedVersion {
    server_hello_version_inner(packet).unwrap_or(DetectedVersion::Unknown)
}

fn server_hello_version_inner(packet: &[u8]) -> Option<DetectedVersion> {
    // Record header: content_type(1) + version(2) + epoch(2) + seq(6) + length(2) = 13
    if packet.len() < 13 {
        return None;
    }

    // content_type must be 0x16 (Handshake)
    if packet[0] != 0x16 {
        return None;
    }

    let record_len = u16::from_be_bytes([packet[11], packet[12]]) as usize;
    let record_body = packet.get(13..13 + record_len)?;

    // Handshake header: msg_type(1) + length(3) + message_seq(2) +
    //   fragment_offset(3) + fragment_length(3) = 12
    if record_body.len() < 12 {
        return None;
    }

    let msg_type = record_body[0];

    // HelloVerifyRequest → DTLS 1.2
    if msg_type == 3 {
        return Some(DetectedVersion::Dtls12);
    }

    // ServerHello → inspect supported_versions
    if msg_type != 2 {
        return None;
    }

    let fragment_len = ((record_body[9] as usize) << 16)
        | ((record_body[10] as usize) << 8)
        | (record_body[11] as usize);
    let body = record_body.get(12..12 + fragment_len)?;
    server_hello_body_version(body)
}

fn server_hello_body_version(body: &[u8]) -> Option<DetectedVersion> {
    // ServerHello body:
    //   server_version(2) + random(32) + session_id_len(1) + session_id + ...
    if body.len() < 35 {
        return Some(DetectedVersion::Dtls12);
    }
    let mut pos = 34; // past version(2) + random(32)

    // session_id: 1-byte length + data
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;

    // cipher_suite: 2 bytes
    pos += 2;

    // compression_method: 1 byte
    pos += 1;

    // extensions: 2-byte total length (optional)
    if pos + 2 > body.len() {
        // No extensions → DTLS 1.2
        return Some(DetectedVersion::Dtls12);
    }
    let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total_len;
    if ext_end > body.len() {
        return Some(DetectedVersion::Dtls12);
    }

    // Walk extensions looking for supported_versions (0x002B)
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0x002B {
            // ServerHello supported_versions: just 2 bytes (selected_version)
            if ext_len >= 2 {
                let version = u16::from_be_bytes([body[pos], body[pos + 1]]);
                if version == 0xFEFC {
                    return Some(DetectedVersion::Dtls13);
                }
            }
            return Some(DetectedVersion::Dtls12);
        }

        pos += ext_len;
    }

    // No supported_versions → DTLS 1.2
    Some(DetectedVersion::Dtls12)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PskResolver;
    use crate::dtls12::message::Dtls12CipherSuite;

    fn offered_cipher_suites(hybrid: &HybridClientHello) -> Vec<u16> {
        let body = &hybrid.handshake_fragment[12..];
        let mut offset = 2 + 32; // legacy_version + random

        let session_id_len = body[offset] as usize;
        offset += 1 + session_id_len;

        let cookie_len = body[offset] as usize;
        offset += 1 + cookie_len;

        let suites_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2;

        body[offset..offset + suites_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
            .collect()
    }

    struct DummyResolver;

    impl PskResolver for DummyResolver {
        fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
            Some(b"0123456789abcdef".to_vec())
        }
    }

    #[test]
    fn hello_verify_request_is_dtls12() {
        // Minimal HelloVerifyRequest packet
        let mut pkt = Vec::new();
        // Record header: content_type=22, version=DTLS1.2, epoch=0, seq=0, length=TBD
        pkt.push(0x16); // handshake
        pkt.extend_from_slice(&[0xFE, 0xFD]); // DTLS 1.2
        pkt.extend_from_slice(&[0x00, 0x00]); // epoch 0
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // seq 0
        // length placeholder (will fill)
        let len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00]);

        // Handshake header: msg_type=3 (HVR), length=5, msg_seq=0, frag_off=0, frag_len=5
        pkt.push(3); // HelloVerifyRequest
        pkt.extend_from_slice(&[0x00, 0x00, 0x05]); // length
        pkt.extend_from_slice(&[0x00, 0x00]); // message_seq
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // fragment_offset
        pkt.extend_from_slice(&[0x00, 0x00, 0x05]); // fragment_length

        // HVR body: server_version(2) + cookie_len(1) + cookie(2)
        pkt.extend_from_slice(&[0xFE, 0xFD]); // server_version
        pkt.push(0x02); // cookie length
        pkt.extend_from_slice(&[0xAA, 0xBB]); // cookie

        // Fill record length
        let record_len = (pkt.len() - 13) as u16;
        pkt[len_pos] = (record_len >> 8) as u8;
        pkt[len_pos + 1] = record_len as u8;

        assert_eq!(server_hello_version(&pkt), DetectedVersion::Dtls12);
    }

    #[test]
    fn server_hello_with_supported_versions_is_dtls13() {
        let mut pkt = Vec::new();
        // Record header
        pkt.push(0x16);
        pkt.extend_from_slice(&[0xFE, 0xFD]);
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00]);

        // Handshake header: msg_type=2 (ServerHello)
        pkt.push(2);
        let hs_len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // length placeholder
        pkt.extend_from_slice(&[0x00, 0x00]); // message_seq
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // fragment_offset
        let frag_len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // fragment_length placeholder

        let body_start = pkt.len();

        // ServerHello body: version(2) + random(32) + session_id
        pkt.extend_from_slice(&[0xFE, 0xFD]); // legacy version DTLS 1.2
        pkt.extend_from_slice(&[0u8; 32]); // random
        pkt.push(0x00); // session_id length = 0
        pkt.extend_from_slice(&[0x13, 0x01]); // cipher_suite AES_128_GCM_SHA256
        pkt.push(0x00); // compression_method = null

        // Extensions
        let ext_len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00]); // extensions length placeholder

        let ext_start = pkt.len();

        // supported_versions extension: type=0x002B, data=0xFEFC (DTLS 1.3)
        pkt.extend_from_slice(&[0x00, 0x2B]); // type
        pkt.extend_from_slice(&[0x00, 0x02]); // length
        pkt.extend_from_slice(&[0xFE, 0xFC]); // DTLS 1.3

        let ext_total = pkt.len() - ext_start;
        pkt[ext_len_pos] = (ext_total >> 8) as u8;
        pkt[ext_len_pos + 1] = ext_total as u8;

        let body_len = pkt.len() - body_start;
        // Fill handshake length and fragment length
        pkt[hs_len_pos] = 0;
        pkt[hs_len_pos + 1] = (body_len >> 8) as u8;
        pkt[hs_len_pos + 2] = body_len as u8;
        pkt[frag_len_pos] = 0;
        pkt[frag_len_pos + 1] = (body_len >> 8) as u8;
        pkt[frag_len_pos + 2] = body_len as u8;

        // Fill record length
        let record_len = (pkt.len() - 13) as u16;
        pkt[len_pos] = (record_len >> 8) as u8;
        pkt[len_pos + 1] = record_len as u8;

        assert_eq!(server_hello_version(&pkt), DetectedVersion::Dtls13);
    }

    #[test]
    fn server_hello_without_supported_versions_is_dtls12() {
        let mut pkt = Vec::new();
        // Record header
        pkt.push(0x16);
        pkt.extend_from_slice(&[0xFE, 0xFD]);
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00]);

        // Handshake header: msg_type=2 (ServerHello)
        pkt.push(2);
        let hs_len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
        let frag_len_pos = pkt.len();
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);

        let body_start = pkt.len();

        // ServerHello body without extensions
        pkt.extend_from_slice(&[0xFE, 0xFD]); // version
        pkt.extend_from_slice(&[0u8; 32]); // random
        pkt.push(0x00); // session_id length
        pkt.extend_from_slice(&[0xC0, 0x2B]); // cipher_suite (1.2 ECDHE)
        pkt.push(0x00); // compression

        let body_len = pkt.len() - body_start;
        pkt[hs_len_pos] = 0;
        pkt[hs_len_pos + 1] = (body_len >> 8) as u8;
        pkt[hs_len_pos + 2] = body_len as u8;
        pkt[frag_len_pos] = 0;
        pkt[frag_len_pos + 1] = (body_len >> 8) as u8;
        pkt[frag_len_pos + 2] = body_len as u8;

        let record_len = (pkt.len() - 13) as u16;
        pkt[len_pos] = (record_len >> 8) as u8;
        pkt[len_pos + 1] = record_len as u8;

        assert_eq!(server_hello_version(&pkt), DetectedVersion::Dtls12);
    }

    #[test]
    fn garbage_packet_is_unknown() {
        assert_eq!(
            server_hello_version(&[0xFF, 0x00]),
            DetectedVersion::Unknown
        );
        assert_eq!(server_hello_version(&[]), DetectedVersion::Unknown);
    }

    #[test]
    fn too_short_is_unknown() {
        // Non-handshake content type
        let pkt = [
            0x17, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF,
        ];
        assert_eq!(server_hello_version(&pkt), DetectedVersion::Unknown);
    }

    #[test]
    fn hybrid_client_hello_excludes_psk_dtls12_suites() {
        let config = Arc::new(
            Config::builder()
                .with_psk_client(b"identity".to_vec(), Arc::new(DummyResolver))
                .build()
                .expect("config with PSK should build"),
        );

        assert!(
            config.dtls12_cipher_suites().any(|cs| cs.suite().is_psk()),
            "precondition: PSK-enabled config should expose a PSK DTLS 1.2 suite"
        );

        let hybrid = HybridClientHello::new(&config).expect("hybrid ClientHello should build");
        let offered = offered_cipher_suites(&hybrid);

        assert!(
            !offered.contains(&Dtls12CipherSuite::PSK_AES128_CCM_8.as_u16()),
            "auto client must not advertise PSK DTLS 1.2 suites it cannot use after fallback"
        );
    }
}
