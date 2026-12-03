//! X25519MLKEM768: ML-KEM key material precedes X25519 in shares and secrets.
//!
//! Wire format: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>.

use std::fmt;

use ml_kem::TryKeyInit;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, DecapsulationKey768, EncapsulationKey768, Kem, KeyExport, MlKem768};

use crate::CryptoError;
use crate::buffer::Buf;
use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::types::NamedGroup;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

/// DTLS 1.3 hybrid key exchange, registered as group 0x11EC.
#[derive(Debug)]
pub struct X25519MlKem768;

struct HybridKeyExchange {
    decapsulation_key: DecapsulationKey768,
    secret: x25519_dalek::EphemeralSecret,
    public_key: Buf,
}

impl SupportedKxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn supports_dtls12(&self) -> bool {
        false
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let secret = x25519_dalek::EphemeralSecret::random();
        let public_key = x25519_dalek::PublicKey::from(&secret);
        buf.clear();
        buf.extend_from_slice(encapsulation_key.to_bytes().as_slice());
        buf.extend_from_slice(public_key.as_bytes());
        Ok(Box::new(HybridKeyExchange {
            decapsulation_key,
            secret,
            public_key: buf,
        }))
    }

    fn complete_exchange(
        &self,
        peer_pub: &[u8],
        public_key: &mut Buf,
        shared_secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        if peer_pub.len() != ENCAPSULATION_KEY_LEN + X25519_LEN {
            return Err(CryptoError::InvalidPublicKey(self.name()));
        }
        let (kem_key, x25519_key) = peer_pub.split_at(ENCAPSULATION_KEY_LEN);

        let encapsulation_key = EncapsulationKey768::new_from_slice(kem_key)
            .map_err(|_| CryptoError::InvalidPublicKey(self.name()))?;
        let secret = x25519_dalek::EphemeralSecret::random();
        let x25519_public = x25519_dalek::PublicKey::from(&secret);
        let x25519_secret = complete_x25519(secret, x25519_key)?;
        let (ciphertext, kem_secret) = encapsulation_key.encapsulate();

        public_key.clear();
        public_key.extend_from_slice(ciphertext.as_slice());
        public_key.extend_from_slice(x25519_public.as_bytes());
        shared_secret.clear();
        shared_secret.extend_from_slice(kem_secret.as_slice());
        shared_secret.extend_from_slice(x25519_secret.as_bytes());
        Ok(())
    }
}

impl ActiveKeyExchange for HybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        if peer_pub.len() != CIPHERTEXT_LEN + X25519_LEN {
            return Err(CryptoError::InvalidPublicKey(self.group()));
        }
        let (ciphertext, x25519_key) = peer_pub.split_at(CIPHERTEXT_LEN);
        let ciphertext = Ciphertext::<MlKem768>::try_from(ciphertext)
            .map_err(|_| CryptoError::InvalidPublicKey(self.group()))?;
        let x25519_secret = complete_x25519(self.secret, x25519_key)?;
        let kem_secret = self.decapsulation_key.decapsulate(&ciphertext);
        out.clear();
        out.extend_from_slice(kem_secret.as_slice());
        out.extend_from_slice(x25519_secret.as_bytes());
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

fn complete_x25519(
    secret: x25519_dalek::EphemeralSecret,
    peer_pub: &[u8],
) -> Result<x25519_dalek::SharedSecret, CryptoError> {
    let bytes: [u8; X25519_LEN] = peer_pub
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768))?;
    let shared_secret = secret.diffie_hellman(&x25519_dalek::PublicKey::from(bytes));
    if !shared_secret.was_contributory() {
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    Ok(shared_secret)
}

impl fmt::Debug for HybridKeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyExchange")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_exchange(peer: &[u8]) -> Result<(Buf, Buf), CryptoError> {
        let mut public = Buf::new();
        let mut secret = Buf::new();
        X25519MlKem768.complete_exchange(peer, &mut public, &mut secret)?;
        Ok((public, secret))
    }

    #[test]
    fn hybrid_exchange_matches_independent_components() {
        let client = X25519MlKem768.start_exchange(Buf::new()).expect("client");
        assert_eq!(client.pub_key().len(), 1216);
        let (server_public, server_secret) = server_exchange(client.pub_key()).expect("server");
        assert_eq!(server_public.len(), 1120);
        assert_eq!(server_secret.len(), 64);
        let mut client_secret = Buf::new();
        client
            .complete(&server_public, &mut client_secret)
            .expect("complete");
        assert_eq!(client_secret.as_ref(), server_secret.as_ref());

        // Independently construct a client to verify the component order on the wire.
        let (dk, ek) = MlKem768::generate_keypair();
        let secret = x25519_dalek::EphemeralSecret::random();
        let mut share = ek.to_bytes().as_slice().to_vec();
        share.extend_from_slice(x25519_dalek::PublicKey::from(&secret).as_bytes());
        let (server_public, server_secret) = server_exchange(&share).expect("server");
        let ct = Ciphertext::<MlKem768>::try_from(&server_public[..1088]).expect("ciphertext");
        let kem_secret = dk.decapsulate(&ct);
        let ec_secret = complete_x25519(secret, &server_public[1088..]).expect("X25519");
        assert_eq!(&server_secret[..32], kem_secret.as_slice());
        assert_eq!(&server_secret[32..], ec_secret.as_bytes());
    }

    #[test]
    fn invalid_shares_are_rejected() {
        let invalid = CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768);
        let client = X25519MlKem768.start_exchange(Buf::new()).expect("client");
        let valid = client.pub_key().to_vec();
        for len in [0, 32, 1215, 1217] {
            assert_eq!(
                server_exchange(&vec![0; len]).expect_err("invalid length"),
                invalid
            );
        }
        for coefficient in [0, 1, 766, 767] {
            let mut share = valid.clone();
            let offset = coefficient / 2 * 3;
            if coefficient % 2 == 0 {
                share[offset] = 0x01;
                share[offset + 1] = (share[offset + 1] & 0xf0) | 0x0d;
            } else {
                share[offset + 1] = (share[offset + 1] & 0x0f) | 0x10;
                share[offset + 2] = 0xd0;
            }
            assert_eq!(
                server_exchange(&share).expect_err("invalid coefficient"),
                invalid
            );
        }
        let mut share = valid;
        share[1184..].fill(0);
        assert_eq!(
            server_exchange(&share).expect_err("low-order point"),
            invalid
        );

        for len in [0, 32, 1119, 1121] {
            let client = X25519MlKem768.start_exchange(Buf::new()).expect("client");
            assert_eq!(
                client.complete(&vec![0; len], &mut Buf::new()),
                Err(invalid.clone())
            );
        }
        let (mut server_public, _) = server_exchange(client.pub_key()).expect("server");
        server_public[1088..].fill(0);
        assert_eq!(
            client.complete(&server_public, &mut Buf::new()),
            Err(invalid)
        );
    }

    #[test]
    fn altered_ciphertext_uses_implicit_rejection() {
        let client = X25519MlKem768.start_exchange(Buf::new()).expect("client");
        let (mut server_public, server_secret) = server_exchange(client.pub_key()).expect("server");
        server_public[0] ^= 1;
        let mut client_secret = Buf::new();
        client
            .complete(&server_public, &mut client_secret)
            .expect("implicit rejection");
        assert_ne!(&client_secret[..32], &server_secret[..32]);
        assert_eq!(&client_secret[32..], &server_secret[32..]);
    }
}
