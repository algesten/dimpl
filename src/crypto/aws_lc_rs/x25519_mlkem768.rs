//! X25519MLKEM768 with AWS-LC key agreement and encapsulation.
//!
//! Wire format: <https://www.rfc-editor.org/rfc/rfc10024.html#section-4>.

use std::fmt;

use aws_lc_rs::agreement::agree_ephemeral;
use aws_lc_rs::agreement::{EphemeralPrivateKey, PublicKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{AlgorithmId, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;

use crate::buffer::Buf;
use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::{CryptoError, CryptoOperation, NamedGroup};

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

/// DTLS 1.3 hybrid key exchange, registered as group 0x11EC.
#[derive(Debug)]
pub struct X25519MlKem768;

struct HybridKeyExchange {
    decapsulation_key: DecapsulationKey<AlgorithmId>,
    x25519: EphemeralPrivateKey,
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
        let decapsulation_key = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let encapsulation_key = decapsulation_key
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        let (x25519, public_key) = x25519_key_pair()?;
        buf.clear();
        buf.extend_from_slice(encapsulation_key.as_ref());
        buf.extend_from_slice(public_key.as_ref());
        Ok(Box::new(HybridKeyExchange {
            decapsulation_key,
            x25519,
            public_key: buf,
        }))
    }

    fn complete_exchange(
        &self,
        peer_pub: &[u8],
        public_key: &mut Buf,
        shared_secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        let (kem_key, x25519_key) = split_share(peer_pub, ENCAPSULATION_KEY_LEN)?;
        let encapsulation_key = EncapsulationKey::new(&ML_KEM_768, kem_key)
            .map_err(|_| CryptoError::InvalidPublicKey(self.name()))?;
        let (x25519, x25519_public) = x25519_key_pair()?;
        let (ciphertext, kem_secret) = encapsulation_key
            .encapsulate()
            .map_err(|_| CryptoError::InvalidPublicKey(self.name()))?;
        complete_x25519(x25519, x25519_key, kem_secret.as_ref(), shared_secret)?;
        public_key.clear();
        public_key.extend_from_slice(ciphertext.as_ref());
        public_key.extend_from_slice(x25519_public.as_ref());
        Ok(())
    }
}

fn x25519_key_pair() -> Result<(EphemeralPrivateKey, PublicKey), CryptoError> {
    let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
    let public = private
        .compute_public_key()
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
    Ok((private, public))
}

fn split_share(share: &[u8], kem_len: usize) -> Result<(&[u8], &[u8]), CryptoError> {
    if share.len() != kem_len + X25519_LEN {
        return Err(CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768));
    }
    Ok(share.split_at(kem_len))
}

fn complete_x25519(
    private: EphemeralPrivateKey,
    peer: &[u8],
    kem_secret: &[u8],
    out: &mut Buf,
) -> Result<(), CryptoError> {
    let peer = UnparsedPublicKey::new(&X25519, peer);
    let invalid = CryptoError::InvalidPublicKey(NamedGroup::X25519MLKEM768);
    agree_ephemeral(private, peer, invalid, |x25519_secret| {
        out.clear();
        out.extend_from_slice(kem_secret);
        out.extend_from_slice(x25519_secret);
        Ok(())
    })
}

impl ActiveKeyExchange for HybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let (ciphertext, x25519_key) = split_share(peer_pub, CIPHERTEXT_LEN)?;
        let kem_secret = self
            .decapsulation_key
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(|_| CryptoError::InvalidPublicKey(self.group()))?;
        complete_x25519(self.x25519, x25519_key, kem_secret.as_ref(), out)
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl fmt::Debug for HybridKeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyExchange")
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}
