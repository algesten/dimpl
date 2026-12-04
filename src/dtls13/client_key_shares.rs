use arrayvec::ArrayVec;

use crate::buffer::Buf;
use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::dtls13::message::{KeyShareClientHello, KeyShareEntry};
use crate::{Config, CryptoError, Error, NamedGroup, SecurityError};

/// Ephemeral state for the client's offered key share.
#[derive(Debug)]
pub struct ClientKeyShares {
    primary: Box<dyn ActiveKeyExchange>,
}

impl ClientKeyShares {
    pub fn new_auto(config: &Config, buf: Buf) -> Result<Self, CryptoError> {
        let group = Self::find_group(config, None)?;
        if !group.supports_dtls12() {
            return Err(CryptoError::NoSupportedKeyExchangeGroups);
        }
        Self::start(group, buf)
    }

    pub fn find_group(
        config: &Config,
        selected_group: Option<NamedGroup>,
    ) -> Result<&'static dyn SupportedKxGroup, CryptoError> {
        let mut groups = config.kx_groups();
        if let Some(selected) = selected_group {
            return groups
                .find(|group| group.name() == selected)
                .ok_or(CryptoError::KeyExchangeGroupNotFound(selected));
        }
        let first = groups
            .next()
            .ok_or(CryptoError::NoSupportedKeyExchangeGroups)?;
        if first.name() == NamedGroup::X25519MLKEM768 {
            let x25519 = config
                .kx_groups()
                .find(|group| group.name() == NamedGroup::X25519);
            return Ok(x25519
                .or_else(|| groups.find(|group| group.supports_dtls12()))
                .unwrap_or(first));
        }
        Ok(first)
    }

    pub fn start(group: &'static dyn SupportedKxGroup, buf: Buf) -> Result<Self, CryptoError> {
        Ok(Self {
            primary: group.start_exchange(buf)?,
        })
    }

    pub fn offers_hybrid(&self) -> bool {
        self.primary.group() == NamedGroup::X25519MLKEM768
    }

    pub fn write_public_keys(&self, out: &mut Buf) -> KeyShareClientHello {
        let start = out.len();
        out.extend_from_slice(self.primary.pub_key());
        let mut entries = ArrayVec::new();
        entries.push(KeyShareEntry {
            group: self.primary.group(),
            key_exchange_range: start..out.len(),
        });
        KeyShareClientHello { entries }
    }

    pub fn select(self, group: NamedGroup) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let expected = self.primary.group();
        if expected != group {
            return Err(Error::SecurityError(
                SecurityError::ServerKeyShareGroupMismatch {
                    expected,
                    actual: group,
                },
            ));
        }
        Ok(self.primary)
    }

    #[cfg(all(test, feature = "rcgen"))]
    pub fn test_exchange(primary: Box<dyn ActiveKeyExchange>) -> Self {
        Self { primary }
    }
}
