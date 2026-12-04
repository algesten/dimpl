use std::iter::once;

use arrayvec::ArrayVec;

use crate::buffer::Buf;
use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::dtls13::message::{KeyShareClientHello, KeyShareEntry};
use crate::{Config, CryptoError, Error, NamedGroup, SecurityError};

/// Ephemeral state for the client's primary and optional classical fallback shares.
#[derive(Debug)]
pub struct ClientKeyShares {
    primary: Box<dyn ActiveKeyExchange>,
    #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
    fallback: Option<Box<dyn ActiveKeyExchange>>,
}

impl ClientKeyShares {
    pub fn new(
        config: &Config,
        selected_group: Option<NamedGroup>,
        buf: Buf,
    ) -> Result<Self, CryptoError> {
        let group = Self::find_group(config, selected_group)?;
        Self::start(config, group, selected_group.is_none(), buf)
    }

    pub fn find_group(
        config: &Config,
        selected_group: Option<NamedGroup>,
    ) -> Result<&'static dyn SupportedKxGroup, CryptoError> {
        if let Some(selected) = selected_group {
            config
                .kx_groups()
                .find(|group| group.name() == selected)
                .ok_or(CryptoError::KeyExchangeGroupNotFound(selected))
        } else {
            config
                .kx_groups()
                .next()
                .ok_or(CryptoError::NoSupportedKeyExchangeGroups)
        }
    }

    pub fn start(
        _config: &Config,
        group: &'static dyn SupportedKxGroup,
        _initial: bool,
        buf: Buf,
    ) -> Result<Self, CryptoError> {
        let primary = group.start_exchange(buf)?;
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        let fallback = {
            let offer_fallback = _initial && group.name() == NamedGroup::X25519MLKEM768;
            let find_fallback = || {
                _config
                    .kx_groups()
                    .find(|group| group.name() == NamedGroup::Secp384r1)
            };
            if offer_fallback && let Some(group) = find_fallback() {
                Some(group.start_exchange(Buf::new())?)
            } else {
                None
            }
        };
        Ok(Self {
            primary,
            #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
            fallback,
        })
    }

    #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
    pub fn offers_hybrid(&self) -> bool {
        self.primary.group() == NamedGroup::X25519MLKEM768
    }

    pub fn write_public_keys(&self, out: &mut Buf) -> KeyShareClientHello {
        let mut entries = ArrayVec::new();
        let exchanges = once(&self.primary);
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        let exchanges = exchanges.chain(self.fallback.iter());
        for exchange in exchanges {
            let start = out.len();
            out.extend_from_slice(exchange.pub_key());
            entries.push(KeyShareEntry {
                group: exchange.group(),
                key_exchange_range: start..out.len(),
            });
        }
        KeyShareClientHello { entries }
    }

    pub fn select(self, group: NamedGroup) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let expected = self.primary.group();
        let exchanges = once(self.primary);
        #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
        let exchanges = exchanges.chain(self.fallback);
        let mut exchanges = exchanges;
        exchanges
            .find(|exchange| exchange.group() == group)
            .ok_or(Error::SecurityError(
                SecurityError::ServerKeyShareGroupMismatch {
                    expected,
                    actual: group,
                },
            ))
    }

    #[cfg(all(test, feature = "rcgen"))]
    pub fn test_exchange(primary: Box<dyn ActiveKeyExchange>) -> Self {
        Self {
            primary,
            #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
            fallback: None,
        }
    }
}

#[cfg(all(test, feature = "rust-crypto"))]
mod tests {
    use super::*;
    use crate::crypto::rust_crypto;

    fn config(groups: Option<&[NamedGroup]>) -> Config {
        let mut builder = Config::builder()
            .with_crypto_provider(rust_crypto::default_provider())
            .dtls12_cipher_suites(&[]);
        if let Some(groups) = groups {
            builder = builder.kx_groups(groups);
        }
        builder.build().expect("config")
    }

    #[test]
    #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
    fn classical_fallback_completes_without_retry() {
        let config = config(None);
        let shares = ClientKeyShares::new(&config, None, Buf::new()).expect("client shares");
        let mut public_keys = Buf::new();
        let extension = shares.write_public_keys(&mut public_keys);
        let mut wire = Buf::new();
        extension.serialize(&public_keys, &mut wire);
        let (_, parsed) = KeyShareClientHello::parse(&wire, 0).expect("parse offered shares");
        assert_eq!(
            parsed
                .entries
                .iter()
                .map(|entry| entry.group)
                .collect::<Vec<_>>(),
            [NamedGroup::X25519MLKEM768, NamedGroup::Secp384r1]
        );
        let fallback = &parsed.entries[1];
        let group = config
            .kx_groups()
            .find(|group| group.name() == fallback.group)
            .expect("P-384 group");
        let server_exchange = group.start_exchange(Buf::new()).expect("server exchange");
        let mut server_public = Buf::new();
        server_public.extend_from_slice(server_exchange.pub_key());
        let mut server_secret = Buf::new();
        server_exchange
            .complete(fallback.key_exchange(&wire), &mut server_secret)
            .expect("server selects fallback");
        let mut client_secret = Buf::new();
        shares
            .select(fallback.group)
            .expect("select fallback")
            .complete(&server_public, &mut client_secret)
            .expect("complete fallback");
        assert_eq!(client_secret.as_ref(), server_secret.as_ref());
    }

    #[test]
    fn retry_offers_only_requested_group() {
        let config = config(None);
        for group in config.kx_groups() {
            let shares =
                ClientKeyShares::new(&config, Some(group.name()), Buf::new()).expect("retry share");
            let extension = shares.write_public_keys(&mut Buf::new());
            assert_eq!(extension.entries.len(), 1);
            assert_eq!(extension.entries[0].group, group.name());
        }
    }

    #[test]
    #[cfg(all(feature = "pqc", feature = "rust-crypto"))]
    fn filtered_fallback_is_not_offered() {
        let config = config(Some(&[NamedGroup::X25519MLKEM768]));
        let shares = ClientKeyShares::new(&config, None, Buf::new()).expect("hybrid share");
        let extension = shares.write_public_keys(&mut Buf::new());
        assert_eq!(extension.entries.len(), 1);
        assert_eq!(extension.entries[0].group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    #[cfg(not(all(feature = "pqc", feature = "rust-crypto")))]
    fn classical_initial_share_is_unchanged() {
        let config = config(None);
        let shares = ClientKeyShares::new(&config, None, Buf::new()).expect("classical share");
        let extension = shares.write_public_keys(&mut Buf::new());
        assert_eq!(extension.entries.len(), 1);
        assert_eq!(extension.entries[0].group, NamedGroup::X25519);
    }
}
