#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

mod common;
mod cross_matrix;
#[cfg(feature = "rcgen")]
mod handshake;
#[cfg(feature = "rcgen")]
mod preference;
mod send;
#[cfg(feature = "rcgen")]
mod server_fallback;
#[cfg(feature = "rcgen")]
#[path = "../common/mod.rs"]
mod shared;
