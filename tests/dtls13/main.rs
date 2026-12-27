#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

#[cfg(all(feature = "rcgen", not(windows)))]
#[path = "../wolfssl/mod.rs"]
mod wolfssl_helper;

mod ack;
mod common;
#[cfg(all(feature = "rcgen", not(windows)))]
mod interop;
#[cfg(feature = "rcgen")]
#[path = "../common/mod.rs"]
mod shared;
#[cfg(feature = "rcgen")]
#[path = "."]
mod rcgen {
    mod conformance;
    mod data;
    mod edge;
    mod fragmentation;
    mod handshake;
    mod key_update;
    mod reorder;
    mod retransmit;
}

#[cfg(all(feature = "rcgen", not(windows)))]
mod wolfssl;
