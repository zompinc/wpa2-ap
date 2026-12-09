//! WPA2-Personal for an access point, without `std` or an allocator: the
//! pairwise master key from a passphrase, the four-way handshake that gives
//! each station its keys, and the group key wrapped into message 3.
//!
//! Written from IEEE 802.11-2020 (12.7.1 - 12.7.6, Annex J) and RFC 3394.
//! Nothing here touches hardware, so all of it is tested on the host.
//!
//! The crate has two layers:
//!
//! - Free functions for the cryptography: [`pmk`] (or [`PmkJob`], the same
//!   work in steps for async code), [`prf`], [`ptk`] and [`mic`].
//! - [`Authenticator`], one station's handshake as a state machine. The
//!   caller moves the EAPOL frames, keeps the clock (when to call
//!   [`Authenticator::transmit`] again) and installs the keys in the radio.
//!
//! Randomness comes from the caller: the `ANonce` for each handshake and
//! the group key are arguments. Encryption itself (CCMP) is left to the
//! radio; this crate only hands out its keys.
//!
//! Frames here are EAPOL PDUs: what follows the Ethernet header (type
//! [`ETHERTYPE_EAPOL`]), or the 802.11 LLC/SNAP header.

#![no_std]

mod authenticator;
mod eapol;
mod kdf;
mod rsn;

pub use authenticator::{Authenticator, Error, GroupKey, Step, TRIES};
pub use eapol::{ETHERTYPE_EAPOL, MAX_MESSAGE, mic};
pub use kdf::{PmkJob, Ptk, pmk, prf, ptk};
pub use rsn::{RSN_ELEMENT, find_rsn};
