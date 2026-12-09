//! The four-way handshake from the authenticator's side (IEEE 802.11-2020
//! 12.7.6), one station at a time.

use aes_kw::{KeyInit as _, KwAes128};

use crate::eapol::{self, MAX_MESSAGE, info, mic_ok};
use crate::kdf::{self, Ptk};
use crate::rsn::{self, RSN_ELEMENT, find_rsn};

/// How often message 1, and then message 3, is sent before the handshake
/// gives up on the station.
pub const TRIES: u8 = 4;

/// The longest station RSN element kept: enough for the fields a PSK
/// station sends, a PMKID and a group management cipher.
const MAX_STATION_RSN: usize = 64;

/// The group key every station gets in message 3.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupKey {
    /// Key ID, 1 - 3.
    pub index: u8,
    /// The CCMP temporal key, random.
    pub key: [u8; 16],
}

impl core::fmt::Debug for GroupKey {
    /// The key stays out of logs.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GroupKey")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// What [`Authenticator::transmit`] and [`Authenticator::receive`] want
/// done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send the EAPOL PDU of this length that was written to `out`.
    Send(usize),
    /// The handshake is done: install this pairwise CCMP key (key ID 0)
    /// for the station, and open its port.
    Install([u8; 16]),
    /// The handshake failed for this reason ([`Error::Rsn`] or
    /// [`Error::NoAnswer`]): disassociate the station.
    Fail(Error),
}

/// Why a frame was dropped, or why the handshake failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not an EAPOL-Key frame with an RSN key descriptor, or cut short.
    Malformed,
    /// Not the message the handshake waits for: another stage, an old
    /// replay counter, another key descriptor version, or a request.
    Unexpected,
    /// The MIC is wrong; mostly the station has another passphrase. The
    /// handshake goes on, and the next message 1 gives it another try.
    Mic,
    /// The station's RSN element does not fit what this access point
    /// offers, or message 2 carries another one than its association
    /// request did.
    Rsn,
    /// A message went out [`TRIES`] times without an answer.
    NoAnswer,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "not an RSN EAPOL-Key frame",
            Self::Unexpected => "not the message expected now",
            Self::Mic => "wrong MIC (wrong passphrase?)",
            Self::Rsn => "RSN element does not match",
            Self::NoAnswer => "no answer from the station",
        })
    }
}

impl core::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for message 2. Each message 1 sent has its own replay
    /// counter, from `first` on; the station may answer any of them.
    AwaitM2 {
        first: u64,
    },
    /// Message 3 sent; waiting for message 4, as above.
    AwaitM4 {
        first: u64,
    },
    Done,
    Failed,
}

/// The four-way handshake with one station, from the access point's side.
///
/// Call [`transmit`](Self::transmit) to get message 1, and again whenever
/// the station has not answered for a while (a second is usual): it sends
/// the last message again, and gives up after [`TRIES`]. Hand each EAPOL
/// frame from the station to [`receive`](Self::receive).
pub struct Authenticator {
    aa: [u8; 6],
    spa: [u8; 6],
    anonce: [u8; 32],
    /// The replay counter of the last message sent.
    replay: u64,
    state: State,
    /// How often the current message went out.
    tries: u8,
    /// Derived when message 2 arrives.
    ptk: Ptk,
    /// The RSN element from the station's association request.
    rsn: [u8; MAX_STATION_RSN],
    rsn_len: usize,
}

impl core::fmt::Debug for Authenticator {
    /// The keys stay out of logs.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Authenticator")
            .field("spa", &self.spa)
            .field("state", &self.state)
            .field("tries", &self.tries)
            .finish_non_exhaustive()
    }
}

impl Authenticator {
    /// A handshake between access point `aa` and station `spa`, whose
    /// (re)association request carried the elements `ies`, with a random
    /// `anonce` that is never used again.
    ///
    /// # Errors
    ///
    /// [`Error::Rsn`] if `ies` have no RSN element that asks for CCMP with
    /// PSK. The station is then to be refused.
    pub fn new(aa: [u8; 6], spa: [u8; 6], ies: &[u8], anonce: [u8; 32]) -> Result<Self, Error> {
        let station_rsn = find_rsn(ies).ok_or(Error::Rsn)?;
        if !rsn::acceptable(station_rsn) || station_rsn.len() > MAX_STATION_RSN {
            return Err(Error::Rsn);
        }
        let mut rsn = [0; MAX_STATION_RSN];
        rsn[..station_rsn.len()].copy_from_slice(station_rsn);
        Ok(Self {
            aa,
            spa,
            anonce,
            replay: 0,
            state: State::AwaitM2 { first: 1 },
            tries: 0,
            ptk: Ptk {
                kck: [0; 16],
                kek: [0; 16],
                tk: [0; 16],
            },
            rsn,
            rsn_len: station_rsn.len(),
        })
    }

    /// The station's MAC address.
    #[must_use]
    pub fn station(&self) -> [u8; 6] {
        self.spa
    }

    /// Whether the station has its keys.
    #[must_use]
    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Whether the handshake gave up; [`transmit`](Self::transmit) and
    /// [`receive`](Self::receive) have said so with [`Step::Fail`].
    #[must_use]
    pub fn failed(&self) -> bool {
        self.state == State::Failed
    }

    /// Writes the message due now into `out`, with a new replay counter:
    /// message 1 until message 2 arrives, then message 3. [`Step::Fail`]
    /// once that message went out [`TRIES`] times; `None` once the
    /// handshake is over.
    ///
    /// # Panics
    ///
    /// If `out` is shorter than [`MAX_MESSAGE`].
    pub fn transmit(&mut self, group: &GroupKey, out: &mut [u8]) -> Option<Step> {
        assert!(out.len() >= MAX_MESSAGE, "out holds a message");
        match self.state {
            State::Done | State::Failed => None,
            _ if self.tries >= TRIES => {
                self.state = State::Failed;
                Some(Step::Fail(Error::NoAnswer))
            }
            State::AwaitM2 { .. } => {
                self.tries += 1;
                Some(Step::Send(self.message1(out)))
            }
            State::AwaitM4 { .. } => {
                self.tries += 1;
                Some(Step::Send(self.message3(group, out)))
            }
        }
    }

    /// Takes EAPOL PDU `pdu` from the station through the handshake on
    /// the network's `pmk`: message 2 gets message 3 (written to `out`),
    /// message 4 the pairwise key.
    ///
    /// # Errors
    ///
    /// The reason the frame was dropped; the handshake goes on as if it
    /// had not come.
    ///
    /// # Panics
    ///
    /// If `out` is shorter than [`MAX_MESSAGE`].
    pub fn receive(
        &mut self,
        pdu: &[u8],
        pmk: &[u8; 32],
        group: &GroupKey,
        out: &mut [u8],
    ) -> Result<Step, Error> {
        assert!(out.len() >= MAX_MESSAGE, "out holds a message");
        let frame = eapol::parse(pdu).ok_or(Error::Malformed)?;
        let key_info = frame.info;
        if key_info & info::VERSION_MASK != info::VERSION_2
            || key_info & (info::MIC | info::PAIRWISE) != info::MIC | info::PAIRWISE
            || key_info & (info::ACK | info::INSTALL | info::ERROR | info::REQUEST) != 0
        {
            return Err(Error::Unexpected);
        }
        let secure = key_info & info::SECURE != 0;
        match self.state {
            State::AwaitM2 { first }
                if !secure && (first..=self.replay).contains(&frame.replay) =>
            {
                let ptk = kdf::ptk(pmk, &self.aa, &self.spa, &self.anonce, &frame.nonce);
                if !mic_ok(&ptk.kck, frame.pdu) {
                    return Err(Error::Mic);
                }
                // Message 2 must repeat the association request's element
                // byte for byte (12.7.6.3); otherwise someone changed what
                // the station asked for.
                if find_rsn(frame.data) != Some(&self.rsn[..self.rsn_len]) {
                    self.state = State::Failed;
                    return Ok(Step::Fail(Error::Rsn));
                }
                self.ptk = ptk;
                self.state = State::AwaitM4 {
                    first: self.replay + 1,
                };
                self.tries = 1;
                Ok(Step::Send(self.message3(group, out)))
            }
            State::AwaitM4 { first } if secure && (first..=self.replay).contains(&frame.replay) => {
                if !mic_ok(&self.ptk.kck, frame.pdu) {
                    return Err(Error::Mic);
                }
                self.state = State::Done;
                Ok(Step::Install(self.ptk.tk))
            }
            _ => Err(Error::Unexpected),
        }
    }

    /// Writes message 1: the `ANonce`, no MIC.
    fn message1(&mut self, out: &mut [u8]) -> usize {
        self.replay += 1;
        eapol::write(
            out,
            info::VERSION_2 | info::PAIRWISE | info::ACK,
            self.replay,
            &self.anonce,
            &[],
            &self.ptk.kck,
        )
    }

    /// Writes message 3: the `ANonce` again, the AP's RSN element and the
    /// group key wrapped with the KEK, and a MIC.
    fn message3(&mut self, group: &GroupKey, out: &mut [u8]) -> usize {
        self.replay += 1;
        // The RSN element, then the GTK KDE (12.7.2, table 12-9): a vendor
        // element of OUI 00-0F-AC, data type 1, key ID (no Tx bit), a
        // reserved byte, the key. 46 bytes, padded to a multiple of 8 for
        // the key wrap with 0xDD and zeros.
        let mut data = [0; 48];
        data[..22].copy_from_slice(&RSN_ELEMENT);
        data[22..30].copy_from_slice(&[0xDD, 22, 0x00, 0x0F, 0xAC, 1, group.index & 3, 0]);
        data[30..46].copy_from_slice(&group.key);
        data[46] = 0xDD;
        let mut wrapped = [0; 56];
        KwAes128::new(&self.ptk.kek.into())
            .wrap_key(&data, &mut wrapped)
            .expect("48 bytes wrap into 56");
        eapol::write(
            out,
            info::VERSION_2
                | info::PAIRWISE
                | info::INSTALL
                | info::ACK
                | info::MIC
                | info::SECURE
                | info::ENCRYPTED,
            self.replay,
            &self.anonce,
            &wrapped,
            &self.ptk.kck,
        )
    }
}
