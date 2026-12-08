//! Key derivation: the PMK from the passphrase (IEEE 802.11-2020 J.4,
//! PBKDF2 from RFC 2898) and the PTK from the PMK (12.7.1.2, the PRF).

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;

pub(crate) type HmacSha1 = Hmac<Sha1>;

/// Rounds of PBKDF2 for the PSK (IEEE 802.11 J.4.1).
const PSK_ROUNDS: u32 = 4096;

/// HMAC-SHA1 keyed with `key`, which may be any length.
pub(crate) fn hmac_sha1(key: &[u8]) -> HmacSha1 {
    HmacSha1::new_from_slice(key).expect("HMAC takes any key length")
}

/// The pairwise master key for `passphrase` (8 - 63 ASCII characters) on
/// network `ssid`: PBKDF2-HMAC-SHA1 with 4096 rounds.
///
/// It takes a while (about 2 s on a Cortex-A53 at 1 GHz); [`PmkJob`] does
/// the same work in steps, so an async executor can run other tasks
/// between them.
///
/// # Panics
///
/// If `ssid` is longer than 32 bytes.
#[must_use]
pub fn pmk(passphrase: &[u8], ssid: &[u8]) -> [u8; 32] {
    let mut job = PmkJob::new(passphrase, ssid);
    loop {
        if let Some(pmk) = job.step(u32::MAX) {
            return pmk;
        }
    }
}

/// [`pmk`] in steps: each [`step`](Self::step) runs some of the 8192
/// HMAC-SHA1 rounds (two 20-byte PBKDF2 blocks of 4096 rounds each).
#[derive(Clone)]
pub struct PmkJob {
    key: HmacSha1,
    ssid: [u8; 32],
    ssid_len: usize,
    /// The block being computed: 0, 1, or 2 when done.
    block: usize,
    /// Rounds of this block done.
    round: u32,
    /// The last round's output, and the XOR of all of them.
    u: [u8; 20],
    t: [u8; 20],
    out: [u8; 40],
}

impl PmkJob {
    /// Starts deriving the key for `passphrase` on `ssid`.
    ///
    /// # Panics
    ///
    /// If `ssid` is longer than 32 bytes, the most an SSID can be.
    #[must_use]
    pub fn new(passphrase: &[u8], ssid: &[u8]) -> Self {
        assert!(ssid.len() <= 32, "an SSID is at most 32 bytes");
        let mut copy = [0; 32];
        copy[..ssid.len()].copy_from_slice(ssid);
        Self {
            key: hmac_sha1(passphrase),
            ssid: copy,
            ssid_len: ssid.len(),
            block: 0,
            round: 0,
            u: [0; 20],
            t: [0; 20],
            out: [0; 40],
        }
    }

    /// Runs up to `rounds` rounds; returns the key once all are done (and
    /// on every call after that).
    pub fn step(&mut self, rounds: u32) -> Option<[u8; 32]> {
        for _ in 0..rounds {
            if self.block == 2 {
                break;
            }
            if self.round == 0 {
                // U1 = HMAC(passphrase, SSID || INT(block number)), counted
                // from 1.
                let index = u32::try_from(self.block + 1).unwrap_or(0).to_be_bytes();
                self.u = self
                    .key
                    .clone()
                    .chain_update(&self.ssid[..self.ssid_len])
                    .chain_update(index)
                    .finalize()
                    .into_bytes()
                    .into();
                self.t = self.u;
            } else {
                self.u = self
                    .key
                    .clone()
                    .chain_update(self.u)
                    .finalize()
                    .into_bytes()
                    .into();
                for (t, u) in self.t.iter_mut().zip(self.u) {
                    *t ^= u;
                }
            }
            self.round += 1;
            if self.round == PSK_ROUNDS {
                self.out[20 * self.block..][..20].copy_from_slice(&self.t);
                self.block += 1;
                self.round = 0;
            }
        }
        (self.block == 2).then(|| {
            let mut pmk = [0; 32];
            pmk.copy_from_slice(&self.out[..32]);
            pmk
        })
    }
}

/// IEEE 802.11's PRF (12.7.1.2): HMAC-SHA1 with `key` over `label`, a
/// zero byte, the concatenation of `data` and a counter byte, repeated
/// with the counter counting from 0 until `out` is full. `out`'s length
/// is the PRF's output size (PRF-384 for a CCMP PTK is 48 bytes).
///
/// # Panics
///
/// If `out` is longer than 5100 bytes (255 blocks).
pub fn prf(key: &[u8], label: &[u8], data: &[&[u8]], out: &mut [u8]) {
    let mac = hmac_sha1(key).chain_update(label).chain_update([0]);
    for (i, chunk) in out.chunks_mut(20).enumerate() {
        let mut m = mac.clone();
        for d in data {
            m.update(d);
        }
        let counter = u8::try_from(i).expect("at most 255 PRF blocks");
        let block: [u8; 20] = m.chain_update([counter]).finalize().into_bytes().into();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

/// The pairwise transient key for CCMP (48 bytes, 12.7.1.3).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ptk {
    /// Key confirmation key: the MICs of EAPOL-Key frames.
    pub kck: [u8; 16],
    /// Key encryption key: wraps the key data in message 3.
    pub kek: [u8; 16],
    /// Temporal key: the station's CCMP key, for the radio.
    pub tk: [u8; 16],
}

impl core::fmt::Debug for Ptk {
    /// Keys stay out of logs.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ptk { .. }")
    }
}

/// The PTK of a handshake between authenticator `aa` and supplicant `spa`
/// with nonces `anonce` and `snonce`: PRF-384 of the PMK, labelled
/// "Pairwise key expansion", over the smaller address, the larger, the
/// smaller nonce and the larger.
#[must_use]
pub fn ptk(
    pmk: &[u8; 32],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Ptk {
    let (a1, a2) = if aa < spa { (aa, spa) } else { (spa, aa) };
    let (n1, n2) = if anonce < snonce {
        (anonce, snonce)
    } else {
        (snonce, anonce)
    };
    let mut out = [0; 48];
    prf(pmk, b"Pairwise key expansion", &[a1, a2, n1, n2], &mut out);
    let mut ptk = Ptk {
        kck: [0; 16],
        kek: [0; 16],
        tk: [0; 16],
    };
    ptk.kck.copy_from_slice(&out[..16]);
    ptk.kek.copy_from_slice(&out[16..32]);
    ptk.tk.copy_from_slice(&out[32..]);
    ptk
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eapol::tests::hex;

    /// IEEE 802.11-2020 J.4.2, all three vectors.
    #[test]
    fn psk_vectors() {
        assert_eq!(
            pmk(b"password", b"IEEE"),
            hex::<32>("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")
        );
        assert_eq!(
            pmk(b"ThisIsAPassword", b"ThisIsASSID"),
            hex::<32>("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
        );
        assert_eq!(
            pmk(&[b'a'; 32], &[b'Z'; 32]),
            hex::<32>("becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62")
        );
    }

    #[test]
    fn steps_of_any_size_give_the_same_key() {
        let want = pmk(b"password", b"IEEE");
        for size in [1, 255, 4095, 4096, 4097, 8191] {
            let mut job = PmkJob::new(b"password", b"IEEE");
            let mut steps = 0;
            let got = loop {
                steps += 1;
                if let Some(k) = job.step(size) {
                    break k;
                }
            };
            assert_eq!(got, want, "steps of {size}");
            assert_eq!(steps, 8192_u32.div_ceil(size), "steps of {size}");
            assert_eq!(job.step(1), Some(want));
        }
    }

    /// IEEE 802.11-2020 J.3.2, test cases 1 - 3 (PRF-512).
    #[test]
    fn prf_vectors() {
        let mut out = [0; 64];
        prf(&[0x0B; 20], b"prefix", &[b"Hi There"], &mut out);
        assert_eq!(
            out,
            hex::<64>(
                "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee\
                 75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"
            )
        );
        prf(
            b"Jefe",
            b"prefix-2",
            &[b"what do ya ", b"want for nothing?"],
            &mut out,
        );
        assert_eq!(
            out,
            hex::<64>(
                "47c4908e30c947521ad20be9053450ecbea23d3aa604b77326d8b3825ff7475c\
                 06f51fb9c5313d1e9f90d897d134b72e090fc23150bc8414382043418678e700"
            )
        );
        prf(
            &[0xAA; 80],
            b"prefix-3",
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
            &mut out,
        );
        assert_eq!(
            out,
            hex::<64>(
                "0ab6c33ccf70d0d736f4b04c8a7373255511abc5073713163bd0b8c9eeb7e195\
                 6fa066820a73ddee3f6d3bd407e0682a8b21b58b67358e7a423c3a7b02f154f3"
            )
        );
    }

    #[test]
    fn ptk_does_not_depend_on_the_order_of_addresses_or_nonces() {
        let pmk = [7; 32];
        let (aa, spa) = ([2, 0, 0, 0, 0, 1], [7, 6, 5, 4, 3, 2]);
        let (an, sn) = ([0x11; 32], [0x22; 32]);
        assert_eq!(
            ptk(&pmk, &aa, &spa, &an, &sn),
            ptk(&pmk, &spa, &aa, &sn, &an)
        );
    }
}
