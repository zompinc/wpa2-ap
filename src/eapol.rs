//! EAPOL-Key frames (IEEE 802.11-2020 12.7.2): their layout, reading a
//! station's and writing the authenticator's.

use hmac::Mac as _;

use crate::kdf::hmac_sha1;

/// `EtherType` of EAPOL frames.
pub const ETHERTYPE_EAPOL: u16 = 0x888E;

/// The longest EAPOL PDU this crate writes: message 3 with its wrapped
/// key data (the RSN element and the GTK KDE, 48 bytes, wrapped into 56).
pub const MAX_MESSAGE: usize = at::DATA + 56;

/// Key Information bits (figure 12-33).
pub(crate) mod info {
    /// The Key Descriptor Version field.
    pub const VERSION_MASK: u16 = 7;
    /// Key descriptor version 2: HMAC-SHA1 MIC, AES key wrap.
    pub const VERSION_2: u16 = 2;
    pub const PAIRWISE: u16 = 1 << 3;
    pub const INSTALL: u16 = 1 << 6;
    pub const ACK: u16 = 1 << 7;
    pub const MIC: u16 = 1 << 8;
    pub const SECURE: u16 = 1 << 9;
    pub const ERROR: u16 = 1 << 10;
    pub const REQUEST: u16 = 1 << 11;
    pub const ENCRYPTED: u16 = 1 << 12;
}

/// Offsets in an EAPOL-Key PDU, counted from the EAPOL header.
pub(crate) mod at {
    /// Packet type: 3 is EAPOL-Key.
    pub const TYPE: usize = 1;
    pub const BODY_LEN: usize = 2;
    /// Descriptor type: 2 is the RSN key descriptor.
    pub const DESCRIPTOR: usize = 4;
    pub const INFO: usize = 5;
    pub const KEY_LEN: usize = 7;
    pub const REPLAY: usize = 9;
    pub const NONCE: usize = 17;
    pub const MIC: usize = 81;
    pub const DATA_LEN: usize = 97;
    pub const DATA: usize = 99;
}

/// The fields of a station's EAPOL-Key frame that the handshake checks.
pub(crate) struct KeyFrame<'a> {
    /// The whole PDU, from the EAPOL header to the end of the key data.
    pub pdu: &'a [u8],
    pub info: u16,
    pub replay: u64,
    pub nonce: [u8; 32],
    pub data: &'a [u8],
}

/// Reads `pdu` as an EAPOL-Key frame with an RSN key descriptor. Bytes
/// after the body (Ethernet padding) are dropped.
pub(crate) fn parse(pdu: &[u8]) -> Option<KeyFrame<'_>> {
    if pdu.len() < at::DATA || pdu[at::TYPE] != 3 || pdu[at::DESCRIPTOR] != 2 {
        return None;
    }
    let body = usize::from(u16::from_be_bytes([
        pdu[at::BODY_LEN],
        pdu[at::BODY_LEN + 1],
    ]));
    let pdu = pdu.get(..4 + body)?;
    let data_len = usize::from(u16::from_be_bytes([
        *pdu.get(at::DATA_LEN)?,
        *pdu.get(at::DATA_LEN + 1)?,
    ]));
    let data = pdu.get(at::DATA..at::DATA + data_len)?;
    let mut replay = [0; 8];
    replay.copy_from_slice(&pdu[at::REPLAY..at::REPLAY + 8]);
    let mut nonce = [0; 32];
    nonce.copy_from_slice(&pdu[at::NONCE..at::NONCE + 32]);
    Some(KeyFrame {
        pdu: &pdu[..at::DATA + data_len],
        info: u16::from_be_bytes([pdu[at::INFO], pdu[at::INFO + 1]]),
        replay: u64::from_be_bytes(replay),
        nonce,
        data,
    })
}

/// Writes an EAPOL-Key PDU from the authenticator into `out`: EAPOL
/// version 2, RSN descriptor, Key Length 16 (CCMP), and the MIC with
/// `kck` when `key_info` asks for one. Returns its length.
pub(crate) fn write(
    out: &mut [u8],
    key_info: u16,
    replay: u64,
    nonce: &[u8; 32],
    data: &[u8],
    kck: &[u8; 16],
) -> usize {
    let len = at::DATA + data.len();
    let f = &mut out[..len];
    f.fill(0);
    f[0] = 2;
    f[at::TYPE] = 3;
    f[at::BODY_LEN..at::BODY_LEN + 2].copy_from_slice(&be16(len - 4));
    f[at::DESCRIPTOR] = 2;
    f[at::INFO..at::INFO + 2].copy_from_slice(&key_info.to_be_bytes());
    f[at::KEY_LEN..at::KEY_LEN + 2].copy_from_slice(&16_u16.to_be_bytes());
    f[at::REPLAY..at::REPLAY + 8].copy_from_slice(&replay.to_be_bytes());
    f[at::NONCE..at::NONCE + 32].copy_from_slice(nonce);
    f[at::DATA_LEN..at::DATA].copy_from_slice(&be16(data.len()));
    f[at::DATA..].copy_from_slice(data);
    if key_info & info::MIC != 0 {
        let m = mic(kck, f);
        f[at::MIC..at::MIC + 16].copy_from_slice(&m);
    }
    len
}

fn be16(n: usize) -> [u8; 2] {
    u16::try_from(n)
        .expect("EAPOL frames here are short")
        .to_be_bytes()
}

/// The MIC of EAPOL-Key PDU `pdu` with key descriptor version 2: the first
/// 16 bytes of HMAC-SHA1 with `kck`, taken with the MIC field as zeros
/// (whatever it holds).
///
/// # Panics
///
/// If `pdu` is shorter than an EAPOL-Key header with no key data.
#[must_use]
pub fn mic(kck: &[u8; 16], pdu: &[u8]) -> [u8; 16] {
    let digest: [u8; 20] = hmac_sha1(kck)
        .chain_update(&pdu[..at::MIC])
        .chain_update([0; 16])
        .chain_update(&pdu[at::MIC + 16..])
        .finalize()
        .into_bytes()
        .into();
    let mut out = [0; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Whether `pdu`'s MIC is right for `kck`, compared in constant time.
pub(crate) fn mic_ok(kck: &[u8; 16], pdu: &[u8]) -> bool {
    let want = mic(kck, pdu);
    want.iter()
        .zip(&pdu[at::MIC..at::MIC + 16])
        .fold(0, |acc, (a, b)| acc | (a ^ b))
        == 0
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `N` bytes from hex digits; anything else in `s` is skipped.
    pub(crate) fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0; N];
        let mut digits = 0;
        for c in s.chars().filter_map(|c| c.to_digit(16)) {
            out[digits / 2] = out[digits / 2] << 4 | u8::try_from(c).unwrap();
            digits += 1;
        }
        assert_eq!(digits, 2 * N, "hex length");
        out
    }

    #[test]
    fn written_frames_read_back() {
        let mut out = [0; MAX_MESSAGE + 10];
        let info = info::VERSION_2 | info::PAIRWISE | info::MIC;
        let len = write(&mut out, info, 7, &[9; 32], &[1, 2, 3], &[5; 16]);
        assert_eq!(len, 102);
        let f = parse(&out).unwrap();
        assert_eq!(f.pdu.len(), 102);
        assert_eq!((f.info, f.replay, f.nonce), (info, 7, [9; 32]));
        assert_eq!(f.data, [1, 2, 3]);
        assert!(mic_ok(&[5; 16], f.pdu));
        assert!(!mic_ok(&[6; 16], f.pdu));
    }

    #[test]
    fn short_or_other_frames_are_refused() {
        let mut out = [0; MAX_MESSAGE];
        let len = write(&mut out, info::VERSION_2, 1, &[0; 32], &[1, 2], &[0; 16]);
        assert!(parse(&out[..len - 1]).is_none());
        assert!(parse(&out[..at::DATA - 1]).is_none());
        let mut start = out;
        start[at::TYPE] = 1;
        assert!(parse(&start).is_none());
        let mut wpa1 = out;
        wpa1[at::DESCRIPTOR] = 254;
        assert!(parse(&wpa1).is_none());
        // Key data longer than the body.
        let mut long = out;
        long[at::DATA_LEN + 1] = 3;
        assert!(parse(&long[..len]).is_none());
    }
}
