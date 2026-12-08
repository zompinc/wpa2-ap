//! A handshake recorded on a board: an Android tablet (on a per-network
//! random MAC) joining sunxi-hal on an Orange Pi Zero 2W, 5 GHz channel 36.
//! The crate must accept the tablet's real messages 2 and 4, and given the
//! board's `ANonce` and group key, write messages 1 and 3 byte for byte as
//! the board did.

use aes_kw::{KeyInit as _, KwAes128};
use wpa2_ap::{Authenticator, GroupKey, MAX_MESSAGE, Step, find_rsn, pmk, ptk};

const SSID: &[u8] = b"sunxi-hal";
const PASSPHRASE: &[u8] = b"sunxi-hal-wpa2";
const AA: [u8; 6] = [0x60, 0xF9, 0x1C, 0x4A, 0xBB, 0xFA];
const SPA: [u8; 6] = [0xB2, 0x3C, 0xE2, 0xB2, 0x55, 0xA4];

/// The four EAPOL PDUs, in order: sent, received, sent, received.
const M1: &str = "0203005f02008a00100000000000000001d21d037b3767c82fe2569d171e1b730cd26e65263403358ae9487a213d544adb0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const M2: &str = "0103007502010a000000000000000000010ac3cb6a1f0f10df22b1f543cf5df779b4fa891e1821a49f7ad4bb9ff95442cd00000000000000000000000000000000000000000000000000000000000000001c560897ddcded28f21f02d1fabe0a44001630140100000fac040100000fac040100000fac028000";
const M3: &str = "020300970213ca00100000000000000002d21d037b3767c82fe2569d171e1b730cd26e65263403358ae9487a213d544adb0000000000000000000000000000000000000000000000000000000000000000bc8df254106a44bcf450d1ba9246a2690038bd6e24486e00f8ddc2332b0532bb0ae45042a188fae5a99e2b465d47dec1b5d7c3544da8a65960de89269782a7723cc75e6161ba4a2e768f";
const M4: &str = "0103005f02030a0000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a6b711c7e2845fdb1a859a76297d0c990000";

const NONCE: usize = 17;
const DATA: usize = 99;

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_tablet_handshake_replays_byte_for_byte() {
    let (m1, m2, m3, m4) = (bytes(M1), bytes(M2), bytes(M3), bytes(M4));
    let pmk = pmk(PASSPHRASE, SSID);
    let anonce: [u8; 32] = m1[NONCE..NONCE + 32].try_into().unwrap();
    let snonce: [u8; 32] = m2[NONCE..NONCE + 32].try_into().unwrap();
    let keys = ptk(&pmk, &AA, &SPA, &anonce, &snonce);

    // The group key the board sent, from message 3's key data.
    let mut plain = [0; 48];
    KwAes128::new(&keys.kek.into())
        .unwrap_key(&m3[DATA..], &mut plain)
        .unwrap();
    assert_eq!(plain[22..28], [0xDD, 22, 0x00, 0x0F, 0xAC, 1]);
    let group = GroupKey {
        index: plain[28] & 3,
        key: plain[30..46].try_into().unwrap(),
    };

    // The tablet asked for the RSN element it repeats in message 2: MFP
    // capable (capabilities 0x0080), not required.
    let rsn = find_rsn(&m2[DATA..]).unwrap();
    assert_eq!(rsn[20..22], [0x80, 0x00]);
    let mut ap = Authenticator::new(AA, SPA, rsn, anonce).unwrap();
    let mut out = [0; MAX_MESSAGE];

    let Some(Step::Send(n)) = ap.transmit(&group, &mut out) else {
        panic!("message 1")
    };
    assert_eq!(out[..n], m1);
    let Ok(Step::Send(n)) = ap.receive(&m2, &pmk, &group, &mut out) else {
        panic!("message 3")
    };
    assert_eq!(out[..n], m3);
    assert_eq!(
        ap.receive(&m4, &pmk, &group, &mut out),
        Ok(Step::Install(keys.tk))
    );
}
