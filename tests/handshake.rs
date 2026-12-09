//! The four-way handshake against a station written here from the
//! standard, the way a phone answers messages 1 and 3.

use aes_kw::{KeyInit as _, KwAes128};
use wpa2_ap::{
    Authenticator, Error, GroupKey, MAX_MESSAGE, RSN_ELEMENT, Step, TRIES, mic, pmk, ptk,
};

const AA: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SPA: [u8; 6] = [0x72, 0x2C, 0xA5, 0x45, 0xE5, 0xC4];
const ANONCE: [u8; 32] = [0x11; 32];
const SNONCE: [u8; 32] = [0x22; 32];
const GROUP: GroupKey = GroupKey {
    index: 1,
    key: [0x33; 16],
};
const SSID: &[u8] = b"wpa2-ap";

/// Key Information of messages 2 and 4: version 2, pairwise, MIC, and
/// Secure in message 4.
const M2_INFO: u16 = 0x010A;
const M4_INFO: u16 = 0x030A;

/// Offsets in an EAPOL-Key PDU.
const INFO: usize = 5;
const REPLAY: usize = 9;
const NONCE: usize = 17;
const MIC: usize = 81;
const DATA: usize = 99;

fn psk() -> [u8; 32] {
    pmk(b"correct horse", SSID)
}

/// An association request's elements: SSID, then the station's RSN
/// element.
fn assoc_ies(rsn: &[u8]) -> Vec<u8> {
    let mut ies = vec![0, u8::try_from(SSID.len()).unwrap()];
    ies.extend_from_slice(SSID);
    ies.extend_from_slice(rsn);
    ies
}

fn replay(pdu: &[u8]) -> u64 {
    u64::from_be_bytes(pdu[REPLAY..REPLAY + 8].try_into().unwrap())
}

/// The station's message 2 or 4 for `pmk`, answering replay counter
/// `replay` with key data `data`.
fn station_message(pmk: &[u8; 32], key_info: u16, replay: u64, data: &[u8]) -> Vec<u8> {
    let kck = ptk(pmk, &AA, &SPA, &ANONCE, &SNONCE).kck;
    let mut f = vec![0; DATA + data.len()];
    // EAPOL version 1 (as many stations send), EAPOL-Key, body length.
    f[0] = 1;
    f[1] = 3;
    let body = u16::try_from(f.len() - 4).unwrap();
    f[2..4].copy_from_slice(&body.to_be_bytes());
    f[4] = 2;
    f[INFO..INFO + 2].copy_from_slice(&key_info.to_be_bytes());
    f[REPLAY..REPLAY + 8].copy_from_slice(&replay.to_be_bytes());
    if key_info & 0x0200 == 0 {
        f[NONCE..NONCE + 32].copy_from_slice(&SNONCE);
    }
    f[97..99].copy_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    f[DATA..].copy_from_slice(data);
    let m = mic(&kck, &f);
    f[MIC..MIC + 16].copy_from_slice(&m);
    f
}

fn send(step: Option<Step>) -> usize {
    match step {
        Some(Step::Send(n)) => n,
        other => panic!("expected a message, got {other:?}"),
    }
}

/// A handshake that has sent message 1; returns it with its replay
/// counter.
fn started() -> (Authenticator, u64) {
    let mut ap = Authenticator::new(AA, SPA, &assoc_ies(&RSN_ELEMENT), ANONCE).unwrap();
    let mut out = [0; MAX_MESSAGE];
    let n = send(ap.transmit(&GROUP, &mut out));
    (ap, replay(&out[..n]))
}

#[test]
fn a_station_with_the_passphrase_gets_its_keys() {
    let pmk = psk();
    let station_ptk = ptk(&pmk, &AA, &SPA, &ANONCE, &SNONCE);
    let mut ap = Authenticator::new(AA, SPA, &assoc_ies(&RSN_ELEMENT), ANONCE).unwrap();
    let mut out = [0; MAX_MESSAGE];

    // Message 1: Key Information 0x008A (version 2, pairwise, ack), Key
    // Length 16, the ANonce, no MIC and no key data.
    let n = send(ap.transmit(&GROUP, &mut out));
    let m1 = &out[..n];
    assert_eq!(n, DATA);
    assert_eq!(m1[..5], [2, 3, 0, 95, 2]);
    assert_eq!(m1[INFO..INFO + 4], [0x00, 0x8A, 0, 16]);
    assert_eq!(m1[NONCE..NONCE + 32], ANONCE);
    assert_eq!(m1[MIC..MIC + 16], [0; 16]);

    // Message 3: 0x13CA (version 2, pairwise, install, ack, MIC, secure,
    // encrypted key data), the next replay counter, a MIC with the KCK.
    let m2 = station_message(&pmk, M2_INFO, replay(m1), &RSN_ELEMENT);
    let Ok(Step::Send(n)) = ap.receive(&m2, &pmk, &GROUP, &mut out) else {
        panic!("message 3")
    };
    let m3 = &out[..n];
    assert_eq!(n, DATA + 56);
    assert_eq!(m3[INFO..INFO + 4], [0x13, 0xCA, 0, 16]);
    assert_eq!(replay(m3), 2);
    assert_eq!(m3[NONCE..NONCE + 32], ANONCE);
    assert_eq!(m3[MIC..MIC + 16], mic(&station_ptk.kck, m3));

    // Its key data unwraps with the KEK to our RSN element, the GTK KDE
    // and the padding.
    let mut plain = [0; 48];
    KwAes128::new(&station_ptk.kek.into())
        .unwrap_key(&m3[DATA..], &mut plain)
        .unwrap();
    assert_eq!(plain[..22], RSN_ELEMENT);
    assert_eq!(plain[22..30], [0xDD, 22, 0x00, 0x0F, 0xAC, 1, 1, 0]);
    assert_eq!(plain[30..46], GROUP.key);
    assert_eq!(plain[46..], [0xDD, 0]);

    let m4 = station_message(&pmk, M4_INFO, replay(m3), &[]);
    assert_eq!(
        ap.receive(&m4, &pmk, &GROUP, &mut out),
        Ok(Step::Install(station_ptk.tk))
    );
    assert!(ap.done());
    assert_eq!(ap.transmit(&GROUP, &mut out), None);
    // A repeat of message 4 changes nothing.
    assert_eq!(
        ap.receive(&m4, &pmk, &GROUP, &mut out),
        Err(Error::Unexpected)
    );
}

#[test]
fn a_wrong_passphrase_is_dropped_until_the_tries_run_out() {
    let pmk = psk();
    let (mut ap, r) = started();
    let mut out = [0; MAX_MESSAGE];
    let wrong = station_message(
        &wpa2_ap::pmk(b"wrong horse", SSID),
        M2_INFO,
        r,
        &RSN_ELEMENT,
    );
    assert_eq!(ap.receive(&wrong, &pmk, &GROUP, &mut out), Err(Error::Mic));
    for _ in 1..TRIES {
        send(ap.transmit(&GROUP, &mut out));
    }
    assert_eq!(
        ap.transmit(&GROUP, &mut out),
        Some(Step::Fail(Error::NoAnswer))
    );
    assert!(ap.failed());
    assert_eq!(ap.transmit(&GROUP, &mut out), None);
}

#[test]
fn message_2_may_answer_an_earlier_message_1() {
    let pmk = psk();
    let (mut ap, first) = started();
    let mut out = [0; MAX_MESSAGE];
    let n = send(ap.transmit(&GROUP, &mut out));
    assert_eq!(replay(&out[..n]), first + 1);
    let m2 = station_message(&pmk, M2_INFO, first, &RSN_ELEMENT);
    assert!(matches!(
        ap.receive(&m2, &pmk, &GROUP, &mut out),
        Ok(Step::Send(_))
    ));
}

#[test]
fn replay_counters_never_sent_are_refused() {
    let pmk = psk();
    let (mut ap, r) = started();
    let mut out = [0; MAX_MESSAGE];
    for bad in [0, r + 1] {
        let m2 = station_message(&pmk, M2_INFO, bad, &RSN_ELEMENT);
        assert_eq!(
            ap.receive(&m2, &pmk, &GROUP, &mut out),
            Err(Error::Unexpected)
        );
    }
}

#[test]
fn message_3_is_resent_and_message_4_may_answer_either() {
    let pmk = psk();
    let (mut ap, r1) = started();
    let mut out = [0; MAX_MESSAGE];
    let m2 = station_message(&pmk, M2_INFO, r1, &RSN_ELEMENT);
    let Ok(Step::Send(n)) = ap.receive(&m2, &pmk, &GROUP, &mut out) else {
        panic!("message 3")
    };
    let r3 = replay(&out[..n]);
    // Message 3 lost: it goes out again with a new counter, and the
    // station's repeated message 2 is ignored.
    let n = send(ap.transmit(&GROUP, &mut out));
    assert_eq!(replay(&out[..n]), r3 + 1);
    assert_eq!(out[INFO..INFO + 2], [0x13, 0xCA]);
    assert_eq!(
        ap.receive(&m2, &pmk, &GROUP, &mut out),
        Err(Error::Unexpected)
    );
    // A message 4 with message 1's counter is not an answer to message 3.
    let stale = station_message(&pmk, M4_INFO, r1, &[]);
    assert_eq!(
        ap.receive(&stale, &pmk, &GROUP, &mut out),
        Err(Error::Unexpected)
    );
    let m4 = station_message(&pmk, M4_INFO, r3, &[]);
    assert!(matches!(
        ap.receive(&m4, &pmk, &GROUP, &mut out),
        Ok(Step::Install(_))
    ));
}

#[test]
fn message_3_gives_up_after_the_tries() {
    let pmk = psk();
    let (mut ap, r) = started();
    let mut out = [0; MAX_MESSAGE];
    let m2 = station_message(&pmk, M2_INFO, r, &RSN_ELEMENT);
    ap.receive(&m2, &pmk, &GROUP, &mut out).unwrap();
    for _ in 1..TRIES {
        send(ap.transmit(&GROUP, &mut out));
    }
    assert_eq!(
        ap.transmit(&GROUP, &mut out),
        Some(Step::Fail(Error::NoAnswer))
    );
}

#[test]
fn another_rsn_element_in_message_2_fails_the_handshake() {
    let pmk = psk();
    let (mut ap, r) = started();
    let mut out = [0; MAX_MESSAGE];
    // The association asked for no capabilities; message 2 says otherwise.
    let mut changed = RSN_ELEMENT;
    changed[20] = 0x0C;
    let m2 = station_message(&pmk, M2_INFO, r, &changed);
    assert_eq!(
        ap.receive(&m2, &pmk, &GROUP, &mut out),
        Ok(Step::Fail(Error::Rsn))
    );
    assert!(ap.failed());
}

#[test]
fn stations_without_ccmp_and_psk_are_refused() {
    let mut tkip = RSN_ELEMENT;
    tkip[13] = 2;
    assert_eq!(
        Authenticator::new(AA, SPA, &assoc_ies(&tkip), ANONCE).unwrap_err(),
        Error::Rsn
    );
    assert_eq!(
        Authenticator::new(AA, SPA, &assoc_ies(&[]), ANONCE).unwrap_err(),
        Error::Rsn
    );
}

#[test]
fn ethernet_padding_after_the_frame_is_ignored() {
    let pmk = psk();
    let (mut ap, r) = started();
    let mut out = [0; MAX_MESSAGE];
    let mut m2 = station_message(&pmk, M2_INFO, r, &RSN_ELEMENT);
    m2.extend_from_slice(&[0; 20]);
    assert!(matches!(
        ap.receive(&m2, &pmk, &GROUP, &mut out),
        Ok(Step::Send(_))
    ));
}

#[test]
fn junk_is_malformed() {
    let pmk = psk();
    let (mut ap, _) = started();
    let mut out = [0; MAX_MESSAGE];
    for junk in [&[][..], &[1, 3, 0, 95], &[0; 120]] {
        assert_eq!(
            ap.receive(junk, &pmk, &GROUP, &mut out),
            Err(Error::Malformed)
        );
    }
}

/// RFC 3394 4.1: the AES key wrap the crate uses for message 3 (IEEE
/// 802.11-2020 J.6 points to RFC 3394's vectors).
#[test]
fn key_wrap_vector() {
    let kek: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let plain = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ];
    let mut out = [0; 24];
    KwAes128::new(&kek.into())
        .wrap_key(&plain, &mut out)
        .unwrap();
    assert_eq!(
        out,
        [
            0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A,
            0x7B, 0x82, 0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5
        ]
    );
}
