# wpa2-ap

WPA2-Personal for a `no_std` access point: the pairwise master key from a passphrase, the four-way handshake as the authenticator, and the keys it hands out. Shared by [sunxi-hal](https://github.com/zompinc/sunxi-hal) and [rockchip-hal](https://github.com/zompinc/rockchip-hal), so there is one tested copy of this code.

Written from IEEE 802.11-2020 (12.7.1 - 12.7.6, Annex J) and RFC 3394 only. Contributions must be too: do not read or copy from hostapd, wpa_supplicant or driver sources.

## What it does

1. `pmk(passphrase, ssid)`: PBKDF2-HMAC-SHA1, 4096 rounds. `PmkJob` does the same in steps, so an async executor is not frozen for the second or two it takes on a Cortex-A53.
1. `Authenticator`: one station's four-way handshake. It writes messages 1 and 3 (the group key wrapped with AES key wrap), checks messages 2 and 4 (MIC, replay counter, the station's RSN element against its association request), and resends a message up to `TRIES` times.
1. The building blocks underneath: `prf`, `ptk`, `mic`, `find_rsn`, `RSN_ELEMENT`.

It does not own a random number generator: the caller passes each handshake's `ANonce` and the group key. It does not do CCMP either; the radio encrypts, and the crate only hands out its keys.

## Use

```rust
use wpa2_ap::{Authenticator, GroupKey, MAX_MESSAGE, Step};

let pmk = wpa2_ap::pmk(b"passphrase", b"my-ssid"); // once, at start
let group = GroupKey { index: 1, key: random_16_bytes() };

// A station associated with elements `ies`:
let mut auth = Authenticator::new(ap_mac, station_mac, ies, random_32_bytes())?;
let mut out = [0; MAX_MESSAGE];

// On association, and again after each second without an answer:
match auth.transmit(&group, &mut out) { /* Some(Step::Send(n)) => send &out[..n] */ }

// For each EAPOL frame from the station (the PDU after the Ethernet header):
match auth.receive(pdu, &pmk, &group, &mut out) {
    Ok(Step::Send(n)) => { /* send message 3: &out[..n] */ }
    Ok(Step::Install(tk)) => { /* install the pairwise key, open the port */ }
    Ok(Step::Fail(_)) => { /* disassociate the station */ }
    Err(_) => { /* frame dropped; log it if you like */ }
}
```

## Limits

1. CCMP and PSK only (no TKIP, SAE, 802.11r or management frame protection).
1. Message 3 sends a zero Key RSC for the group key.
1. No group key handshake: the group key is not rekeyed while stations are connected.

## Build and test

The toolchain is pinned in `rust-toolchain.toml` (the same one the HALs use), with their bare-metal target.

```sh
cargo test                                                    # on the host
cargo clippy --lib --target aarch64-unknown-none-softfloat    # without std
```

Tests check the IEEE 802.11-2020 Annex J vectors (J.3 PRF, J.4 PSK), RFC 3394's key wrap, and full handshakes against a station written from the standard in `tests/handshake.rs`.

Run `pnpm install` once to get the pre-commit hook (Prettier, final newlines, `cargo fmt --check`).

## License

Either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
