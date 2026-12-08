//! The RSN element (IEEE 802.11-2020 9.4.2.24): what the access point
//! offers, and what a station chose.

/// Element ID of the RSN element.
const RSN: u8 = 48;

/// Cipher and AKM suites under the IEEE OUI 00-0F-AC (tables 9-149 and
/// 9-151).
const CCMP: [u8; 4] = [0x00, 0x0F, 0xAC, 4];
const PSK: [u8; 4] = [0x00, 0x0F, 0xAC, 2];

/// The RSN element this access point advertises in its beacon and probe
/// responses and repeats in message 3: version 1, CCMP as the group and
/// the only pairwise cipher, PSK as the only AKM, no capabilities.
pub const RSN_ELEMENT: [u8; 22] = [
    RSN, 20, // element ID, length
    1, 0, // version
    0x00, 0x0F, 0xAC, 4, // group cipher: CCMP
    1, 0, 0x00, 0x0F, 0xAC, 4, // one pairwise cipher: CCMP
    1, 0, 0x00, 0x0F, 0xAC, 2, // one AKM: PSK
    0, 0, // RSN capabilities
];

/// The first RSN element among the elements `ies` (as in an association
/// request's body after its fixed fields), with its two-byte header.
/// `None` if there is none or the elements are cut short before it.
#[must_use]
pub fn find_rsn(mut ies: &[u8]) -> Option<&[u8]> {
    while let [id, len, ..] = *ies {
        let element = ies.get(..2 + usize::from(len))?;
        if id == RSN {
            return Some(element);
        }
        ies = &ies[element.len()..];
    }
    None
}

/// Whether a station's RSN element (with its header) fits what this AP
/// offers: version 1, CCMP as the group cipher, and CCMP among its
/// pairwise ciphers and PSK among its AKMs.
pub(crate) fn acceptable(rsn: &[u8]) -> bool {
    // Count, then that many four-byte suites, starting at `at`.
    let suites = |at: usize| -> Option<(&[u8], usize)> {
        let count = usize::from(u16::from_le_bytes([*rsn.get(at)?, *rsn.get(at + 1)?]));
        let end = at + 2 + 4 * count;
        Some((rsn.get(at + 2..end)?, end))
    };
    if rsn.len() < 8 || rsn[0] != RSN || rsn[2..4] != [1, 0] || rsn[4..8] != CCMP {
        return false;
    }
    let Some((pairwise, next)) = suites(8) else {
        return false;
    };
    let Some((akm, _)) = suites(next) else {
        return false;
    };
    pairwise.chunks(4).any(|s| s == CCMP) && akm.chunks(4).any(|s| s == PSK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_element_is_acceptable() {
        assert!(acceptable(&RSN_ELEMENT));
    }

    #[test]
    fn finds_the_element_among_others() {
        let mut ies = [0; 26];
        ies[..4].copy_from_slice(&[0, 2, b'a', b'b']);
        ies[4..].copy_from_slice(&RSN_ELEMENT);
        assert_eq!(find_rsn(&ies), Some(&RSN_ELEMENT[..]));
        // Cut short.
        assert_eq!(find_rsn(&ies[..25]), None);
        assert_eq!(find_rsn(&ies[..4]), None);
    }

    #[test]
    fn other_suites_are_not_acceptable() {
        let mut tkip = RSN_ELEMENT;
        tkip[13] = 2;
        assert!(!acceptable(&tkip));
        let mut tkip_group = RSN_ELEMENT;
        tkip_group[7] = 2;
        assert!(!acceptable(&tkip_group));
        let mut sae = RSN_ELEMENT;
        sae[19] = 8;
        assert!(!acceptable(&sae));
        assert!(!acceptable(&RSN_ELEMENT[..19]));
    }

    #[test]
    fn extra_suites_and_fields_are_fine() {
        // Two pairwise ciphers (TKIP, CCMP), PSK, capabilities, one PMKID.
        let mut rsn = [0; 44];
        rsn[..8].copy_from_slice(&RSN_ELEMENT[..8]);
        rsn[1] = 42;
        rsn[8..18].copy_from_slice(&[2, 0, 0x00, 0x0F, 0xAC, 2, 0x00, 0x0F, 0xAC, 4]);
        rsn[18..24].copy_from_slice(&[1, 0, 0x00, 0x0F, 0xAC, 2]);
        rsn[26..28].copy_from_slice(&[1, 0]);
        assert!(acceptable(&rsn));
    }
}
