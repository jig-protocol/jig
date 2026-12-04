//! Direct-message channel slugs.
//!
//! A DM is an ordinary restricted, encrypted channel whose slug is derived
//! from the two DIDs, so either side lands in the same channel. The server
//! lets only one of the pair create a slug under [`DM_PREFIX`], so nobody else
//! can take a pair's slug first (`jig-pipeline`'s MLS gate).

use crate::crypto::hash_labeled_parts;

/// Every DM slug starts with this; no other channel may.
pub const DM_PREFIX: &str = "#dm/";

/// `#dm/` plus the 64 hex digits of a domain-separated 256-bit hash of the
/// sorted pair of canonical DIDs.
pub fn dm_slug(a: &str, b: &str) -> String {
    let mut pair = [a, b];
    pair.sort_unstable();
    let digest = hash_labeled_parts(&[
        ("domain", b"jig-dm-v2".as_slice()),
        ("a", pair[0].as_bytes()),
        ("b", pair[1].as_bytes()),
    ]);
    format!("{DM_PREFIX}{}", digest.to_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn either_side_derives_the_same_slug() {
        let a = "did:jig:zAlice";
        let b = "did:jig:zBob";
        assert_eq!(dm_slug(a, b), dm_slug(b, a));
        assert_ne!(dm_slug(a, b), dm_slug(a, "did:jig:zCarol"));
        assert!(dm_slug(a, b).starts_with(DM_PREFIX));
        assert_eq!(
            dm_slug(a, b).len(),
            DM_PREFIX.len() + crate::slug::HASH_SLUG_HEX_LEN
        );
    }

    /// The derivation the spec states (Encryption → Channels), built here from
    /// raw BLAKE3 so the two cannot drift apart, plus one pinned vector.
    #[test]
    fn the_slug_is_the_specified_derivation() {
        let (lo, hi) = ("did:jig:zaaaa", "did:jig:zbbbb");
        let mut h = blake3::Hasher::new();
        for (label, value) in [("domain", "jig-dm-v2"), ("a", lo), ("b", hi)] {
            h.update(label.as_bytes());
            h.update(&(value.len() as u64).to_le_bytes());
            h.update(value.as_bytes());
        }
        let expected = format!("#dm/{}", h.finalize().to_hex());
        assert_eq!(dm_slug(hi, lo), expected);
        assert_eq!(dm_slug(lo, hi), expected);
    }

    /// A pinned vector, so a change to the derivation fails here and not only
    /// against a peer.
    #[test]
    fn a_pinned_dm_slug() {
        assert_eq!(
            dm_slug("did:jig:zbbbb", "did:jig:zaaaa"),
            "#dm/8e9b1b4368d533aa72daaaf4dca079f06dd2f6c12e90d8552ef466f9196766be"
        );
    }
}
