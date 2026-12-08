// Fork note: gated out under p384. These tests embed secp256k1 test
// vectors and fixed-width arrays. P-384 coverage lives in
// tests/p384_e2e.rs and tests/p384_musig2.rs.
#[cfg(all(test, not(feature = "p384"), not(feature = "p521")))]
mod tests {
    use secp::Point;

    #[test]
    fn test_sort_public_keys() {
        const KEY_SORT_VECTORS: &[u8] = include_bytes!("test_vectors/key_sort_vectors.json");

        #[derive(serde::Deserialize)]
        struct KeySortVectors {
            pubkeys: Vec<Point>,
            sorted_pubkeys: Vec<Point>,
        }

        let vectors: KeySortVectors = serde_json::from_slice(KEY_SORT_VECTORS)
            .expect("failed to decode key_sort_vectors.json");

        let mut pubkeys = vectors.pubkeys;
        pubkeys.sort();
        assert_eq!(pubkeys, vectors.sorted_pubkeys);
    }
}
