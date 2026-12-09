use secp::{Point, Scalar};

/// A secret key and its public key, derived once.
///
/// Signing needs the signer's public key: BIP-340 hashes it, and BIP-327
/// checks it against the secret nonce. A function given a bare secret key
/// derives it with a base-point multiplication on every call. A `Keypair`
/// derives it at construction, so signing with one skips that work.
///
/// Every function that takes `impl Into<Keypair>` also accepts anything that
/// converts into a [`Scalar`], and derives the public key for that call.
///
/// The only constructor derives the public key from the secret key, so the two
/// always match.
#[derive(Clone, Copy)]
pub struct Keypair {
    seckey: Scalar,
    pubkey: Point,
}

impl Keypair {
    /// Derives the public key of `seckey`.
    pub fn new(seckey: impl Into<Scalar>) -> Keypair {
        let seckey: Scalar = seckey.into();
        Keypair {
            seckey,
            pubkey: seckey.base_point_mul(),
        }
    }

    /// The secret key.
    pub fn seckey(&self) -> Scalar {
        self.seckey
    }

    /// The public key, `seckey * G`.
    pub fn pubkey(&self) -> Point {
        self.pubkey
    }
}

impl<T: Into<Scalar>> From<T> for Keypair {
    fn from(seckey: T) -> Keypair {
        Keypair::new(seckey)
    }
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("pubkey", &self.pubkey)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pubkey_matches_seckey() {
        let seckey = Scalar::try_from(0x1234_5678_u128).unwrap();
        let keypair = Keypair::from(seckey);
        assert_eq!(keypair.pubkey(), seckey.base_point_mul());
        assert_eq!(keypair.seckey(), seckey);
    }

    #[test]
    fn debug_does_not_print_the_seckey() {
        let seckey = Scalar::try_from(0x1234_5678_u128).unwrap();
        let printed = format!("{:?}", Keypair::new(seckey));
        assert!(printed.contains("pubkey"));
        assert!(!printed.contains(&format!("{:?}", seckey)));
        assert!(!printed.contains(&format!("{:x}", seckey)));
    }
}

#[cfg(test)]
mod signing_tests {
    use super::*;
    use crate::{
        sign_partial, sign_solo, verify_single, AggNonce, CompactSignature, KeyAggContext,
        PartialSignature, PubNonce, SecNonce,
    };

    fn seckeys() -> [Scalar; 2] {
        [
            Scalar::try_from(0x1111_2222_3333_u128).unwrap(),
            Scalar::try_from(0x4444_5555_6666_u128).unwrap(),
        ]
    }

    #[test]
    fn sign_solo_is_the_same_with_a_keypair() {
        let seckey = seckeys()[0];
        let message = b"keypair";

        let from_seckey: CompactSignature =
            sign_solo(seckey, message, [0xAB; crate::widths::SCALAR]);
        let from_keypair: CompactSignature =
            sign_solo(Keypair::new(seckey), message, [0xAB; crate::widths::SCALAR]);

        assert_eq!(from_seckey, from_keypair);
        verify_single(seckey.base_point_mul(), from_keypair, message).unwrap();
    }

    #[test]
    fn sign_partial_is_the_same_with_a_keypair() {
        let seckeys = seckeys();
        let keypairs = seckeys.map(Keypair::new);
        let key_agg_ctx = KeyAggContext::new(keypairs.map(|kp| kp.pubkey())).unwrap();
        let message = b"keypair";

        let secnonces = [
            SecNonce::build_with_seckey([0x01; crate::widths::SCALAR], keypairs[0]).build(),
            SecNonce::build_with_seckey([0x02; crate::widths::SCALAR], seckeys[1]).build(),
        ];
        let pubnonces: Vec<PubNonce> = secnonces.iter().map(|sn| sn.public_nonce()).collect();
        let aggnonce = AggNonce::sum(&pubnonces);

        let from_seckey: PartialSignature = sign_partial(
            &key_agg_ctx,
            seckeys[0],
            secnonces[0].clone(),
            &aggnonce,
            message,
        )
        .unwrap();
        let from_keypair: PartialSignature = sign_partial(
            &key_agg_ctx,
            keypairs[0],
            secnonces[0].clone(),
            &aggnonce,
            message,
        )
        .unwrap();
        assert_eq!(from_seckey, from_keypair);
    }

    #[test]
    fn a_keypair_cannot_sign_with_another_signers_nonce() {
        let seckeys = seckeys();
        let keypairs = seckeys.map(Keypair::new);
        let key_agg_ctx = KeyAggContext::new(keypairs.map(|kp| kp.pubkey())).unwrap();

        let secnonce =
            SecNonce::build_with_seckey([0x01; crate::widths::SCALAR], keypairs[0]).build();
        let other = SecNonce::build_with_seckey([0x02; crate::widths::SCALAR], keypairs[1]).build();
        let aggnonce = AggNonce::sum([secnonce.public_nonce(), other.public_nonce()]);

        let result: Result<PartialSignature, _> =
            sign_partial(&key_agg_ctx, keypairs[1], secnonce, &aggnonce, b"keypair");
        assert_eq!(
            result,
            Err(crate::errors::SigningError::SecNoncePubkeyMismatch)
        );
    }
}
