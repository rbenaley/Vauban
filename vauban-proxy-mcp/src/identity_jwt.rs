//! The signed identity an upstream can check: `X-Vauban-Identity`.
//!
//! When an asset forwards identity, every request to its upstream carries
//! a JWT signed with the asset's own key: ML-DSA-65 and Ed25519 together,
//! the composite signature of RFC 10073 ([`shared::composite_sig`], ADR
//! 015). The public key is shown on the asset page; the upstream verifies
//! both halves, the audience (its asset UUID) and the expiry before it
//! trusts who calls. The clear `X-Vauban-User-*` headers stay for logs:
//! they must never serve an authorization decision.
//!
//! JOSE has no name for this combination: `alg` is private to Vauban, so a
//! JWT library that does not know it refuses the token. A signature with
//! one algorithm alone is never made: a former 32-byte Ed25519 seed is
//! refused at open.
//!
//! The seed reaches the proxy as vault ciphertext only and is decrypted
//! at open; it never leaves the proxy.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use shared::composite_sig::{CompositeSigningKey, SEED_BYTES};
use zeroize::Zeroize as _;

/// Header that carries the signed identity.
pub const IDENTITY_HEADER: &str = "x-vauban-identity";

/// Seconds a signed identity stays valid after it is made.
pub const IDENTITY_TTL_SECS: u64 = 60;

/// `iss` of every signed identity.
pub const ISSUER: &str = "vauban";

/// The JOSE header of every signed identity.
const JOSE_HEADER: &str = r#"{"alg":"VAUBAN-ML-DSA-65-Ed25519","typ":"JWT"}"#;

/// The application context of the signature: empty, as the JOSE draft on
/// composite signatures asks for.
const CONTEXT: &[u8] = b"";

/// What a signed identity says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityClaims {
    pub iss: String,
    /// The Vauban user UUID.
    pub sub: String,
    /// The Vauban username, as the directory spells it (UTF-8).
    pub name: String,
    /// The visit UUID.
    pub sid: String,
    /// The asset UUID: an upstream refuses a token meant for another asset.
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    /// Unique per token: an upstream may refuse one it already saw.
    pub jti: String,
}

/// Signs the identity of one visit with its asset's key.
pub struct IdentitySigner {
    key: CompositeSigningKey,
    sub: String,
    name: String,
    sid: String,
    aud: String,
}

impl std::fmt::Debug for IdentitySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySigner")
            .field("sub", &self.sub)
            .field("sid", &self.sid)
            .field("aud", &self.aud)
            .finish_non_exhaustive()
    }
}

impl PartialEq for IdentitySigner {
    fn eq(&self, other: &Self) -> bool {
        self.key.public_key() == other.key.public_key()
            && (&self.sub, &self.name, &self.sid, &self.aud)
                == (&other.sub, &other.name, &other.sid, &other.aud)
    }
}

impl Eq for IdentitySigner {}

impl IdentitySigner {
    /// `seed_b64`: the 64-byte composite seed (ML-DSA-65, then Ed25519),
    /// standard base64, as the vault returns it. Refuses anything else, so a visit whose identity cannot
    /// be signed is refused at open.
    pub fn from_seed_b64(
        seed_b64: &str,
        sub: &str,
        name: &str,
        sid: &str,
        aud: &str,
    ) -> Result<Self, String> {
        let mut raw = STANDARD
            .decode(seed_b64.trim())
            .map_err(|_| "the signing key is not base64".to_string())?;
        let seed: Result<[u8; SEED_BYTES], _> = raw.as_slice().try_into();
        raw.zeroize();
        let mut seed = seed.map_err(|_| {
            format!("the signing key is not {SEED_BYTES} bytes: save the asset again to make one")
        })?;
        let key = CompositeSigningKey::from_seed(&seed);
        seed.zeroize();
        for (what, v) in [("user id", sub), ("session id", sid), ("asset id", aud)] {
            if v.trim().is_empty() {
                return Err(format!("{what} is empty"));
            }
        }
        Ok(Self {
            key,
            sub: sub.to_string(),
            name: name.to_string(),
            sid: sid.to_string(),
            aud: aud.to_string(),
        })
    }

    /// The public key an upstream verifies with: ML-DSA-65 then Ed25519,
    /// 1984 bytes, base64url without padding.
    #[cfg(test)]
    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key.public_key().to_bytes())
    }

    /// A fresh signed identity, valid [`IDENTITY_TTL_SECS`] from `now`.
    /// `Err` when it cannot be signed: the request is not sent.
    pub fn token(&self, now: u64) -> Result<String, String> {
        let claims = IdentityClaims {
            iss: ISSUER.to_string(),
            sub: self.sub.clone(),
            name: self.name.clone(),
            sid: self.sid.clone(),
            aud: self.aud.clone(),
            iat: now,
            exp: now + IDENTITY_TTL_SECS,
            jti: uuid::Uuid::new_v4().to_string(),
        };
        let payload = serde_json::to_vec(&claims).map_err(|e| e.to_string())?;
        sign(&self.key, &payload)
    }
}

/// `payload` as a compact JWT signed by `key`.
fn sign(key: &CompositeSigningKey, payload: &[u8]) -> Result<String, String> {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(JOSE_HEADER),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let signature = key.sign(CONTEXT, signing_input.as_bytes());
    let signature = signature.map_err(|e| e.to_string())?;
    let signature = URL_SAFE_NO_PAD.encode(signature);
    Ok(format!("{signing_input}.{signature}"))
}

/// What an upstream does with a signed identity, as the architecture
/// document's recipe says: check the header, the signature with the
/// asset's public key, the issuer, the audience and the time.
#[cfg(test)]
pub fn verify(
    token: &str,
    public_key: &str,
    asset_id: &str,
    now: u64,
) -> Result<IdentityClaims, String> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not a JWT".into());
    };
    let header = URL_SAFE_NO_PAD.decode(h).map_err(|_| "bad header")?;
    let header: serde_json::Value = serde_json::from_slice(&header).map_err(|_| "bad header")?;
    if header["alg"] != "VAUBAN-ML-DSA-65-Ed25519" {
        return Err("alg is not VAUBAN-ML-DSA-65-Ed25519".into());
    }
    let key = URL_SAFE_NO_PAD
        .decode(public_key)
        .ok()
        .and_then(|k| shared::composite_sig::CompositePublicKey::from_bytes(&k).ok())
        .ok_or("bad public key")?;
    let sig = URL_SAFE_NO_PAD.decode(s).map_err(|_| "bad signature")?;
    key.verify(CONTEXT, format!("{h}.{p}").as_bytes(), &sig)
        .map_err(|_| "signature does not verify")?;
    let claims: IdentityClaims =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).map_err(|_| "bad payload")?)
            .map_err(|_| "bad payload")?;
    if claims.iss != ISSUER {
        return Err("wrong issuer".into());
    }
    if claims.aud != asset_id {
        return Err("meant for another asset".into());
    }
    if now >= claims.exp || claims.iat > now + 5 || claims.exp - claims.iat > IDENTITY_TTL_SECS {
        return Err("expired or not yet valid".into());
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const SEED: [u8; SEED_BYTES] = [7u8; SEED_BYTES];
    const ML_DSA_HALF: usize = shared::composite_sig::ML_DSA_65_SIGNATURE_BYTES;

    /// `claims` signed with the asset's key, whatever they say.
    fn signed(claims: &str) -> String {
        sign(&CompositeSigningKey::from_seed(&SEED), claims.as_bytes()).unwrap()
    }

    /// `token` with its signature changed.
    fn with_signature(token: &str, change: impl Fn(Vec<u8>) -> Vec<u8>) -> String {
        let (input, sig) = token.rsplit_once('.').unwrap();
        let sig = change(URL_SAFE_NO_PAD.decode(sig).unwrap());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    fn signer() -> IdentitySigner {
        IdentitySigner::from_seed_b64(&STANDARD.encode(SEED), "u-1", "jos\u{e9}", "s-1", "a-1")
            .unwrap()
    }

    #[test]
    fn a_token_verifies_with_the_public_key_and_says_who() {
        let s = signer();
        let token = s.token(1_000).unwrap();
        let claims = verify(&token, &s.public_key(), "a-1", 1_010).expect("verifies");
        assert_eq!(claims.iss, "vauban");
        assert_eq!(claims.sub, "u-1");
        assert_eq!(claims.name, "jos\u{e9}");
        assert_eq!(claims.sid, "s-1");
        assert_eq!(claims.aud, "a-1");
        assert_eq!((claims.iat, claims.exp), (1_000, 1_060));
        assert!(uuid::Uuid::parse_str(&claims.jti).is_ok());
    }

    /// What an upstream with a small header limit has to plan for.
    #[test]
    fn a_token_stays_under_six_kilobytes_for_a_long_name() {
        let name = "x".repeat(255);
        let id = "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01";
        let s = IdentitySigner::from_seed_b64(&STANDARD.encode(SEED), id, &name, id, id).unwrap();
        let len = s.token(1_800_000_000).unwrap().len();
        assert!((4_900..6_144).contains(&len), "{len}");
    }

    /// The token `tools/mcp-lab/test_vauban_identity.py` verifies too: signed
    /// again here byte for byte, so the two implementations agree on what a
    /// server gets. A change of this file is a change of the wire format.
    #[test]
    fn the_token_shared_with_the_python_verifier_is_frozen() {
        let shared: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/identity_token.json")).unwrap();
        let field = |name: &str| shared[name].as_str().unwrap();
        let token = signed(field("claims"));
        assert_eq!(signer().public_key(), field("public_key"));
        assert_eq!(token, field("token"));
        let claims = verify(field("token"), field("public_key"), field("asset"), 1_010);
        assert_eq!(claims.unwrap().name, "jos\u{e9}");
    }

    #[test]
    fn each_token_is_unique() {
        let s = signer();
        assert_ne!(s.token(1_000).unwrap(), s.token(1_000).unwrap());
    }

    #[test]
    fn attack_an_expired_token_another_asset_or_another_key_is_refused() {
        let s = signer();
        let token = s.token(1_000).unwrap();
        assert!(
            verify(&token, &s.public_key(), "a-1", 1_060).is_err(),
            "expired"
        );
        assert!(
            verify(&token, &s.public_key(), "a-2", 1_010).is_err(),
            "audience"
        );
        let other = IdentitySigner::from_seed_b64(
            &STANDARD.encode([8u8; SEED_BYTES]),
            "u",
            "n",
            "s",
            "a-1",
        )
        .unwrap();
        assert!(
            verify(&token, &other.public_key(), "a-1", 1_010).is_err(),
            "key"
        );
    }

    #[test]
    fn attack_a_token_signed_for_another_issuer_is_refused() {
        let token = signed(&json_claims("someone-else"));
        assert_eq!(
            verify(&token, &signer().public_key(), "a-1", 1_010).unwrap_err(),
            "wrong issuer"
        );
    }

    #[test]
    fn attack_every_malformed_token_is_refused_with_why() {
        let s = signer();
        let pk = s.public_key();
        let good = s.token(1_000).unwrap();
        let parts: Vec<&str> = good.split('.').collect();
        let b = |raw: &str| URL_SAFE_NO_PAD.encode(raw);
        for (token, key, why) in [
            ("only.two".to_string(), pk.clone(), "not a JWT"),
            (format!("{good}.extra"), pk.clone(), "not a JWT"),
            (
                format!("!!.{}.{}", parts[1], parts[2]),
                pk.clone(),
                "bad header",
            ),
            (
                format!("{}.{}.{}", b("nope"), parts[1], parts[2]),
                pk.clone(),
                "bad header",
            ),
            (
                format!("{}.{}.{}", b(r#"{"alg":"none"}"#), parts[1], parts[2]),
                pk.clone(),
                "alg is not VAUBAN-ML-DSA-65-Ed25519",
            ),
            (good.clone(), "short".to_string(), "bad public key"),
            (
                format!("{}.{}.{}", parts[0], parts[1], b("x")),
                pk.clone(),
                "signature does not verify",
            ),
            (
                format!("{}.{}.!!", parts[0], parts[1]),
                pk.clone(),
                "bad signature",
            ),
        ] {
            assert_eq!(
                verify(&token, &key, "a-1", 1_010).unwrap_err(),
                why,
                "{token}"
            );
        }
        // A valid signature over a payload that is not the claims.
        assert_eq!(
            verify(&signed("[1,2]"), &pk, "a-1", 1_010).unwrap_err(),
            "bad payload"
        );
    }

    /// A header replayed later is refused by the recipe's time check:
    /// valid up to its last second, refused from `exp` on and long after,
    /// and a validly signed token claiming a longer life, or issued in the
    /// future, is refused too.
    #[test]
    fn attack_a_replayed_or_long_lived_token_is_refused() {
        let s = signer();
        let token = s.token(1_000).unwrap();
        let pk = s.public_key();
        assert!(
            verify(&token, &pk, "a-1", 1_059).is_ok(),
            "last valid second"
        );
        for later in [1_060, 1_061, 1_000 + 3_600, 1_000 + 86_400 * 365] {
            assert_eq!(
                verify(&token, &pk, "a-1", later).unwrap_err(),
                "expired or not yet valid",
                "replayed at {later}"
            );
        }
        assert!(
            verify(&token, &pk, "a-1", 994).is_err(),
            "issued in the future"
        );
        assert!(
            verify(&token, &pk, "a-1", 995).is_ok(),
            "five seconds of clock skew"
        );
        let long = signed(
            &serde_json::json!({
            "iss": "vauban", "sub": "u-1", "name": "n", "sid": "s-1", "aud": "a-1",
            "iat": 1_000, "exp": 1_000 + 86_400, "jti": "j"
            })
            .to_string(),
        );
        assert_eq!(
            verify(&long, &pk, "a-1", 1_010).unwrap_err(),
            "expired or not yet valid",
            "a life longer than 60 s"
        );
    }

    /// A quantum adversary recovers the Ed25519 key from the public one and
    /// signs with it: without the ML-DSA half the token is refused.
    #[test]
    fn forged_token_with_a_valid_ed25519_half_only_is_rejected() {
        let s = signer();
        let other = IdentitySigner::from_seed_b64(
            &STANDARD.encode([8u8; SEED_BYTES]),
            "u-1",
            "n",
            "s-1",
            "a-1",
        )
        .unwrap();
        let token = s.token(1_000).unwrap();
        let input = token.rsplit_once('.').unwrap().0.to_string();
        let foreign = other.key.sign(CONTEXT, input.as_bytes()).unwrap();
        let forged = with_signature(&token, |good| {
            [&foreign[..ML_DSA_HALF], &good[ML_DSA_HALF..]].concat()
        });
        assert_eq!(
            verify(&forged, &s.public_key(), "a-1", 1_010).unwrap_err(),
            "signature does not verify"
        );
        // The same without any ML-DSA half.
        let bare = with_signature(&token, |good| good[ML_DSA_HALF..].to_vec());
        assert!(verify(&bare, &s.public_key(), "a-1", 1_010).is_err());
    }

    /// The other way round: a flaw in ML-DSA alone forges nothing.
    #[test]
    fn forged_token_with_a_valid_ml_dsa_half_only_is_rejected() {
        let s = signer();
        let token = s.token(1_000).unwrap();
        let forged = with_signature(&token, |mut good| {
            good[ML_DSA_HALF..].fill(0);
            good
        });
        assert!(verify(&forged, &s.public_key(), "a-1", 1_010).is_err());
        let bare = with_signature(&token, |good| good[..ML_DSA_HALF].to_vec());
        assert!(verify(&bare, &s.public_key(), "a-1", 1_010).is_err());
    }

    /// The token of the builds before ADR 015, made with the Ed25519 half
    /// of the asset's own key: neither its name nor its signature passes.
    #[test]
    fn attack_a_former_eddsa_token_is_rejected() {
        use ed25519_dalek::Signer as _;
        let s = signer();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        for (header, why) in [
            (
                r#"{"alg":"EdDSA","typ":"JWT"}"#,
                "alg is not VAUBAN-ML-DSA-65-Ed25519",
            ),
            (JOSE_HEADER, "signature does not verify"),
        ] {
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode(json_claims("vauban"))
            );
            let sig = key.sign(input.as_bytes()).to_bytes();
            let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig));
            assert_eq!(
                verify(&token, &s.public_key(), "a-1", 1_010).unwrap_err(),
                why
            );
        }
    }

    /// The visits of an asset sign at the same time with one key: every
    /// token verifies and no two carry the same `jti`.
    #[test]
    fn battle_concurrent_tokens_verify_and_never_share_a_jti() {
        const THREADS: usize = 8;
        const EACH: usize = 12;
        let s = std::sync::Arc::new(signer());
        let gate = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let racers: Vec<_> = (0..THREADS)
            .map(|_| {
                let (s, gate) = (s.clone(), gate.clone());
                std::thread::spawn(move || {
                    gate.wait();
                    let made = (0..EACH).map(|_| s.token(1_000).unwrap());
                    made.collect::<Vec<_>>()
                })
            })
            .collect();
        let public = s.public_key();
        let mut seen = std::collections::HashSet::new();
        for token in racers.into_iter().flat_map(|r| r.join().unwrap()) {
            let claims = verify(&token, &public, "a-1", 1_010).unwrap();
            assert!(seen.insert(claims.jti), "a jti was given twice");
        }
        assert_eq!(seen.len(), THREADS * EACH);
    }

    fn json_claims(iss: &str) -> String {
        serde_json::json!({
            "iss": iss, "sub": "u-1", "name": "n", "sid": "s-1", "aud": "a-1",
            "iat": 1_000, "exp": 1_060, "jti": "j"
        })
        .to_string()
    }

    #[test]
    fn a_seed_that_is_not_64_base64_bytes_is_refused() {
        // 32 bytes: a former Ed25519 seed. Nothing falls back on it.
        for bad in [
            "",
            "not base64!",
            &STANDARD.encode([1u8; 32]),
            &STANDARD.encode([1u8; 63]),
            &STANDARD.encode([1u8; 65]),
        ] {
            assert!(
                IdentitySigner::from_seed_b64(bad, "u", "n", "s", "a").is_err(),
                "{bad}"
            );
        }
        let seed = STANDARD.encode(SEED);
        assert!(IdentitySigner::from_seed_b64(&seed, "", "n", "s", "a").is_err());
        assert!(IdentitySigner::from_seed_b64(&seed, "u", "n", "s", " ").is_err());
    }

    #[test]
    fn debug_never_shows_the_key() {
        let shown = format!("{:?}", signer());
        assert!(shown.contains("u-1"));
        assert!(!shown.contains(&STANDARD.encode(SEED)));
        assert_eq!(signer(), signer());
    }

    proptest! {
        /// Any change to a signed identity, wherever it lands, breaks it.
        #[test]
        fn any_altered_token_fails(pos in 0usize..8_192, byte in any::<u8>()) {
            let s = signer();
            let token = s.token(1_000).unwrap();
            let mut bytes = token.clone().into_bytes();
            let i = pos % bytes.len();
            prop_assume!(bytes[i] != byte);
            bytes[i] = byte;
            if let Ok(altered) = String::from_utf8(bytes) {
                prop_assert!(verify(&altered, &s.public_key(), "a-1", 1_010).is_err());
            }
        }
    }
}
