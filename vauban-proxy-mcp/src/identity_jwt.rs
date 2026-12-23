//! The signed identity an upstream can check: `X-Vauban-Identity`.
//!
//! When an asset forwards identity, every request to its upstream carries
//! a JWT signed with the asset's own Ed25519 key (EdDSA, RFC 8037). Its
//! public half is shown on the asset page; the upstream verifies the
//! signature, the audience (its asset UUID) and the expiry before it
//! trusts who calls. The clear `X-Vauban-User-*` headers stay for logs:
//! they must never serve an authorization decision.
//!
//! The seed reaches the proxy as vault ciphertext only and is decrypted
//! at open; it never leaves the proxy.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

/// Header that carries the signed identity.
pub const IDENTITY_HEADER: &str = "x-vauban-identity";

/// Seconds a signed identity stays valid after it is made.
pub const IDENTITY_TTL_SECS: u64 = 60;

/// `iss` of every signed identity.
pub const ISSUER: &str = "vauban";

/// The JOSE header of every signed identity.
const JOSE_HEADER: &str = r#"{"alg":"EdDSA","typ":"JWT"}"#;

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
    key: SigningKey,
    sub: String,
    name: String,
    sid: String,
    aud: String,
}

impl std::fmt::Debug for IdentitySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySigner")
            .field("public_key", &self.public_key())
            .field("sub", &self.sub)
            .field("sid", &self.sid)
            .field("aud", &self.aud)
            .finish_non_exhaustive()
    }
}

impl PartialEq for IdentitySigner {
    fn eq(&self, other: &Self) -> bool {
        self.key.verifying_key() == other.key.verifying_key()
            && (&self.sub, &self.name, &self.sid, &self.aud)
                == (&other.sub, &other.name, &other.sid, &other.aud)
    }
}

impl Eq for IdentitySigner {}

impl IdentitySigner {
    /// `seed_b64`: the 32-byte Ed25519 seed, standard base64, as the vault
    /// returns it. Refuses anything else, so a visit whose identity cannot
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
        let seed: Result<[u8; 32], _> = raw.as_slice().try_into();
        raw.zeroize();
        let mut seed = seed.map_err(|_| "the signing key is not 32 bytes".to_string())?;
        let key = SigningKey::from_bytes(&seed);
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

    /// The public key an upstream verifies with: 32 bytes, base64url
    /// without padding (the JWK `x` of an `OKP` / `Ed25519` key).
    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.key.verifying_key().to_bytes())
    }

    /// A fresh signed identity, valid [`IDENTITY_TTL_SECS`] from `now`.
    pub fn token(&self, now: u64) -> String {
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
        let payload = serde_json::to_vec(&claims).unwrap_or_default();
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(JOSE_HEADER),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let signature = self.key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }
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
    use ed25519_dalek::{Signature, VerifyingKey};
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not a JWT".into());
    };
    let header = URL_SAFE_NO_PAD.decode(h).map_err(|_| "bad header")?;
    let header: serde_json::Value = serde_json::from_slice(&header).map_err(|_| "bad header")?;
    if header["alg"] != "EdDSA" {
        return Err("alg is not EdDSA".into());
    }
    let key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(public_key)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or("bad public key")?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| "bad public key")?;
    let sig: [u8; 64] = URL_SAFE_NO_PAD
        .decode(s)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or("bad signature")?;
    key.verify_strict(format!("{h}.{p}").as_bytes(), &Signature::from_bytes(&sig))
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

    const SEED: [u8; 32] = [7u8; 32];

    fn signer() -> IdentitySigner {
        IdentitySigner::from_seed_b64(&STANDARD.encode(SEED), "u-1", "jos\u{e9}", "s-1", "a-1")
            .unwrap()
    }

    #[test]
    fn a_token_verifies_with_the_public_key_and_says_who() {
        let s = signer();
        let token = s.token(1_000);
        let claims = verify(&token, &s.public_key(), "a-1", 1_010).expect("verifies");
        assert_eq!(claims.iss, "vauban");
        assert_eq!(claims.sub, "u-1");
        assert_eq!(claims.name, "jos\u{e9}");
        assert_eq!(claims.sid, "s-1");
        assert_eq!(claims.aud, "a-1");
        assert_eq!((claims.iat, claims.exp), (1_000, 1_060));
        assert!(uuid::Uuid::parse_str(&claims.jti).is_ok());
    }

    /// RFC 8037 appendix A: the public key and the signature of its
    /// example, byte for byte. An upstream already holds the public key:
    /// a change of signing library must move neither.
    #[test]
    fn the_rfc_8037_example_gives_the_same_key_and_signature() {
        let seed = URL_SAFE_NO_PAD
            .decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
            .unwrap();
        let s = IdentitySigner::from_seed_b64(&STANDARD.encode(seed), "u", "n", "s", "a").unwrap();
        assert_eq!(
            s.public_key(),
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        );
        let signature = s
            .key
            .sign(b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc");
        assert_eq!(
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
        );
    }

    #[test]
    fn each_token_is_unique() {
        let s = signer();
        assert_ne!(s.token(1_000), s.token(1_000));
    }

    #[test]
    fn attack_an_expired_token_another_asset_or_another_key_is_refused() {
        let s = signer();
        let token = s.token(1_000);
        assert!(
            verify(&token, &s.public_key(), "a-1", 1_060).is_err(),
            "expired"
        );
        assert!(
            verify(&token, &s.public_key(), "a-2", 1_010).is_err(),
            "audience"
        );
        let other =
            IdentitySigner::from_seed_b64(&STANDARD.encode([8u8; 32]), "u", "n", "s", "a-1")
                .unwrap();
        assert!(
            verify(&token, &other.public_key(), "a-1", 1_010).is_err(),
            "key"
        );
    }

    #[test]
    fn attack_a_token_signed_for_another_issuer_is_refused() {
        let key = SigningKey::from_bytes(&SEED);
        let claims = json_claims("someone-else");
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(JOSE_HEADER),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let sig = key.sign(input.as_bytes());
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        assert_eq!(
            verify(&token, &signer().public_key(), "a-1", 1_010).unwrap_err(),
            "wrong issuer"
        );
    }

    #[test]
    fn attack_every_malformed_token_is_refused_with_why() {
        let s = signer();
        let pk = s.public_key();
        let good = s.token(1_000);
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
                "alg is not EdDSA",
            ),
            (good.clone(), "short".to_string(), "bad public key"),
            (
                format!("{}.{}.{}", parts[0], parts[1], b("x")),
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
        let key = SigningKey::from_bytes(&SEED);
        let input = format!("{}.{}", b(JOSE_HEADER), b("[1,2]"));
        let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).to_bytes());
        assert_eq!(
            verify(&format!("{input}.{sig}"), &pk, "a-1", 1_010).unwrap_err(),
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
        let token = s.token(1_000);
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
        let key = SigningKey::from_bytes(&SEED);
        let sign = |claims: serde_json::Value| {
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(JOSE_HEADER),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let sig = key.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
        };
        let long = sign(serde_json::json!({
            "iss": "vauban", "sub": "u-1", "name": "n", "sid": "s-1", "aud": "a-1",
            "iat": 1_000, "exp": 1_000 + 86_400, "jti": "j"
        }));
        assert_eq!(
            verify(&long, &pk, "a-1", 1_010).unwrap_err(),
            "expired or not yet valid",
            "a life longer than 60 s"
        );
    }

    fn json_claims(iss: &str) -> String {
        serde_json::json!({
            "iss": iss, "sub": "u-1", "name": "n", "sid": "s-1", "aud": "a-1",
            "iat": 1_000, "exp": 1_060, "jti": "j"
        })
        .to_string()
    }

    #[test]
    fn a_seed_that_is_not_32_base64_bytes_is_refused() {
        for bad in ["", "not base64!", &STANDARD.encode([1u8; 31])] {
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
        assert!(shown.contains(&signer().public_key()));
        assert!(!shown.contains(&STANDARD.encode(SEED)));
        assert_eq!(signer(), signer());
    }

    proptest! {
        /// Any change to a signed identity breaks its signature.
        #[test]
        fn any_altered_token_fails(pos in 0usize..400, byte in any::<u8>()) {
            let s = signer();
            let token = s.token(1_000);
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
