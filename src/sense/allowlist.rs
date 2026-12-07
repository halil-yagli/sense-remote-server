//! Sense Remote: the panel's signed allowlist (Sürüm 14, K5).
//!
//! The panel serves `GET /api/relay/allowlist` as `{k, p, s}`:
//! - `k`: key id, SHA-256(raw public key) first 8 bytes, lowercase hex;
//! - `p`: the payload's canonical JSON bytes, unpadded base64url;
//! - `s`: 64-byte Ed25519 signature over `SIGNING_PREFIX ‖ p bytes`, unpadded base64url.
//!
//! The payload carries RustDesk ids only (no names, places, customers). Checks run in the panel's
//! order (`RelayAllowlistRejectReason` in `packages/shared/src/relay-allowlist.ts`), so both sides
//! report the same reason for the same input. Everything here is pure: no clock, no I/O.

use serde_derive::Deserialize;
use sodiumoxide::crypto::{hash::sha256, sign};
use std::collections::HashSet;

/// Signed data = this prefix (ASCII) ‖ payload bytes. Same as the panel.
pub const SIGNING_PREFIX: &[u8] = b"sense-remote/relay-allowlist/v1\n";
/// `exp - iat` upper bound (24 h). A list older than this is still used, with a warning.
pub const TTL_S: i64 = 24 * 3600;
/// Clock skew allowed on `iat` / `exp`, same as the panel's envelopes.
pub const CLOCK_SKEW_S: i64 = 300;
pub const MAX_IDS: usize = 10_000;
pub const MAX_PAYLOAD_B64: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    UnknownKey,
    BadSignature,
    BadPayload,
    WrongIssuer,
    NotYetValid,
    Expired,
    Replayed,
}

impl Reject {
    pub fn as_str(self) -> &'static str {
        match self {
            Reject::Malformed => "malformed",
            Reject::UnknownKey => "unknown_key",
            Reject::BadSignature => "bad_signature",
            Reject::BadPayload => "bad_payload",
            Reject::WrongIssuer => "wrong_issuer",
            Reject::NotYetValid => "not_yet_valid",
            Reject::Expired => "expired",
            Reject::Replayed => "replayed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub k: String,
    pub public_key: [u8; sign::PUBLICKEYBYTES],
}

/// Key id the panel uses: SHA-256(raw public key), first 8 bytes, lowercase hex.
pub fn key_id(public_key: &[u8]) -> String {
    sha256::hash(public_key).0[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn is_key_id(v: &str) -> bool {
    v.len() == 16 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strict unpadded base64url: `None` unless the text is the canonical encoding of its bytes.
pub fn decode_b64url(text: &str) -> Option<Vec<u8>> {
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let bytes = base64::decode_config(text, base64::URL_SAFE_NO_PAD).ok()?;
    (base64::encode_config(&bytes, base64::URL_SAFE_NO_PAD) == text).then_some(bytes)
}

/// `SENSE_PANEL_KEYS` = `<k>=<raw public key, unpadded base64url>[,<k>=<...>]`: the same format as
/// the client's `SENSE_ENVELOPE_KEYS`. Any malformed entry fails the whole value.
pub fn parse_keys(value: &str) -> Result<Vec<TrustedKey>, String> {
    let mut keys: Vec<TrustedKey> = Vec::new();
    for (i, entry) in value.split(',').enumerate() {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (k, encoded) = entry
            .split_once('=')
            .ok_or_else(|| format!("entry {}: expected <k>=<public key>", i + 1))?;
        let (k, encoded) = (k.trim(), encoded.trim());
        if !is_key_id(k) {
            return Err(format!("entry {}: key id must be 16 lowercase hex", i + 1));
        }
        let bytes = decode_b64url(encoded)
            .ok_or_else(|| format!("entry {}: public key is not unpadded base64url", i + 1))?;
        let public_key: [u8; sign::PUBLICKEYBYTES] = bytes
            .try_into()
            .map_err(|_| format!("entry {}: public key must be 32 bytes", i + 1))?;
        if key_id(&public_key) != k {
            return Err(format!("entry {}: key id does not match the key", i + 1));
        }
        if keys.iter().any(|x| x.k == k) {
            return Err(format!("entry {}: duplicate key id", i + 1));
        }
        keys.push(TrustedKey {
            k: k.to_owned(),
            public_key,
        });
    }
    if keys.is_empty() {
        return Err("no key".to_owned());
    }
    Ok(keys)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeJson {
    k: String,
    p: String,
    s: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadJson {
    v: u8,
    typ: String,
    iss: String,
    seq: u64,
    iat: i64,
    exp: i64,
    ids: Vec<String>,
}

/// A verified list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowlist {
    pub iss: String,
    pub seq: u64,
    pub iat: i64,
    pub exp: i64,
    pub ids: HashSet<String>,
}

impl Allowlist {
    pub fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    /// True once the list has outlived its own validity (or is more than 24 h old): it stays in
    /// use, the operator is warned.
    pub fn is_stale(&self, now_s: i64) -> bool {
        now_s > self.exp || now_s - self.iat > TTL_S
    }
}

/// What the caller expects; `None` in `verify` = only crypto and schema (used when reloading the
/// last valid list from disk, which may be old on purpose).
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    pub iss: &'a str,
    pub now_s: i64,
    pub last_seq: u64,
}

/// RustDesk id as the panel lists it.
pub fn is_list_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_payload(p: &PayloadJson) -> bool {
    p.v == 1
        && p.typ == "relay-allowlist"
        && (1..=253).contains(&p.iss.len())
        && p.seq > 0
        && p.iat >= 0
        && p.exp > 0
        && p.exp > p.iat
        && p.exp - p.iat <= TTL_S
        && p.ids.len() <= MAX_IDS
        && p.ids.iter().all(|id| is_list_id(id))
        && p.ids.windows(2).all(|w| w[0] < w[1])
}

/// Verifies an envelope (the raw JSON body of the panel's response).
pub fn verify(
    body: &[u8],
    keys: &[TrustedKey],
    expect: Option<Expect<'_>>,
) -> Result<Allowlist, Reject> {
    let env: EnvelopeJson = serde_json::from_slice(body).map_err(|_| Reject::Malformed)?;
    if !is_key_id(&env.k)
        || env.p.is_empty()
        || env.p.len() > MAX_PAYLOAD_B64
        || env.s.len() != 86
    {
        return Err(Reject::Malformed);
    }
    let key = keys
        .iter()
        .find(|x| x.k == env.k)
        .ok_or(Reject::UnknownKey)?;
    let payload = decode_b64url(&env.p).ok_or(Reject::Malformed)?;
    let signature = decode_b64url(&env.s).ok_or(Reject::Malformed)?;
    if signature.len() != sign::SIGNATUREBYTES {
        return Err(Reject::Malformed);
    }
    // sodiumoxide verifies the combined form: signature ‖ signed data.
    let mut combined =
        Vec::with_capacity(sign::SIGNATUREBYTES + SIGNING_PREFIX.len() + payload.len());
    combined.extend_from_slice(&signature);
    combined.extend_from_slice(SIGNING_PREFIX);
    combined.extend_from_slice(&payload);
    if sign::verify(&combined, &sign::PublicKey(key.public_key)).is_err() {
        return Err(Reject::BadSignature);
    }
    let text = std::str::from_utf8(&payload).map_err(|_| Reject::BadPayload)?;
    let p: PayloadJson = serde_json::from_str(text).map_err(|_| Reject::BadPayload)?;
    if !check_payload(&p) {
        return Err(Reject::BadPayload);
    }
    if let Some(e) = expect {
        if p.iss != e.iss {
            return Err(Reject::WrongIssuer);
        }
        if e.now_s < p.iat - CLOCK_SKEW_S {
            return Err(Reject::NotYetValid);
        }
        if e.now_s > p.exp + CLOCK_SKEW_S {
            return Err(Reject::Expired);
        }
        if p.seq < e.last_seq {
            return Err(Reject::Replayed);
        }
    }
    Ok(Allowlist {
        iss: p.iss,
        seq: p.seq,
        iat: p.iat,
        exp: p.exp,
        ids: p.ids.into_iter().collect(),
    })
}

/// A list reloaded from disk: signature, schema and issuer; no expiry or replay check (the last
/// valid list is used even when old, with a warning).
pub fn verify_stored(body: &[u8], keys: &[TrustedKey], iss: &str) -> Result<Allowlist, Reject> {
    let list = verify(body, keys, None)?;
    if list.iss != iss {
        return Err(Reject::WrongIssuer);
    }
    Ok(list)
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;

    pub struct Signer {
        pub pk: sign::PublicKey,
        pub sk: sign::SecretKey,
    }

    impl Signer {
        pub fn new() -> Self {
            let (pk, sk) = sign::gen_keypair();
            Self { pk, sk }
        }

        pub fn k(&self) -> String {
            key_id(&self.pk.0)
        }

        pub fn keys(&self) -> Vec<TrustedKey> {
            vec![TrustedKey {
                k: self.k(),
                public_key: self.pk.0,
            }]
        }

        /// Signs raw payload bytes into an envelope body.
        pub fn envelope_bytes(&self, payload: &[u8]) -> Vec<u8> {
            let mut data = SIGNING_PREFIX.to_vec();
            data.extend_from_slice(payload);
            let signed = sign::sign(&data, &self.sk);
            let sig = &signed[..sign::SIGNATUREBYTES];
            serde_json::json!({
                "k": self.k(),
                "p": base64::encode_config(payload, base64::URL_SAFE_NO_PAD),
                "s": base64::encode_config(sig, base64::URL_SAFE_NO_PAD),
            })
            .to_string()
            .into_bytes()
        }

        pub fn envelope(&self, iss: &str, seq: u64, iat: i64, exp: i64, ids: &[&str]) -> Vec<u8> {
            let payload = serde_json::json!({
                "exp": exp, "iat": iat, "ids": ids, "iss": iss, "seq": seq,
                "typ": "relay-allowlist", "v": 1,
            })
            .to_string();
            self.envelope_bytes(payload.as_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::Signer;
    use super::*;

    const ISS: &str = "panel.example";
    const NOW: i64 = 1_800_000_000;

    fn expect(last_seq: u64) -> Option<Expect<'static>> {
        Some(Expect {
            iss: ISS,
            now_s: NOW,
            last_seq,
        })
    }

    #[test]
    fn valid_list_is_accepted() {
        let s = Signer::new();
        let body = s.envelope(ISS, 3, NOW, NOW + TTL_S, &["111111111", "222222222"]);
        let list = verify(&body, &s.keys(), expect(3)).unwrap();
        assert_eq!(list.seq, 3);
        assert!(list.contains("111111111"));
        assert!(!list.contains("333333333"));
        assert!(!list.is_stale(NOW));
    }

    #[test]
    fn tampered_payload_or_signature_is_rejected() {
        let s = Signer::new();
        let body = s.envelope(ISS, 1, NOW, NOW + 60, &["111111111"]);
        let mut env: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Another list under the same signature.
        let other = serde_json::json!({
            "exp": NOW + 60, "iat": NOW, "ids": ["111111111", "999999999"], "iss": ISS, "seq": 1,
            "typ": "relay-allowlist", "v": 1,
        })
        .to_string();
        env["p"] = base64::encode_config(other, base64::URL_SAFE_NO_PAD).into();
        let r = verify(env.to_string().as_bytes(), &s.keys(), expect(0));
        assert_eq!(r, Err(Reject::BadSignature));

        // Signature from another key with the right key id.
        let evil = Signer::new();
        let mut env: serde_json::Value =
            serde_json::from_slice(&evil.envelope(ISS, 1, NOW, NOW + 60, &["1"])).unwrap();
        env["k"] = s.k().into();
        let r = verify(env.to_string().as_bytes(), &s.keys(), expect(0));
        assert_eq!(r, Err(Reject::BadSignature));
    }

    #[test]
    fn unknown_key_and_malformed() {
        let s = Signer::new();
        let other = Signer::new();
        let body = other.envelope(ISS, 1, NOW, NOW + 60, &["1"]);
        assert_eq!(verify(&body, &s.keys(), None), Err(Reject::UnknownKey));
        assert_eq!(verify(b"{}", &s.keys(), None), Err(Reject::Malformed));
        assert_eq!(verify(b"not json", &s.keys(), None), Err(Reject::Malformed));
        let mut env: serde_json::Value = serde_json::from_slice(&body).unwrap();
        env["x"] = 1.into();
        assert_eq!(
            verify(env.to_string().as_bytes(), &other.keys(), None),
            Err(Reject::Malformed)
        );
        // Padded base64 is not canonical.
        let mut env: serde_json::Value =
            serde_json::from_slice(&other.envelope(ISS, 1, NOW, NOW + 60, &["1"])).unwrap();
        let p = format!("{}=", env["p"].as_str().unwrap());
        env["p"] = p.into();
        assert_eq!(
            verify(env.to_string().as_bytes(), &other.keys(), None),
            Err(Reject::Malformed)
        );
    }

    #[test]
    fn payload_rules() {
        let s = Signer::new();
        let bad = [
            // not sorted
            s.envelope(ISS, 1, NOW, NOW + 60, &["2", "1"]),
            // duplicate
            s.envelope(ISS, 1, NOW, NOW + 60, &["1", "1"]),
            // bad id
            s.envelope(ISS, 1, NOW, NOW + 60, &["a b"]),
            // ttl over 24 h
            s.envelope(ISS, 1, NOW, NOW + TTL_S + 1, &["1"]),
            // seq 0
            s.envelope(ISS, 0, NOW, NOW + 60, &["1"]),
            // extra field
            s.envelope_bytes(
                br#"{"exp":2,"iat":1,"ids":[],"iss":"a","seq":1,"typ":"relay-allowlist","v":1,"x":0}"#,
            ),
            // wrong type
            s.envelope_bytes(
                br#"{"exp":2,"iat":1,"ids":[],"iss":"a","seq":1,"typ":"servers","v":1}"#,
            ),
        ];
        for body in bad {
            assert_eq!(verify(&body, &s.keys(), None), Err(Reject::BadPayload));
        }
    }

    #[test]
    fn issuer_time_and_replay() {
        let s = Signer::new();
        let body = s.envelope("other.example", 1, NOW, NOW + 60, &["1"]);
        assert_eq!(verify(&body, &s.keys(), expect(0)), Err(Reject::WrongIssuer));
        let body = s.envelope(ISS, 1, NOW + CLOCK_SKEW_S + 1, NOW + 3600, &["1"]);
        assert_eq!(verify(&body, &s.keys(), expect(0)), Err(Reject::NotYetValid));
        let body = s.envelope(ISS, 1, NOW - 7200, NOW - CLOCK_SKEW_S - 1, &["1"]);
        assert_eq!(verify(&body, &s.keys(), expect(0)), Err(Reject::Expired));
        let body = s.envelope(ISS, 4, NOW, NOW + 60, &["1"]);
        assert_eq!(verify(&body, &s.keys(), expect(5)), Err(Reject::Replayed));
        // Same seq (re-signed, new exp) is fine.
        assert!(verify(&body, &s.keys(), expect(4)).is_ok());
    }

    #[test]
    fn stored_list_may_be_old_but_issuer_must_match() {
        let s = Signer::new();
        let old = s.envelope(ISS, 2, NOW - 3 * TTL_S, NOW - 2 * TTL_S, &["1"]);
        let list = verify_stored(&old, &s.keys(), ISS).unwrap();
        assert!(list.is_stale(NOW));
        assert_eq!(
            verify_stored(&old, &s.keys(), "x.example"),
            Err(Reject::WrongIssuer)
        );
    }

    #[test]
    fn keys_format() {
        let s = Signer::new();
        let pk = base64::encode_config(s.pk.0, base64::URL_SAFE_NO_PAD);
        let keys = parse_keys(&format!("{}={}", s.k(), pk)).unwrap();
        assert_eq!(keys, s.keys());
        assert!(parse_keys("").is_err());
        assert!(parse_keys(&format!("0000000000000000={pk}")).is_err());
        assert!(parse_keys(&format!("{}={}=", s.k(), pk)).is_err());
        assert!(parse_keys(&format!("{k}={pk},{k}={pk}", k = s.k())).is_err());
    }

    /// Envelopes signed by node:crypto exactly as the panel signs (testdata, test key only).
    #[test]
    fn node_signed_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("testdata/relay-allowlist-v1.json")).unwrap();
        let keys = parse_keys(v["keys"].as_str().unwrap()).unwrap();
        let iss = v["iss"].as_str().unwrap();
        let now_s = v["now_s"].as_i64().unwrap();
        for c in v["cases"].as_array().unwrap() {
            let body = c["envelope"].to_string();
            let expect = Expect {
                iss,
                now_s,
                last_seq: c["last_seq"].as_u64().unwrap(),
            };
            let got = verify(body.as_bytes(), &keys, Some(expect));
            let name = c["name"].as_str().unwrap();
            match c["result"].as_str().unwrap() {
                "ok" => {
                    let list = got.unwrap_or_else(|r| panic!("{name}: {}", r.as_str()));
                    for id in c["ids"].as_array().unwrap() {
                        assert!(list.contains(id.as_str().unwrap()), "{name}");
                    }
                }
                want => assert_eq!(got.err().map(Reject::as_str), Some(want), "{name}"),
            }
        }
    }

    #[test]
    fn key_id_matches_panel_vector() {
        // Panel `keyIdFromPublicKey`: SHA-256 of the 32 zero bytes, first 8 bytes.
        assert_eq!(key_id(&[0u8; 32]), "66687aadf862bd77");
    }
}
