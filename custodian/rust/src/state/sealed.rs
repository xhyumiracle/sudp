//! On-disk sealed state representation.

use serde::{Deserialize, Serialize};

use super::registry::Registry;

/// Wrapping/encryption epoch identifier (`ver` in the paper).
pub type Version = u16;

/// Current wrapping epoch.
pub const CURRENT_VERSION: Version = 1;

/// Per-credential PRF salt `η_c` (setup).
pub type PrfSalt = Vec<u8>;

/// Wrapped state key `K̂_c = Wrap_{W_c}(K)`.
pub type WrappedKey = Vec<u8>;

/// One credential's persistent entry inside `Σ`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedCredential {
    /// Credential id `cid_c` (raw bytes, base64-encoded on the wire).
    #[serde(with = "crate::wire::b64bytes")]
    pub credential_id: Vec<u8>,
    /// Current PRF salt `η_c`.
    #[serde(with = "crate::wire::b64bytes")]
    pub prf_salt: PrfSalt,
    /// Wrapped state key `K̂_c` (nonce ‖ ct ‖ tag, encoded per the AEAD profile).
    #[serde(with = "crate::wire::b64bytes")]
    pub wrapped_key: WrappedKey,
    /// Optional key-check value `v_c = KDF(W_c; η_c, DS_wc_check ‖ cid)` (see
    /// [`crate::primitives::wc_check_value`]). A one-way commitment to `W_c`
    /// that lets an Authorizer confirm it re-derived the right `W_c` without
    /// unwrapping `K̂_c`. Absent (`None`) on credentials enrolled before this
    /// field existed — such credentials simply skip the pre-check. Serialized
    /// only when present, so old sealed states round-trip byte-compatibly.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::wire::b64bytes_opt"
    )]
    pub wc_check: Option<Vec<u8>>,
}

/// Persistent sealed state `Σ`.
///
/// `read`/`write_atomic` are deliberately not provided here — atomicity
/// is a deployment concern; the crate exposes typed
/// (de)serialisation only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedState {
    /// Wrapping epoch.
    pub version: Version,
    /// `Reg = {cid_c → pk_c}` for assertion verification.
    pub registry: Registry,
    /// `{(cid_c, η_c, K̂_c)}` for each enrolled credential.
    pub credentials: Vec<SealedCredential>,
    /// `C = Enc_K(M; DS_seal ‖ ver)`.
    #[serde(with = "crate::wire::b64bytes")]
    pub ciphertext: Vec<u8>,
}

impl SealedState {
    /// Locate the entry for `credential_id` (raw bytes).
    pub fn find_credential(&self, credential_id: &[u8]) -> Option<&SealedCredential> {
        self.credentials
            .iter()
            .find(|c| c.credential_id == credential_id)
    }

    /// Iterator over enrolled credential ids. Useful at Phase II.1 to build
    /// the conveyance `{(cid_c, η_c)}` payload.
    pub fn credential_iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.credentials
            .iter()
            .map(|c| (c.credential_id.as_slice(), c.prf_salt.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `SealedCredential` serialized by an OLDER build (no `wc_check` key)
    /// MUST deserialize with `wc_check == None`, and a credential WITHOUT a KCV
    /// MUST NOT emit the key — so old sealed states round-trip byte-for-byte.
    #[test]
    fn wc_check_is_backward_compatible_and_omitted_when_absent() {
        // Old on-disk shape: three keys, no `wc_check`.
        let legacy = r#"{"credential_id":"AAEC","prf_salt":"AwQF","wrapped_key":"BgcI"}"#;
        let cred: SealedCredential = serde_json::from_str(legacy).unwrap();
        assert_eq!(cred.wc_check, None, "absent wc_check ⇒ None");
        // Re-serialize: the key must NOT reappear (skip_serializing_if None).
        let out = serde_json::to_string(&cred).unwrap();
        assert!(!out.contains("wc_check"), "None must not serialize the key: {out}");
    }

    /// When present, `wc_check` round-trips as standard base64.
    #[test]
    fn wc_check_round_trips_when_present() {
        let cred = SealedCredential {
            credential_id: vec![0, 1, 2],
            prf_salt: vec![3, 4, 5],
            wrapped_key: vec![6, 7, 8],
            wc_check: Some(vec![9, 10, 11]),
        };
        let json = serde_json::to_string(&cred).unwrap();
        assert!(json.contains("wc_check"));
        let back: SealedCredential = serde_json::from_str(&json).unwrap();
        assert_eq!(back.wc_check, Some(vec![9, 10, 11]));
    }
}
