//! Wire-format helpers (base64 byte encoding used by sealed state and grants).

/// `serde` adapter that encodes `Vec<u8>` as standard base64.
pub mod b64bytes {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serialize a byte slice as standard base64.
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        base64::engine::general_purpose::STANDARD
            .encode(v)
            .serialize(s)
    }

    /// Deserialize a base64-encoded string into bytes.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(serde::de::Error::custom)
    }
}

/// `serde` adapter that encodes `Option<Vec<u8>>` as standard base64 (or the
/// JSON `null`/absent). Pair with `#[serde(default, skip_serializing_if =
/// "Option::is_none")]` so a `None` field is simply absent on the wire — old
/// sealed states without the field deserialize back to `None`.
pub mod b64bytes_opt {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Serialize `Some(bytes)` as standard base64; `None` as JSON null.
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => base64::engine::general_purpose::STANDARD.encode(b).serialize(s),
            None => s.serialize_none(),
        }
    }

    /// Deserialize an optional base64 string into `Option<Vec<u8>>`.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            Some(s) => base64::engine::general_purpose::STANDARD
                .decode(s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}
