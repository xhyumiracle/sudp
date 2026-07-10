import { concatBytes, u16beBytes } from "./bytes.js";
import { DS_WRAP, DS_WC_CHECK, WRAP_VERSION } from "./aad.js";

/**
 * Derive the per-credential wrapping key `W_c` from the Authorizer's
 * user-key `y_c` (a 32-byte secret produced by the authenticator).
 *
 *     W_c = HKDF-SHA-256(y_c, salt = prf_salt, info = DS_WRAP ‖ credId ‖ ver_be)
 *
 * `y_c` must arrive at the Authorizer side already shaped to 32 bytes; how
 * it is produced is authenticator-specific and outside the SUDP core (see
 * `./webauthn` for the WebAuthn PRF → y_c adapter, but custom authenticators
 * may provide y_c directly).
 *
 * MUST stay byte-for-byte aligned with the Rust crate's
 * `sudp::crypto::kdf::derive_wrapping_key`.
 */
export async function deriveWrappingKey(
  userKey: Uint8Array,
  prfSalt: Uint8Array,
  credentialId: Uint8Array,
  wrapVersion: number = WRAP_VERSION,
): Promise<Uint8Array> {
  const km = await crypto.subtle.importKey(
    "raw",
    userKey as unknown as ArrayBuffer,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const info = concatBytes(DS_WRAP, credentialId, u16beBytes(wrapVersion));
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: prfSalt as unknown as ArrayBuffer,
      info: info as unknown as ArrayBuffer,
    },
    km,
    256,
  );
  return new Uint8Array(bits);
}

/**
 * Optional per-credential **key-check value (KCV)** for the wrapping key `W_c`:
 *
 *     v_c = HKDF-SHA-256(W_c, salt = prf_salt, info = DS_WC_CHECK ‖ credId)
 *
 * A one-way commitment to `W_c`. After re-deriving `W_c` from a fresh PRF
 * assertion, recompute this and byte-compare it to the stored value to CONFIRM
 * the right `W_c` was derived — WITHOUT unwrapping `K̂_c`, so the state key `K`
 * is never produced. This is the classic key-check-value pattern; use it to
 * validate a candidate `W_c` before a committing step (e.g. depositing a grant
 * to a relay for a daemon you cannot reach directly).
 *
 * SECURITY: a KCV lets its holder verify GUESSES of `W_c` offline, so it is only
 * safe for high-entropy `W_c` (a 256-bit PRF output — the SUDP default). Never
 * publish a KCV for a low-entropy (password-derived) `W_c`.
 *
 * MUST stay byte-for-byte aligned with the Rust crate's
 * `sudp::primitives::wc_check_value`.
 */
export async function wcCheckValue(
  wc: Uint8Array,
  prfSalt: Uint8Array,
  credentialId: Uint8Array,
): Promise<Uint8Array> {
  const km = await crypto.subtle.importKey(
    "raw",
    wc as unknown as ArrayBuffer,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const info = concatBytes(DS_WC_CHECK, credentialId);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: prfSalt as unknown as ArrayBuffer,
      info: info as unknown as ArrayBuffer,
    },
    km,
    256,
  );
  return new Uint8Array(bits);
}
