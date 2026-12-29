//! Payload encryption and decryption (SPEC §9).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::Rng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::ProtoError;

const PAYLOAD_HKDF_INFO: &[u8] = b"shenan-payload-v1";

// Wire payload layout offsets
const EPHEMERAL_PUB_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = EPHEMERAL_PUB_LEN + NONCE_LEN; // 44 bytes

/// The plaintext payload envelope (§9.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payload {
    pub version: u32,
    pub secrets: BTreeMap<String, String>,
    pub sender_pubkey_fingerprint: String,
    pub timestamp: u64,
}

impl Payload {
    /// Create a new payload with the current timestamp.
    pub fn new(secrets: BTreeMap<String, String>, sender_fingerprint: String) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_secs();
        Self {
            version: 1,
            secrets,
            sender_pubkey_fingerprint: sender_fingerprint,
            timestamp,
        }
    }
}

/// Encrypt a payload for a recipient (§9.2).
///
/// Generates a fresh ephemeral X25519 keypair for this send. This prevents
/// nonce/key reuse, but does not provide forward secrecy against later
/// compromise of the recipient's long-term SSH private key.
/// Returns the wire payload: `ephemeral_pub(32) || nonce(12) || ciphertext`.
pub fn encrypt(payload: &Payload, recipient_pubkey: &VerifyingKey) -> Result<Vec<u8>, ProtoError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(payload)?);

    // Generate ephemeral X25519 keypair
    let ephemeral_secret = X25519StaticSecret::random_from_rng(&mut rand::rng());
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    // DH with recipient's Ed25519 public key (converted to X25519)
    let recipient_x_pub = crypto::x25519::ed25519_pub_to_x25519(recipient_pubkey);
    let shared_secret =
        Zeroizing::new(ephemeral_secret.diffie_hellman(&recipient_x_pub).to_bytes());

    // Derive encryption key
    let encryption_key = crypto::kdf::derive_key(&*shared_secret, None, PAYLOAD_HKDF_INFO);

    // Random nonce
    let mut nonce = Zeroizing::new([0u8; 12]);
    rand::rng().fill_bytes(nonce.as_mut());

    // Encrypt
    let ciphertext = crypto::aead::encrypt(&encryption_key, &nonce, &plaintext)?;

    // Build wire payload
    let mut wire = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    wire.extend_from_slice(ephemeral_public.as_bytes());
    wire.extend_from_slice(&*nonce);
    wire.extend_from_slice(&ciphertext);

    Ok(wire)
}

/// Decrypt a wire payload (§9.3).
///
/// Uses the recipient's Ed25519 private key to perform DH with the
/// sender's ephemeral X25519 public key.
pub fn decrypt(
    wire_payload: &[u8],
    recipient_signing_key: &SigningKey,
) -> Result<Payload, ProtoError> {
    if wire_payload.len() < HEADER_LEN {
        return Err(ProtoError::PayloadTooShort {
            expected: HEADER_LEN,
            got: wire_payload.len(),
        });
    }

    // Parse wire layout
    let ephemeral_pub_bytes: [u8; 32] = wire_payload[..EPHEMERAL_PUB_LEN].try_into().unwrap();
    let nonce: [u8; 12] = wire_payload[EPHEMERAL_PUB_LEN..HEADER_LEN]
        .try_into()
        .unwrap();
    let ciphertext = &wire_payload[HEADER_LEN..];

    let ephemeral_pub = X25519PublicKey::from(ephemeral_pub_bytes);

    // Convert recipient's Ed25519 private key to X25519
    let recipient_x_priv = crypto::x25519::ed25519_priv_to_x25519(recipient_signing_key);
    let shared_secret = Zeroizing::new(recipient_x_priv.diffie_hellman(&ephemeral_pub).to_bytes());

    // Derive encryption key
    let encryption_key = crypto::kdf::derive_key(&*shared_secret, None, PAYLOAD_HKDF_INFO);

    // Decrypt
    let plaintext = crypto::aead::decrypt(&encryption_key, &nonce, ciphertext)?;

    let payload: Payload = serde_json::from_slice(&plaintext)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Produced by the pre-upgrade implementation at e8b9e05.
    #[test]
    fn decrypts_v1_fixture() {
        let recipient = SigningKey::from_bytes(&[2; 32]);
        let wire = hex::decode(concat!(
            "9323ace6ea5e05b10a7fb2ce0e1becf865028d6f72e5fceb2b92d7617882b11297675f4a",
            "068fed00cd49e7627f2d6a802e767303190cc90de16da603dfe6968392996909f3cd4da4",
            "799d6c6b05e93c75d66558947899297a38035fc4c021a3072bb5fba0a07297f4c5a8773b",
            "43c16f81b6eadef20428d79e4bf80c64aabc78f0fa9d09c3c499709c50823fb0a48ec06a",
            "7fc78f6e3b6358",
        ))
        .unwrap();
        let payload = decrypt(&wire, &recipient).unwrap();
        assert_eq!(payload.version, 1);
        assert_eq!(payload.secrets["TEST"], "fixture");
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let recipient = SigningKey::generate(&mut rand::rng());

        let mut secrets = BTreeMap::new();
        secrets.insert("API_KEY".into(), "sk-test123".into());
        secrets.insert("DB_URL".into(), "postgres://localhost/db".into());

        let payload = Payload::new(secrets.clone(), "SHA256:test".into());
        let wire = encrypt(&payload, &recipient.verifying_key()).unwrap();
        let decrypted = decrypt(&wire, &recipient).unwrap();

        assert_eq!(decrypted.version, 1);
        assert_eq!(decrypted.secrets, secrets);
        assert_eq!(decrypted.sender_pubkey_fingerprint, "SHA256:test");
    }

    #[test]
    fn wrong_recipient_fails() {
        let recipient = SigningKey::generate(&mut rand::rng());
        let wrong = SigningKey::generate(&mut rand::rng());

        let mut secrets = BTreeMap::new();
        secrets.insert("KEY".into(), "value".into());

        let payload = Payload::new(secrets, "SHA256:x".into());
        let wire = encrypt(&payload, &recipient.verifying_key()).unwrap();

        assert!(decrypt(&wire, &wrong).is_err());
    }

    #[test]
    fn truncated_payload_fails() {
        assert!(decrypt(&[0u8; 10], &SigningKey::generate(&mut rand::rng())).is_err());
    }

    #[test]
    fn forward_secrecy_different_ciphertexts() {
        let recipient = SigningKey::generate(&mut rand::rng());
        let mut secrets = BTreeMap::new();
        secrets.insert("K".into(), "V".into());

        let payload = Payload::new(secrets, "fp".into());
        let wire1 = encrypt(&payload, &recipient.verifying_key()).unwrap();
        let wire2 = encrypt(&payload, &recipient.verifying_key()).unwrap();

        // Each encryption uses a different ephemeral key and nonce
        assert_ne!(wire1, wire2);
        // Both decrypt correctly
        assert!(decrypt(&wire1, &recipient).is_ok());
        assert!(decrypt(&wire2, &recipient).is_ok());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let recipient = SigningKey::generate(&mut rand::rng());
        let mut secrets = BTreeMap::new();
        secrets.insert("TOKEN".into(), "abc123".into());

        let payload = Payload::new(secrets, "SHA256:sender".into());
        let mut wire = encrypt(&payload, &recipient.verifying_key()).unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0x01;

        assert!(decrypt(&wire, &recipient).is_err());
    }

    #[test]
    fn tampered_header_fails() {
        let recipient = SigningKey::generate(&mut rand::rng());
        let mut secrets = BTreeMap::new();
        secrets.insert("TOKEN".into(), "abc123".into());

        let payload = Payload::new(secrets, "SHA256:sender".into());
        let mut wire = encrypt(&payload, &recipient.verifying_key()).unwrap();
        wire[0] ^= 0x01; // mutate ephemeral pubkey

        assert!(decrypt(&wire, &recipient).is_err());
    }

    #[test]
    fn payload_too_short_boundary() {
        let recipient = SigningKey::generate(&mut rand::rng());
        let short = vec![0u8; HEADER_LEN - 1];
        assert!(matches!(
            decrypt(&short, &recipient),
            Err(ProtoError::PayloadTooShort { .. })
        ));
    }
}
