//! Ed25519 key generation, domain-separated signing, and offline signature verification.

use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::digest::blake3_hex;
use crate::error::HardgroundError;
use crate::schema::{BundleSignature, VtbBundle};
use crate::splits::canonical_bundle_hash_payload;

/// Domain separation prefix for VTB v1 Ed25519 bundle signatures.
pub const VTB_SIGN_DOMAIN: &[u8] = b"HARDGROUND-VTB-V1\0";

/// Generate a fresh Ed25519 signing key from OS entropy.
pub fn generate_signing_key() -> Result<SigningKey, HardgroundError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| HardgroundError::InvalidSignature(format!("OS RNG failure: {e}")))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Parse a 32-byte Ed25519 secret key from 64-char hex.
pub fn signing_key_from_hex(secret_hex: &str) -> Result<SigningKey, HardgroundError> {
    let bytes = hex::decode(secret_hex.trim())
        .map_err(|e| HardgroundError::InvalidSignature(format!("invalid secret key hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        HardgroundError::InvalidSignature(format!(
            "expected 32-byte secret key, got {} bytes",
            v.len()
        ))
    })?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Parse a 32-byte Ed25519 public verifying key from 64-char hex.
pub fn verifying_key_from_hex(public_hex: &str) -> Result<VerifyingKey, HardgroundError> {
    let bytes = hex::decode(public_hex.trim())
        .map_err(|e| HardgroundError::InvalidSignature(format!("invalid public key hex: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        HardgroundError::InvalidSignature(format!(
            "expected 32-byte public key, got {} bytes",
            v.len()
        ))
    })?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| HardgroundError::InvalidSignature(format!("invalid Ed25519 key: {e}")))
}

/// Derive a short deterministic key identifier from a verifying key.
pub fn key_id_from_verifying_key(verifying_key: &VerifyingKey) -> String {
    blake3_hex(verifying_key.as_bytes())[..16].to_string()
}

/// Sign `domain || payload` using `signing_key`.
pub fn sign_domain_message(
    signing_key: &SigningKey,
    domain: &[u8],
    payload: &[u8],
) -> BundleSignature {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    let sig: Signature = signing_key.sign(&msg);
    let vk = signing_key.verifying_key();
    BundleSignature {
        algorithm: "ed25519".to_string(),
        key_id: key_id_from_verifying_key(&vk),
        public_key_hex: hex::encode(vk.to_bytes()),
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

/// Verify a `BundleSignature` over `domain || payload`, optionally pinning `expected_pub`.
pub fn verify_domain_message(
    domain: &[u8],
    payload: &[u8],
    signature: &BundleSignature,
    expected_pub: Option<&VerifyingKey>,
) -> Result<(), HardgroundError> {
    if signature.algorithm != "ed25519" {
        return Err(HardgroundError::InvalidSignature(format!(
            "unsupported signature algorithm '{}'",
            signature.algorithm
        )));
    }
    let embedded_vk = verifying_key_from_hex(&signature.public_key_hex)?;
    if let Some(pinned) = expected_pub
        && embedded_vk.as_bytes() != pinned.as_bytes()
    {
        return Err(HardgroundError::InvalidSignature(
            "embedded public key does not match expected verifying key".to_string(),
        ));
    }
    let expected_key_id = key_id_from_verifying_key(&embedded_vk);
    if signature.key_id != expected_key_id {
        return Err(HardgroundError::InvalidSignature(format!(
            "key_id mismatch: expected '{expected_key_id}', got '{}'",
            signature.key_id
        )));
    }

    let sig_bytes = hex::decode(signature.signature_hex.trim())
        .map_err(|e| HardgroundError::InvalidSignature(format!("invalid signature hex: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|v: Vec<u8>| {
        HardgroundError::InvalidSignature(format!(
            "expected 64-byte signature, got {} bytes",
            v.len()
        ))
    })?;
    let sig = Signature::from_bytes(&sig_arr);

    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);

    embedded_vk
        .verify_strict(&msg, &sig)
        .map_err(|e| HardgroundError::InvalidSignature(format!("Ed25519 verify failed: {e}")))
}

/// Sign a `VtbBundle` in-place over its canonical manifest bytes.
pub fn sign_vtb_bundle(
    bundle: &mut VtbBundle,
    signing_key: &SigningKey,
) -> Result<(), HardgroundError> {
    let payload = canonical_bundle_hash_payload(bundle)?;
    bundle.signature = Some(sign_domain_message(signing_key, VTB_SIGN_DOMAIN, &payload));
    Ok(())
}

/// Verify a `VtbBundle`'s Ed25519 signature.
pub fn verify_vtb_bundle_signature(
    bundle: &VtbBundle,
    expected_pub: Option<&VerifyingKey>,
) -> Result<(), HardgroundError> {
    let sig = bundle.signature.as_ref().ok_or_else(|| {
        HardgroundError::InvalidSignature("bundle does not contain an Ed25519 signature".into())
    })?;
    let payload = canonical_bundle_hash_payload(bundle)?;
    verify_domain_message(VTB_SIGN_DOMAIN, &payload, sig, expected_pub)
}

/// Write hex-encoded Ed25519 secret key to `path` with owner-only permissions on Unix.
pub fn write_secret_key_file(signing_key: &SigningKey, path: &Path) -> Result<(), HardgroundError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let hex_key = format!("{}\n", hex::encode(signing_key.to_bytes()));
    fs::write(path, hex_key.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Read hex-encoded Ed25519 secret key from `path`.
pub fn read_secret_key_file(path: &Path) -> Result<SigningKey, HardgroundError> {
    if !path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "signing key file not found: {}",
            path.display()
        )));
    }
    let content = fs::read_to_string(path)?;
    signing_key_from_hex(&content)
}

/// Write hex-encoded Ed25519 public verifying key to `path`.
pub fn write_public_key_file(
    verifying_key: &VerifyingKey,
    path: &Path,
) -> Result<(), HardgroundError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let hex_key = format!("{}\n", hex::encode(verifying_key.to_bytes()));
    fs::write(path, hex_key.as_bytes())?;
    Ok(())
}

/// Read hex-encoded Ed25519 public verifying key from `path`.
pub fn read_public_key_file(path: &Path) -> Result<VerifyingKey, HardgroundError> {
    if !path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "public key file not found: {}",
            path.display()
        )));
    }
    let content = fs::read_to_string(path)?;
    verifying_key_from_hex(&content)
}
