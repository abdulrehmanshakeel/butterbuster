use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::error::CoreError;

const VAULT_MAGIC: &[u8; 4] = b"BBV1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + SALT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;

// OWASP-aligned Argon2id parameters: 19 MiB RAM, 2 passes, 1 lane.
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

fn derive_vault_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if passphrase.is_empty() {
        return Err(CoreError::VaultError("vault passphrase cannot be empty"));
    }
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(32))
        .map_err(|_| CoreError::VaultError("invalid Argon2id parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|_| CoreError::VaultError("Argon2id key derivation failed"))?;
    Ok(key)
}

/// Encrypts opaque vault bytes (e.g., serialized bookmarks) using Argon2id + AES-256-GCM.
///
/// Output format (`BBV1`): `4B magic || 16B CSPRNG salt || 12B CSPRNG nonce || ciphertext+tag`.
pub fn seal_vault(passphrase: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| CoreError::VaultError("CSPRNG salt failed"))?;
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|_| CoreError::VaultError("CSPRNG nonce failed"))?;

    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|_| CoreError::VaultError("invalid AES-256-GCM key"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);

    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &out[..HEADER_LEN],
            },
        )
        .map_err(|_| CoreError::VaultError("AES-256-GCM encryption failed"))?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates a `BBV1` vault payload, returning zeroize-on-drop plaintext bytes.
pub fn open_vault(passphrase: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if sealed.len() < HEADER_LEN + TAG_LEN {
        return Err(CoreError::VaultError("sealed vault payload too short"));
    }
    if &sealed[0..4] != VAULT_MAGIC {
        return Err(CoreError::VaultError("invalid vault format magic"));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&sealed[4..4 + SALT_LEN]);
    let nonce_bytes = &sealed[4 + SALT_LEN..HEADER_LEN];
    let aad = &sealed[..HEADER_LEN];
    let ciphertext = &sealed[HEADER_LEN..];

    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|_| CoreError::VaultError("invalid AES-256-GCM key"))?;

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CoreError::VaultError("vault authentication or passphrase failed"))?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_opens_opaque_vault_bytes() {
        let bookmarks = br#"[{"url":"https://example.com","title":"Example"}]"#;
        let sealed = seal_vault(b"correct-horse-battery-staple", bookmarks).unwrap();
        assert_eq!(&sealed[0..4], b"BBV1");
        assert_ne!(&sealed[HEADER_LEN..], bookmarks);

        let opened = open_vault(b"correct-horse-battery-staple", &sealed).unwrap();
        assert_eq!(opened.as_slice(), bookmarks);
    }

    #[test]
    fn rejects_wrong_passphrase_and_tampered_ciphertext() {
        let sealed = seal_vault(b"secret-pass", b"sensitive-bookmarks").unwrap();
        assert!(matches!(
            open_vault(b"wrong-pass", &sealed),
            Err(CoreError::VaultError(_))
        ));

        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            open_vault(b"secret-pass", &tampered),
            Err(CoreError::VaultError(_))
        ));

        // Header/AAD tampering must also fail GCM verification
        let mut aad_tampered = sealed;
        aad_tampered[5] ^= 0x01;
        assert!(matches!(
            open_vault(b"secret-pass", &aad_tampered),
            Err(CoreError::VaultError(_))
        ));
    }

    #[test]
    fn rejects_empty_passphrase() {
        assert!(matches!(
            seal_vault(b"", b"data"),
            Err(CoreError::VaultError(_))
        ));
    }
}
