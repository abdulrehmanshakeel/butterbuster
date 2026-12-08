use std::time::Duration;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::blocker::updater::{parse_https_url, UpdateTransport};
use crate::control::{constant_time_eq, json_get_string};
use crate::error::CoreError;
use crate::kill_switch::KillSwitch;

/// Default pinned ButterBuster release-signing Ed25519 public key (placeholder until key ceremony).
pub const DEFAULT_UPDATE_PUBKEY: [u8; 32] = [
    0x3b, 0x6a, 0x27, 0xbc, 0xce, 0xb6, 0xa4, 0x2d, 0x62, 0xa3, 0xa8, 0xd0, 0x2a, 0x6f, 0x0d, 0x73,
    0x65, 0x32, 0x15, 0x77, 0x1d, 0xe2, 0x43, 0xa6, 0x3a, 0xc0, 0x48, 0xa1, 0x8b, 0x59, 0xda, 0x29,
];

/// Parsed signed update manifest (`latest.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub notes: String,
}

/// Result of checking for updates against a signed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub update_available: bool,
    pub manifest: UpdateManifest,
}

/// Verifies an Ed25519 hex signature (128 hex chars) over `manifest_json` using `pubkey_bytes`,
/// then parses and validates the HTTPS download URL and 64-hex-char SHA-256 digest.
pub fn verify_manifest_signature(
    manifest_json: &str,
    signature_hex: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<UpdateManifest, CoreError> {
    let sig_bytes = decode_hex(signature_hex.trim())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CoreError::InvalidProxyRequest("Ed25519 signature must be 64 bytes"))?;
    let key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|_| CoreError::InvalidProxyRequest("invalid Ed25519 public key"))?;
    let sig = Signature::from_bytes(&sig_arr);
    key.verify(manifest_json.as_bytes(), &sig)
        .map_err(|_| CoreError::InvalidProxyRequest("update manifest signature invalid"))?;

    let version = json_get_string(manifest_json, "version")
        .filter(|v| !v.trim().is_empty())
        .ok_or(CoreError::InvalidProxyRequest("missing manifest version"))?;
    let url = json_get_string(manifest_json, "url")
        .filter(|u| u.starts_with("https://"))
        .ok_or(CoreError::InvalidProxyRequest(
            "manifest url must use https://",
        ))?;
    let sha256 = json_get_string(manifest_json, "sha256")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(CoreError::InvalidProxyRequest(
            "manifest sha256 must be 64 hex chars",
        ))?
        .to_ascii_lowercase();
    let notes = json_get_string(manifest_json, "notes").unwrap_or_default();

    Ok(UpdateManifest {
        version,
        url,
        sha256,
        notes,
    })
}

/// Verifies `payload` bytes match `expected_hex` SHA-256 in constant time.
pub fn verify_payload_sha256(payload: &[u8], expected_hex: &str) -> Result<(), CoreError> {
    let clean = expected_hex.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidProxyRequest("invalid expected sha256"));
    }
    let digest = Sha256::digest(payload);
    let actual_hex = encode_hex(&digest);
    if !constant_time_eq(actual_hex.as_bytes(), clean.as_bytes()) {
        return Err(CoreError::InvalidProxyRequest("update SHA-256 mismatch"));
    }
    Ok(())
}

/// Fetches `manifest_url` + `sig_url` over `transport` (zero machine IDs/UUIDs, fail-closed on
/// `kill_switch`), verifies the Ed25519 signature, and compares against `current_version`.
pub async fn fetch_and_verify_update(
    transport: &dyn UpdateTransport,
    kill_switch: &KillSwitch,
    manifest_url: &str,
    sig_url: &str,
    pubkey_bytes: &[u8; 32],
    current_version: &str,
    timeout: Duration,
) -> Result<UpdateCheckResult, CoreError> {
    kill_switch.check()?;
    let m_parsed = parse_https_url(manifest_url)?;
    let s_parsed = parse_https_url(sig_url)?;

    let manifest_json = transport
        .fetch_https(m_parsed.host, m_parsed.port, m_parsed.path, timeout)
        .await?;
    let sig_hex = transport
        .fetch_https(s_parsed.host, s_parsed.port, s_parsed.path, timeout)
        .await?;

    let manifest = verify_manifest_signature(&manifest_json, &sig_hex, pubkey_bytes)?;
    let update_available = manifest.version.trim() != current_version.trim();
    Ok(UpdateCheckResult {
        update_available,
        manifest,
    })
}

fn decode_hex(raw: &str) -> Result<Vec<u8>, CoreError> {
    if !raw.len().is_multiple_of(2) {
        return Err(CoreError::InvalidProxyRequest("odd hex length"));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreError::InvalidProxyRequest("invalid hex character")),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::doh::BoxFuture;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_keypair() -> (SigningKey, [u8; 32]) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    #[test]
    fn verifies_valid_ed25519_manifest_and_rejects_tampered_or_invalid_sig() {
        let (sk, pk) = test_keypair();
        let payload = b"installer-bytes";
        let payload_hash = encode_hex(&Sha256::digest(payload));
        let manifest = format!(
            "{{\"version\":\"1.0.1\",\"url\":\"https://releases.butterbuster.net/setup.exe\",\"sha256\":\"{payload_hash}\",\"notes\":\"Security fix\"}}"
        );
        let sig_hex = encode_hex(&sk.sign(manifest.as_bytes()).to_bytes());

        let parsed = verify_manifest_signature(&manifest, &sig_hex, &pk).unwrap();
        assert_eq!(parsed.version, "1.0.1");
        assert!(verify_payload_sha256(payload, &parsed.sha256).is_ok());

        // Tampered manifest must fail
        let tampered = manifest.replace("1.0.1", "9.9.9");
        assert!(verify_manifest_signature(&tampered, &sig_hex, &pk).is_err());

        // Tampered payload must fail SHA-256
        assert!(verify_payload_sha256(b"evil-bytes", &parsed.sha256).is_err());
    }

    #[tokio::test]
    async fn fetch_and_verify_update_respects_kill_switch_and_verifies_remote() {
        let (sk, pk) = test_keypair();
        let hash = encode_hex(&Sha256::digest(b"ok"));
        let manifest = format!(
            "{{\"version\":\"1.1.0\",\"url\":\"https://releases.butterbuster.net/bb.exe\",\"sha256\":\"{hash}\"}}"
        );
        let sig = encode_hex(&sk.sign(manifest.as_bytes()).to_bytes());

        struct StubTransport(String, String);
        impl UpdateTransport for StubTransport {
            fn fetch_https<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                path: &'a str,
                _timeout: Duration,
            ) -> BoxFuture<'a, Result<String, CoreError>> {
                let body = if path.ends_with(".sig") {
                    self.1.clone()
                } else {
                    self.0.clone()
                };
                Box::pin(async move { Ok(body) })
            }
        }

        let ks = KillSwitch::new();
        let t = StubTransport(manifest, sig);
        let res = fetch_and_verify_update(
            &t,
            &ks,
            "https://releases.butterbuster.net/latest.json",
            "https://releases.butterbuster.net/latest.json.sig",
            &pk,
            "0.1.0",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(res.update_available);
        assert_eq!(res.manifest.version, "1.1.0");

        ks.engage();
        let blocked = fetch_and_verify_update(
            &t,
            &ks,
            "https://releases.butterbuster.net/latest.json",
            "https://releases.butterbuster.net/latest.json.sig",
            &pk,
            "0.1.0",
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(blocked, Err(CoreError::KillSwitchEngaged)));
    }
}
