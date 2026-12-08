use std::sync::RwLock;

use zeroize::Zeroizing;

use crate::error::CoreError;

const ACCOUNT_DIGIT_COUNT: usize = 16;

/// Generates a CSPRNG 16-digit anonymous account code formatted as `XXXX-XXXX-XXXX-XXXX`.
pub fn generate_account_code() -> Result<Zeroizing<String>, CoreError> {
    let mut digits = [0u8; ACCOUNT_DIGIT_COUNT];
    let mut idx = 0usize;
    while idx < ACCOUNT_DIGIT_COUNT {
        let mut buf = [0u8; 32];
        getrandom::getrandom(&mut buf).map_err(|_| CoreError::AuthError("CSPRNG failed"))?;
        for b in buf {
            // Rejection sampling avoids modulo bias across 0..=9.
            if b < 250 {
                digits[idx] = b'0' + (b % 10);
                idx += 1;
                if idx == ACCOUNT_DIGIT_COUNT {
                    break;
                }
            }
        }
    }
    if digits.iter().all(|&d| d == b'0') {
        digits[ACCOUNT_DIGIT_COUNT - 1] = b'1';
    }
    let raw = std::str::from_utf8(&digits).map_err(|_| CoreError::AuthError("invalid digits"))?;
    let formatted = format_account_code(raw)?;
    Ok(Zeroizing::new(formatted))
}

/// Validates and formats a 16-digit anonymous account code into `XXXX-XXXX-XXXX-XXXX`.
pub fn format_account_code(raw: &str) -> Result<String, CoreError> {
    let mut digits = String::with_capacity(ACCOUNT_DIGIT_COUNT);
    for ch in raw.chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            continue;
        }
        if !ch.is_ascii_digit() {
            return Err(CoreError::AuthError(
                "account code must contain digits only",
            ));
        }
        digits.push(ch);
    }

    if digits.len() != ACCOUNT_DIGIT_COUNT {
        return Err(CoreError::AuthError("account code must be 16 digits"));
    }
    if digits.bytes().all(|b| b == b'0') {
        return Err(CoreError::AuthError("all-zero account code is invalid"));
    }

    Ok(format!(
        "{}-{}-{}-{}",
        &digits[0..4],
        &digits[4..8],
        &digits[8..12],
        &digits[12..16]
    ))
}

/// Returns `true` if `raw` is a valid 16-digit ButterBuster anonymous account code.
pub fn validate_account_code(raw: &str) -> bool {
    format_account_code(raw).is_ok()
}

struct AuthSession {
    account_code: Zeroizing<String>,
    bearer_token: Zeroizing<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProFeature {
    MultiHopPro,
    Mixnet,
    CloudSandbox,
    FiveDeviceSync,
}

/// RAM-only anonymous account and Pro bearer-token session state.
#[derive(Default)]
pub struct AuthState {
    session: RwLock<Option<AuthSession>>,
    pro_active: std::sync::atomic::AtomicBool,
}

impl AuthState {
    /// Creates an empty unauthenticated session.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_pro(&self) -> bool {
        self.pro_active.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn set_pro(&self, active: bool) {
        self.pro_active
            .store(active, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn require_pro(&self, _feature: ProFeature) -> Result<(), CoreError> {
        if self.is_pro() {
            Ok(())
        } else {
            Err(CoreError::AuthError("Pro subscription required"))
        }
    }

    /// Validates and stores an anonymous 16-digit account code and bearer token in RAM only.
    pub fn set_session(&self, account_code: &str, bearer_token: &str) -> Result<String, CoreError> {
        let formatted = format_account_code(account_code)?;
        let token_trimmed = bearer_token.trim();
        if token_trimmed.is_empty() || token_trimmed.contains('\r') || token_trimmed.contains('\n')
        {
            return Err(CoreError::AuthError("invalid bearer token"));
        }

        let mut guard = self
            .session
            .write()
            .map_err(|_| CoreError::AuthError("auth state lock poisoned"))?;
        *guard = Some(AuthSession {
            account_code: Zeroizing::new(formatted.clone()),
            bearer_token: Zeroizing::new(token_trimmed.to_string()),
        });
        Ok(formatted)
    }

    /// Returns `Bearer <token>` wrapped in `Zeroizing` if authenticated.
    pub fn authorization_header(&self) -> Option<Zeroizing<String>> {
        let guard = self.session.read().ok()?;
        guard
            .as_ref()
            .map(|s| Zeroizing::new(format!("Bearer {}", *s.bearer_token)))
    }

    /// Returns the formatted 16-digit account code if authenticated.
    pub fn account_code(&self) -> Option<String> {
        let guard = self.session.read().ok()?;
        guard.as_ref().map(|s| (*s.account_code).clone())
    }

    /// Returns `true` when an active anonymous bearer session is loaded in RAM.
    pub fn is_authenticated(&self) -> bool {
        self.session.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Zeroizes and clears the in-memory account code and bearer token.
    pub fn clear(&self) {
        self.set_pro(false);
        if let Ok(mut guard) = self.session.write() {
            *guard = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_formats_and_validates_16_digit_account_codes() {
        let code = generate_account_code().unwrap();
        assert_eq!(code.len(), 19);
        assert!(validate_account_code(&code));

        assert_eq!(
            format_account_code("1234 5678-9012 3456").unwrap(),
            "1234-5678-9012-3456"
        );
        assert!(!validate_account_code("1234-5678"));
        assert!(!validate_account_code("0000-0000-0000-0000"));
        assert!(!validate_account_code("abcd-efgh-ijkl-mnop"));
    }

    #[test]
    fn manages_bearer_session_and_clears_on_shred() {
        let auth = AuthState::new();
        assert!(!auth.is_authenticated());

        let formatted = auth
            .set_session("1111222233334444", "bb_tok_secret")
            .unwrap();
        assert_eq!(formatted, "1111-2222-3333-4444");
        assert!(auth.is_authenticated());
        assert_eq!(
            auth.authorization_header().as_deref().map(String::as_str),
            Some("Bearer bb_tok_secret")
        );

        // Header injection must be rejected
        assert!(auth
            .set_session("1111222233334444", "bad\r\ntoken")
            .is_err());

        auth.clear();
        assert!(!auth.is_authenticated());
        assert!(auth.authorization_header().is_none());
    }
}
