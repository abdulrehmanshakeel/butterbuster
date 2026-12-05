use std::fmt;
use std::io;

use crate::blocker::BlockCategory;

/// Errors returned by `butterbuster-core` proxy, DoH, blocker, and kill-switch subsystems.
#[derive(Debug)]
pub enum CoreError {
    /// Outbound traffic blocked because the fail-closed kill switch is engaged.
    KillSwitchEngaged,
    /// Outbound domain blocked by the privacy/ad/malware blocklist.
    BlockedDomain(BlockCategory),
    /// Invalid or malformed compressed blocklist payload or remote update.
    BlocklistError(&'static str),
    /// DoH resolution failed or returned no usable IP records (fail-closed; no OS DNS fallback).
    DnsFailed(&'static str),
    /// Malformed DNS wire-format message or invalid domain label.
    InvalidDnsPacket(&'static str),
    /// Malformed or disallowed proxy request (e.g. non-CONNECT HTTP or unsupported SOCKS command).
    InvalidProxyRequest(&'static str),
    /// Requested SOCKS5/proxy command is explicitly blocked (e.g. UDP ASSOCIATE).
    UnsupportedCommand(&'static str),
    /// Vault encryption/decryption or format validation error.
    VaultError(&'static str),
    /// Anonymous account code or bearer-token validation error.
    AuthError(&'static str),
    /// Upstream or local I/O error.
    Io(io::Error),
    /// Operation timed out.
    Timeout(&'static str),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KillSwitchEngaged => write!(f, "kill switch engaged: outbound traffic blocked"),
            Self::BlockedDomain(cat) => write!(f, "domain blocked by {cat:?} filter"),
            Self::BlocklistError(msg) => write!(f, "blocklist error: {msg}"),
            Self::DnsFailed(msg) => write!(f, "DoH resolution failed (fail-closed): {msg}"),
            Self::InvalidDnsPacket(msg) => write!(f, "invalid DNS packet: {msg}"),
            Self::InvalidProxyRequest(msg) => write!(f, "invalid proxy request: {msg}"),
            Self::UnsupportedCommand(msg) => write!(f, "unsupported proxy command: {msg}"),
            Self::VaultError(msg) => write!(f, "vault error: {msg}"),
            Self::AuthError(msg) => write!(f, "auth error: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Timeout(op) => write!(f, "operation timed out: {op}"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for CoreError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
