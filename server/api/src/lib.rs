use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use butterbuster_core::{format_account_code, generate_account_code};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_DEVICES_PER_ACCOUNT: usize = 5;

#[derive(Debug, Clone, Default)]
struct AccountRecord {
    pro_expires_at: u64,
    device_pubkeys: Vec<String>,
}

#[derive(Clone)]
pub struct ApiState {
    accounts: Arc<RwLock<HashMap<[u8; 32], AccountRecord>>>,
    webhook_secret: Arc<String>,
}

impl ApiState {
    pub fn new(webhook_secret: impl Into<String>) -> Self {
        Self {
            accounts: Arc::new(RwLock::new(HashMap::new())),
            webhook_secret: Arc::new(webhook_secret.into()),
        }
    }
}

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/account/create", post(create_account))
        .route("/v1/account/status", post(account_status))
        .route("/v1/device/register", post(register_device))
        .route("/v1/webhooks/play", post(webhook_activate))
        .route("/v1/webhooks/stripe", post(webhook_activate))
        .with_state(state)
}

#[derive(Serialize)]
pub struct CreateAccountResponse {
    pub account_code: String,
    pub pro_active: bool,
}

#[derive(Deserialize)]
pub struct AccountCodeRequest {
    pub account_code: String,
}

#[derive(Serialize)]
pub struct AccountStatusResponse {
    pub pro_active: bool,
    pub expires_at: u64,
    pub device_count: usize,
    pub max_devices: usize,
}

#[derive(Deserialize)]
pub struct DeviceRegisterRequest {
    pub account_code: String,
    pub device_pubkey: String,
}

#[derive(Serialize)]
pub struct DeviceRegisterResponse {
    pub registered: bool,
    pub device_count: usize,
    pub max_devices: usize,
}

#[derive(Deserialize)]
pub struct WebhookActivateRequest {
    pub account_code: String,
    pub duration_days: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hash_code(formatted: &str) -> [u8; 32] {
    Sha256::digest(formatted.as_bytes()).into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn create_account(
    State(state): State<ApiState>,
) -> Result<Json<CreateAccountResponse>, StatusCode> {
    let code = generate_account_code().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let key = hash_code(&code);
    let mut guard = state
        .accounts
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    guard.insert(key, AccountRecord::default());
    Ok(Json(CreateAccountResponse {
        account_code: code.to_string(),
        pro_active: false,
    }))
}

async fn account_status(
    State(state): State<ApiState>,
    Json(req): Json<AccountCodeRequest>,
) -> Result<Json<AccountStatusResponse>, StatusCode> {
    let formatted = format_account_code(&req.account_code).map_err(|_| StatusCode::BAD_REQUEST)?;
    let key = hash_code(&formatted);
    let guard = state
        .accounts
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rec = guard.get(&key).ok_or(StatusCode::NOT_FOUND)?;
    let pro_active = rec.pro_expires_at > now_unix();
    Ok(Json(AccountStatusResponse {
        pro_active,
        expires_at: rec.pro_expires_at,
        device_count: rec.device_pubkeys.len(),
        max_devices: MAX_DEVICES_PER_ACCOUNT,
    }))
}

async fn register_device(
    State(state): State<ApiState>,
    Json(req): Json<DeviceRegisterRequest>,
) -> Result<Json<DeviceRegisterResponse>, StatusCode> {
    let formatted = format_account_code(&req.account_code).map_err(|_| StatusCode::BAD_REQUEST)?;
    let pubkey = req.device_pubkey.trim();
    if pubkey.is_empty() || pubkey.len() > 256 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let key = hash_code(&formatted);
    let mut guard = state
        .accounts
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rec = guard.get_mut(&key).ok_or(StatusCode::NOT_FOUND)?;
    if !rec.device_pubkeys.iter().any(|k| k == pubkey) {
        if rec.device_pubkeys.len() >= MAX_DEVICES_PER_ACCOUNT {
            return Err(StatusCode::CONFLICT);
        }
        rec.device_pubkeys.push(pubkey.to_string());
    }
    Ok(Json(DeviceRegisterResponse {
        registered: true,
        device_count: rec.device_pubkeys.len(),
        max_devices: MAX_DEVICES_PER_ACCOUNT,
    }))
}

async fn webhook_activate(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<WebhookActivateRequest>,
) -> Result<Json<AccountStatusResponse>, StatusCode> {
    let supplied = headers
        .get("x-webhook-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(supplied.as_bytes(), state.webhook_secret.as_bytes()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let formatted = format_account_code(&req.account_code).map_err(|_| StatusCode::BAD_REQUEST)?;
    let key = hash_code(&formatted);
    let mut guard = state
        .accounts
        .write()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rec = guard.entry(key).or_default();
    let now = now_unix();
    let base = rec.pro_expires_at.max(now);
    rec.pro_expires_at = base.saturating_add(req.duration_days.saturating_mul(86_400));
    Ok(Json(AccountStatusResponse {
        pro_active: rec.pro_expires_at > now,
        expires_at: rec.pro_expires_at,
        device_count: rec.device_pubkeys.len(),
        max_devices: MAX_DEVICES_PER_ACCOUNT,
    }))
}
