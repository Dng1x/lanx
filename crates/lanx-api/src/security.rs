//! Local gateway security middleware (`ARCHITECTURE.md §6.2`).
//!
//! Enforces:
//! 1. Strict loopback bind unless `allow_non_loopback == true`.
//! 2. `Host` header DNS-rebinding allowlist (`127.0.0.1`, `localhost`, `[::1]`).
//! 3. `Origin` CSRF guard for browser requests + `X-Lanx-Session` validation on mutations & WS upgrades.
//! 4. Optional `X-Lanx-Token` / `Authorization: Bearer` authentication when `require_token == true`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;

use lanx_proto::wire::error_code;
use lanx_proto::{LanxError, RpcError};

use crate::GatewayConfig;

pub const HEADER_LANX_SESSION: &str = "x-lanx-session";
pub const HEADER_LANX_TOKEN: &str = "x-lanx-token";

/// Runtime security policy shared by the Axum middleware layer.
#[derive(Clone, Debug)]
pub struct SecurityState {
    pub bind_addr: SocketAddr,
    pub session_token: String,
    pub require_token: bool,
    pub api_token: Option<String>,
    pub allow_non_loopback: bool,
}

impl SecurityState {
    pub fn from_config(config: &GatewayConfig, session_token: String) -> Self {
        Self {
            bind_addr: config.bind_addr,
            session_token,
            require_token: config.require_token,
            api_token: config.api_token.clone(),
            allow_non_loopback: config.allow_non_loopback,
        }
    }
}

/// Validates that the configured bind address respects loopback-only defaults.
pub fn validate_bind_config(config: &GatewayConfig) -> Result<(), LanxError> {
    if !config.allow_non_loopback && !config.bind_addr.ip().is_loopback() {
        return Err(LanxError::permission_denied(format!(
            "refusing to bind gateway to non-loopback address {}",
            config.bind_addr
        )));
    }
    Ok(())
}

/// Returns `true` iff `host` is an allowed loopback host header:
/// `127.0.0.1`, `127.0.0.1:<port>`, `localhost`, `localhost:<port>`, `[::1]`, `[::1]:<port>`.
pub fn is_allowed_loopback_host(host: &str) -> bool {
    if host.is_empty() || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }

    // Bracketed IPv6 loopback: `[::1]` or `[::1]:<port>`
    if let Some(rest) = host.strip_prefix("[::1]") {
        return match rest {
            "" => true,
            _ => rest
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.parse::<u16>().is_ok()),
        };
    }

    // Split optional `:port` (reject multiple colons / malformed IPv6)
    let (hostname, port_opt) = match host.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host, None),
    };

    if let Some(port) = port_opt {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return false;
        }
    }

    hostname == "127.0.0.1" || hostname.eq_ignore_ascii_case("localhost")
}

/// Returns `true` iff `origin` is a same-origin loopback HTTP origin (`http://127.0.0.1[:port]`,
/// `http://localhost[:port]`, `http://[::1][:port]`).
pub fn is_allowed_loopback_origin(origin: &str) -> bool {
    if origin.len() < 7 {
        return false;
    }
    let (scheme, rest) = origin.split_at(7);
    if !scheme.eq_ignore_ascii_case("http://") {
        return false;
    }
    is_allowed_loopback_host(rest)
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

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn is_websocket_request(req: &Request<Body>) -> bool {
    if req.uri().path() == "/api/v1/ws" {
        return true;
    }
    req.headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn is_static_ui_request(req: &Request<Body>) -> bool {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return false;
    }
    let path = req.uri().path();
    path == "/" || path.starts_with("/assets/")
}

fn extract_query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn has_valid_session(req: &Request<Body>, expected_session: &str, allow_query_param: bool) -> bool {
    if let Some(val) = req
        .headers()
        .get(HEADER_LANX_SESSION)
        .and_then(|v| v.to_str().ok())
    {
        if constant_time_eq(val.as_bytes(), expected_session.as_bytes()) {
            return true;
        }
    }
    if allow_query_param {
        if let Some(qval) = extract_query_param(req.uri().query(), "session") {
            if constant_time_eq(qval.as_bytes(), expected_session.as_bytes()) {
                return true;
            }
        }
    }
    false
}

fn has_valid_api_token(req: &Request<Body>, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return false;
    };
    if let Some(val) = req
        .headers()
        .get(HEADER_LANX_TOKEN)
        .and_then(|v| v.to_str().ok())
    {
        if constant_time_eq(val.as_bytes(), expected.as_bytes()) {
            return true;
        }
    }
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(bearer) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            if constant_time_eq(bearer.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    false
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let body = RpcError::new(error_code::PERMISSION_DENIED, message);
    (status, Json(body)).into_response()
}

/// Axum middleware enforcing DNS-rebinding protection, CSRF checks, and optional API token auth.
pub async fn security_middleware(
    State(sec): State<Arc<SecurityState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // 1. Host header DNS-rebinding guard.
    let host_headers: Vec<_> = req.headers().get_all(header::HOST).iter().collect();
    if host_headers.len() > 1 {
        return error_response(
            StatusCode::FORBIDDEN,
            "multiple Host headers are not allowed",
        );
    }
    if let Some(host_val) = host_headers.first() {
        let Ok(host_str) = host_val.to_str() else {
            return error_response(StatusCode::FORBIDDEN, "invalid non-ASCII Host header");
        };
        if !sec.allow_non_loopback && !is_allowed_loopback_host(host_str) {
            return error_response(
                StatusCode::FORBIDDEN,
                format!("Host '{host_str}' is forbidden by loopback DNS-rebinding guard"),
            );
        }
    }

    // 2. Origin header CSRF guard (browsers always include Origin on cross-origin and mutating requests).
    let origin_headers: Vec<_> = req.headers().get_all(header::ORIGIN).iter().collect();
    if origin_headers.len() > 1 {
        return error_response(
            StatusCode::FORBIDDEN,
            "multiple Origin headers are not allowed",
        );
    }
    if let Some(origin_val) = origin_headers.first() {
        let Ok(origin_str) = origin_val.to_str() else {
            return error_response(StatusCode::FORBIDDEN, "invalid non-ASCII Origin header");
        };
        if !sec.allow_non_loopback && !is_allowed_loopback_origin(origin_str) {
            return error_response(
                StatusCode::FORBIDDEN,
                format!("cross-origin request from '{origin_str}' is forbidden"),
            );
        }

        // Mutating browser requests must present the per-boot X-Lanx-Session token.
        if is_mutating_method(req.method()) && !has_valid_session(&req, &sec.session_token, false) {
            return error_response(
                StatusCode::FORBIDDEN,
                "browser mutating request requires valid X-Lanx-Session header",
            );
        }

        // Browser WebSocket upgrades must present X-Lanx-Session header or ?session=<token>.
        if is_websocket_request(&req) && !has_valid_session(&req, &sec.session_token, true) {
            return error_response(
                StatusCode::FORBIDDEN,
                "browser WebSocket upgrade requires valid session token",
            );
        }
    }

    // 3. Optional X-Lanx-Token / Bearer token gate when `require_token == true`.
    if sec.require_token && !is_static_ui_request(&req) {
        let is_ws = is_websocket_request(&req);
        let session_ok = has_valid_session(&req, &sec.session_token, is_ws);
        let token_ok = has_valid_api_token(&req, sec.api_token.as_deref());
        if !session_ok && !token_ok {
            return error_response(
                StatusCode::UNAUTHORIZED,
                "missing or invalid X-Lanx-Token / Authorization Bearer token",
            );
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    resp
}
