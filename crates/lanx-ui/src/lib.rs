//! Embedded zero-build Vanilla ES2022 Web UI served directly by `lanx-api`.

use axum::extract::Path;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use rust_embed::RustEmbed;

/// Static UI assets embedded at compile time from `crates/lanx-ui/assets/`.
#[derive(RustEmbed)]
#[folder = "assets/"]
pub struct UiAssets;

fn content_type_for_path(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8".to_string()
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8".to_string()
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html; charset=utf-8".to_string()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_string()
    } else if lower.ends_with(".ico") {
        "image/x-icon".to_string()
    } else if lower.ends_with(".png") {
        "image/png".to_string()
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8".to_string()
    } else {
        mime_guess::from_path(path)
            .first_or_octet_stream()
            .to_string()
    }
}

/// Renders `index.html` with the per-boot CSRF session token injected into its meta tag.
pub fn render_index_html(session_token: &str) -> Response {
    let html_body = if let Some(dev_dir) = std::env::var_os("LANX_UI_DEV_DIR") {
        let p = std::path::PathBuf::from(dev_dir).join("index.html");
        std::fs::read_to_string(p).ok()
    } else {
        None
    }
    .or_else(|| {
        UiAssets::get("index.html")
            .map(|file| String::from_utf8_lossy(file.data.as_ref()).into_owned())
    });

    match html_body {
        Some(raw) => {
            let mut resp = Html(raw.replace("__LANX_SESSION_TOKEN__", session_token)).into_response();
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, max-age=0"),
            );
            resp
        }
        None => (StatusCode::NOT_FOUND, "index.html not embedded").into_response(),
    }
}

/// Serves an asset under `/assets/{*path}` (supports live disk override via `LANX_UI_DEV_DIR`).
pub async fn serve_asset(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() || clean.contains("..") || clean.contains('\\') {
        return (StatusCode::BAD_REQUEST, "invalid asset path").into_response();
    }

    if let Some(dev_dir) = std::env::var_os("LANX_UI_DEV_DIR") {
        let candidate = std::path::PathBuf::from(dev_dir).join(clean);
        if let Ok(bytes) = std::fs::read(&candidate) {
            let mime = content_type_for_path(clean);
            return (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "no-cache".to_string()),
                ],
                bytes,
            )
                .into_response();
        }
    }

    match UiAssets::get(clean) {
        Some(file) => {
            let mime = content_type_for_path(clean);
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "public, max-age=300".to_string()),
                ],
                file.data.into_owned(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "asset not found").into_response(),
    }
}

/// Builds an Axum router serving `/`, `/favicon.ico`, and `/assets/*path`.
pub fn ui_router(session_token: String) -> Router {
    let tok = session_token;
    Router::new()
        .route(
            "/",
            get(move || {
                let t = tok.clone();
                async move { render_index_html(&t) }
            }),
        )
        .route(
            "/favicon.ico",
            get(|| async { serve_asset(Path("favicon.ico".to_string())).await }),
        )
        .route("/assets/*path", get(serve_asset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn serves_index_with_injected_session_token_and_embedded_assets() {
        let token = "test-session-token-999";
        let app = ui_router(token.to_string());

        // 1. GET /
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ct.contains("text/html"));
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains(token));
        assert!(!html.contains("__LANX_SESSION_TOKEN__"));
        assert!(html.contains("/assets/styles.css"));
        assert!(html.contains("/assets/app.js"));

        // 2. GET /assets/styles.css
        let css_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/styles.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(css_resp.status(), StatusCode::OK);
        assert!(css_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/css"));

        // 3. GET /assets/app.js, topology.js, curves.js
        for js_path in ["/assets/app.js", "/assets/topology.js", "/assets/curves.js"] {
            let js_resp = app
                .clone()
                .oneshot(Request::builder().uri(js_path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(js_resp.status(), StatusCode::OK, "asset {js_path} missing");
            let js_ct = js_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                js_ct.contains("javascript"),
                "unexpected MIME {js_ct} for {js_path}"
            );
        }

        // 4. Path traversal rejected
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/..%2Fsecret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(bad.status() == StatusCode::BAD_REQUEST || bad.status() == StatusCode::NOT_FOUND);
    }
}
