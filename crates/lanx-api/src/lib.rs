//! Local `127.0.0.1:52691` Agent & Web UI Gateway (REST, WebSocket, MCP Streamable HTTP & stdio proxy).

pub mod mcp_http;
pub mod mcp_stdio;
pub mod rest;
pub mod security;
pub mod ws;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::middleware;
use axum::Router;
use tokio::net::TcpListener;

use lanx_proto::{EngineControl, LanxError};

pub use mcp_stdio::{
    run_mcp_stdio_proxy, run_mcp_stdio_proxy_io, run_mcp_stdio_proxy_with_token,
};
pub use rest::{ApiError, AppState, ScreenshotJsonResponse};
pub use security::SecurityState;

/// Configuration for [`GatewayServer`].
#[derive(Clone, Debug)]
pub struct GatewayConfig {
    pub bind_addr: SocketAddr,
    pub require_token: bool,
    pub api_token: Option<String>,
    pub allow_non_loopback: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:52691".parse().expect("valid default addr"),
            require_token: false,
            api_token: None,
            allow_non_loopback: false,
        }
    }
}

/// Running local HTTP/WS/MCP gateway handle.
pub struct GatewayServer {
    local_addr: SocketAddr,
    session_token: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl GatewayServer {
    /// Builds the full Axum router (REST + WebSocket + MCP Streamable HTTP + Embedded Web UI)
    /// wrapped in the local gateway security middleware.
    pub fn build_router(
        engine: Arc<dyn EngineControl>,
        config: GatewayConfig,
        session_token: String,
    ) -> Router {
        let state = AppState {
            engine,
            session_token: session_token.clone(),
        };
        let sec_state = Arc::new(SecurityState::from_config(&config, session_token.clone()));

        Router::new()
            .merge(rest::rest_router(state.clone()))
            .merge(ws::ws_router(state.clone()))
            .merge(mcp_http::mcp_router(state))
            .merge(lanx_ui::ui_router(session_token))
            .layer(middleware::from_fn_with_state(
                sec_state,
                security::security_middleware,
            ))
    }

    /// Binds and serves the local gateway on `config.bind_addr`.
    pub async fn start(
        engine: Arc<dyn EngineControl>,
        config: GatewayConfig,
    ) -> Result<Self, LanxError> {
        security::validate_bind_config(&config)?;

        let session_token = hex::encode(rand::random::<[u8; 16]>());
        let listener = TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let router = Self::build_router(engine, config, session_token.clone());

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            local_addr,
            session_token,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}
