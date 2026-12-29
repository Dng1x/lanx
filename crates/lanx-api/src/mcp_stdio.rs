//! MCP stdio JSON-RPC proxy (`lanx mcp`) forwarding newline-delimited JSON-RPC from `stdin`
//! over pure-Rust `hyper` HTTP/1.1 to `http://<api_addr>/mcp` and writing clean JSON-RPC lines to `stdout`.

use std::net::SocketAddr;

use bytes::Bytes;
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use lanx_proto::LanxError;

use crate::mcp_http::HEADER_MCP_SESSION_ID;
use crate::security::HEADER_LANX_TOKEN;

/// Runs the newline-delimited JSON-RPC stdio proxy (`lanx mcp`) forwarding to `http://<api_addr>/mcp`.
/// Reads `LANX_API_TOKEN` from the environment if set.
pub async fn run_mcp_stdio_proxy(api_addr: SocketAddr) -> Result<(), LanxError> {
    let token = std::env::var("LANX_API_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    run_mcp_stdio_proxy_with_token(api_addr, token).await
}

/// Runs the newline-delimited JSON-RPC stdio proxy with an explicit optional `X-Lanx-Token`.
pub async fn run_mcp_stdio_proxy_with_token(
    api_addr: SocketAddr,
    api_token: Option<String>,
) -> Result<(), LanxError> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    run_mcp_stdio_proxy_io(api_addr, api_token, stdin, stdout).await
}

/// Generic stdio proxy runner accepting arbitrary async `reader`/`writer` streams (used in unit tests).
///
/// Guarantees zero non-JSON-RPC log pollution on `writer`.
pub async fn run_mcp_stdio_proxy_io<R, W>(
    api_addr: SocketAddr,
    api_token: Option<String>,
    mut reader: R,
    mut writer: W,
) -> Result<(), LanxError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let endpoint = format!("http://{api_addr}/mcp");
    let host_header = api_addr.to_string();

    let mut mcp_session_id: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let request_id = serde_json::from_str::<Value>(trimmed)
            .ok()
            .and_then(|v| v.get("id").cloned());

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(&endpoint)
            .header(header::HOST, &host_header)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");

        if let Some(tok) = api_token.as_deref() {
            req_builder = req_builder.header(HEADER_LANX_TOKEN, tok);
        }
        if let Some(sid) = mcp_session_id.as_deref() {
            req_builder = req_builder.header(HEADER_MCP_SESSION_ID, sid);
        }

        let http_req = req_builder
            .body(Full::new(Bytes::copy_from_slice(trimmed.as_bytes())))
            .map_err(|e| LanxError::Other(format!("failed to construct MCP HTTP request: {e}")))?;

        match client.request(http_req).await {
            Ok(resp) => {
                let status = resp.status();
                if let Some(sid) = resp
                    .headers()
                    .get(HEADER_MCP_SESSION_ID)
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| !s.trim().is_empty())
                {
                    mcp_session_id = Some(sid.to_string());
                }

                let collected = resp
                    .into_body()
                    .collect()
                    .await
                    .map_err(|e| LanxError::Other(format!("failed reading MCP HTTP response: {e}")))?;
                let bytes = collected.to_bytes();

                // Notifications return 202 Accepted with empty body; emit nothing to stdout.
                if status == StatusCode::ACCEPTED || bytes.is_empty() {
                    continue;
                }

                // Ensure strict single-line NDJSON output on stdout.
                let out_line = match serde_json::from_slice::<Value>(&bytes) {
                    Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_string()),
                    Err(_) => String::from_utf8_lossy(&bytes)
                        .replace('\r', "")
                        .replace('\n', " "),
                };

                writer.write_all(out_line.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
            Err(err) => {
                // Only write a JSON-RPC error line if the incoming message expected a response (had an `id`).
                if let Some(id) = request_id {
                    let rpc_err = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32000,
                            "message": format!("failed to reach local lanx daemon at {api_addr}: {err}")
                        }
                    });
                    writer.write_all(rpc_err.to_string().as_bytes()).await?;
                    writer.write_all(b"\n").await?;
                    writer.flush().await?;
                }
            }
        }
    }

    Ok(())
}
