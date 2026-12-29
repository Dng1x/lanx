//! Console entrypoint for `lanx` commands and the foreground daemon.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use lanx::autostart::{self, AutostartStatus};
use lanx::daemon::{non_empty_token, resolve_default_config_path, run_daemon};
use lanx::logging::env_filter;
use lanx_proto::rpc::{
    ClipboardAction as RpcClipboardAction, ClipboardApiFormat, ClipboardRequest, ClipboardResponse,
    ExecRequest, ExecResult, GetConfigResponse, ListDevicesResponse, PatchConfigRequest,
    PatchConfigResponse, SendFileRequest, SendFileResponse,
};
use lanx_proto::{LanxConfig, RpcError};

#[derive(Parser, Debug)]
#[command(
    name = "lanx",
    version,
    about = "Self-hosted cross-platform LAN device mesh & Agent gateway"
)]
struct Cli {
    /// Path to config.toml (defaults to ./lanx.toml if present, otherwise platform config dir)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Local daemon gateway address for CLI subcommands & `lanx mcp`
    #[arg(long, global = true, env = "LANX_API_ADDR", default_value = "127.0.0.1:52691")]
    api_addr: SocketAddr,

    /// Optional API token sent via X-Lanx-Token (or used by `lanx up` when local_api_require_token = true)
    #[arg(long, global = true, env = "LANX_API_TOKEN")]
    token: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize a new config.toml with a freshly generated 256-bit cluster_key
    Init {
        /// Overwrite an existing config file if present
        #[arg(long)]
        force: bool,
        /// Optional friendly device name override
        #[arg(long)]
        device_name: Option<String>,
    },
    /// Start the lanx LAN mesh daemon, embedded Web UI, and local Agent MCP gateway
    #[command(alias = "daemon")]
    Up,
    /// Manage Windows login startup for the lanx tray daemon
    Autostart {
        #[command(subcommand)]
        action: AutostartCommand,
    },
    /// Run the MCP stdio JSON-RPC bridge connected to the local lanx daemon
    Mcp,
    /// List local and connected LAN devices
    Devices {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
        /// Include disconnected cached peers
        #[arg(long)]
        all: bool,
    },
    /// Send a file or directory to a peer device (zero-approval streaming)
    Send {
        /// Target device ('self', node_id, device_name, or unique platform)
        target: String,
        /// File or directory path on source device
        path: PathBuf,
        /// Source device (defaults to 'self')
        #[arg(long, default_value = "self")]
        source: String,
        /// Optional relative subdirectory inside target download_dir
        #[arg(long)]
        dest_subpath: Option<String>,
        /// Return immediately without waiting for transfer completion
        #[arg(long)]
        no_wait: bool,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Read or write clipboard on a device
    Clip {
        /// Target device ('self', node_id, device_name, or unique platform)
        #[arg(long, default_value = "self")]
        device: String,
        #[command(subcommand)]
        action: ClipCommand,
    },
    /// Execute a command on a device and mirror stdout/stderr/exit code
    Exec {
        /// Target device ('self', node_id, device_name, or unique platform)
        target: String,
        /// Shell command string (or executable path when --arg is provided)
        cmd: String,
        /// Optional direct arguments (disables shell interpolation)
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Working directory on target device
        #[arg(long)]
        cwd: Option<String>,
        /// Command timeout in milliseconds
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        /// Output raw JSON instead of mirrored stdout/stderr
        #[arg(long)]
        json: bool,
    },
    /// Inspect or hot-reload patch live configuration on a device
    Config {
        /// Target device ('self', node_id, device_name, or unique platform)
        #[arg(long, default_value = "self")]
        device: String,
        #[command(subcommand)]
        action: ConfigCommand,
    },
}

#[derive(Subcommand, Debug)]
enum AutostartCommand {
    /// Start lanx-tray automatically when the current user signs in
    Enable {
        /// Tray executable path (defaults to lanx-tray.exe beside lanx.exe)
        #[arg(long)]
        exe: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove the lanx-tray login startup entry
    Disable {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the startup entry and whether the registered executable exists
    Status {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ClipCommand {
    /// Read clipboard contents
    Get {
        /// Format: text or image_png_base64
        #[arg(long, default_value = "text")]
        format: String,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Write clipboard contents
    Set {
        /// UTF-8 text (or base64 PNG when --format image_png_base64)
        content: String,
        /// Format: text or image_png_base64
        #[arg(long, default_value = "text")]
        format: String,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigCommand {
    /// Fetch effective live configuration
    Get {
        /// Optional top-level config section filter (e.g. kvm, network, transfer)
        #[arg(long)]
        section: Option<String>,
        /// Show unredacted secrets such as cluster_key
        #[arg(long)]
        show_secrets: bool,
    },
    /// Apply an RFC 7396 JSON Merge Patch with instant hot-reload
    Patch {
        /// JSON object patch (e.g. '{"kvm":{"edge_dwell_ms":45}}')
        patch_json: String,
        /// Validate without persisting or applying
        #[arg(long)]
        dry_run: bool,
    },
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

fn parse_clip_format(raw: &str) -> Result<ClipboardApiFormat> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "text" | "txt" => Ok(ClipboardApiFormat::Text),
        "image_png_base64" | "png" | "image" => Ok(ClipboardApiFormat::ImagePngBase64),
        other => bail!("unsupported clipboard format '{other}' (expected 'text' or 'image_png_base64')"),
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn print_peer_pairing_snippet(cfg_path: &Path, cfg: &LanxConfig) {
    println!("Initialized lanx config at {}", cfg_path.display());
    println!();
    println!("Copy this snippet into config.toml on your other LAN devices (macOS / Android / Windows):");
    println!("------------------------------------------------------------");
    println!("[security]");
    println!("cluster_key = \"{}\"", cfg.security.cluster_key);
    println!("------------------------------------------------------------");
    println!("Start the daemon with: lanx up --config \"{}\"", cfg_path.display());
}

/// Pure-Rust HTTP/1.1 client over `hyper` for talking to the local `lanx` gateway.
struct LocalApiClient {
    api_addr: SocketAddr,
    token: Option<String>,
    http: Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
}

impl LocalApiClient {
    fn new(api_addr: SocketAddr, token: Option<String>) -> Self {
        let http = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
        Self {
            api_addr,
            token,
            http,
        }
    }

    async fn request_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&Req>,
    ) -> Result<Resp> {
        let uri = format!("http://{}{}", self.api_addr, path_and_query);
        let mut builder = Request::builder()
            .method(method)
            .uri(&uri)
            .header(header::HOST, self.api_addr.to_string())
            .header(header::ACCEPT, "application/json");

        if let Some(tok) = self.token.as_deref() {
            builder = builder.header(lanx_api::security::HEADER_LANX_TOKEN, tok);
        }

        let payload = if let Some(b) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(serde_json::to_vec(b)?)
        } else {
            Bytes::new()
        };

        let req = builder
            .body(Full::new(payload))
            .context("failed to build local HTTP request")?;

        let resp = self.http.request(req).await.with_context(|| {
            format!(
                "failed to connect to local lanx daemon at http://{} (is `lanx up` running?)",
                self.api_addr
            )
        })?;

        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .context("failed to read response body")?
            .to_bytes();

        if !status.is_success() {
            if let Ok(rpc_err) = serde_json::from_slice::<RpcError>(&bytes) {
                bail!("HTTP {} [{}]: {}", status.as_u16(), rpc_err.code, rpc_err.message);
            }
            let text = String::from_utf8_lossy(&bytes);
            if status == StatusCode::UNAUTHORIZED {
                bail!("HTTP 401 Unauthorized: pass --token or set LANX_API_TOKEN ({text})");
            }
            bail!("HTTP {}: {}", status.as_u16(), text.trim());
        }

        serde_json::from_slice(&bytes)
            .with_context(|| format!("invalid JSON response from {path_and_query}"))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // CRITICAL: Always write logs to stderr so `lanx mcp` NEVER pollutes JSON-RPC stdout.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(env_filter())
        .init();

    let cli = Cli::parse();
    let cfg_path = cli.config.unwrap_or_else(resolve_default_config_path);
    let api_token = non_empty_token(cli.token);

    match cli.command {
        Commands::Init { force, device_name } => {
            if cfg_path.exists() && !force {
                bail!(
                    "config already exists at {} (pass --force to overwrite)",
                    cfg_path.display()
                );
            }
            let mut cfg = LanxConfig::initialized();
            if let Some(name) = device_name {
                cfg.node.device_name = name;
            }
            cfg.validate()?;
            let toml_text = cfg.to_toml_string()?;
            lanx_core::atomic_write_file(&cfg_path, toml_text.as_bytes())?;
            print_peer_pairing_snippet(&cfg_path, &cfg);
        }
        Commands::Up => {
            run_daemon(cfg_path, api_token).await?;
        }
        Commands::Autostart { action } => {
            let (status, json) = match action {
                AutostartCommand::Enable { exe, json } => {
                    (autostart::enable(&cfg_path, exe.as_deref())?, json)
                }
                AutostartCommand::Disable { json } => (autostart::disable(&cfg_path)?, json),
                AutostartCommand::Status { json } => (autostart::status(&cfg_path)?, json),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                print_autostart_status(&status);
            }
        }
        Commands::Mcp => {
            lanx_api::run_mcp_stdio_proxy_with_token(cli.api_addr, api_token).await?;
        }
        Commands::Devices { json, all } => {
            let client = LocalApiClient::new(cli.api_addr, api_token);
            let path = if all {
                "/api/v1/devices?include_disconnected_cached=true"
            } else {
                "/api/v1/devices"
            };
            let resp: ListDevicesResponse = client.request_json::<(), _>(Method::GET, path, None).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                print_devices_table(&resp);
            }
        }
        Commands::Send {
            target,
            path,
            source,
            dest_subpath,
            no_wait,
            json,
        } => {
            let client = LocalApiClient::new(cli.api_addr, api_token);
            let source_path = if source.eq_ignore_ascii_case("self")
                || source.eq_ignore_ascii_case("local")
            {
                std::fs::canonicalize(&path)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .into_owned()
            } else {
                path.to_string_lossy().into_owned()
            };

            let req = SendFileRequest {
                source_device: source,
                target_device: target,
                source_path,
                dest_subpath,
                wait_for_completion: !no_wait,
            };
            let resp: SendFileResponse = client
                .request_json(Method::POST, "/api/v1/transfers/send", Some(&req))
                .await?;

            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("Transfer:   {}", resp.transfer_id);
                println!("Status:     {:?}", resp.status);
                println!(
                    "Payload:    {} file(s), {}",
                    resp.files_count,
                    format_bytes(resp.total_bytes)
                );
                if resp.elapsed_ms > 0 || resp.throughput_mbps > 0.0 {
                    println!(
                        "Speed:      {:.2} MB/s ({} ms)",
                        resp.throughput_mbps, resp.elapsed_ms
                    );
                }
                if !resp.saved_paths.is_empty() {
                    println!("Saved to:");
                    for p in &resp.saved_paths {
                        println!("  - {p}");
                    }
                }
            }
        }
        Commands::Clip { device, action } => {
            let client = LocalApiClient::new(cli.api_addr, api_token);
            match action {
                ClipCommand::Get { format, json } => {
                    let api_fmt = parse_clip_format(&format)?;
                    let fmt_str = match api_fmt {
                        ClipboardApiFormat::Text => "text",
                        ClipboardApiFormat::ImagePngBase64 => "image_png_base64",
                    };
                    let path = format!(
                        "/api/v1/clipboard?device={}&format={}",
                        percent_encode_query(&device),
                        fmt_str
                    );
                    let resp: ClipboardResponse =
                        client.request_json::<(), _>(Method::GET, &path, None).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        println!("{}", resp.content);
                    }
                }
                ClipCommand::Set {
                    content,
                    format,
                    json,
                } => {
                    let api_fmt = parse_clip_format(&format)?;
                    let req = ClipboardRequest {
                        device: device.clone(),
                        action: RpcClipboardAction::Set,
                        format: api_fmt,
                        content: Some(content),
                    };
                    let path = format!("/api/v1/clipboard?device={}", percent_encode_query(&device));
                    let resp: ClipboardResponse =
                        client.request_json(Method::PUT, &path, Some(&req)).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        println!(
                            "Updated clipboard on {} ({:?}, {} bytes, blake3={})",
                            resp.device, resp.format, resp.byte_len, resp.blake3
                        );
                    }
                }
            }
        }
        Commands::Exec {
            target,
            cmd,
            args,
            cwd,
            timeout_ms,
            json,
        } => {
            let client = LocalApiClient::new(cli.api_addr, api_token);
            let req = ExecRequest {
                device: target,
                cmd,
                args: if args.is_empty() { None } else { Some(args) },
                cwd,
                env: BTreeMap::new(),
                timeout_ms,
            };
            let res: ExecResult = client
                .request_json(Method::POST, "/api/v1/exec", Some(&req))
                .await?;

            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                if !res.stdout.is_empty() {
                    let mut out = std::io::stdout().lock();
                    out.write_all(res.stdout.as_bytes())?;
                    out.flush()?;
                }
                if !res.stderr.is_empty() {
                    let mut err = std::io::stderr().lock();
                    err.write_all(res.stderr.as_bytes())?;
                    err.flush()?;
                }
                if res.timed_out {
                    eprintln!("lanx exec: command timed out after {} ms", res.duration_ms);
                }
                if res.truncated {
                    eprintln!("lanx exec: output was truncated at 4 MiB limit");
                }
            }

            let code = if res.timed_out && res.exit_code == 0 {
                124
            } else {
                res.exit_code
            };
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Config { device, action } => {
            let client = LocalApiClient::new(cli.api_addr, api_token);
            match action {
                ConfigCommand::Get {
                    section,
                    show_secrets,
                } => {
                    let mut path = format!(
                        "/api/v1/config?device={}&redact_secrets={}",
                        percent_encode_query(&device),
                        !show_secrets
                    );
                    if let Some(sec) = section {
                        path.push_str("&section=");
                        path.push_str(&percent_encode_query(&sec));
                    }
                    let resp: GetConfigResponse =
                        client.request_json::<(), _>(Method::GET, &path, None).await?;
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
                ConfigCommand::Patch {
                    patch_json,
                    dry_run,
                } => {
                    let patch: Value = serde_json::from_str(&patch_json)
                        .context("patch_json must be a valid JSON object")?;
                    if !patch.is_object() {
                        bail!("patch_json must be a JSON object (RFC 7396 Merge Patch)");
                    }
                    let req = PatchConfigRequest {
                        device: device.clone(),
                        patch,
                        dry_run,
                    };
                    let path = format!(
                        "/api/v1/config?device={}&dry_run={}",
                        percent_encode_query(&device),
                        dry_run
                    );
                    let resp: PatchConfigResponse =
                        client.request_json(Method::PATCH, &path, Some(&req)).await?;
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
            }
        }
    }

    Ok(())
}

fn print_autostart_status(status: &AutostartStatus) {
    let state = if status.enabled { "enabled" } else { "disabled" };
    println!("Login autostart is {state}");
    println!("Registry key    {}", status.registry_key);
    println!("Value name      {}", status.value_name);
    if let Some(command) = &status.command {
        println!("Command         {command}");
    }
    if let Some(exe) = &status.exe_path {
        let location = if status.exe_exists { "found" } else { "missing" };
        println!("Executable      {} ({location})", exe.display());
    }
    println!("Config          {}", status.config_path.display());
    println!("Log             {}", status.log_path.display());
}

fn print_devices_table(resp: &ListDevicesResponse) {
    println!(
        "{:<22} {:<36} {:<9} {:<12} {:<10} {:<24} {}",
        "DEVICE", "NODE ID", "PLATFORM", "STATUS", "RTT", "ADDRS", "CAPS"
    );
    println!("{}", "-".repeat(126));
    for d in &resp.devices {
        let label = if d.is_self {
            format!("{} (self)", d.device_name)
        } else {
            d.device_name.clone()
        };
        let rtt = match d.rtt_us {
            Some(us) if us < 1000 => format!("{us}us"),
            Some(us) => format!("{:.2}ms", us as f64 / 1000.0),
            None => "-".to_string(),
        };
        let addrs = if d.addrs.is_empty() {
            "-".to_string()
        } else {
            d.addrs.join(",")
        };
        let caps_summary = format!("{} caps", d.capabilities.len());
        println!(
            "{:<22} {:<36} {:<9} {:<12} {:<10} {:<24} {}",
            label,
            d.node_id,
            d.platform.as_str(),
            format!("{:?}", d.status),
            rtt,
            addrs,
            caps_summary
        );
    }
    println!();
    println!(
        "Self: {} | Active KVM target: {}",
        resp.self_node_id, resp.kvm_active_target
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_daemon_alias_accepts_a_config_path() {
        let cli = Cli::try_parse_from(["lanx", "daemon", "--config", "test-config.toml"]).unwrap();
        assert!(matches!(cli.command, Commands::Up));
        assert_eq!(cli.config, Some(PathBuf::from("test-config.toml")));
    }
}
