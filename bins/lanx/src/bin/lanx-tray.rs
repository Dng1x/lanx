#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::Parser;
use lanx::daemon::{self, SingleInstanceError};
use lanx::logging::{self, RotatingFileWriter, DEFAULT_MAX_BYTES};

#[derive(Parser)]
#[command(name = "lanx-tray", version, about = "Run the lanx tray daemon")]
struct Args {
    /// Config path (defaults to lanx/config.toml in the platform config directory)
    #[arg(long)]
    config: Option<PathBuf>,

    /// API token when local_api_require_token is enabled
    #[arg(long, env = "LANX_API_TOKEN")]
    token: Option<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let cfg_path = args
        .config
        .unwrap_or_else(daemon::resolve_daemon_config_path);
    let api_token = daemon::non_empty_token(args.token);

    let log_path = logging::log_path(&cfg_path);
    let writer = match RotatingFileWriter::new(&log_path, DEFAULT_MAX_BYTES) {
        Ok(writer) => writer,
        Err(error) => {
            eprintln!("could not open tray log at {}: {error}", log_path.display());
            return ExitCode::FAILURE;
        }
    };
    install_panic_hook(writer.clone());
    tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .with_env_filter(logging::env_filter())
        .init();

    let result = tokio::runtime::Runtime::new()
        .context("could not start the daemon runtime")
        .and_then(|runtime| runtime.block_on(daemon::run_daemon(cfg_path, api_token)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error)
            if matches!(
                error.downcast_ref::<SingleInstanceError>(),
                Some(SingleInstanceError::AlreadyRunning)
            ) =>
        {
            tracing::info!(
                "lanx daemon is already running for this config; exiting duplicate instance"
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!(error = %format_args!("{error:#}"), "lanx tray daemon failed");
            ExitCode::FAILURE
        }
    }
}

fn install_panic_hook(writer: RotatingFileWriter) {
    let fallback = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let payload = panic
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.payload().downcast_ref::<&str>().copied())
            .unwrap_or("non-string panic payload");
        let location = panic
            .location()
            .map_or_else(|| "unknown location".to_owned(), |loc| loc.to_string());
        let entry = format!("panic at {location}: {payload}\n");
        // Write directly so panic diagnostics survive even with RUST_LOG=off.
        if writer.clone().write_all(entry.as_bytes()).is_err() {
            fallback(panic);
        }
    }));
}
