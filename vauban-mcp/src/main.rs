//! stdio MCP shim. JSON-RPC lines arrive on stdin and leave on stdout.
//! Logs stay on stderr.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use clap::Parser;
use std::process::ExitCode;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use vauban_mcp::cli::{self, Cli};
use vauban_mcp::session::{self, known_hosts_path};
use vauban_mcp::{tofu, trust, visit};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(shared::log_line::SingleLineStderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    if cli.transport != "tunnel" && cli.transport != "direct" {
        return Err("transport must be tunnel or direct".into());
    }
    let cli_origin = tofu::origin_key(&cli.url)?;
    let key = cli::load_api_key(cli.api_key_file.as_ref())?;
    let extra = match cli.ca_file.as_deref() {
        Some(path) => trust::load_ca_file(path)?,
        None => Vec::new(),
    };
    let tls = trust::client_config(&extra)?;
    let http = trust::http_client(&tls)?;
    let door = session::Bastion {
        http,
        tls,
        url: cli.url,
        origin: cli_origin,
        key,
        asset: cli.asset,
        justification: cli.justification,
        direct: cli.transport == "direct",
        hosts: known_hosts_path(),
    };
    // The visit opens on the first message, and its refusal is the answer
    // to that message: a client shows it, where it hides this process's
    // stderr.
    let mut shim = visit::Shim::default();
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        if line.trim().is_empty() {
            continue;
        }
        let body = vauban_mcp::parse_line(&line).map_err(|e| format!("stdio: {e}"))?;
        let Some(frame) = shim.handle(&door, &body).await else {
            continue;
        };
        stdout
            .write_all(frame.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stdout.write_all(b"\n").await.map_err(|e| e.to_string())?;
        stdout.flush().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}
