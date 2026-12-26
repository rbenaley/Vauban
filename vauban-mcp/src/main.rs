//! stdio MCP shim. JSON-RPC lines arrive on stdin and leave on stdout.
//! Logs stay on stderr.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use clap::Parser;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use vauban_mcp::cli::{self, Cli};
use vauban_mcp::session::{self, known_hosts_path};
use vauban_mcp::{tofu, trust, visit};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(shared::log_line::SingleLineStderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let served = run().await;
    if let Err(e) = &served {
        tracing::error!("{e}");
    }
    // Not a return: that would wait for the thread that reads stdin, which
    // a signal does not close.
    std::process::exit(i32::from(served.is_err()));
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
        asset: cli.asset.to_string(),
        justification: cli.justification,
        direct: cli.transport == "direct",
        hosts: known_hosts_path(),
        answer_within: session::ANSWER_WITHIN,
    };
    // The visit opens on the first message, and its refusal is the answer
    // to that message: a client shows it, where it hides this process's
    // stderr.
    let mut shim = visit::Shim::default();
    // A client stops the shim by closing its stdin, or by a signal.
    let served = tokio::select! {
        served = serve(&mut shim, &door) => served,
        () = stop_signal() => Ok(()),
    };
    shim.close(&door).await;
    served
}

/// Once stdin is closed nobody asks anything more: what was asked before is
/// still answered for this long, then the visit ends.
const LAST_ANSWERS: Duration = Duration::from_secs(10);

/// Answer each line of stdin until it closes. Stdin is read apart from the
/// answers: a client that closes it during a long call is seen at once.
async fn serve(shim: &mut visit::Shim, door: &session::Bastion) -> Result<(), String> {
    let (lines, asked) = mpsc::channel(16);
    let (open, closed) = oneshot::channel();
    tokio::spawn(read_lines(lines, open));
    let over = async {
        let _ = closed.await;
        tokio::time::sleep(LAST_ANSWERS).await;
    };
    tokio::select! {
        served = answer_lines(shim, door, asked) => served,
        () = over => {
            tracing::warn!("stdin is closed and the last answer did not come; leaving it");
            Ok(())
        }
    }
}

/// Each line of stdin; `_open` is dropped when it closes.
async fn read_lines(lines: mpsc::Sender<Result<Vec<u8>, String>>, _open: oneshot::Sender<()>) {
    let mut stdin = BufReader::new(tokio::io::stdin());
    loop {
        let mut line = Vec::new();
        let read = match stdin.read_until(b'\n', &mut line).await {
            Ok(0) => return,
            Ok(_) => Ok(line),
            Err(e) => Err(e.to_string()),
        };
        let last = read.is_err();
        if lines.send(read).await.is_err() || last {
            return;
        }
    }
}

async fn answer_lines(
    shim: &mut visit::Shim,
    door: &session::Bastion,
    mut asked: mpsc::Receiver<Result<Vec<u8>, String>>,
) -> Result<(), String> {
    let mut stdout = tokio::io::stdout();
    while let Some(line) = asked.recv().await {
        let line = line?;
        if line.trim_ascii().is_empty() {
            continue;
        }
        let frame = match vauban_mcp::parse_line(&line) {
            Ok(request) => shim.handle(door, &request).await,
            Err(answer) => Some(answer),
        };
        let Some(mut frame) = frame else {
            continue;
        };
        frame.push('\n');
        stdout
            .write_all(frame.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stdout.flush().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// SIGTERM, Ctrl-C, or SIGHUP (its terminal closed).
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let (Ok(mut term), Ok(mut hangup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            tokio::select! {
                _ = term.recv() => {}
                _ = hangup.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
