mod healthcheck;

use std::{process::ExitCode, sync::Arc, time::Duration};

use clap::{Parser, Subcommand};
use tokio::{net::TcpListener, signal, task::spawn_blocking};
use tracing_subscriber::{EnvFilter, filter::filter_fn, fmt, prelude::*};
use tv_daemon::{DaemonError, DaemonState, build_router, config::DaemonArgs};

#[derive(Parser)]
#[command(
    version,
    about = "TraceVault ciphertext receiver, secondary replication and sanitized MCP gateway",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(flatten)]
    server: DaemonArgs,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Probe the daemon over HTTP. Exit 0 for a healthy response and 1 on failure.
    Healthcheck {
        /// HTTP health endpoint to probe without credentials.
        #[arg(long, default_value = "http://127.0.0.1:8787/healthz")]
        url: String,
        /// Allow this many seconds for the entire probe, including name resolution.
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
}

#[tokio::main]
async fn serve(args: DaemonArgs) -> Result<(), DaemonError> {
    let filter = EnvFilter::builder()
        .with_regex(false)
        .with_default_directive(tracing::Level::INFO.into())
        .from_env_lossy();
    // Transport trace events can contain request bodies and session identifiers.
    let daemon_only = filter_fn(|metadata| {
        matches!(
            metadata.target().split("::").next(),
            Some("tracevaultd" | "tv_daemon")
        )
    });
    tracing_subscriber::registry()
        .with(filter)
        .with(
            fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_filter(daemon_only),
        )
        .try_init()
        .map_err(|_| DaemonError::Invalid)?;
    let (bind, state) = spawn_blocking(move || {
        let cfg = args.into_config()?;
        DaemonState::from_config(&cfg).map(|state| (cfg.bind, Arc::new(state)))
    })
    .await??;
    let listener = TcpListener::bind(bind).await?;
    #[cfg(unix)]
    let mut term = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    let app = build_router(Arc::clone(&state));
    tracing::info!(
        bind = %listener.local_addr()?,
        mcp_enabled = state.mcp_enabled(),
        secondary_configured = state.secondary_configured(),
        token_mode = %state.token_mode(),
        "tracevaultd listening"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            #[cfg(unix)]
            tokio::select! {
                _ = signal::ctrl_c() => {},
                _ = term.recv() => {},
            }
            #[cfg(not(unix))]
            let _ = signal::ctrl_c().await;
            state.shutdown();
        })
        .await?;
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Healthcheck { url, timeout_secs }) => {
            healthcheck::check(&url, Duration::from_secs(timeout_secs))
        }
        None => serve(cli.server),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tracevaultd: {e}");
            ExitCode::FAILURE
        }
    }
}
