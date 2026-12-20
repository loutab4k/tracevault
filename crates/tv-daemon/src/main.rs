use std::{env, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc};

use clap::Parser;
use tokio::{net::TcpListener, signal};
use tv_daemon::{
    DaemonConfig, DaemonError, DaemonState, build_router,
    config::{DEFAULT_BIND, DEFAULT_SECONDARY_ID},
};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "TraceVault ciphertext receiver, secondary replication and sanitized MCP gateway"
)]
struct Cli {
    #[arg(long, default_value_t = DEFAULT_BIND)]
    bind: SocketAddr,
    #[arg(long)]
    vault_home: Option<PathBuf>,
    #[arg(long)]
    vault_dir: Option<PathBuf>,
    #[arg(long)]
    secondary_dir: Option<PathBuf>,
    #[arg(long, default_value = DEFAULT_SECONDARY_ID)]
    secondary_backend_id: String,
    #[arg(long, default_value = "TRACEVAULTD_TOKEN")]
    auth_token_env: String,
}

impl Cli {
    fn config(self) -> Result<DaemonConfig, DaemonError> {
        let token = env::var(self.auth_token_env).map_err(|_| DaemonError::Token)?;
        let home = self
            .vault_home
            .or_else(|| env::var_os("TRACEVAULT_HOME").map(PathBuf::from))
            .or_else(|| env::var_os("CASE_VAULT_HOME").map(PathBuf::from))
            .or_else(|| env::home_dir().map(|p| p.join(".local/share/tracevault")))
            .ok_or(DaemonError::Path)?;
        let mut cfg = DaemonConfig::new(home, token.into());
        cfg.bind = self.bind;
        if let Some(dir) = self.vault_dir {
            cfg.vault_dir = dir;
        }
        cfg.secondary_dir = self.secondary_dir;
        cfg.secondary_backend_id = self.secondary_backend_id;
        Ok(cfg)
    }
}

async fn run() -> Result<(), DaemonError> {
    let config = Cli::parse().config()?;
    let state = Arc::new(DaemonState::from_config(&config)?);
    let listener = TcpListener::bind(config.bind).await?;
    drop(config);
    #[cfg(unix)]
    let mut term = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    let app = build_router(Arc::clone(&state));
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

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tracevaultd: {e}");
            ExitCode::FAILURE
        }
    }
}
