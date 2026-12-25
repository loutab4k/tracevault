mod cas;
mod gateway;

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, any_service, get},
};
use bytes::Bytes;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Semaphore};
use tower::{Layer, limit::ConcurrencyLimitLayer};
use tv_vault::{AgeSanitizedKeyRing, LocalFsVault, VaultError};

use crate::{
    DaemonConfig, DaemonError, OpaqueCasStore,
    auth::{Access, RouteAuth},
    cas_store::check_key_binding,
    paths::{checked_file, reject_vault_links, resolve_config_path},
    replicator::{check_separation, open_secondary, secondary_id},
};

use gateway::Gateway;

const MAX_CONCURRENCY: usize = 32;
const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;

type Shared = Arc<DaemonState>;

#[derive(Clone, Debug)]
struct BlockingPool(Arc<Semaphore>);

impl BlockingPool {
    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, DaemonError> {
        let permit = self
            .0
            .clone()
            .try_acquire_owned()
            .map_err(|_| DaemonError::Unavailable)?;
        // Dropping a request does not stop a running blocking job.
        Ok(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await?)
    }
}

/// Shared handles for the authenticated daemon and its public health endpoint.
#[derive(Debug)]
pub struct DaemonState {
    store: OpaqueCasStore,
    auth: RouteAuth,
    token_mode: &'static str,
    secondary: Option<Arc<Mutex<LocalFsVault>>>,
    transfers: Arc<Semaphore>,
    jobs: BlockingPool,
    gateway: Option<Gateway>,
    sanitized_keys: Option<Arc<AgeSanitizedKeyRing>>,
    mcp_config: StreamableHttpServerConfig,
    draining: Arc<AtomicBool>,
}

impl DaemonState {
    /// Validate credentials and open the configured stores and optional MCP gateway.
    pub fn from_config(cfg: &DaemonConfig) -> Result<Self, DaemonError> {
        let auth = RouteAuth::new(cfg)?;
        let secondary_backend_id = secondary_id(&cfg.secondary_backend_id)?;
        let primary = resolve_config_path(&cfg.vault_dir)?;
        let secondary = cfg
            .secondary_dir
            .as_deref()
            .map(resolve_config_path)
            .transpose()?;
        if let Some(dir) = &secondary {
            check_separation(&primary, dir)?;
        }
        let key = resolve_config_path(&cfg.sanitized_key)?;
        let index = resolve_config_path(&cfg.index_db)?;
        let cache = resolve_config_path(&cfg.cache_dir)?;
        let paths = [
            &cfg.vault_dir,
            &cfg.sanitized_key,
            &cfg.index_db,
            &cfg.cache_dir,
        ];
        for path in paths.into_iter().chain(&cfg.secondary_dir) {
            reject_vault_links(path, &primary, secondary.as_deref())?;
        }
        let store = OpaqueCasStore::new(primary, cfg.max_object_bytes)?;
        let sanitized_keys = checked_file(&key)?
            .map(|_| AgeSanitizedKeyRing::load_file(&key).map(Arc::new))
            .transpose()?;
        if let Some(keys) = &sanitized_keys {
            match store.get_vault_meta() {
                Ok(meta) => check_key_binding(&meta, &keys.recipient_string())?,
                Err(DaemonError::Vault(VaultError::NotFound(_))) => {}
                Err(error) => return Err(error),
            }
        }
        let secondary = secondary
            .as_deref()
            .map(|dir| open_secondary(store.vault.root(), dir, secondary_backend_id))
            .transpose()?;
        let jobs = BlockingPool(Arc::new(Semaphore::new(MAX_CONCURRENCY)));
        let gateway = if auth.mcp_configured()
            && let Some(keys) = &sanitized_keys
            && checked_file(&index)?.is_some()
        {
            Some(Gateway::open(
                &store,
                Arc::clone(keys),
                &index,
                cache,
                jobs.clone(),
            )?)
        } else {
            None
        };
        let mut mcp_config =
            StreamableHttpServerConfig::default().with_max_request_body_bytes(MAX_MCP_BODY_BYTES);
        if !cfg.bind.ip().is_unspecified() {
            mcp_config.allowed_hosts.push(cfg.bind.ip().to_string());
        }
        Ok(Self {
            store,
            auth,
            token_mode: if cfg.scoped() { "scoped" } else { "legacy" },
            secondary: secondary.map(|vault| Arc::new(Mutex::new(vault))),
            transfers: Arc::new(Semaphore::new(MAX_CONCURRENCY)),
            jobs,
            gateway,
            sanitized_keys,
            mcp_config,
            draining: Arc::new(AtomicBool::new(false)),
        })
    }

    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&OpaqueCasStore) -> Result<T, DaemonError> + Send + 'static,
    ) -> Result<T, DaemonError> {
        let store = self.store.clone();
        self.jobs.run(move || job(&store)).await?
    }

    /// Whether a sanitized MCP reader is available.
    #[must_use]
    pub fn mcp_enabled(&self) -> bool {
        self.gateway.is_some()
    }

    /// Whether a secondary vault was configured.
    #[must_use]
    pub fn secondary_configured(&self) -> bool {
        self.secondary.is_some()
    }

    /// Return the non-secret credential policy for startup logging.
    #[must_use]
    pub fn token_mode(&self) -> &'static str {
        self.token_mode
    }

    /// Signal draining for health checks and stop existing MCP sessions.
    pub fn shutdown(&self) {
        self.draining.store(true, Ordering::Release);
        self.mcp_config.cancellation_token.cancel();
    }
}

/// Serve public health and authenticated CAS and MCP routes.
pub fn build_router(state: Shared) -> Router {
    let mcp = if let Some(gateway) = state.gateway.clone() {
        let service = StreamableHttpService::new(
            move || Ok(gateway.clone()),
            Arc::new(LocalSessionManager::default()),
            state.mcp_config.clone(),
        );
        any_service(service)
    } else {
        any(|| async { StatusCode::SERVICE_UNAVAILABLE })
            .post(|_: Bytes| async { StatusCode::SERVICE_UNAVAILABLE })
    };
    let routes = cas::routes()
        .route("/mcp", mcp.layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES)))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            authenticate,
        ))
        .with_state(Arc::clone(&state));
    // Limit authenticated routes together while keeping /healthz outside the permit pool.
    Router::new()
        .route("/healthz", get(health))
        .with_state(state)
        .fallback_service(ConcurrencyLimitLayer::new(MAX_CONCURRENCY).layer(routes))
}

fn same_origin(headers: &HeaderMap) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    let Ok(uri) = Uri::try_from(origin.as_bytes()) else {
        return false;
    };
    origins.next().is_none()
        && matches!(uri.scheme_str(), Some("http" | "https"))
        && uri.path() == "/"
        && uri.query().is_none()
        && uri.authority().is_some_and(|authority| {
            headers.get(header::HOST).is_some_and(|host| {
                host.as_bytes()
                    .eq_ignore_ascii_case(authority.as_str().as_bytes())
            })
        })
}

async fn authenticate(State(state): State<Shared>, mut request: Request, next: Next) -> Response {
    if state.draining.load(Ordering::Acquire) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match state
        .auth
        .authorize(request.headers(), request.uri().path() == "/mcp")
    {
        Access::Unauthorized => {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
            )
                .into_response();
        }
        Access::Forbidden => return StatusCode::FORBIDDEN.into_response(),
        Access::Granted => {}
    }
    if !same_origin(request.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    request.headers_mut().remove(header::AUTHORIZATION);
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn health(State(state): State<Shared>) -> (StatusCode, Json<Value>) {
    let draining = state.draining.load(Ordering::Acquire);
    let status = if draining {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "ok": !draining,
            "draining": draining,
            "raw_custody": false,
            "secondary_configured": state.secondary_configured(),
            "mcp_enabled": state.mcp_enabled(),
            "format_version": crate::DAEMON_SCHEMA_VERSION
        })),
    )
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use tokio::{sync::oneshot, time::timeout};

    use super::{Arc, BlockingPool, DaemonError, Semaphore};

    #[tokio::test]
    async fn cancellation_keeps_a_blocking_slot_until_the_job_finishes()
    -> Result<(), Box<dyn std::error::Error>> {
        let pool = BlockingPool(Arc::new(Semaphore::new(1)));
        let jobs = pool.clone();
        let (started, ready) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        let task = tokio::spawn(async move {
            jobs.run(move || {
                let _ = started.send(());
                let _ = wait.recv_timeout(Duration::from_secs(8));
            })
            .await
        });
        timeout(Duration::from_secs(4), ready).await??;
        task.abort();
        assert!(task.await.is_err_and(|e| e.is_cancelled()));
        assert!(matches!(
            pool.run(|| ()).await,
            Err(DaemonError::Unavailable)
        ));
        release.send(())?;
        drop(timeout(Duration::from_secs(4), pool.0.acquire()).await??);
        pool.run(|| ()).await?;
        Ok(())
    }
}
