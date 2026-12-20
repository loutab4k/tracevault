mod gateway;

use std::{path::Path as FsPath, sync::Arc};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, any_service, get, post, put},
};
use bytes::Bytes;
use opendal::{Operator, services};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};
use tv_gateway::TraceVaultMcpServer;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{AgeSanitizedKeyRing, VaultMeta};

use crate::{
    BearerAuth, DaemonConfig, DaemonError, OpaqueCasStore,
    cas_store::{
        MAX_META, check_dir, check_key_binding, checked_file, reject_vault_links,
        resolve_config_path,
    },
    replicate_revision_opaque,
    replicator::{check_separation, secondary_id},
};

use gateway::Gateway;

const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;

type Shared = Arc<DaemonState>;
type ObjectPath = Path<(KeyDomain, Blake3Digest)>;
type RevisionPath = Path<(CaseId, RevisionNumber)>;

#[derive(Debug)]
pub struct DaemonState {
    store: OpaqueCasStore,
    auth: BearerAuth,
    secondary: Option<Operator>,
    secondary_backend_id: String,
    gateway: Option<Arc<Gateway>>,
    sanitized_keys: Option<Arc<AgeSanitizedKeyRing>>,
    mcp_config: StreamableHttpServerConfig,
}

fn open_secondary(primary: &FsPath, root: &FsPath) -> Result<Operator, DaemonError> {
    check_separation(primary, &resolve_config_path(root)?)?;
    let path = root.to_str().ok_or(DaemonError::Path)?;
    check_dir(root, true)?;
    Ok(Operator::new(
        services::Fs::default().root(path).atomic_write_dir(path),
    )?)
}

impl DaemonState {
    pub fn from_config(cfg: &DaemonConfig) -> Result<Self, DaemonError> {
        let auth = BearerAuth::new(&cfg.auth_token)?;
        let secondary_backend_id = secondary_id(&cfg.secondary_backend_id)?.to_owned();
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
        let store = OpaqueCasStore::from_resolved(primary, cfg.max_object_bytes)?;
        let secondary = secondary
            .as_deref()
            .map(|dir| open_secondary(store.root(), dir))
            .transpose()?;
        let sanitized_keys = checked_file(&key, false)?
            .map(|_| AgeSanitizedKeyRing::load_file(&key).map(Arc::new))
            .transpose()?;
        let gateway = if let Some(keys) = &sanitized_keys
            && checked_file(&index, false)?.is_some()
        {
            Some(gateway::open(&store, Arc::clone(keys), &index, cache)?)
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
            secondary,
            secondary_backend_id,
            gateway,
            sanitized_keys,
            mcp_config,
        })
    }

    pub fn shutdown(&self) {
        self.mcp_config.cancellation_token.cancel();
    }
}

pub fn build_router(state: Shared) -> Router {
    let cas = Router::new()
        .route(
            "/v1/objects/{domain}/{digest}",
            get(get_object).head(head_object).put(put_object),
        )
        .route("/v1/refs/{case_id}/{revision}", get(get_ref).put(put_ref))
        .route("/v1/refs", get(list_refs))
        .route("/v1/proofs/{case_id}/{revision}", put(put_proof))
        .route("/v1/replicate/{case_id}/{revision}", post(replicate))
        .layer(DefaultBodyLimit::max(state.store.max_object_bytes))
        .route(
            "/v1/vault/meta",
            get(get_meta)
                .put(put_meta)
                .layer(DefaultBodyLimit::max(MAX_META)),
        );
    let mcp = if let Some(gateway) = state.gateway.clone() {
        let service = StreamableHttpService::new(
            move || Ok(TraceVaultMcpServer::new(Arc::clone(&gateway))),
            Arc::new(LocalSessionManager::default()),
            state.mcp_config.clone(),
        );
        any_service(service)
    } else {
        any(|| async { StatusCode::SERVICE_UNAVAILABLE })
            .post(|_: Bytes| async { StatusCode::SERVICE_UNAVAILABLE })
    };
    cas.route("/mcp", mcp.layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES)))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            authenticate,
        ))
        .route("/healthz", get(health))
        .with_state(state)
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
    if !state.auth.verify(request.headers()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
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

async fn health(State(state): State<Shared>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "raw_custody": false,
        "secondary_configured": state.secondary.is_some(),
        "mcp_enabled": state.gateway.is_some(),
        "format_version": crate::DAEMON_SCHEMA_VERSION
    }))
}

async fn get_meta(State(state): State<Shared>) -> Result<Json<VaultMeta>, DaemonError> {
    state
        .store
        .run(OpaqueCasStore::get_vault_meta)
        .await
        .map(Json)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataUpload {
    format_version: String,
    hash_algorithm: String,
    raw_recipient: String,
    sanitized_recipient: String,
}

async fn put_meta(State(state): State<Shared>, body: Bytes) -> Result<StatusCode, DaemonError> {
    let upload: MetadataUpload = serde_json::from_slice(&body).map_err(DaemonError::Json)?;
    let meta = VaultMeta {
        format_version: upload.format_version,
        hash_algorithm: upload.hash_algorithm,
        raw_recipient: upload.raw_recipient,
        sanitized_recipient: upload.sanitized_recipient,
    };
    if let Some(keys) = &state.sanitized_keys {
        check_key_binding(&meta, &keys.recipient_string())?;
    }
    state.store.run(move |s| s.put_vault_meta(&meta)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
) -> Result<Bytes, DaemonError> {
    state
        .store
        .run(move |s| s.get_object(domain, &digest))
        .await
}

async fn head_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
) -> Result<Response, DaemonError> {
    let len = state
        .store
        .run(move |s| s.head_object(domain, &digest))
        .await?;
    Ok(match len {
        Some(size) => [(header::CONTENT_LENGTH, size.to_string())].into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    })
}

async fn put_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
    body: Bytes,
) -> Result<StatusCode, DaemonError> {
    state
        .store
        .run(move |s| s.put_object(domain, &digest, &body))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_ref(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
) -> Result<Bytes, DaemonError> {
    state.store.run(move |s| s.get_ref(&id, rev)).await
}

async fn put_ref(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
    body: Bytes,
) -> Result<StatusCode, DaemonError> {
    state.store.run(move |s| s.put_ref(&id, rev, &body)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_refs(State(state): State<Shared>) -> Result<Json<Vec<Value>>, DaemonError> {
    let refs = state.store.run(OpaqueCasStore::list_refs).await?;
    Ok(Json(
        refs.into_iter()
            .map(|r| json!({"case_id":r.case_id,"revision":r.revision}))
            .collect(),
    ))
}

async fn put_proof(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
    body: Bytes,
) -> Result<StatusCode, DaemonError> {
    state
        .store
        .run(move |s| s.put_proof(&id, rev, &body))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn replicate(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
) -> Result<Json<Value>, DaemonError> {
    let (Some(secondary), Some(keys)) = (&state.secondary, &state.sanitized_keys) else {
        return Err(DaemonError::Unavailable);
    };
    let (report, proof) = replicate_revision_opaque(
        &state.store,
        secondary,
        &state.secondary_backend_id,
        keys,
        &id,
        rev,
    )
    .await?;
    Ok(Json(json!({
        "report": report,
        "proof": {
            "case_id": proof.case_id(),
            "revision": proof.revision(),
            "primary_backend_id": proof.primary_backend_id(),
            "secondary_backend_id": proof.secondary_backend_id(),
            "verified_objects": proof.verified_objects()
        }
    })))
}
