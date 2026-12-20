use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get, post, put},
};
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{RefKey, ReplicationOutcome, VaultMeta};

use crate::{
    DaemonError, OpaqueCasStore,
    cas_store::{MAX_META, MAX_PROOF_BYTES, check_key_binding},
    replicator,
};

use super::Shared;

type ObjectPath = Path<(KeyDomain, Blake3Digest)>;
type RevisionPath = Path<(CaseId, RevisionNumber)>;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/v1/objects/{domain}/{digest}",
            get(get_object).head(head_object).put(put_object),
        )
        .route("/v1/refs/{case_id}/{revision}", get(get_ref).put(put_ref))
        .route("/v1/refs", get(list_refs))
        .route("/v1/proofs/{case_id}/{revision}", put(put_proof))
        .route("/v1/replicate/{case_id}/{revision}", post(replicate))
        .route("/v1/{*unknown}", any(|| async { StatusCode::NOT_FOUND }))
        .route(
            "/v1/vault/meta",
            get(get_meta)
                .put(put_meta)
                .layer(DefaultBodyLimit::max(MAX_META)),
        )
}

async fn get_meta(State(state): State<Shared>) -> Result<Json<VaultMeta>, DaemonError> {
    state.run(OpaqueCasStore::get_vault_meta).await.map(Json)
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
    let keys = state.sanitized_keys.clone();
    state
        .run(move |store| {
            if !body.trim_ascii_start().starts_with(b"{") {
                return Err(DaemonError::Invalid);
            }
            let upload: MetadataUpload =
                serde_json::from_slice(&body).map_err(DaemonError::Json)?;
            let meta = VaultMeta {
                format_version: upload.format_version,
                hash_algorithm: upload.hash_algorithm,
                raw_recipient: upload.raw_recipient,
                sanitized_recipient: upload.sanitized_recipient,
            };
            if let Some(keys) = keys {
                check_key_binding(&meta, &keys.recipient_string())?;
            }
            store.put_vault_meta(&meta)
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
) -> Result<Response, DaemonError> {
    let permit = state
        .transfers
        .clone()
        .try_acquire_owned()
        .map_err(|_| DaemonError::Unavailable)?;
    let (file, len) = state.run(move |s| s.open_object(domain, &digest)).await?;
    let file = tokio::fs::File::from_std(file).take(len);
    let stream = ReaderStream::with_capacity(file, 64 * 1024).map(move |chunk| {
        let _hold_until_body_drop = &permit;
        chunk
    });
    let headers = [
        (header::CONTENT_LENGTH, len.to_string()),
        (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
    ];
    Ok((headers, Body::from_stream(stream)).into_response())
}

async fn head_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
) -> Result<Response, DaemonError> {
    let len = state.run(move |s| s.head_object(domain, &digest)).await?;
    Ok(match len {
        Some(size) => [(header::CONTENT_LENGTH, size.to_string())].into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    })
}

async fn ciphertext(body: Body, cap: usize) -> Result<Bytes, DaemonError> {
    let mut stream = body.into_data_stream();
    let mut data = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| DaemonError::Invalid)?;
        if chunk.len() > cap - data.len() {
            return Err(DaemonError::TooLarge);
        }
        let needed = data.len() + chunk.len();
        if needed > data.capacity() {
            let target = data.capacity().saturating_mul(2).max(needed).min(cap);
            data.try_reserve_exact(target - data.len())
                .map_err(|_| DaemonError::Unavailable)?;
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data.into())
}

async fn put_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
    request: Request,
) -> Result<StatusCode, DaemonError> {
    let body = ciphertext(request.into_body(), state.store.max_object_bytes).await?;
    state
        .run(move |s| s.publish_object(domain, &digest, body))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_ref(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
) -> Result<Bytes, DaemonError> {
    state.run(move |s| s.get_ref(&id, rev)).await
}

async fn put_ref(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
    request: Request,
) -> Result<StatusCode, DaemonError> {
    let body = ciphertext(request.into_body(), state.store.max_object_bytes).await?;
    state.run(move |s| s.publish_ref(&id, rev, body)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_refs(State(state): State<Shared>) -> Result<Json<Vec<RefKey>>, DaemonError> {
    state.run(OpaqueCasStore::list_refs).await.map(Json)
}

async fn put_proof(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
    request: Request,
) -> Result<StatusCode, DaemonError> {
    let body = to_bytes(request.into_body(), MAX_PROOF_BYTES)
        .await
        .map_err(|_| DaemonError::Invalid)?;
    state.run(move |s| s.put_proof(&id, rev, &body)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn replicate(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
) -> Result<Json<Value>, DaemonError> {
    let (Some(secondary), Some(keys)) = (state.secondary.clone(), state.sanitized_keys.clone())
    else {
        return Err(DaemonError::Unavailable);
    };
    // Different revisions can share objects. Keep the destination stable through read-back.
    let secondary = secondary.lock_owned().await;
    let ReplicationOutcome { report, proof } = state
        .run(move |store| {
            tokio::runtime::Handle::current()
                .block_on(replicator::replicate(store, &secondary, &keys, &id, rev))
        })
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
