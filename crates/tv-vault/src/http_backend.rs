use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use reqwest::{Client, Method, Response, StatusCode, header, redirect};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tv_spec::{Blake3Digest, CaseId, KeyDomain};
use url::Url;

use crate::cas::domain_dir;
use crate::store::{Entry, MAX_CIPHERTEXT_BYTES, MAX_META_BYTES, Store};
use crate::{BackendHealth, RefKey, VaultError};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone)]
pub struct HttpVaultBackend {
    client: Client,
    base: Url,
    token: SecretString,
    timeout: Duration,
    backend_id: String,
}

impl fmt::Debug for HttpVaultBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpVaultBackend")
            .field("scheme", &self.base.scheme())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

fn route(entry: Entry<'_>) -> String {
    match entry {
        Entry::Meta => "v1/vault/meta".into(),
        Entry::Object(domain, digest) => {
            format!("v1/objects/{}/{}", domain_dir(domain), digest.as_str())
        }
        Entry::Ref(id, revision) => format!("v1/refs/{id}/{}", revision.get()),
        Entry::Proof(id, revision) => format!("v1/proofs/{id}/{}", revision.get()),
    }
}

fn transport_error(error: &reqwest::Error) -> VaultError {
    let detail = if error.is_timeout() {
        "vault HTTP request timed out"
    } else if error.is_connect() {
        "vault HTTP connection failed"
    } else {
        "vault HTTP request failed"
    };
    VaultError::Backend(detail.into())
}

fn check_status(response: Response) -> Result<Response, VaultError> {
    let status = response.status();
    match status {
        StatusCode::OK | StatusCode::NO_CONTENT => Ok(response),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(VaultError::Backend(format!(
            "vault HTTP authorization failed ({status})"
        ))),
        StatusCode::NOT_FOUND => Err(VaultError::NotFound("remote vault entry".into())),
        StatusCode::CONFLICT => Err(VaultError::Conflict("remote vault entry differs".into())),
        _ => Err(VaultError::Backend(format!(
            "unexpected vault HTTP status {status}"
        ))),
    }
}

async fn bounded_body(
    mut response: Response,
    limit: u64,
    mut consume: impl FnMut(&[u8]),
) -> Result<(), VaultError> {
    let too_large = || VaultError::Backend(format!("vault HTTP response exceeds {limit} byte cap"));
    if response.content_length().is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let mut remaining = limit;
    while let Some(chunk) = response.chunk().await.map_err(|e| transport_error(&e))? {
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .ok_or_else(too_large)?;
        consume(&chunk);
    }
    Ok(())
}

impl HttpVaultBackend {
    pub fn new(mut base: Url, token: SecretString) -> Result<Self, VaultError> {
        if !matches!(base.scheme(), "http" | "https")
            || base.host().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(VaultError::Backend(
                "expected an HTTP(S) vault base URL without credentials, query or fragment".into(),
            ));
        }
        if token.expose_secret().is_empty()
            || !token.expose_secret().bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(VaultError::Backend("invalid vault bearer token".into()));
        }
        let path = base.path().trim_end_matches('/').to_owned();
        base.set_path(&path);
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| transport_error(&e))?;
        Ok(Self {
            base,
            client,
            token,
            timeout: DEFAULT_TIMEOUT,
            backend_id: "primary".into(),
        })
    }

    #[must_use]
    pub fn with_backend_id(mut self, id: impl Into<String>) -> Self {
        self.backend_id = id.into();
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn request(
        &self,
        method: Method,
        route: &str,
        body: Option<(&'static str, Bytes)>,
    ) -> Result<Response, VaultError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| VaultError::Backend("invalid vault URL".into()))?
            .pop_if_empty()
            .extend(route.split('/'));
        let mut request = self
            .client
            .request(method, url)
            .timeout(self.timeout)
            .bearer_auth(self.token.expose_secret());
        if let Some((kind, data)) = body {
            request = request.header(header::CONTENT_TYPE, kind).body(data);
        }
        check_status(request.send().await.map_err(|e| transport_error(&e))?)
    }

    async fn get(&self, route: &str, limit: u64) -> Result<(StatusCode, Bytes), VaultError> {
        let response = self.request(Method::GET, route, None).await?;
        let status = response.status();
        let mut bytes = Vec::new();
        bounded_body(response, limit, |chunk| bytes.extend_from_slice(chunk)).await?;
        Ok((status, bytes.into()))
    }
}

impl Store for HttpVaultBackend {
    fn id(&self) -> &str {
        &self.backend_id
    }

    fn fingerprint(&self) -> Option<[u8; 32]> {
        Some(*blake3::hash(self.base.as_str().as_bytes()).as_bytes())
    }

    async fn read(&self, entry: Entry<'_>) -> Result<Bytes, VaultError> {
        self.get(&route(entry), entry.limit())
            .await
            .map(|(_, bytes)| bytes)
    }

    async fn write(&self, entry: Entry<'_>, data: Bytes) -> Result<(), VaultError> {
        if data.is_empty() || data.len() as u64 > entry.limit() {
            return Err(VaultError::Backend("invalid vault upload size".into()));
        }
        let kind = match entry {
            Entry::Meta | Entry::Proof(..) => "application/json",
            Entry::Object(..) | Entry::Ref(..) => "application/octet-stream",
        };
        let response = self
            .request(Method::PUT, &route(entry), Some((kind, data)))
            .await?;
        bounded_body(response, entry.limit(), |_| {}).await
    }

    async fn head(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<Option<u64>, VaultError> {
        let path = route(Entry::Object(domain, digest));
        let response = match self.request(Method::HEAD, &path, None).await {
            Err(VaultError::NotFound(_)) => return Ok(None),
            result => result?,
        };
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|len| len.to_str().ok()?.parse().ok())
            .map(Some)
            .ok_or_else(|| VaultError::Backend("invalid or missing vault Content-Length".into()))
    }

    async fn refs(&self, case: Option<&CaseId>) -> Result<Vec<RefKey>, VaultError> {
        let (status, bytes) = self.get("v1/refs", MAX_CIPHERTEXT_BYTES).await?;
        if status == StatusCode::NO_CONTENT {
            return Ok(Vec::new());
        }
        let mut refs: Vec<RefKey> = serde_json::from_slice(&bytes)
            .map_err(|_| VaultError::Backend("invalid remote vault ref list".into()))?;
        if let Some(id) = case {
            refs.retain(|key| &key.case_id == id);
        }
        Ok(refs)
    }

    async fn health(&self) -> Result<BackendHealth, VaultError> {
        #[derive(Deserialize)]
        struct Health {
            ok: bool,
        }

        let (status, bytes) = self.get("healthz", MAX_META_BYTES).await?;
        let health = if status == StatusCode::NO_CONTENT {
            Health { ok: true }
        } else {
            serde_json::from_slice(&bytes)
                .map_err(|_| VaultError::Backend("invalid remote vault health response".into()))?
        };
        Ok(BackendHealth {
            backend_id: self.backend_id.clone(),
            scheme: self.base.scheme().to_owned(),
            reachable: health.ok,
            detail: if health.ok { "healthy" } else { "unhealthy" }.into(),
        })
    }
}
