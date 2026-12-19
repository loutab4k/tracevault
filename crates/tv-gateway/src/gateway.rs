use bytes::Bytes;
use tv_index::{IndexReader, SearchHit, SearchQuery, SecureCache};
use tv_spec::{EventSpan, HexDigest64, ReadView, SafeRelPath, wrap_untrusted_data};
use tv_vault::{
    BoxFuture, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader,
    open_sanitized_object,
};

use crate::{FetchSource, Gateway, GatewayDeps, GatewayError, ReadCaseRequest, ReadCaseResponse};

const MAX_EVENTS_LIMIT: usize = 200;
const MAX_BLOB_CHARS: usize = 64 * 1024;

#[derive(Debug)]
pub struct AgentReadGateway<I, V, K>
where
    I: IndexReader,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    deps: GatewayDeps<I, V, K>,
    cache: SecureCache,
}

impl<I, V, K> AgentReadGateway<I, V, K>
where
    I: IndexReader,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    #[must_use]
    pub fn new(deps: GatewayDeps<I, V, K>, cache: SecureCache) -> Self {
        Self { deps, cache }
    }

    #[must_use]
    pub fn index(&self) -> &I {
        &self.deps.index
    }

    #[must_use]
    pub fn cache(&self) -> &SecureCache {
        &self.cache
    }
}

fn target_rel_path(
    req: &ReadCaseRequest,
) -> Result<(SafeRelPath, Option<HexDigest64>), GatewayError> {
    match req.view {
        ReadView::Card => Ok((SafeRelPath::parse("distilled/card.json")?, None)),
        ReadView::Outline | ReadView::Events => {
            Ok((SafeRelPath::parse("sanitized/events.jsonl")?, None))
        }
        ReadView::Blob => {
            let Some(blob_ref) = req.blob_ref.as_ref() else {
                return Err(GatewayError::InvalidRequest(
                    "blob view requires blob_ref sha256 digest".to_owned(),
                ));
            };
            let rel = SafeRelPath::parse(format!("sanitized/blobs/{}.txt", blob_ref.as_str()))?;
            Ok((rel, Some(blob_ref.clone())))
        }
    }
}

fn format_outline_line(ev: &EventSpan) -> String {
    let preview: String = ev.content.replace('\n', " ").chars().take(140).collect();
    let tool = ev
        .tool_name
        .as_deref()
        .map_or_else(String::new, |t| format!(" tool={t}"));
    let code = ev
        .exit_code
        .map_or_else(String::new, |c| format!(" exit={c}"));
    let blob = ev
        .blob_ref
        .as_ref()
        .map_or_else(String::new, |b| format!(" blob={}", &b.as_str()[..12]));
    format!(
        "#{} [{}] {}/{:?}/{:?}{}{}{} | {}",
        ev.seq, ev.ts, ev.source, ev.actor, ev.event_type, tool, code, blob, preview
    )
}

fn render_view(
    view: ReadView,
    raw_bytes: &Bytes,
    offset: u32,
    limit: u32,
) -> Result<String, GatewayError> {
    let text = String::from_utf8_lossy(raw_bytes);
    let skip = usize::try_from(offset).unwrap_or(0);
    let take = usize::try_from(limit)
        .unwrap_or(50)
        .clamp(1, MAX_EVENTS_LIMIT);

    match view {
        ReadView::Card => Ok(text.into_owned()),
        ReadView::Outline => {
            let mut out = Vec::new();
            for line in text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .skip(skip)
                .take(take)
            {
                let ev: EventSpan = serde_json::from_str(line).map_err(|e| {
                    GatewayError::InvalidRequest(format!("corrupt event span json: {e}"))
                })?;
                out.push(format_outline_line(&ev));
            }
            Ok(out.join("\n"))
        }
        ReadView::Events => {
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .skip(skip)
                .take(take)
                .collect();
            Ok(lines.join("\n"))
        }
        ReadView::Blob => {
            let char_slice: String = text.chars().skip(skip).take(MAX_BLOB_CHARS).collect();
            Ok(char_slice)
        }
    }
}

impl<I, V, K> Gateway for AgentReadGateway<I, V, K>
where
    I: IndexReader + 'static,
    V: SanitizedVaultReader + 'static,
    K: SanitizedKeyRing + 'static,
{
    fn search_cases(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, GatewayError> {
        Ok(self.deps.index.search_fts(query)?)
    }

    fn read_case<'a>(
        &'a self,
        request: &'a ReadCaseRequest,
    ) -> BoxFuture<'a, Result<ReadCaseResponse, GatewayError>> {
        Box::pin(async move {
            let Some(case_summary) = self.deps.index.get_case(&request.case_id)? else {
                return Err(GatewayError::NotFound(request.case_id.as_str().to_owned()));
            };
            if case_summary.classification.is_vault_only() {
                let _ = self.cache.purge_case(&case_summary.case_id);
                return Err(GatewayError::AccessDenied(
                    "case is restricted to vault_only (client_nda or secret)",
                ));
            }
            let Some(rev_rec) = self
                .deps
                .index
                .get_revision(&request.case_id, request.revision)?
            else {
                return Err(GatewayError::NotFound(request.case_id.as_str().to_owned()));
            };

            if rev_rec.classification.is_vault_only() {
                let _ = self.cache.purge_case(&rev_rec.case_id);
                return Err(GatewayError::AccessDenied(
                    "case is restricted to vault_only (client_nda or secret)",
                ));
            }

            let (rel, expected_sha) = target_rel_path(request)?;
            if !rel.is_agent_readable_layer() {
                return Err(GatewayError::AccessDenied(
                    "path outside agent-readable sanitized/distilled layers is forbidden",
                ));
            }

            let Some(expected_b3) = rev_rec.sanitized_objects.get(&rel) else {
                return Err(GatewayError::NotFound(format!(
                    "{} missing {}",
                    rev_rec.case_id.as_str(),
                    rel.as_str()
                )));
            };

            let (payload, fetch_source) = if let Some(cached) = self.cache.read_verified(
                &rev_rec.case_id,
                rev_rec.revision,
                &rel,
                Some(expected_b3),
                expected_sha.as_ref(),
            )? {
                (cached, FetchSource::CacheHit)
            } else {
                let ct = self.deps.vault.get_sanitized_object(expected_b3).await?;
                let plain = open_sanitized_object(
                    expected_b3,
                    &ct,
                    &self.deps.key_ring,
                    DEFAULT_MAX_DECOMPRESSED_BYTES,
                )?;
                self.cache.write_verified_atomic(
                    &rev_rec.case_id,
                    rev_rec.revision,
                    &rel,
                    &plain,
                    Some(expected_b3),
                    expected_sha.as_ref(),
                )?;
                (plain, FetchSource::VaultObject)
            };

            let rendered = render_view(request.view, &payload, request.offset, request.limit)?;
            let wrapped =
                wrap_untrusted_data(&rev_rec.case_id, rev_rec.revision, request.view, &rendered);

            Ok(ReadCaseResponse {
                case_id: rev_rec.case_id,
                revision: rev_rec.revision,
                view: request.view,
                fetch_source,
                redacted: true,
                content: wrapped,
            })
        })
    }
}
