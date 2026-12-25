use bytes::Bytes;
use tv_index::{IndexReader, IndexedRevisionRecord, SearchHit, SearchQuery, SecureCache};
use tv_spec::{
    CaseId, Classification, EventSpan, HexDigest64, ReadView, RevisionNumber, SafeRelPath,
    UntrustedFramePage, wrap_untrusted_case_data, wrap_untrusted_case_data_paged,
};
use tv_vault::{
    BoxFuture, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader,
    open_sanitized_object,
};

use crate::{FetchSource, Gateway, GatewayDeps, GatewayError, ReadCaseRequest, ReadCaseResponse};

const MAX_EVENTS_LIMIT: u32 = 200;
pub(crate) const MAX_BLOB_CHARS: u32 = 64 * 1024;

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

    fn check_access(
        &self,
        case_id: &CaseId,
        classification: Classification,
    ) -> Result<(), GatewayError> {
        if classification.is_vault_only() {
            let _ = self.cache.purge_case(case_id);
            return Err(GatewayError::AccessDenied(
                "case is restricted to vault_only (client_nda or secret)",
            ));
        }
        Ok(())
    }

    fn authorized_revision(
        &self,
        request: &ReadCaseRequest,
    ) -> Result<IndexedRevisionRecord, GatewayError> {
        let case_id = &request.case_id;
        let not_found = || GatewayError::NotFound(case_id.as_str().to_owned());
        let index = &self.deps.index;
        let case = index.get_case(case_id)?.ok_or_else(not_found)?;
        self.check_access(case_id, case.classification)?;

        let number = match (request.revision, case.latest_verified_revision) {
            (Some(explicit), _) => explicit,
            (None, Some(verified)) => RevisionNumber::new(verified)?,
            (None, None) => case.latest_revision,
        };
        let revision = index
            .get_revision(case_id, Some(number))?
            .ok_or_else(not_found)?;
        self.check_access(case_id, revision.classification)?;
        Ok(revision)
    }

    async fn verified_payload(
        &self,
        record: &IndexedRevisionRecord,
        rel: &SafeRelPath,
        expected_sha: Option<&HexDigest64>,
    ) -> Result<(Bytes, FetchSource), GatewayError> {
        if !rel.is_agent_readable_layer() {
            return Err(GatewayError::AccessDenied(
                "path outside agent-readable sanitized/distilled layers is forbidden",
            ));
        }

        let Some(expected_b3) = record.sanitized_objects.get(rel) else {
            return Err(GatewayError::NotFound(format!(
                "{} missing {}",
                record.case_id.as_str(),
                rel.as_str()
            )));
        };

        if let Some(cached) = self.cache.read_verified(
            &record.case_id,
            record.revision,
            rel,
            Some(expected_b3),
            expected_sha,
        )? {
            return Ok((cached, FetchSource::CacheHit));
        }

        let ciphertext = self.deps.vault.get_sanitized_object(expected_b3).await?;
        let plain = open_sanitized_object(
            expected_b3,
            &ciphertext,
            &self.deps.key_ring,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
        )?;
        self.cache.write_verified_atomic(
            &record.case_id,
            record.revision,
            rel,
            &plain,
            Some(expected_b3),
            expected_sha,
        )?;
        Ok((plain, FetchSource::VaultObject))
    }

    /// Returns the bounded sanitized body for a human UI. Use [`Gateway::read_case`] for agents.
    pub async fn read_case_unframed(
        &self,
        request: &ReadCaseRequest,
    ) -> Result<ReadCaseResponse, GatewayError> {
        let (rel, expected_sha) = target_rel_path(request)?;
        let record = self.authorized_revision(request)?;
        let (payload, fetch_source) = self.verified_payload(&record, &rel, expected_sha).await?;
        let (content, page) = render_view(request, &payload)?;

        Ok(ReadCaseResponse {
            case_id: record.case_id,
            revision: record.revision,
            view: request.view,
            fetch_source,
            redacted: true,
            page,
            content,
        })
    }
}

fn target_rel_path(
    req: &ReadCaseRequest,
) -> Result<(SafeRelPath, Option<&HexDigest64>), GatewayError> {
    if !matches!(req.view, ReadView::Blob) && req.blob_ref.is_some() {
        return Err(GatewayError::InvalidRequest(
            "blob_ref is only valid for blob view".to_owned(),
        ));
    }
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
            Ok((rel, Some(blob_ref)))
        }
    }
}

fn format_outline_line(line: &str) -> Result<String, GatewayError> {
    let ev: EventSpan = serde_json::from_str(line)
        .map_err(|e| GatewayError::InvalidRequest(format!("corrupt event span json: {e}")))?;
    let preview = ev
        .content
        .chars()
        .take(140)
        .collect::<String>()
        .replace('\n', " ");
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
    Ok(format!(
        "#{} [{}] {}/{:?}/{:?}{}{}{} | {}",
        ev.seq, ev.ts, ev.source, ev.actor, ev.event_type, tool, code, blob, preview
    ))
}

fn collect_page<I: Iterator, C: FromIterator<I::Item>>(
    mut items: I,
    request: &ReadCaseRequest,
    max_limit: u32,
) -> (C, UntrustedFramePage) {
    let offset = usize::try_from(request.offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(request.limit.clamp(1, max_limit)).unwrap_or(usize::MAX);
    let skipped = items.by_ref().take(offset).count();
    let mut returned = 0;
    let body = items
        .by_ref()
        .take(limit)
        .inspect(|_| returned += 1)
        .collect();
    let remaining = items.count();
    let page = UntrustedFramePage {
        offset,
        returned,
        total: skipped + returned + remaining,
        has_more: remaining > 0,
    };
    (body, page)
}

fn render_view(
    request: &ReadCaseRequest,
    payload: &[u8],
) -> Result<(String, Option<UntrustedFramePage>), GatewayError> {
    let text = String::from_utf8_lossy(payload);
    match request.view {
        ReadView::Card => Ok((text.into_owned(), None)),
        ReadView::Blob => {
            let (body, page) = collect_page(text.chars(), request, MAX_BLOB_CHARS);
            Ok((body, Some(page)))
        }
        ReadView::Outline | ReadView::Events => {
            let events = text.lines().filter(|line| !line.trim().is_empty());
            let (lines, page): (Vec<_>, _) = collect_page(events, request, MAX_EVENTS_LIMIT);
            let body = if request.view == ReadView::Outline {
                lines
                    .into_iter()
                    .map(format_outline_line)
                    .collect::<Result<Vec<_>, _>>()?
                    .join("\n")
            } else {
                lines.join("\n")
            };
            Ok((body, Some(page)))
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
            let mut response = self.read_case_unframed(request).await?;
            response.content = match response.page {
                Some(page) => wrap_untrusted_case_data_paged(
                    &response.case_id,
                    response.revision,
                    response.view,
                    &response.content,
                    Some(page),
                ),
                None => wrap_untrusted_case_data(
                    &response.case_id,
                    response.revision,
                    response.view,
                    &response.content,
                ),
            };
            Ok(response)
        })
    }
}
