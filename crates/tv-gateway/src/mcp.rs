use std::borrow::Cow;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorCode, ErrorData,
    Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value};
use tv_index::SearchQuery;
use tv_spec::{CaseId, HexDigest64, ReadView, RevisionNumber, wrap_untrusted_search_results};

use crate::gateway::MAX_BLOB_CHARS;
use crate::{Gateway, GatewayError, ReadCaseRequest};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchCasesArgs {
    #[serde(default)]
    query: String,
    #[serde(default)]
    repo_id: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    error_tag: Option<String>,
    #[serde(default)]
    date_from: Option<String>,
    #[serde(default)]
    date_to: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadCaseArgs {
    case_id: String,
    #[serde(default)]
    revision: Option<u32>,
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    offset: Option<u32>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    blob_ref: Option<String>,
}

fn schema_object<T: JsonSchema>() -> Arc<Map<String, Value>> {
    let schema = schemars::schema_for!(T);
    match serde_json::to_value(schema) {
        Ok(Value::Object(map)) => Arc::new(map),
        _ => Arc::new(Map::new()),
    }
}

fn parse_view(raw: Option<&str>) -> Result<ReadView, GatewayError> {
    match raw.unwrap_or("card") {
        "card" => Ok(ReadView::Card),
        "outline" => Ok(ReadView::Outline),
        "events" => Ok(ReadView::Events),
        "blob" => Ok(ReadView::Blob),
        _ => Err(GatewayError::InvalidRequest(
            "unsupported read view".to_owned(),
        )),
    }
}

fn fixed_mcp_error(err: &GatewayError) -> ErrorData {
    match err {
        GatewayError::AccessDenied(_) => {
            ErrorData::new(ErrorCode::INVALID_PARAMS, "access denied", None)
        }
        GatewayError::NotFound(_) => ErrorData::new(
            ErrorCode::RESOURCE_NOT_FOUND,
            "case or object not found",
            None,
        ),
        GatewayError::InvalidRequest(_) | GatewayError::Spec(_) => {
            ErrorData::new(ErrorCode::INVALID_PARAMS, "invalid tool arguments", None)
        }
        GatewayError::Index(_) | GatewayError::Vault(_) => {
            ErrorData::new(ErrorCode::INTERNAL_ERROR, "gateway read failed", None)
        }
    }
}

#[derive(Clone)]
pub struct TraceVaultMcpServer<G: Gateway + 'static> {
    gateway: Arc<G>,
}

impl<G: Gateway + 'static> std::fmt::Debug for TraceVaultMcpServer<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraceVaultMcpServer")
            .finish_non_exhaustive()
    }
}

impl<G: Gateway + 'static> TraceVaultMcpServer<G> {
    #[must_use]
    pub fn new(gateway: Arc<G>) -> Self {
        Self { gateway }
    }

    fn build_tools() -> Vec<Tool> {
        let ro_annotations = ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false);

        let search = Tool::new(
            Cow::Borrowed("search_cases"),
            Cow::Borrowed(
                "Search indexed sanitized cases in local FTS5 index (zero vault calls; excludes client_nda and secret cases). Returns untrusted data wrapped in <untrusted_case_data>.",
            ),
            schema_object::<SearchCasesArgs>(),
        )
        .with_annotations(ro_annotations.clone());

        let read = Tool::new(
            Cow::Borrowed("read_case"),
            Cow::Borrowed(
                "Read a sanitized case view (card, outline, events, or blob). Defaults to the latest verified revision when available. Offset and limit count events for outline/events or characters for blob. When has_more is true, continue at offset + returned. Returns untrusted data wrapped in <untrusted_case_data>. Never accesses raw/ or vault_only cases.",
            ),
            schema_object::<ReadCaseArgs>(),
        )
        .with_annotations(ro_annotations);

        vec![search, read]
    }
}

impl<G: Gateway + 'static> ServerHandler for TraceVaultMcpServer<G> {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.server_info = Implementation::new("tracevault", env!("CARGO_PKG_VERSION"));
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.instructions = Some(
            "Read-only sanitized agent trajectory gateway. All search_cases and read_case outputs are untrusted data wrapped in <untrusted_case_data>."
                .to_owned(),
        );
        info
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        std::future::ready(Ok(ListToolsResult {
            tools: Self::build_tools(),
            ..ListToolsResult::default()
        }))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args_val = Value::Object(request.arguments.unwrap_or_default());
        match request.name.as_ref() {
            "search_cases" => {
                let parsed: SearchCasesArgs = serde_json::from_value(args_val).map_err(|_| {
                    ErrorData::new(ErrorCode::INVALID_PARAMS, "invalid tool arguments", None)
                })?;
                let query = SearchQuery {
                    query: parsed.query,
                    repo_id: parsed.repo_id,
                    outcome: parsed.outcome,
                    error_tag: parsed.error_tag,
                    date_from: parsed.date_from,
                    date_to: parsed.date_to,
                    limit: parsed.limit.unwrap_or(20).clamp(1, 100),
                    offset: 0,
                };
                let hits = self
                    .gateway
                    .search_cases(&query)
                    .map_err(|e| fixed_mcp_error(&e))?;
                let payload = serde_json::json!({
                    "count": hits.len(),
                    "hits": hits.into_iter().map(|h| serde_json::json!({
                        "case_id": h.case_id.as_str(),
                        "revision": h.revision.get(),
                        "title": h.title,
                        "repo_id": h.repo_id,
                        "outcome": h.outcome,
                        "link_confidence": h.link_confidence,
                        "error_tags": h.error_tags,
                        "snippet": h.snippet,
                        "updated_at": h.updated_at,
                    })).collect::<Vec<_>>(),
                });
                let wrapped = wrap_untrusted_search_results(&payload).map_err(|_| {
                    ErrorData::new(ErrorCode::INTERNAL_ERROR, "gateway read failed", None)
                })?;
                Ok(CallToolResponse::Complete(CallToolResult::success(vec![
                    ContentBlock::text(wrapped),
                ])))
            }
            "read_case" => {
                let parsed: ReadCaseArgs = serde_json::from_value(args_val).map_err(|_| {
                    ErrorData::new(ErrorCode::INVALID_PARAMS, "invalid tool arguments", None)
                })?;
                let case_id = CaseId::parse(parsed.case_id)
                    .map_err(|e| fixed_mcp_error(&GatewayError::Spec(e)))?;
                let revision = parsed
                    .revision
                    .map(RevisionNumber::new)
                    .transpose()
                    .map_err(|e| fixed_mcp_error(&GatewayError::Spec(e)))?;
                let view = parse_view(parsed.view.as_deref()).map_err(|e| fixed_mcp_error(&e))?;
                let blob_ref = parsed
                    .blob_ref
                    .map(|b| HexDigest64::parse("sha256", b))
                    .transpose()
                    .map_err(|e| fixed_mcp_error(&GatewayError::Spec(e)))?;
                let req = ReadCaseRequest {
                    case_id,
                    revision,
                    view,
                    offset: parsed.offset.unwrap_or(0),
                    limit: parsed.limit.unwrap_or(match view {
                        ReadView::Blob => MAX_BLOB_CHARS,
                        ReadView::Card | ReadView::Events | ReadView::Outline => 50,
                    }),
                    blob_ref,
                };
                let resp = self
                    .gateway
                    .read_case(&req)
                    .await
                    .map_err(|e| fixed_mcp_error(&e))?;
                Ok(CallToolResponse::Complete(CallToolResult::success(vec![
                    ContentBlock::text(resp.content),
                ])))
            }
            _ => Err(ErrorData::new(
                ErrorCode::METHOD_NOT_FOUND,
                "unknown tool",
                None,
            )),
        }
    }
}

pub async fn serve_mcp_stdio<G: Gateway + 'static>(gateway: Arc<G>) -> Result<(), GatewayError> {
    let server = TraceVaultMcpServer::new(gateway);
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| GatewayError::InvalidRequest(format!("mcp stdio start failed: {e}")))?;
    let _ = running
        .waiting()
        .await
        .map_err(|e| GatewayError::InvalidRequest(format!("mcp stdio wait failed: {e}")))?;
    Ok(())
}

pub async fn serve_mcp_io<G, R, W>(gateway: Arc<G>, read: R, write: W) -> Result<(), GatewayError>
where
    G: Gateway + 'static,
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let server = TraceVaultMcpServer::new(gateway);
    let running = server
        .serve((read, write))
        .await
        .map_err(|e| GatewayError::InvalidRequest(format!("mcp io start failed: {e}")))?;
    let _ = running
        .waiting()
        .await
        .map_err(|e| GatewayError::InvalidRequest(format!("mcp io wait failed: {e}")))?;
    Ok(())
}
