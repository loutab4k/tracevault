use std::num::NonZeroU64;

use tv_adapters::{CardDistiller, DeterministicCardDistiller, DistillInput};
use tv_spec::{Actor, CaseCard, CaseId, EventSpan, EventType, SpecError};

use super::TestResult;

fn distill(content: &str) -> Result<CaseCard, SpecError> {
    let case_id = CaseId::parse("2026-12-03_t3_00112233")?;
    let event = EventSpan {
        case_id: case_id.clone(),
        seq: NonZeroU64::MIN,
        span_id: "one".into(),
        parent_span_id: None,
        ts: String::new(),
        source: "t3".into(),
        actor: Actor::Tool,
        event_type: EventType::ToolResult,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: None,
        content: content.into(),
        blob_ref: None,
        reasoning: None,
    };
    Ok(DeterministicCardDistiller.distill(&DistillInput {
        case_id: &case_id,
        title: "Test session",
        repo_id: None,
        outcome: "success",
        models: &[],
        events: &[event],
    }))
}

#[test]
fn mainstream_stack_tags_match_tools_and_languages_without_provenance_bias() -> TestResult {
    for (content, tag) in [
        ("$ docker compose up", "docker"),
        ("Check the Dockerfile", "docker"),
        ("$ kubectl get pods", "kubernetes"),
        ("k8s deployment", "kubernetes"),
        ("SELECT id FROM items", "sql"),
        ("PostgreSQL constraint violation", "sql"),
        ("$ git status", "git"),
        ("$ go build ./...", "go"),
        ("server/main.go", "go"),
        ("$ pip install requests", "python"),
        ("python -m pytest", "python"),
        ("$ tsc --noEmit", "typescript"),
        ("frontend/app.tsx", "typescript"),
        ("src/main.rs", "rust"),
    ] {
        assert_eq!(distill(content)?.stack, [tag], "{content}");
    }
    let unrelated = distill("aube TUF provenance check, go to the dashboard")?;
    assert_eq!(unrelated.stack, Vec::<String>::new());
    assert_eq!(unrelated.error_tags, ["tuf_provenance_error"]);
    Ok(())
}

#[test]
fn mainstream_errors_are_tagged_without_flagging_passing_tests() -> TestResult {
    for (content, tag) in [
        ("error[E0382]: use of moved value", "compile_error"),
        ("error TS2322: Type is not assignable", "compile_error"),
        ("test result: FAILED. 4 passed; 1 failed", "test_failed"),
        ("FAIL src/service.test.ts", "test_failed"),
        ("lint failed: unused import", "lint_error"),
        ("request timed out", "timeout_error"),
        ("OOMKilled", "oom_error"),
        ("fatal: out of memory", "oom_error"),
        ("EACCES: unauthorized file operation", "permission_denied"),
        ("Permission denied", "permission_denied"),
        ("connection refused", "network_error"),
        ("Network is unreachable", "network_error"),
    ] {
        assert!(
            distill(content)?
                .error_tags
                .iter()
                .any(|actual| actual == tag),
            "{content}"
        );
    }
    assert_eq!(
        distill("test result: ok. 1 passed; 0 failed. Lint passed.")?.error_tags,
        Vec::<String>::new()
    );
    Ok(())
}
