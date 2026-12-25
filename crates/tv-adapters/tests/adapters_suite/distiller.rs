use std::num::NonZeroU64;

use tv_adapters::{CardDistiller, DeterministicCardDistiller, DistillInput};
use tv_spec::{Actor, CaseCard, CaseId, EventSpan, EventType, SpecError};

use super::TestResult;

fn distill_with_type(
    content: &str,
    event_type: EventType,
    exit_code: Option<i32>,
) -> Result<CaseCard, SpecError> {
    let case_id = CaseId::parse("2026-12-03_t3_00112233")?;
    let event = EventSpan {
        case_id: case_id.clone(),
        seq: NonZeroU64::MIN,
        span_id: "one".into(),
        parent_span_id: None,
        ts: String::new(),
        source: "t3".into(),
        actor: Actor::Tool,
        event_type,
        tool_name: None,
        exit_code,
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
        parent_session_id: None,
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
        assert_eq!(
            distill_with_type(content, EventType::ToolResult, None)?.stack,
            [tag],
            "{content}"
        );
    }
    let unrelated = distill_with_type(
        "aube TUF provenance check, go to the dashboard",
        EventType::Error,
        Some(1),
    )?;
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
            distill_with_type(content, EventType::Error, Some(1))?
                .error_tags
                .iter()
                .any(|actual| actual == tag),
            "{content}"
        );
        assert_eq!(
            distill_with_type(content, EventType::ToolResult, None)?.error_tags,
            Vec::<String>::new(),
            "non-error ToolResult with no exit_code must not emit error_tags for {content}"
        );
    }
    assert_eq!(
        distill_with_type(
            "test result: ok. 1 passed; 0 failed. Lint passed.",
            EventType::ToolResult,
            Some(0),
        )?
        .error_tags,
        Vec::<String>::new()
    );
    Ok(())
}

fn make_span(
    case_id: &CaseId,
    seq: u64,
    actor: Actor,
    event_type: EventType,
    exit_code: Option<i32>,
    tokens: Option<u64>,
    content: &str,
) -> Result<EventSpan, Box<dyn std::error::Error>> {
    Ok(EventSpan {
        case_id: case_id.clone(),
        seq: NonZeroU64::new(seq).ok_or("seq")?,
        span_id: format!("s-{seq}"),
        parent_span_id: None,
        ts: "2026-12-21T10:00:00Z".into(),
        source: "t3".into(),
        actor,
        event_type,
        tool_name: (event_type != EventType::Message).then(|| "bash".into()),
        exit_code,
        tokens,
        duration_ms: None,
        content: content.into(),
        blob_ref: None,
        reasoning: None,
    })
}

#[test]
fn distiller_streams_past_80_events_avoids_prose_false_positives_and_gates_what_worked()
-> TestResult {
    let case_id = CaseId::parse("2026-12-21_t3_00112233")?;
    let mut events = vec![
        make_span(
            &case_id,
            1,
            Actor::User,
            EventType::Message,
            None,
            Some(100),
            "Please check TLS handshake, OOMKilled, timeout, and TUF provenance docs",
        )?,
        make_span(
            &case_id,
            2,
            Actor::Tool,
            EventType::ToolResult,
            None,
            Some(50),
            "Read file output mentioning TLS handshake, OOMKilled, timeout, permission denied, provenance",
        )?,
        make_span(
            &case_id,
            3,
            Actor::Tool,
            EventType::ToolResult,
            Some(0),
            None,
            "TLS handshake ok; permission denied test fixture passed",
        )?,
        make_span(
            &case_id,
            4,
            Actor::Assistant,
            EventType::ToolCall,
            None,
            None,
            r#"{"command":"ls -la && cargo test --workspace && curl -I https://example.invalid"}"#,
        )?,
        make_span(
            &case_id,
            5,
            Actor::Assistant,
            EventType::ToolCall,
            None,
            None,
            r#"{"input":{"cmd":"pytest -q; ruff check ."}}"#,
        )?,
    ];
    for seq in 6..120_u64 {
        events.push(make_span(
            &case_id,
            seq,
            Actor::Assistant,
            EventType::Message,
            None,
            None,
            "Working on step",
        )?);
    }
    let clean_card = DeterministicCardDistiller.distill(&DistillInput {
        case_id: &case_id,
        title: "Clean prose session",
        repo_id: None,
        parent_session_id: Some("t3:parent-1"),
        outcome: "success",
        models: &["gemini-4-neon".into()],
        events: &events,
    });
    assert_eq!(clean_card.error_tags, Vec::<String>::new());
    assert_eq!(clean_card.metrics.total_tokens, Some(150));
    assert_eq!(clean_card.parent_session_id.as_deref(), Some("t3:parent-1"));
    assert_eq!(
        clean_card.verification_commands,
        vec!["cargo test --workspace", "pytest -q", "ruff check ."]
    );
    assert_eq!(clean_card.what_worked, vec!["Working on step"]);

    events.push(make_span(
        &case_id,
        120,
        Actor::Tool,
        EventType::Error,
        Some(1),
        Some(200),
        "kubectl apply failed: connection refused",
    )?);
    let failed_card = DeterministicCardDistiller.distill(&DistillInput {
        case_id: &case_id,
        title: "Failed late session",
        repo_id: None,
        parent_session_id: None,
        outcome: "failed",
        models: &[],
        events: &events,
    });
    assert!(failed_card.stack.iter().any(|s| s == "kubernetes"));
    assert!(failed_card.error_tags.iter().any(|t| t == "network_error"));
    assert_eq!(failed_card.what_worked, Vec::<String>::new());
    assert_eq!(failed_card.metrics.total_tokens, Some(350));
    Ok(())
}

#[test]
fn distiller_bounds_nested_json_command_lookup_and_handles_empty_metrics() -> TestResult {
    let case_id = CaseId::parse("2026-12-25_t3_00112233")?;
    let nested = |depth: usize| {
        let mut s = String::new();
        for _ in 0..depth {
            s.push_str(r#"{"input":"#);
        }
        s.push_str(r#"{"command":"pytest -q"}"#);
        for _ in 0..depth {
            s.push('}');
        }
        s
    };

    let within = make_span(
        &case_id,
        1,
        Actor::Assistant,
        EventType::ToolCall,
        None,
        None,
        &nested(16),
    )?;
    let too_deep = make_span(
        &case_id,
        2,
        Actor::Assistant,
        EventType::ToolCall,
        None,
        None,
        &nested(64),
    )?;
    let extreme = make_span(
        &case_id,
        3,
        Actor::Assistant,
        EventType::ToolCall,
        None,
        None,
        &nested(128),
    )?;

    let within_card = DeterministicCardDistiller.distill(&DistillInput {
        case_id: &case_id,
        title: "Within depth",
        repo_id: None,
        parent_session_id: None,
        outcome: "success",
        models: &[],
        events: &[within],
    });
    assert_eq!(within_card.verification_commands, vec!["pytest -q"]);
    assert_eq!(within_card.metrics.total_tokens, None);
    assert_eq!(within_card.metrics.duration_sec, 0);

    let deep_card = DeterministicCardDistiller.distill(&DistillInput {
        case_id: &case_id,
        title: "Deep nesting",
        repo_id: None,
        parent_session_id: None,
        outcome: "success",
        models: &[],
        events: &[too_deep, extreme],
    });
    assert_eq!(deep_card.verification_commands, Vec::<String>::new());

    let mut e1 = make_span(
        &case_id,
        1,
        Actor::User,
        EventType::Message,
        None,
        Some(0),
        "a",
    )?;
    e1.ts = "2026-12-25T10:00:00Z".into();
    let mut e2 = make_span(
        &case_id,
        2,
        Actor::Assistant,
        EventType::Message,
        None,
        None,
        "b",
    )?;
    e2.ts = "2026-12-25T10:00:42Z".into();
    let metrics_card = DeterministicCardDistiller.distill(&DistillInput {
        case_id: &case_id,
        title: "Metrics",
        repo_id: None,
        parent_session_id: None,
        outcome: "success",
        models: &[],
        events: &[e1, e2],
    });
    assert_eq!(metrics_card.metrics.total_tokens, Some(0));
    assert_eq!(metrics_card.metrics.duration_sec, 42);
    Ok(())
}
