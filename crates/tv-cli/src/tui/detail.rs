use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use std::fmt::Write;
use tv_gateway::{ReadCaseRequest, ReadCaseResponse};
use tv_index::{IndexReader, IndexedRevisionRecord, ReadOnlySqliteIndex};
use tv_spec::{Actor, CaseCard, EventSpan, EventType, HexDigest64, ReadView, RevisionNumber};
use tv_vault::SanitizedVaultReader;

use super::render::{ACCENT, ALERT, DIM, GOOD, TEXT};
use super::{DetailState, DetailTab, Reader, TuiApp};
use crate::commands::classification_label;
use crate::gc::visible_gc;
use crate::terminal_field as clean;

impl DetailTab {
    pub(super) const fn page_size(self) -> u32 {
        match self {
            Self::Blob => 8192,
            _ => 40,
        }
    }
}

fn tag(text: &str, color: Color) -> Span<'static> {
    Span::styled(clean(text), Style::new().fg(color).bold())
}

fn row(label: &str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<11}"), DIM),
        Span::styled(clean(value), TEXT),
    ])
}

fn section(lines: &mut Vec<Line<'static>>, title: &str, items: &[String], color: Color) {
    if items.is_empty() {
        return;
    }
    lines.push(Line::default());
    lines.push(Line::from(tag(title, color)));
    for item in items {
        lines.push(Line::from(vec![
            Span::styled("• ", color),
            Span::raw(clean(item)),
        ]));
    }
}

fn card(body: &str, record: &IndexedRevisionRecord) -> Result<Vec<Line<'static>>, String> {
    let case: CaseCard = serde_json::from_str(body).map_err(|_| "Invalid sanitized card.")?;
    let badge = classification_label(record.classification);
    let status = if case.outcome == "success" {
        GOOD
    } else {
        ALERT
    };
    let mut lines = vec![
        Line::from(tag(&case.title, TEXT)),
        Line::from(vec![
            tag(&format!("[{badge}]"), ACCENT),
            Span::raw("   "),
            tag(&case.outcome, status),
        ]),
        Line::default(),
        row("Repository", case.repo_id.as_deref().unwrap_or("—")),
    ];
    if !case.stack.is_empty() {
        lines.push(row("Stack", &case.stack.join(" · ")));
    }
    if !case.error_tags.is_empty() {
        lines.push(row("Errors", &case.error_tags.join(" · ")));
    }
    let metrics = case.metrics;
    let duration = if metrics.duration_sec >= 60 {
        format!(
            "{}m {:02}s",
            metrics.duration_sec / 60,
            metrics.duration_sec % 60
        )
    } else {
        format!("{}s", metrics.duration_sec)
    };
    lines.push(row(
        "Activity",
        &format!(
            "{} events · {} tool calls · {duration}",
            metrics.event_count, metrics.tool_calls
        ),
    ));
    if !metrics.models.is_empty() {
        lines.push(row("Models", &metrics.models.join(" · ")));
    }
    if !case.goal.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(tag("Goal", ACCENT)));
        lines.push(Line::from(clean(&case.goal)));
    }
    section(&mut lines, "What worked", &case.what_worked, GOOD);
    section(&mut lines, "Dead ends", &case.dead_ends, ALERT);
    section(
        &mut lines,
        "Verification",
        &case.verification_commands,
        ACCENT,
    );
    Ok(lines)
}

fn heading(event: &EventSpan) -> Line<'static> {
    let (actor, color) = match event.actor {
        Actor::Assistant => ("Assistant", ACCENT),
        Actor::User => ("User", GOOD),
        Actor::Tool => ("Tool", Color::LightMagenta),
        Actor::System => ("System", DIM),
    };
    let kind = match event.event_type {
        EventType::Message => "",
        EventType::ToolCall => "call",
        EventType::ToolResult => "result",
        EventType::Error => "error",
        EventType::Compaction => "compaction",
    };
    let time = event
        .ts
        .split_once('T')
        .and_then(|(_, clock)| clock.get(..8))
        .unwrap_or(&event.ts);
    let mut parts = vec![
        Span::styled(format!("{:>3}  {}  ", event.seq, clean(time)), DIM),
        tag(actor, color),
    ];
    for field in [kind, event.tool_name.as_deref().unwrap_or("")] {
        if !field.is_empty() {
            parts.push(Span::raw(format!("  {}", clean(field))));
        }
    }
    if let Some(code) = event.exit_code {
        parts.push(tag(
            &format!("  exit {code}"),
            if code == 0 { GOOD } else { ALERT },
        ));
    }
    if let Some(digest) = &event.blob_ref {
        parts.push(tag(
            &format!("  5 Blob · {}", &digest.as_str()[..10]),
            ACCENT,
        ));
    }
    Line::from(parts)
}

fn timeline(body: &str, compact: bool) -> Result<Vec<Line<'static>>, String> {
    let mut lines = Vec::new();
    for line in body.lines() {
        let event: EventSpan =
            serde_json::from_str(line).map_err(|_| "Invalid sanitized event.")?;
        lines.push(heading(&event));
        if compact {
            let mut chars = event.content.chars();
            let preview = clean(&chars.by_ref().take(120).collect::<String>());
            let more = if chars.next().is_some() { "…" } else { "" };
            lines.push(Line::from(format!("  │  {preview}{more}")));
        } else {
            lines.extend(event.content.lines().map(|line| Line::from(clean(line))));
            lines.push(Line::default());
        }
    }
    Ok(lines)
}

fn gc(index: &ReadOnlySqliteIndex) -> Result<DetailState, String> {
    let report = visible_gc(index)?;
    let mut lines = vec![
        Line::from(tag("Dry run · deletion locked", ALERT)),
        Line::from(format!(
            "{} visible artifacts · {} bytes · 0 eligible",
            report.candidate_count, report.total_bytes_inspected
        )),
    ];
    for item in report.candidates {
        lines.push(Line::default());
        lines.push(Line::from(tag(
            &format!("{} · r{} · {}", item.case_id, item.revision, item.source),
            ACCENT,
        )));
        lines.push(row("State", &item.state));
        lines.push(row("Blockers", &item.block_reasons.join(" · ")));
    }
    Ok(DetailState::GcPreview(lines))
}

fn blobs(record: &IndexedRevisionRecord) -> Vec<HexDigest64> {
    record
        .sanitized_objects
        .keys()
        .filter_map(|path| {
            let raw = path
                .as_str()
                .strip_prefix("sanitized/blobs/")?
                .strip_suffix(".txt")?;
            HexDigest64::parse("sha256", raw).ok()
        })
        .collect()
}

fn page_detail(
    tab: DetailTab,
    response: &ReadCaseResponse,
    record: &IndexedRevisionRecord,
    blob: usize,
    refs: &[HexDigest64],
) -> Result<DetailState, String> {
    let mut caption = format!("r{}", response.revision.get());
    let lines = match tab {
        DetailTab::Card => card(&response.content, record)?,
        DetailTab::Events | DetailTab::Outline => {
            timeline(&response.content, tab == DetailTab::Outline)?
        }
        DetailTab::Blob => {
            let _ = write!(
                caption,
                " · Blob {}/{} · {}",
                blob + 1,
                refs.len(),
                &refs[blob].as_str()[..10]
            );
            response
                .content
                .lines()
                .map(|line| Line::from(clean(line)))
                .collect()
        }
        DetailTab::GcDryRun => return Err("Use the GC preview instead.".into()),
    };
    if let Some(page) = &response.page
        && page.total > 0
    {
        let _ = write!(
            caption,
            " · {}–{} of {}",
            page.offset + 1,
            page.offset + page.returned,
            page.total
        );
        if page.has_more || page.offset > 0 {
            caption.push_str(" · ← →");
        }
    }
    match (tab, response.page) {
        (DetailTab::Blob, Some(page)) => Ok(DetailState::Blob {
            caption,
            lines,
            page,
            blob_count: refs.len(),
        }),
        (DetailTab::Blob, None) => Err("Blob view response is missing pagination metadata.".into()),
        (_, Some(page)) => Ok(DetailState::Paged {
            caption,
            lines,
            page,
        }),
        (_, None) => Ok(DetailState::Card { caption, lines }),
    }
}

pub(super) async fn load<V: SanitizedVaultReader + 'static>(
    app: &TuiApp,
    reader: &Reader<V>,
) -> Result<DetailState, String> {
    let view = match app.tab {
        DetailTab::GcDryRun => return gc(reader.index()),
        DetailTab::Card => ReadView::Card,
        DetailTab::Outline | DetailTab::Events => ReadView::Events,
        DetailTab::Blob => ReadView::Blob,
    };
    let Some(hit) = app.selected_hit() else {
        return Ok(if app.stats.total_cases == 0 {
            DetailState::Onboarding
        } else {
            DetailState::EmptySearch
        });
    };
    let case = reader
        .index()
        .get_case(&hit.case_id)
        .map_err(|_| "Cannot read the case index.")?
        .filter(|case| !case.classification.is_vault_only())
        .ok_or("Case is no longer searchable. Press r to reload.")?;
    let Some(number) = case.latest_verified_revision else {
        return Ok(DetailState::StagedOnly(format!(
            "Staged only. Run tracevault upload-and-verify {} to read this case.",
            hit.case_id
        )));
    };
    let revision = RevisionNumber::new(number).map_err(|_| "Invalid revision number.")?;
    let record = reader
        .index()
        .get_revision(&hit.case_id, Some(revision))
        .map_err(|_| "Cannot read revision metadata.")?
        .filter(|r| !r.classification.is_vault_only())
        .ok_or("This revision is unavailable.")?;
    let refs = if view == ReadView::Blob {
        let refs = blobs(&record);
        if refs.is_empty() {
            return Ok(DetailState::Card {
                caption: String::new(),
                lines: vec![Line::from("No offloaded text blobs in this revision.")],
            });
        }
        refs
    } else {
        Vec::new()
    };
    let blob = app.blob.min(refs.len().saturating_sub(1));
    let response = reader
        .read_case_unframed(&ReadCaseRequest {
            case_id: hit.case_id.clone(),
            revision: Some(revision),
            view,
            offset: app.offset,
            limit: app.tab.page_size(),
            blob_ref: refs.get(blob).cloned(),
        })
        .await
        .map_err(|_| "Unable to read verified content. Check the vault with tracevault doctor.")?;
    page_detail(app.tab, &response, &record, blob, &refs)
}
