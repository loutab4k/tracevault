use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Tabs};

use super::{DetailTab, TuiApp};
use crate::terminal_field as clean;

pub(super) const ACCENT: Color = Color::Rgb(103, 218, 216);
pub(super) const GOOD: Color = Color::Rgb(143, 216, 151);
pub(super) const ALERT: Color = Color::Rgb(255, 191, 111);
pub(super) const TEXT: Color = Color::Rgb(223, 231, 239);
pub(super) const DIM: Color = Color::Rgb(152, 172, 192);
const EDGE: Color = Color::Rgb(76, 99, 123);
const SELECTED: Color = Color::Rgb(32, 64, 78);

fn panel(title: impl Into<Line<'static>>) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(EDGE)
        .title(title)
}

fn header(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let title = Line::from(vec![
        Span::styled(" tracevault ", Style::new().fg(ACCENT).bold()),
        Span::styled(
            format!(
                " {} searchable · {} verified ",
                app.stats.searchable_cases, app.stats.verified_revisions
            ),
            DIM,
        ),
    ]);
    let mut bar = panel(title);
    if app.is_searching() {
        bar = bar.border_style(ACCENT);
    }
    let input = bar.inner(area);
    let prefix = Span::styled(" / ", ACCENT);
    let hint = if app.is_searching() {
        "Type to search  ·  Enter to keep  ·  Esc to cancel"
    } else {
        "Search sanitized cases"
    };
    let field = if app.query.is_empty() {
        Span::styled(hint, DIM)
    } else {
        let mut query = clean(&app.query);
        let width = usize::from(input.width).saturating_sub(prefix.width() + 1);
        let mut left = 0;
        let mut available = Span::raw(&query).width();
        if available > width {
            for glyph in Span::raw(&query).styled_graphemes(Style::new()) {
                if available <= width {
                    break;
                }
                available = available.saturating_sub(Span::raw(glyph.symbol).width());
                left += glyph.symbol.len();
            }
            query.drain(..left);
        }
        Span::styled(query, TEXT)
    };
    if app.is_searching() && input.height != 0 && input.width > 3 {
        let used = prefix.width()
            + if app.query.is_empty() {
                0
            } else {
                field.width()
            };
        frame.set_cursor_position((input.x + u16::try_from(used).unwrap_or_default(), input.y));
    }
    frame.render_widget(
        Paragraph::new(Line::from(vec![prefix, field])).block(bar),
        area,
    );
}

fn fit(text: &str, width: usize) -> String {
    let line = Span::raw(text);
    if line.width() <= width {
        return text.to_owned();
    }
    let mut remaining = width.saturating_sub(1);
    let mut output = String::new();
    for glyph in line.styled_graphemes(Style::new()) {
        let cells = Span::raw(glyph.symbol).width();
        if cells > remaining {
            break;
        }
        output.push_str(glyph.symbol);
        remaining -= cells;
    }
    output.push('…');
    output
}

fn list(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let budget = usize::from(area.width).saturating_sub(4);
    let items = app.hits.iter().map(|hit| {
        let color = if hit.outcome == "success" {
            GOOD
        } else {
            ALERT
        };
        let primary = Line::from(vec![
            Span::styled("● ", color),
            Span::styled(
                fit(&clean(&hit.title), budget.saturating_sub(2)),
                Style::new().fg(TEXT).bold(),
            ),
        ]);
        let repository = hit
            .repo_id
            .as_deref()
            .map_or_else(|| hit.case_id.to_string(), clean);
        let status = Span::styled(format!("  {} ", clean(&hit.outcome)), color);
        let short_repo = repository
            .strip_prefix("github.com/")
            .unwrap_or(&repository);
        let location = fit(
            &format!("· r{} · {short_repo}", hit.revision.get()),
            budget.saturating_sub(status.width()),
        );
        let secondary = Line::from(vec![status, Span::styled(location, DIM)]);
        ListItem::new(vec![primary, secondary])
    });
    let count = app.hits.len();
    let position = if count == 0 { 0 } else { app.selected + 1 };
    let cases = List::new(items)
        .block(panel(format!(" Cases  {position}/{count} ")))
        .highlight_symbol("▌ ")
        .highlight_style(Style::new().bg(SELECTED).fg(ACCENT));
    let mut state = ListState::default().with_selected(app.selected_hit().map(|_| app.selected));
    frame.render_stateful_widget(cases, area, &mut state);
}

fn tabs(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let names = ["1 Card", "2 Outline", "3 Events", "4 GC", "5 Blob"];
    let labels = if area.width < 48 {
        vec![names[app.tab.index()]]
    } else {
        names.to_vec()
    };
    let selected = if labels.len() == 1 {
        0
    } else {
        app.tab.index()
    };
    let tabs = Tabs::new(labels)
        .select(selected)
        .divider(" ")
        .style(DIM)
        .highlight_style(Style::new().fg(ACCENT).bg(SELECTED).bold());
    frame.render_widget(tabs, area);
}

fn append<'a>(line: &mut Line<'a>, value: &'a str, style: Style) {
    if let Some(last) = line.spans.last_mut()
        && last.style == style
    {
        last.content.to_mut().push_str(value);
    } else {
        line.push_span(Span::styled(value, style));
    }
}

// Use the same physical rows for drawing and scrolling, including wide graphemes and long tokens.
fn wrap<'a>(lines: &'a [Line<'static>], width: usize) -> Vec<Line<'a>> {
    let mut rows = Vec::new();
    if width == 0 {
        return rows;
    }
    for source in lines {
        let mut row = Line::default();
        let mut used = 0;
        for span in &source.spans {
            for word in span.content.split_inclusive(char::is_whitespace) {
                let size = Span::raw(word).width();
                if used != 0 && used + size > width {
                    rows.push(std::mem::take(&mut row));
                    used = 0;
                }
                if size <= width {
                    append(&mut row, word, span.style);
                    used += size;
                } else {
                    let mut start = 0;
                    for glyph in Span::raw(word).styled_graphemes(span.style) {
                        let len = glyph.symbol.len();
                        let cells = Span::raw(glyph.symbol).width();
                        if used != 0 && used + cells > width {
                            rows.push(std::mem::take(&mut row));
                            used = 0;
                        }
                        append(&mut row, &word[start..start + len], glyph.style);
                        start += len;
                        used += cells;
                    }
                }
            }
        }
        rows.push(row);
    }
    rows
}

fn detail(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let raw_caption = app.detail.caption();
    let caption = if raw_caption.is_empty() {
        String::new()
    } else {
        format!(" {raw_caption} ")
    };
    let mut block = panel(caption);
    if app.detail.is_error() {
        block = block.border_style(ALERT);
    }
    let viewport = block.inner(area);
    let height = usize::from(viewport.height);
    let lines = app.detail.lines();
    let rows = wrap(&lines, usize::from(viewport.width));
    let max = rows.len().saturating_sub(height);
    let start = app.scroll.get().min(max);
    app.max_scroll.set(max);
    app.scroll.set(start);
    app.viewport.set(height);
    if max > 0 && height > 0 {
        block = block.title_bottom(
            Line::from(format!(
                " {}–{} / {} ",
                start + 1,
                start + height,
                rows.len()
            ))
            .right_aligned(),
        );
    }
    let visible = rows
        .into_iter()
        .skip(start)
        .take(height)
        .collect::<Vec<_>>();
    frame.render_widget(Paragraph::new(visible).style(TEXT).block(block), area);
}

fn footer(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let text = if app.is_searching() {
        " Enter keep   Esc cancel   Ctrl-U clear"
    } else if area.width < 82 {
        " j/k case   / search   Tab view   ? keys   q quit"
    } else if app.tab == DetailTab::Blob {
        " n/p blob   ←/→ page   u/d scroll   g/G ends   Tab view   ? keys   q quit"
    } else {
        " j/k case   / search   Tab view   u/d scroll   g/G ends   r reload   ? keys   q quit"
    };
    frame.render_widget(Paragraph::new(text).style(DIM), area);
}

fn help(frame: &mut Frame<'_>, area: Rect) {
    let width = area.width.min(63);
    let height = area.height.min(14);
    let popup = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let shortcuts = [
        ("j / k", "Select a case"),
        ("1–5 · Tab", "Card, outline, events, GC or blob"),
        ("/", "Search as you type"),
        ("Ctrl-U", "Clear the search"),
        ("Enter / Esc", "Keep or cancel search"),
        ("u / d", "Scroll by half a screen"),
        ("g / G", "First or last visible row"),
        ("← / →", "Previous or next content page"),
        ("p / n", "Previous or next blob"),
        ("r", "Reload the index"),
        ("? / Esc", "Close help"),
        ("q / Ctrl-C", "Quit the explorer"),
    ];
    let lines = shortcuts
        .into_iter()
        .map(|(key, hint)| {
            Line::from(vec![
                Span::styled(format!("  {key:<15}"), ACCENT),
                Span::styled(hint, TEXT),
            ])
        })
        .collect::<Vec<_>>();
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(panel(" Keyboard shortcuts ").border_style(ACCENT)),
        popup,
    );
}

/// Draw the explorer to a live terminal or to a headless test backend.
pub fn render_app(frame: &mut Frame<'_>, app: &TuiApp) {
    let area = frame.area();
    if area.width < 34 || area.height < 10 {
        frame.render_widget(
            Paragraph::new("Resize terminal · q quits").style(ALERT),
            area,
        );
        return;
    }
    let [top, body, bottom] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(area);
    header(frame, app, top);
    let right = if area.width >= 86 {
        let [left, right] =
            Layout::horizontal([Constraint::Percentage(35), Constraint::Fill(1)]).areas(body);
        list(frame, app, left);
        right
    } else if area.height >= 17 {
        let [left, right] =
            Layout::vertical([Constraint::Length(4), Constraint::Fill(1)]).areas(body);
        list(frame, app, left);
        right
    } else {
        body
    };
    let [navigation, view] =
        Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(right);
    tabs(frame, app, navigation);
    detail(frame, app, view);
    footer(frame, app, bottom);
    if app.is_help() {
        help(frame, area);
    }
}
