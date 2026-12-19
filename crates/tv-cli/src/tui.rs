use std::io;
use std::time::Duration;

use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use tv_gateway::{AgentReadGateway, Gateway, ReadCaseRequest};
use tv_index::{IndexStats, SearchHit, SearchQuery, SqliteIndex};
use tv_spec::ReadView;
use tv_vault::{AgeSanitizedKeyRing, OpenDalVault};

use crate::gc::{GcDryRunReport, evaluate_gc_dry_run};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTab {
    Card,
    Outline,
    Events,
    GcDryRun,
}

impl DetailTab {
    const ALL: [Self; 4] = [Self::Card, Self::Outline, Self::Events, Self::GcDryRun];

    fn index(self) -> usize {
        match self {
            Self::Card => 0,
            Self::Outline => 1,
            Self::Events => 2,
            Self::GcDryRun => 3,
        }
    }

    fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug)]
pub struct TuiApp {
    pub query: String,
    pub searching: bool,
    pub show_help: bool,
    pub should_quit: bool,
    pub tab: DetailTab,
    pub scroll: u16,
    pub selected: usize,
    pub hits: Vec<SearchHit>,
    pub detail_text: String,
    pub status_line: String,
    pub stats: IndexStats,
    pub gc_report: GcDryRunReport,
}

impl TuiApp {
    #[must_use]
    pub fn new(stats: IndexStats, gc_report: GcDryRunReport, hits: Vec<SearchHit>) -> Self {
        let status_line = format!(
            "tracevault | cases: {} (searchable: {}, verified: {}) | / search  Tab view  ? help  q quit",
            stats.total_cases, stats.searchable_cases, stats.verified_revisions
        );
        Self {
            query: String::new(),
            searching: false,
            show_help: false,
            should_quit: false,
            tab: DetailTab::Card,
            scroll: 0,
            selected: 0,
            hits,
            detail_text: "No cases indexed yet. Run `tracevault collect` to add a case.".to_owned(),
            status_line,
            stats,
            gc_report,
        }
    }

    #[must_use]
    pub fn selected_hit(&self) -> Option<&SearchHit> {
        self.hits.get(self.selected)
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.kind != KeyEventKind::Press {
            return false;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return false;
        }
        if self.show_help {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?' | 'q')) {
                self.show_help = false;
            }
            return false;
        }
        if self.searching {
            return self.handle_search_key(key);
        }
        self.handle_nav_key(key)
    }

    fn handle_search_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                self.searching = false;
                true
            }
            KeyCode::Backspace => {
                self.query.pop();
                true
            }
            KeyCode::Char(ch)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.query.push(ch);
                true
            }
            _ => false,
        }
    }

    fn handle_nav_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                false
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                false
            }
            KeyCode::Char('/') => {
                self.searching = true;
                false
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if !self.hits.is_empty() && self.selected + 1 < self.hits.len() {
                    self.selected += 1;
                    self.scroll = 0;
                    return true;
                }
                false
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if self.selected > 0 {
                    self.selected -= 1;
                    self.scroll = 0;
                    return true;
                }
                false
            }
            KeyCode::Tab | KeyCode::Char(']') => {
                self.tab = self.tab.next();
                self.scroll = 0;
                true
            }
            KeyCode::BackTab | KeyCode::Char('[') => {
                self.tab = self.tab.prev();
                self.scroll = 0;
                true
            }
            KeyCode::Char('1') => self.set_tab(DetailTab::Card),
            KeyCode::Char('2') => self.set_tab(DetailTab::Outline),
            KeyCode::Char('3') => self.set_tab(DetailTab::Events),
            KeyCode::Char('4') => self.set_tab(DetailTab::GcDryRun),
            KeyCode::PageDown | KeyCode::Char('d') => {
                self.scroll = self.scroll.saturating_add(10);
                false
            }
            KeyCode::PageUp | KeyCode::Char('u') => {
                self.scroll = self.scroll.saturating_sub(10);
                false
            }
            _ => false,
        }
    }

    fn set_tab(&mut self, tab: DetailTab) -> bool {
        if self.tab == tab {
            false
        } else {
            self.tab = tab;
            self.scroll = 0;
            true
        }
    }

    pub async fn refresh_from_gateway(
        &mut self,
        gateway: &AgentReadGateway<SqliteIndex, OpenDalVault, AgeSanitizedKeyRing>,
    ) {
        let q = SearchQuery {
            query: self.query.clone(),
            limit: 100,
            ..SearchQuery::default()
        };
        match gateway.search_cases(&q) {
            Ok(hits) => {
                self.hits = hits;
                if self.selected >= self.hits.len() {
                    self.selected = self.hits.len().saturating_sub(1);
                }
                self.status_line = format!(
                    "tracevault | cases: {} (searchable: {}, verified: {}) | / search  Tab view  ? help  q quit",
                    self.stats.total_cases,
                    self.stats.searchable_cases,
                    self.stats.verified_revisions
                );
                self.refresh_detail(gateway).await;
            }
            Err(e) => {
                self.status_line = format!("Search error: {e}");
                self.detail_text = format!("Search failed: {e}");
            }
        }
    }

    pub async fn refresh_detail(
        &mut self,
        gateway: &AgentReadGateway<SqliteIndex, OpenDalVault, AgeSanitizedKeyRing>,
    ) {
        if self.tab == DetailTab::GcDryRun {
            self.detail_text = serde_json::to_string_pretty(&self.gc_report)
                .unwrap_or_else(|_| "GC dry-run report unavailable".to_owned());
            return;
        }
        let Some(hit) = self.selected_hit().cloned() else {
            "No matching searchable cases.".clone_into(&mut self.detail_text);
            return;
        };
        let view = match self.tab {
            DetailTab::Card => ReadView::Card,
            DetailTab::Outline => ReadView::Outline,
            DetailTab::Events => ReadView::Events,
            DetailTab::GcDryRun => return,
        };
        let req = ReadCaseRequest {
            case_id: hit.case_id.clone(),
            revision: Some(hit.revision),
            view,
            offset: 0,
            limit: 100,
            blob_ref: None,
        };
        match gateway.read_case(&req).await {
            Ok(resp) => {
                self.detail_text = resp.content;
            }
            Err(e) => {
                self.detail_text = format!(
                    "Unable to load {} ({}): {e}",
                    hit.case_id.as_str(),
                    view.as_str()
                );
            }
        }
    }
}

pub fn render_app(frame: &mut Frame<'_>, app: &TuiApp) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(frame.area());

    render_header(frame, app, outer[0]);
    render_body(frame, app, outer[1]);
    render_footer(frame, app, outer[2]);

    if app.show_help {
        render_help_overlay(frame, frame.area());
    }
}

fn render_header(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let title = if app.searching {
        " Search (type query, Enter/Esc to apply) "
    } else {
        " tracevault — Sanitized Vault Explorer (press / to search) "
    };
    let border_style = if app.searching {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Cyan)
    };
    let text = if app.query.is_empty() {
        Line::from(Span::styled(
            "Filter FTS5 index...",
            Style::default().fg(Color::DarkGray),
        ))
    } else {
        Line::from(app.query.as_str())
    };
    let bar = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(border_style),
    );
    frame.render_widget(bar, area);
}

fn render_body(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
        .split(area);

    let items: Vec<ListItem<'_>> = app
        .hits
        .iter()
        .map(|h| {
            let repo = h.repo_id.as_deref().unwrap_or("-");
            let line1 = Line::from(vec![
                Span::styled(
                    format!("[{}] ", h.outcome),
                    Style::default().fg(if h.outcome == "success" {
                        Color::Green
                    } else {
                        Color::Yellow
                    }),
                ),
                Span::styled(
                    h.title.as_str(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
            ]);
            let line2 = Line::from(Span::styled(
                format!(
                    "  {} · r{} · {}",
                    h.case_id.as_str(),
                    h.revision.get(),
                    repo
                ),
                Style::default().fg(Color::DarkGray),
            ));
            ListItem::new(vec![line1, line2])
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Cases ({}) ", app.hits.len())),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        );
    let mut state = ListState::default();
    if !app.hits.is_empty() {
        state.select(Some(app.selected));
    }
    frame.render_stateful_widget(list, panes[0], &mut state);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(panes[1]);

    let tab_titles = vec!["1 Card", "2 Outline", "3 Events", "4 GC Dry-Run"];
    let tabs = Tabs::new(tab_titles)
        .block(Block::default().borders(Borders::ALL).title(" View "))
        .select(app.tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, right[0]);

    let detail = Paragraph::new(app.detail_text.as_str())
        .block(Block::default().borders(Borders::ALL).title(" Payload "))
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    frame.render_widget(detail, right[1]);
}

fn render_footer(frame: &mut Frame<'_>, app: &TuiApp, area: Rect) {
    let footer = Paragraph::new(app.status_line.as_str())
        .style(Style::default().bg(Color::DarkGray).fg(Color::White));
    frame.render_widget(footer, area);
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect) {
    let y = area.height / 5;
    let popup = Rect {
        x: area.width / 6,
        y,
        width: area.width.saturating_mul(2) / 3,
        height: 11.min(area.height.saturating_sub(y)),
    };
    frame.render_widget(Clear, popup);
    let help = Paragraph::new(
        "Keys:\n\
         j / k / Up / Down : Select case\n\
         1..4 or Tab / [ ] : Switch Card / Outline / Events / GC Dry-Run\n\
         /                 : Live FTS5 search (Enter/Esc to finish)\n\
         u / d / PgUp/PgDn : Scroll detail pane\n\
         ?                 : Toggle help\n\
         q / Ctrl-C        : Quit",
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Help (press Esc or ?) ")
            .border_style(Style::default().fg(Color::Yellow)),
    );
    frame.render_widget(help, popup);
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen, Show);
    }
}

pub async fn run_interactive_tui(
    gateway: AgentReadGateway<SqliteIndex, OpenDalVault, AgeSanitizedKeyRing>,
) -> Result<(), String> {
    let stats = gateway.index().stats().map_err(|e| e.to_string())?;
    let gc_report = evaluate_gc_dry_run(gateway.index())?;
    let initial_hits = gateway
        .search_cases(&SearchQuery {
            limit: 100,
            ..SearchQuery::default()
        })
        .map_err(|e| e.to_string())?;

    let mut app = TuiApp::new(stats, gc_report, initial_hits);
    app.refresh_detail(&gateway).await;

    enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|e| format!("enter alt screen: {e}"))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|e| format!("init terminal: {e}"))?;

    while !app.should_quit {
        terminal
            .draw(|f| render_app(f, &app))
            .map_err(|e| format!("tui draw failed: {e}"))?;
        if event::poll(Duration::from_millis(120)).map_err(|e| format!("poll event: {e}"))?
            && let Event::Key(key) = event::read().map_err(|e| format!("read event: {e}"))?
            && app.handle_key(key)
        {
            app.refresh_from_gateway(&gateway).await;
        }
    }
    Ok(())
}
