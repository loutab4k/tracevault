mod detail;
mod input;
mod render;

use std::cell::Cell;
use std::io;
use std::sync::Arc;

use crossterm::cursor::Show;
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, enable_raw_mode};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::text::Line;
use tv_gateway::{AgentReadGateway, Gateway};
use tv_index::{IndexStats, SearchHit, SearchQuery, SqliteIndex};
use tv_spec::UntrustedFramePage;
use tv_vault::{AgeSanitizedKeyRing, SanitizedVaultReader};

pub use input::Refresh;
pub use render::render_app;

type Reader<V> = AgentReadGateway<SqliteIndex, V, AgeSanitizedKeyRing>;
const ONBOARDING: &str =
    "No cases indexed yet. Run tracevault collect or tracevault sync to add a case.";

/// Available detail views. GC is evaluated only while its tab is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTab {
    Card,
    Outline,
    Events,
    GcDryRun,
    Blob,
}

impl DetailTab {
    const ALL: [Self; 5] = [
        Self::Card,
        Self::Outline,
        Self::Events,
        Self::GcDryRun,
        Self::Blob,
    ];

    fn index(self) -> usize {
        match self {
            Self::Card => 0,
            Self::Outline => 1,
            Self::Events => 2,
            Self::GcDryRun => 3,
            Self::Blob => 4,
        }
    }
}

#[derive(Default, Debug)]
struct Detail {
    lines: Vec<Line<'static>>,
    caption: String,
    page: Option<UntrustedFramePage>,
    blob_count: usize,
}

impl Detail {
    fn message(message: impl Into<String>) -> Self {
        Self {
            lines: vec![Line::from(message.into())],
            ..Self::default()
        }
    }
}

/// Interactive explorer state, separate from terminal I/O and network requests.
#[derive(Debug)]
pub struct TuiApp {
    pub query: String,
    pub searching: bool,
    pub show_help: bool,
    pub should_quit: bool,
    pub tab: DetailTab,
    pub selected: usize,
    pub hits: Vec<SearchHit>,
    pub stats: IndexStats,
    previous_search: (String, usize),
    detail: Detail,
    scroll: Cell<usize>,
    max_scroll: Cell<usize>,
    viewport: Cell<usize>,
    offset: u32,
    blob: usize,
}

impl TuiApp {
    /// Start with the visible search results. The first detail read is explicit.
    #[must_use]
    pub fn new(stats: IndexStats, hits: Vec<SearchHit>) -> Self {
        Self {
            query: String::new(),
            searching: false,
            show_help: false,
            should_quit: false,
            tab: DetailTab::Card,
            selected: 0,
            hits,
            stats,
            previous_search: (String::new(), 0),
            detail: Detail::message(ONBOARDING),
            scroll: Cell::new(0),
            max_scroll: Cell::new(0),
            viewport: Cell::new(1),
            offset: 0,
            blob: 0,
        }
    }

    /// The visible case under the cursor.
    #[must_use]
    pub fn selected_hit(&self) -> Option<&SearchHit> {
        self.hits.get(self.selected)
    }

    /// Vertical position in rendered rows, after wrapping for this terminal.
    #[must_use]
    pub fn scroll(&self) -> usize {
        self.scroll.get()
    }

    /// Apply exactly the work requested by a key event.
    pub async fn refresh<V: SanitizedVaultReader + 'static>(
        &mut self,
        reader: &Reader<V>,
        action: Refresh,
    ) {
        match action {
            Refresh::None => {}
            Refresh::Detail => self.refresh_detail(reader).await,
            Refresh::Search => self.refresh_from_gateway(reader).await,
            Refresh::Reload => {
                let Ok(stats) = reader.index().stats() else {
                    self.hits.clear();
                    self.detail = Detail::message("Unable to reload archive statistics.");
                    return;
                };
                self.stats = stats;
                self.refresh_from_gateway(reader).await;
            }
        }
    }

    /// Run one full-text search and refresh the selected detail.
    pub async fn refresh_from_gateway<V: SanitizedVaultReader + 'static>(
        &mut self,
        reader: &Reader<V>,
    ) {
        let query = SearchQuery {
            query: self.query.clone(),
            limit: 100,
            ..SearchQuery::default()
        };
        if let Ok(hits) = reader.search_cases(&query) {
            self.hits = hits;
            self.selected = self.selected.min(self.hits.len().saturating_sub(1));
            self.refresh_detail(reader).await;
        } else {
            self.hits.clear();
            self.detail = Detail::message("Search failed. Edit the query or press Esc to cancel.");
        }
    }

    /// Read the current view without rerunning the search.
    pub async fn refresh_detail<V: SanitizedVaultReader + 'static>(&mut self, reader: &Reader<V>) {
        self.scroll.set(0);
        self.max_scroll.set(0);
        self.detail = detail::load(self, reader)
            .await
            .unwrap_or_else(Detail::message);
    }
}

type Hook = Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Send + Sync + 'static>;

struct PanicGuard(Option<Arc<Hook>>);

impl PanicGuard {
    fn install() -> Self {
        let previous = Arc::new(std::panic::take_hook());
        let delegate = Arc::clone(&previous);
        // Release builds abort without unwinding, so Drop alone cannot restore the terminal.
        std::panic::set_hook(Box::new(move |info| {
            ratatui::restore();
            let _ = execute!(io::stdout(), Show);
            delegate(info);
        }));
        Self(Some(previous))
    }
}

impl Drop for PanicGuard {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(previous) = self.0.take()
        {
            drop(std::panic::take_hook());
            if let Ok(hook) = Arc::try_unwrap(previous) {
                std::panic::set_hook(hook);
            }
        }
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = ratatui::try_restore();
        let _ = execute!(io::stdout(), Show);
    }
}

/// Run the interactive sanitized archive explorer and restore the caller's terminal on exit.
pub async fn run_interactive_tui<V: SanitizedVaultReader + 'static>(
    reader: Reader<V>,
) -> Result<(), String> {
    let stats = reader.index().stats().map_err(|e| e.to_string())?;
    let mut app = TuiApp::new(stats, Vec::new());
    app.refresh_from_gateway(&reader).await;

    let _panic = PanicGuard::install();
    enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|e| format!("enter alternate screen: {e}"))?;
    let mut terminal =
        Terminal::new(CrosstermBackend::new(stdout)).map_err(|e| format!("init terminal: {e}"))?;
    while !app.should_quit {
        terminal
            .draw(|frame| render_app(frame, &app))
            .map_err(|e| format!("draw terminal: {e}"))?;
        if let Event::Key(key) = event::read().map_err(|e| format!("read event: {e}"))? {
            let action = app.handle_key(key);
            app.refresh(&reader, action).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Hook, PanicGuard};
    use std::sync::Arc;

    #[test]
    fn installs_a_wrapper_and_restores_the_exact_previous_panic_hook() -> Result<(), &'static str> {
        let host = Arc::new(std::panic::take_hook());
        let forward = Arc::clone(&host);
        let previous: Hook = Box::new(move |info| forward(info));
        let address = |hook: &Hook| std::ptr::from_ref(hook.as_ref()).cast::<()>();
        let original = address(&previous);
        std::panic::set_hook(previous);
        let guard = PanicGuard::install();
        let wrapped = std::panic::take_hook();
        let during = address(&wrapped);
        std::panic::set_hook(wrapped);
        drop(guard);
        let restored = std::panic::take_hook();
        let after = address(&restored);
        drop(restored);
        std::panic::set_hook(Arc::try_unwrap(host).map_err(|_| "test hook leaked")?);
        assert_ne!(during, original);
        assert_eq!(after, original);
        Ok(())
    }
}
