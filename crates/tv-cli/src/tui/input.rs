use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::{DetailTab, TuiApp};

/// Requested I/O, kept explicit so cursor movement cannot trigger a search.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refresh {
    None,
    Detail,
    Search,
    Reload,
}

impl TuiApp {
    /// Interpret a key synchronously and return the minimum refresh required.
    pub fn handle_key(&mut self, key: KeyEvent) -> Refresh {
        if key.kind == KeyEventKind::Release {
            return Refresh::None;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            self.should_quit = true;
        } else if self.show_help {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?' | 'q')) {
                self.show_help = false;
            }
        } else if control && key.code == KeyCode::Char('u') {
            if !self.query.is_empty() {
                self.query.clear();
                self.selected = 0;
                return self.reset(Refresh::Search);
            }
        } else if self.searching {
            return self.edit_query(key);
        } else if !control {
            return self.navigate(key.code);
        }
        Refresh::None
    }

    fn edit_query(&mut self, key: KeyEvent) -> Refresh {
        match key.code {
            KeyCode::Esc => {
                self.searching = false;
                if self.query == self.previous_search.0 && self.selected == self.previous_search.1 {
                    return Refresh::None;
                }
                (self.query, self.selected) = std::mem::take(&mut self.previous_search);
                return self.reset(Refresh::Search);
            }
            KeyCode::Enter => {
                self.searching = false;
                return Refresh::None;
            }
            KeyCode::Backspace if self.query.pop().is_some() => {}
            KeyCode::Char(ch)
                if !ch.is_control()
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.query.push(ch);
            }
            _ => return Refresh::None,
        }
        self.selected = 0;
        self.reset(Refresh::Search)
    }

    fn reset(&mut self, action: Refresh) -> Refresh {
        self.scroll.set(0);
        self.offset = 0;
        self.blob = 0;
        action
    }

    fn select(&mut self, index: usize) -> Refresh {
        if index == self.selected || index >= self.hits.len() || self.tab == DetailTab::GcDryRun {
            return Refresh::None;
        }
        self.selected = index;
        self.reset(Refresh::Detail)
    }

    fn switch_to(&mut self, index: usize) -> Refresh {
        let tab = DetailTab::ALL[index % DetailTab::ALL.len()];
        if self.tab == tab {
            return Refresh::None;
        }
        self.tab = tab;
        self.reset(Refresh::Detail)
    }

    fn page(&mut self, next: bool) -> Refresh {
        let Some(page) = &self.detail.page else {
            return Refresh::None;
        };
        let offset = if next && page.has_more {
            page.offset.saturating_add(page.returned)
        } else if !next && page.offset != 0 {
            page.offset.saturating_sub(self.tab.page_size() as usize)
        } else {
            return Refresh::None;
        };
        let Ok(start) = u32::try_from(offset) else {
            return Refresh::None;
        };
        self.offset = start;
        Refresh::Detail
    }

    fn navigate(&mut self, key: KeyCode) -> Refresh {
        let top = self.scroll.get();
        let step = (self.viewport.get() / 2).max(1);
        match key {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('/') => {
                self.searching = true;
                self.previous_search = (self.query.clone(), self.selected);
                if self.tab == DetailTab::GcDryRun {
                    return self.switch_to(0);
                }
            }
            KeyCode::Char('r') => return self.reset(Refresh::Reload),
            KeyCode::Char('j') | KeyCode::Down => return self.select(self.selected + 1),
            KeyCode::Char('k') | KeyCode::Up => {
                return self.select(self.selected.saturating_sub(1));
            }
            KeyCode::Tab | KeyCode::Char(']') => return self.switch_to(self.tab.index() + 1),
            KeyCode::BackTab | KeyCode::Char('[') => {
                return self.switch_to(self.tab.index() + DetailTab::ALL.len() - 1);
            }
            KeyCode::Char(n @ '1'..='5') => return self.switch_to(n as usize - '1' as usize),
            KeyCode::Char('g') | KeyCode::Home => self.scroll.set(0),
            KeyCode::Char('G') | KeyCode::End => self.scroll.set(self.max_scroll.get()),
            KeyCode::Char('u') | KeyCode::PageUp => self.scroll.set(top.saturating_sub(step)),
            KeyCode::Char('d') | KeyCode::PageDown => self
                .scroll
                .set(top.saturating_add(step).min(self.max_scroll.get())),
            KeyCode::Char('l') | KeyCode::Right => return self.page(true),
            KeyCode::Char('h') | KeyCode::Left => return self.page(false),
            KeyCode::Char(ch @ ('n' | 'p'))
                if self.tab == DetailTab::Blob && self.detail.blob_count > 1 =>
            {
                let count = self.detail.blob_count;
                self.blob = (self.blob + if ch == 'n' { 1 } else { count - 1 }) % count;
                self.offset = 0;
                return Refresh::Detail;
            }
            _ => {}
        }
        Refresh::None
    }
}
