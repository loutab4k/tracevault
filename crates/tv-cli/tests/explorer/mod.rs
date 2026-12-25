use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Terminal, backend::TestBackend};
use tv_cli::tui::{DetailTab, Refresh, TuiApp, render_app};
use tv_gateway::Gateway;
use tv_index::SearchQuery;

use super::pipeline::{buffer_to_string, gateway};
use super::{CASE, CliFixture, TestResult, TestValue, collect_failure};

fn screen(app: &TuiApp, width: u16, height: u16) -> TestValue<String> {
    let mut term = Terminal::new(TestBackend::new(width, height))?;
    term.draw(|frame| render_app(frame, app))?;
    let text = buffer_to_string(term.backend());
    assert!(!text.contains("untrusted_case_data"));
    Ok(text)
}

fn press(app: &mut TuiApp, ch: char) -> Refresh {
    app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE))
}

#[tokio::test]
async fn onboarding_survives_reload_and_small_terminals() -> TestResult {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    for action in [Refresh::Detail, Refresh::Reload] {
        app.refresh(&reader, action).await;
        assert!(screen(&app, 150, 22)?.contains(
            "No cases indexed yet. Run tracevault collect or tracevault sync to add a case."
        ));
    }
    assert!(screen(&app, 24, 7)?.contains("Resize terminal"));
    assert_eq!(press(&mut app, 'j'), Refresh::None);
    assert_eq!(press(&mut app, 'G'), Refresh::None);
    assert_eq!(app.scroll(), 0);
    Ok(())
}

#[tokio::test]
async fn cursor_refresh_avoids_search_and_escape_restores_the_original_query_and_selection()
-> TestResult {
    let cli = CliFixture::uploaded()?;
    collect_failure(&cli, "second", "own-private", "normal")?;
    let reader = gateway(&cli.path("home"))?;
    let hits = reader.search_cases(&SearchQuery::default())?;
    assert_eq!(hits.len(), 2);
    let mut app = TuiApp::new(reader.index().stats()?, hits);
    app.query = "unmatched".into();
    for (key, index) in [('j', 1), ('k', 0), ('j', 1)] {
        let action = press(&mut app, key);
        assert_eq!(action, Refresh::Detail);
        app.refresh(&reader, action).await;
        assert_eq!((app.hits.len(), app.selected), (2, index));
    }
    app.query = "TLS".into();
    assert_eq!(press(&mut app, '/'), Refresh::None);
    let clear = app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    assert_eq!(clear, Refresh::Search);
    assert_eq!(app.query, "");
    let action = press(&mut app, 'z');
    assert_eq!(action, Refresh::Search);
    app.refresh(&reader, action).await;
    assert_eq!(app.hits.len(), 0);
    let undo = app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(undo, Refresh::Search);
    app.refresh(&reader, undo).await;
    assert_eq!(app.query, "TLS");
    assert_eq!((app.hits.len(), app.selected), (2, 1));
    assert_eq!(press(&mut app, 'r'), Refresh::Reload);
    Ok(())
}

#[tokio::test]
async fn timelines_blobs_and_gc_show_only_authorized_human_content() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let restricted = collect_failure(&cli, "confidential", "client-nda", "secret")?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(
        reader.index().stats()?,
        reader.search_cases(&SearchQuery::default())?,
    );
    assert_eq!(app.hits.len(), 1);
    for (key, expected) in [
        ('2', "User"),
        ('3', "Tool"),
        ('4', "2 visible artifacts"),
        ('5', "Blob 1/1"),
    ] {
        let action = press(&mut app, key);
        assert_eq!(action, Refresh::Detail);
        app.refresh(&reader, action).await;
        let output = screen(&app, 120, 30)?;
        assert!(output.contains(expected), "{output}");
        assert!(!output.contains(&restricted));
        if key == '5' {
            assert!(output.contains("[REDACTED:URL_CRED]"), "{output}");
        }
        if key == '4' {
            assert!(output.contains(CASE));
            assert!(!output.contains("confidential"));
        }
    }
    let initial = screen(&app, 86, 13)?;
    press(&mut app, 'G');
    let end = app.scroll();
    assert!(end > 0);
    assert_ne!(screen(&app, 86, 13)?, initial);
    for _ in 0..50 {
        press(&mut app, 'd');
    }
    assert_eq!(app.scroll(), end);
    press(&mut app, 'g');
    press(&mut app, 'u');
    assert_eq!(app.scroll(), 0);
    assert_eq!(screen(&app, 86, 13)?, initial);
    press(&mut app, 'd');
    assert!(app.scroll() > 0 && app.scroll() <= end);
    assert_eq!(press(&mut app, 'l'), Refresh::Detail);
    app.refresh_detail(&reader).await;
    assert!(screen(&app, 120, 30)?.contains("8193"));
    assert_eq!(press(&mut app, 'h'), Refresh::Detail);
    app.refresh_detail(&reader).await;
    assert_eq!(screen(&app, 86, 13)?, initial);
    Ok(())
}

#[tokio::test]
async fn ui_mode_keeps_help_search_and_gc_tab_isolated() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(
        reader.index().stats()?,
        reader.search_cases(&SearchQuery::default())?,
    );
    app.query = "TLS".into();

    assert_eq!(press(&mut app, '4'), Refresh::Detail);
    assert_eq!(app.tab, DetailTab::GcDryRun);
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL)),
        Refresh::None
    );
    assert_eq!(app.query, "TLS");

    assert_eq!(press(&mut app, '/'), Refresh::Detail);
    assert!(app.is_searching());
    assert!(!app.is_help());
    assert_eq!(app.tab, DetailTab::Card);

    assert_eq!(press(&mut app, '?'), Refresh::Search);
    assert!(app.is_searching());
    assert!(!app.is_help());
    assert_eq!(app.query, "TLS?");

    let cancel = app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(cancel, Refresh::Search);
    assert!(!app.is_searching());
    assert_eq!(app.query, "TLS");
    assert_eq!(app.tab, DetailTab::GcDryRun);

    assert_eq!(press(&mut app, '/'), Refresh::Detail);
    assert_eq!(app.tab, DetailTab::Card);
    let cancel_tab_only = app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(cancel_tab_only, Refresh::Detail);
    assert!(!app.is_searching());
    assert_eq!(app.tab, DetailTab::GcDryRun);

    assert_eq!(press(&mut app, '1'), Refresh::Detail);
    app.query = "no_such_matching_case_xyz".into();
    app.refresh(&reader, Refresh::Search).await;
    let empty_screen = screen(&app, 120, 24)?;
    assert!(
        empty_screen.contains("No matching searchable cases."),
        "{empty_screen}"
    );
    assert!(!empty_screen.contains(" Error "), "{empty_screen}");

    // Removing the index DB forces a search/reload error and must render the Error state distinctly.
    drop(reader);
    std::fs::remove_file(cli.path("home/index.sqlite"))?;
    let broken_reader = gateway(&cli.path("home"));
    assert!(broken_reader.is_err());
    app.query = "still_empty".into();
    let corrupt = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    corrupt.execute_batch("CREATE TABLE not_cases(x INT);")?;
    drop(corrupt);
    let broken = gateway(&cli.path("home"))?;
    app.refresh(&broken, Refresh::Reload).await;
    let error_screen = screen(&app, 120, 24)?;
    assert!(error_screen.contains(" Error "), "{error_screen}");
    Ok(())
}
