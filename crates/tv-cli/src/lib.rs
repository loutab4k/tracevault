mod backend;
pub mod commands;
pub mod doctor;
pub mod gc;
pub mod paths;
pub mod tui;

use clap::Parser;

pub use commands::{Cli, CommandOutput, dispatch};

// Sanitized text can still contain terminal escapes, control characters or bidi overrides.
fn terminal_field(value: &str) -> String {
    value
        .chars()
        .map(|ch| match ch {
            '\n' | '\t' | '\r' => ' ',
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '�',
            c if c.is_control() => '�',
            c => c,
        })
        .collect()
}

/// Parse CLI arguments and return the final output. Interactive commands also stream live I/O.
pub async fn run_from_args<I, T>(args: I) -> CommandOutput
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let as_json = args
        .iter()
        .skip(1)
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    match Cli::try_parse_from(args) {
        Ok(cli) => dispatch(cli).await,
        Err(err) => {
            let code = u8::try_from(err.exit_code()).unwrap_or(2);
            if code == 0 {
                CommandOutput {
                    exit_code: 0,
                    stdout: err.to_string(),
                    stderr: String::new(),
                }
            } else {
                CommandOutput::err(code, err.to_string(), as_json)
            }
        }
    }
}
