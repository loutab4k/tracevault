pub mod commands;
pub mod doctor;
pub mod gc;
pub mod paths;
pub mod tui;

use clap::Parser;

pub use commands::{Cli, CommandOutput, dispatch};

pub async fn run_from_args<I, T>(args: I) -> CommandOutput
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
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
                CommandOutput {
                    exit_code: code,
                    stdout: String::new(),
                    stderr: err.to_string(),
                }
            }
        }
    }
}
