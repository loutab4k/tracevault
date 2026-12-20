use std::io::{self, Write};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let out = tv_cli::run_from_args(std::env::args_os()).await;
    if !out.stdout.is_empty()
        && let Err(error) = writeln!(io::stdout().lock(), "{}", out.stdout.trim_end_matches('\n'))
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        return ExitCode::FAILURE;
    }
    if !out.stderr.is_empty() {
        let _ = writeln!(io::stderr().lock(), "{}", out.stderr.trim_end_matches('\n'));
    }
    ExitCode::from(out.exit_code)
}
