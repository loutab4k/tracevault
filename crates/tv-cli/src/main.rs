use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let out = tv_cli::run_from_args(std::env::args_os()).await;
    if !out.stdout.is_empty() {
        println!("{}", out.stdout);
    }
    if !out.stderr.is_empty() {
        eprintln!("{}", out.stderr);
    }
    ExitCode::from(out.exit_code)
}
