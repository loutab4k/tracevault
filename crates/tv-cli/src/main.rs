use std::process::ExitCode;

fn main() -> ExitCode {
    println!(
        "tracevault {} (OTF {}) — Rust workspace initialized (Stage 1 scaffold)",
        env!("CARGO_PKG_VERSION"),
        tv_spec::OTF_SCHEMA_VERSION
    );
    ExitCode::SUCCESS
}
