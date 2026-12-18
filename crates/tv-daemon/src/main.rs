use std::process::ExitCode;

fn main() -> ExitCode {
    println!(
        "tracevaultd {} (OTF {}) — sanitized-only server daemon scaffold",
        env!("CARGO_PKG_VERSION"),
        tv_spec::OTF_SCHEMA_VERSION
    );
    ExitCode::SUCCESS
}
