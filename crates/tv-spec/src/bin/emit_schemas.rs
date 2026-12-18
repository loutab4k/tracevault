use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use tv_spec::schema::generate_all_schemas;

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let check_only = args.iter().any(|a| a == "--check");
    let out_dir = args
        .iter()
        .position(|a| a == "--out")
        .and_then(|idx| args.get(idx + 1))
        .map_or_else(|| PathBuf::from("spec/schemas"), PathBuf::from);

    let schemas = generate_all_schemas()?;
    if !check_only {
        fs::create_dir_all(&out_dir)?;
    }

    let mut drifted = Vec::new();
    for entry in schemas {
        let path = out_dir.join(entry.filename);
        if check_only {
            let existing = fs::read_to_string(&path).unwrap_or_default();
            if existing != entry.json {
                drifted.push(path.display().to_string());
            }
        } else {
            fs::write(&path, &entry.json)?;
            println!("wrote {}", path.display());
        }
    }

    if !drifted.is_empty() {
        return Err(format!("schema drift detected: {}", drifted.join(", ")).into());
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
