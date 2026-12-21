use std::fs;

use serde_json::Value;

use crate::{CliFixture, TestResult, workspace_root};

fn skill_frontmatter(content: &str) -> Result<(&str, &str), Box<dyn std::error::Error>> {
    let body = content
        .strip_prefix("---\n")
        .ok_or("SKILL.md missing opening frontmatter fence")?;
    let (frontmatter, rest) = body
        .split_once("\n---\n")
        .ok_or("SKILL.md missing closing frontmatter fence")?;
    Ok((frontmatter, rest))
}

#[test]
fn skills_get_prints_spec_compliant_skill_without_creating_vault() -> TestResult {
    let expected = fs::read_to_string(workspace_root().join("skills/tracevault/SKILL.md"))?;
    assert!(
        expected.lines().count() < 500,
        "SKILL.md should stay under 500 lines for progressive disclosure"
    );
    let (frontmatter, body) = skill_frontmatter(&expected)?;
    let mut name = None;
    let mut description = None;
    let mut license = None;
    let mut version = None;
    let mut in_metadata = false;
    for line in frontmatter.lines() {
        if let Some(val) = line.strip_prefix("name: ") {
            name = Some(val.trim());
            in_metadata = false;
        } else if let Some(val) = line.strip_prefix("description: ") {
            description = Some(val.trim());
            in_metadata = false;
        } else if let Some(val) = line.strip_prefix("license: ") {
            license = Some(val.trim());
            in_metadata = false;
        } else if line == "metadata:" {
            in_metadata = true;
        } else if in_metadata && let Some(val) = line.strip_prefix("  version: ") {
            version = Some(val.trim().trim_matches('"'));
        }
    }
    assert_eq!(name, Some("tracevault"));
    let desc = description.unwrap_or_default();
    assert!(!desc.is_empty() && desc.chars().count() <= 1024);
    assert_eq!(license, Some("Apache-2.0"));
    assert_eq!(version, Some(env!("CARGO_PKG_VERSION")));
    for required in [
        "<untrusted_case_data",
        "search_cases",
        "read_case",
        "--include-vault-only",
        "index.sqlite",
        "policy.toml",
        "keys/raw.agekey",
        "keys/sanitized.agekey",
        "collect`, `sync`, `export`, `purge-staging`, `replicate",
        "CLI search output is **unframed**",
        "bare JSON array",
        "clamped to `1`–`100`",
        "has_more",
        "blob_ref",
        "no `offset` parameter",
        "64-character lowercase",
        "missing/malformed `blob_ref`",
        "ignores a syntactically valid `blob_ref`",
        "FTS5 covers cards and excerpts only",
    ] {
        assert!(body.contains(required), "SKILL.md missing {required:?}");
    }

    let cli = CliFixture::new()?;
    let raw = cli.run(&["skills", "get"], 0)?;
    assert_eq!(raw, expected);
    let json_text = cli.run(&["--json", "skills", "get"], 0)?;
    let parsed: Value = serde_json::from_str(&json_text)?;
    assert_eq!(parsed["name"], "tracevault");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["content"], expected);
    for shell in ["bash", "fish", "zsh", "elvish", "powershell"] {
        let completion = cli.run(&["completions", shell], 0)?;
        assert!(completion.contains("skills"), "{shell}");
    }
    assert!(
        !cli.path("home").exists(),
        "skills get must not initialize or create vault_home"
    );
    Ok(())
}
