use super::{CASE, CliFixture, TestResult, collect_failure};
use serde_json::Value;
use std::fs;

#[test]
fn export_cli_writes_all_formats_with_explicit_rights_and_filters() -> TestResult {
    let cli = CliFixture::uploaded()?;
    fs::rename(cli.path("home/keys/raw.agekey"), cli.path("offline-key"))?;
    for (format, reported, field) in [
        ("parquet", "parquet", ""),
        ("atif", "atif_json", "steps"),
        ("sft", "sft_jsonl", "messages"),
        ("dpo", "dpo_jsonl", "chosen"),
        ("rlvr", "rlvr_jsonl", "reward"),
        ("swe-bench", "swe_bench", "problem_statement"),
    ] {
        let report = cli.json(&[
            "export",
            "--format",
            format,
            "--output",
            format,
            "--allow-rights",
            "own-open",
            "--allow-export",
            "--case-id",
            CASE,
            "--case-id",
            CASE,
            "--repo",
            "github.com/acme/demo-repo",
            "--outcome",
            "success",
            "--limit",
            "1",
        ])?;
        assert_eq!(
            report,
            serde_json::json!({
                "format": reported, "output_path": format, "exported_cases": 1,
                "exported_events": 7, "skipped_cases": 0
            })
        );
        let bytes = fs::read(cli.path(format))?;
        if format == "parquet" {
            assert!(bytes.starts_with(b"PAR1") && bytes.ends_with(b"PAR1"));
            continue;
        }
        let doc: Value = serde_json::from_slice(&bytes)?;
        let row = if format == "atif" { &doc[0] } else { &doc };
        assert_eq!(
            row.get("case_id").or_else(|| row.get("instance_id")),
            Some(&Value::from(CASE))
        );
        assert!(!row[field].is_null());
        if matches!(format, "atif" | "sft") {
            assert_eq!(row[field].as_array().map(Vec::len), Some(7));
        }
    }
    Ok(())
}

#[test]
fn export_cli_policy_denials_precede_output_and_cannot_be_overridden() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let base = ["export", "--format", "sft", "--output", "data.jsonl"];
    let allowed = ["--allow-rights", "own-open"];
    let policy = cli.path("home/policy.toml");
    let file = cli.path("data.jsonl");
    for flags in [
        &allowed[..],
        &["--allow-export", "--allow-rights", "client-nda"],
        &["--allow-export", "--allow-rights", "own-open,client-nda"],
        &[
            "--allow-export",
            "--allow-rights",
            "own-open",
            "--allow-rights",
            "client-nda",
        ],
    ] {
        let error = cli.run(&[&base[..], flags].concat(), 2)?;
        assert!(error.contains("export refused"), "{error}");
        assert!(!file.exists());
    }
    let empty = cli.run(&[&base[..], &["--allow-export"]].concat(), 2)?;
    assert!(empty.contains("at least one"));
    let enabled = [&base[..], &allowed, &["--allow-export"]].concat();
    for policy_text in [
        "allow_export = false",
        "schema_version = \"0.2\"",
        "allow_export = \"private-fixture-marker\"",
    ] {
        fs::write(&policy, policy_text)?;
        assert!(!cli.run(&enabled, 2)?.contains("private-fixture-marker"));
        assert!(!file.exists());
    }
    fs::write(policy, "allow_export = true")?;
    for rights in [
        &["--allow-rights", "own-open,own-private"][..],
        &[
            "--allow-rights",
            "own-private",
            "--allow-rights",
            "own-open",
        ],
    ] {
        let report = cli.json(&[&base[..], rights].concat())?;
        assert_eq!(report["exported_cases"], 1);
    }
    let existing = fs::read(&file)?;
    for invalid in [
        &["--case-id", "../escape"][..],
        &["--allow-rights", "client-nda"],
    ] {
        cli.run(&[&base[..], &allowed, invalid].concat(), 2)?;
        assert_eq!(fs::read(&file)?, existing);
    }
    for filter in [
        ["--limit", "0"],
        ["--repo", "other"],
        ["--outcome", "other"],
    ] {
        let result = cli.json(&[&base[..], &allowed, &filter].concat())?;
        assert_eq!(result["exported_cases"], 0);
        assert_eq!(fs::metadata(&file)?.len(), 0);
    }
    Ok(())
}

#[test]
fn improve_cli_validates_flags_before_opening_an_uninitialized_home() -> TestResult {
    let cli = CliFixture::new()?;
    for subcommand in ["cluster", "propose", "eval"] {
        cli.run(&["improve", subcommand, "--min-cases", "0"], 2)?;
    }
    for ratio in ["0", "51"] {
        cli.run(&["improve", "eval", "--holdout-ratio", ratio], 2)?;
    }
    for ratio in ["1", "50"] {
        cli.run(&["improve", "eval", "--holdout-ratio", ratio], 1)?;
    }
    assert!(!cli.path("home").exists());
    Ok(())
}

#[test]
fn improve_cli_reports_a_read_failure_for_a_missing_sqlite_schema() -> TestResult {
    let cli = CliFixture::new()?;
    fs::create_dir(cli.path("home"))?;
    fs::File::create(cli.path("home/index.sqlite"))?;
    for subcommand in ["cluster", "propose", "eval"] {
        let diagnostic = cli.run(&["improve", subcommand], 1)?;
        assert!(diagnostic.contains("cannot list searchable cards"));
    }
    Ok(())
}

#[test]
fn improve_cli_keeps_restricted_cases_out_of_clusters_drafts_and_eval() -> TestResult {
    let cli = CliFixture::new()?;
    let mut ids = [
        collect_failure(&cli, "issue-one", "own-open", "normal")?,
        collect_failure(&cli, "issue-two", "own-private", "normal")?,
    ];
    ids.sort();
    let baseline = cli.json(&["improve", "eval"])?;
    assert_eq!(baseline["total_searchable_cases"], 2);
    let hidden = [
        collect_failure(&cli, "issue-nda", "client-nda", "secret")?,
        collect_failure(&cli, "issue-secret", "own-open", "secret")?,
    ];
    let clusters = cli.json(&["improve", "cluster"])?;
    let tags = ["tls_protocol_error", "tuf_provenance_error"];
    assert_eq!(clusters.as_array().map(Vec::len), Some(tags.len()));
    let proposed = cli.json(&["improve", "propose", "--output-dir", "drafts"])?;
    assert_eq!(proposed.as_array().map(Vec::len), Some(tags.len()));
    assert_eq!(fs::read_dir(cli.path("drafts"))?.count(), tags.len());
    let markdown = cli.run(&["improve", "propose"], 0)?;
    for (i, tag) in tags.iter().enumerate() {
        assert_eq!(clusters[i]["error_tag"], *tag);
        assert_eq!(clusters[i]["case_ids"], serde_json::json!(ids));
        let proposal = &proposed[i];
        assert_eq!(proposal["error_tag"], *tag);
        let id = proposal["proposal_id"]
            .as_str()
            .ok_or("missing proposal ID")?;
        let text = fs::read_to_string(cli.path(&format!("drafts/{id}.md")))?;
        assert_eq!(proposal["markdown"], text);
        assert!(markdown.contains(&text));
        assert!(text.contains("Never Auto-Applied"));
        for case in &ids {
            assert!(text.contains(case));
        }
    }
    for case in &hidden {
        assert!(!clusters.to_string().contains(case));
        assert!(!proposed.to_string().contains(case));
        assert!(!markdown.contains(case));
    }
    assert_eq!(cli.json(&["improve", "eval"])?, baseline);
    assert_eq!(
        cli.json(&["improve", "cluster", "--min-cases", "3"])?,
        serde_json::json!([])
    );
    assert!(cli.run(&["improve", "cluster"], 0)?.contains(tags[0]));
    assert!(
        cli.run(&["improve", "eval", "--holdout-ratio", "25"], 0)?
            .contains("holdout")
    );
    cli.run(&["improve", "cluster", "--min-cases", "0"], 2)?;
    cli.run(&["improve", "eval", "--holdout-ratio", "51"], 2)?;
    Ok(())
}

#[test]
fn export_cli_rejects_restricted_explicit_ids_even_after_limit() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let restricted = collect_failure(&cli, "private-case", "client-nda", "secret")?;
    let args = [
        "export",
        "--format",
        "atif",
        "--output",
        "out",
        "--allow-export",
        "--allow-rights",
        "own-open",
        "--limit",
        "1",
    ];
    let error = cli.run(
        &[&args[..], &["--case-id", CASE, "--case-id", &restricted]].concat(),
        2,
    )?;
    assert!(error.contains("export refused"));
    assert!(!cli.path("out").exists());
    let report = cli.json(&args)?;
    assert_eq!(report["exported_cases"], 1);
    assert_eq!(report["skipped_cases"], 1);
    assert!(!fs::read_to_string(cli.path("out"))?.contains(&restricted));
    Ok(())
}

#[test]
fn export_distinguishes_unverified_and_missing_explicit_cases() -> TestResult {
    let cli = CliFixture::new()?;
    cli.collect()?;
    for (id, detail) in [
        (CASE, "upload-and-verify"),
        ("2026-12-03_t3_abcdef12", "not found"),
    ] {
        let diagnostic = cli.run(
            &[
                "export",
                "--format",
                "atif",
                "--output",
                "out",
                "--allow-export",
                "--allow-rights",
                "own-open",
                "--case-id",
                id,
                "--json",
            ],
            1,
        )?;
        let result: Value = serde_json::from_str(&diagnostic)?;
        assert!(
            result["error"]
                .as_str()
                .is_some_and(|msg| msg.contains(id) && msg.contains(detail)),
            "{diagnostic}"
        );
        assert!(!cli.path("out").exists());
    }
    Ok(())
}

#[test]
fn improve_filters_apply_to_clusters_proposals_and_evaluation() -> TestResult {
    let cli = CliFixture::new()?;
    let open = collect_failure(&cli, "open", "own-open", "normal")?;
    let private = collect_failure(&cli, "private", "own-private", "normal")?;
    for cmd in ["cluster", "propose"] {
        let args = ["improve", cmd, "--min-cases", "1"];
        let only = cli
            .json(&[&args[..], &["--allow-rights", "own-private"]].concat())?
            .to_string();
        assert!(only.contains(&private) && !only.contains(&open));
        let both = cli.json(&[&args[..], &["--allow-rights", "own-open,own-private"]].concat())?;
        assert_eq!(
            cli.json(
                &[
                    &args[..],
                    &[
                        "--allow-rights",
                        "own-open",
                        "--allow-rights",
                        "own-private"
                    ]
                ]
                .concat()
            )?,
            both
        );
        assert!(both.to_string().contains(&open));
        assert_eq!(
            cli.json(&[&args[..], &["--repo", "other"]].concat())?,
            serde_json::json!([])
        );
        cli.run(&[&args[..], &["--allow-rights", "client-nda"]].concat(), 2)?;
    }
    assert_eq!(
        cli.json(&["improve", "--allow-rights", "own-open", "eval"])?["total_searchable_cases"],
        1
    );
    assert_eq!(
        cli.json(&["improve", "eval", "--repo", "other"])?["total_searchable_cases"],
        0
    );
    Ok(())
}

#[test]
fn improve_cli_fails_closed_on_corrupt_card_json_under_repo_policy() -> TestResult {
    let cli = CliFixture::new()?;
    let id = collect_failure(&cli, "corrupt-card", "own-open", "normal")?;
    fs::write(
        cli.path("home/policy.toml"),
        "schema_version = \"0.2\"\n\n[[repo_rules]]\npattern = \"github.com/secret/*\"\ndata_rights = \"client_nda\"\n",
    )?;
    let conn = rusqlite::Connection::open(cli.path("home/index.sqlite"))?;
    let updated = conn.execute(
        "UPDATE cases SET card_json = '{corrupt' WHERE case_id = ?1",
        [id.as_str()],
    )?;
    assert_eq!(updated, 1);
    drop(conn);
    let err = cli.run(&["improve", "cluster", "--min-cases", "1"], 1)?;
    assert!(err.contains("cannot list searchable cards"), "{err}");
    Ok(())
}
