use tv_spec::{ArchivePolicy, CaseMetrics, DataRights, Sensitivity, SpecError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn policy_rules_enforce_monotonic_ratchet_and_reject_unsafe_patterns() -> TestResult {
    for invalid in [
        "[[repo_rules]]\npattern = \"   \"\ndata_rights = \"client_nda\"\n",
        "[[repo_rules]]\npattern = \"github.com/org\\n/*\"\ndata_rights = \"client_nda\"\n",
        "[[repo_rules]]\npattern = \"github.com/org/*\"\nallow_export = true\n",
        "[[path_rules]]\npattern = \"relative/path\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"~otheruser/work\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"/Users/demo/../secret\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"~/Projects/../secret\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"/Users/demo/client\"\nallow_export = true\n",
        "[[path_rules]]\npattern = \"C:relative/work\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"C:\\\\Users\\\\demo\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"//server/share/nda\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"C:/Users/demo:stream\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"~/Projects/own:stream\"\ndata_rights = \"client_nda\"\n",
        "[[path_rules]]\npattern = \"/Users/demo::$INDEX_ALLOCATION\"\ndata_rights = \"client_nda\"\n",
        "[[repo_rules]]\npattern = \"github.com/org/*\"\nredact_extra_patterns = [\"  \"]\n",
        "[[repo_rules]]\npattern = \"github.com/org/*\"\nexclude_paths = [\"ok\\u0000bad\"]\n",
        "[[repo_rules]]\npattern = \"github.com/org/*\"\nunknown_key = true\n",
    ] {
        assert!(
            matches!(
                ArchivePolicy::parse_toml(invalid),
                Err(SpecError::InvalidPolicy(_) | SpecError::PolicyParse(_))
            ),
            "expected refusal for:\n{invalid}"
        );
    }

    let base = ArchivePolicy::parse_toml(
        r#"
schema_version = "0.2"
data_rights = "own_private"
allow_export = true
redact_extra_patterns = ["BASE_SECRET"]

[[repo_rules]]
pattern = "github.com/Bikspliff/*"
data_rights = "client_nda"
redact_extra_patterns = ["CLIENT_TOKEN"]
exclude_paths = [".env.client"]

[[repo_rules]]
pattern = "github.com/loutab4k/*"
data_rights = "own_open"
allow_export = false

[[path_rules]]
pattern = "~/Projects/worktrees/bikspliff*"
data_rights = "client_nda"
"#,
    )?;
    assert_eq!(base.repo_rules().len(), 2);
    assert_eq!(base.path_rules().len(), 1);

    let nda_effective = base.apply_matched_rules(&[&base.repo_rules()[0]])?;
    assert_eq!(nda_effective.data_rights(), DataRights::ClientNda);
    assert_eq!(nda_effective.default_sensitivity(), Sensitivity::Secret);
    assert!(!nda_effective.allow_export());
    assert_eq!(nda_effective.explicit_allow_export(), Some(false));
    assert!(
        nda_effective
            .redact_extra_patterns()
            .contains(&"BASE_SECRET".to_owned())
    );
    assert!(
        nda_effective
            .redact_extra_patterns()
            .contains(&"CLIENT_TOKEN".to_owned())
    );
    assert_eq!(nda_effective.exclude_paths(), [".env.client"]);

    let veto_effective = base.apply_matched_rules(&[&base.repo_rules()[1]])?;
    assert_eq!(veto_effective.data_rights(), DataRights::OwnPrivate);
    assert!(!veto_effective.allow_export());
    assert_eq!(veto_effective.explicit_allow_export(), Some(false));

    let nda_base = ArchivePolicy::parse_toml(
        r#"
data_rights = "client_nda"
[[repo_rules]]
pattern = "github.com/loutab4k/*"
data_rights = "own_open"
"#,
    )?;
    let still_nda = nda_base.apply_matched_rules(&[&nda_base.repo_rules()[0]])?;
    assert_eq!(still_nda.data_rights(), DataRights::ClientNda);
    assert_eq!(still_nda.default_sensitivity(), Sensitivity::Secret);
    assert!(!still_nda.allow_export());

    Ok(())
}

#[test]
fn unmatched_allowlist_validates_strictly_and_materializes_cleanly() -> TestResult {
    for invalid in [
        "unmatched_data_rights = \"own_open\"\nallow_repos = [\"github.com/loutab4k/*\"]\n",
        "unmatched_data_rights = \"own_private\"\nallow_repos = [\"github.com/loutab4k/*\"]\n",
        "data_rights = \"client_nda\"\nunmatched_data_rights = \"client_nda\"\nallow_repos = [\"github.com/loutab4k/*\"]\n",
        "default_sensitivity = \"secret\"\nunmatched_data_rights = \"client_nda\"\nallow_repos = [\"github.com/loutab4k/*\"]\n",
        "allow_repos = [\"github.com/loutab4k/*\"]\n",
        "allow_paths = [\"~/Projects/home\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_export = true\n",
        "unmatched_data_rights = \"client_nda\"\nallow_repos = [\"*github.com/loutab4k/*\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_repos = [\"**/loutab4k/*\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_repos = [\"github.com/loutab4k\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_repos = [\"github.com/loutab4k/../client\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_repos = [\"github.com/loutab4k\\\\repo\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/**/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/*\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/*/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"~/\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"~/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"~/**/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"~/*\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"~/*/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/Users/demo/./own\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/Users/demo/../own\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"/Users/demo\\\\own\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/*\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/*/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/?*/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"~/?*\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/[a-z]*/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/{*,a}/**\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:Projects/own\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"//server/share/own\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"C:/Users/demo:ads\"]\n",
        "unmatched_data_rights = \"client_nda\"\nallow_paths = [\"~/Projects/own:ads\"]\n",
    ] {
        assert!(
            matches!(
                ArchivePolicy::parse_toml(invalid),
                Err(SpecError::InvalidPolicy(_) | SpecError::PolicyParse(_))
            ),
            "expected refusal for:\n{invalid}"
        );
    }

    assert!(tv_spec::looks_like_short_8_3_name("CLIENT~1"));
    assert!(tv_spec::looks_like_short_8_3_name("CLIENT~1 "));
    assert!(tv_spec::looks_like_short_8_3_name("CLIENT~1."));
    assert!(!tv_spec::looks_like_short_8_3_name("normal-dir"));
    assert!(tv_spec::has_parent_dir_segment(std::path::Path::new(
        r"\\?\C:\Users\alice\other\../sec"
    )));
    assert!(tv_spec::has_parent_dir_segment(std::path::Path::new(
        r"\\?\C:\Users\alice\other\..\sec"
    )));
    assert!(!tv_spec::has_parent_dir_segment(std::path::Path::new(
        r"\\?\C:\Users\alice\other\sec"
    )));

    let win_valid = ArchivePolicy::parse_toml(
        r#"
schema_version = "0.2"
data_rights = "own_private"
unmatched_data_rights = "client_nda"
allow_paths = ["C:/Users/demo/Projects/home", "D:/work/oss/**"]

[[path_rules]]
pattern = "C:/Users/demo/client/**"
data_rights = "client_nda"
"#,
    )?;
    assert_eq!(win_valid.allow_paths().len(), 2);
    assert_eq!(win_valid.path_rules().len(), 1);

    let empty_lockdown = ArchivePolicy::parse_toml("unmatched_data_rights = \"client_nda\"\n")?;
    let locked = empty_lockdown.materialize_resolution(&[], false)?;
    assert_eq!(locked.data_rights(), DataRights::ClientNda);
    assert_eq!(locked.default_sensitivity(), Sensitivity::Secret);
    assert!(!locked.allow_export());
    assert!(locked.explicit_unmatched_data_rights().is_none());

    let allowlist = ArchivePolicy::parse_toml(
        r#"
schema_version = "0.2"
data_rights = "own_private"
allow_export = true
unmatched_data_rights = "client_nda"
allow_repos = ["github.com/loutab4k/*"]
allow_paths = ["~/Projects/home"]

[[repo_rules]]
pattern = "github.com/loutab4k/secret-fork"
data_rights = "client_nda"
"#,
    )?;
    let passed = allowlist.materialize_resolution(&[], true)?;
    assert_eq!(passed.data_rights(), DataRights::OwnPrivate);
    assert_eq!(passed.default_sensitivity(), Sensitivity::Normal);
    assert!(passed.allow_export());
    assert_eq!(passed.allow_repos(), [] as [&str; 0]);

    let escalated = allowlist.materialize_resolution(&[&allowlist.repo_rules()[0]], true)?;
    assert_eq!(escalated.data_rights(), DataRights::ClientNda);
    assert_eq!(escalated.default_sensitivity(), Sensitivity::Secret);
    assert!(!escalated.allow_export());
    assert_eq!(escalated.allow_repos(), [] as [&str; 0]);
    assert_eq!(escalated.allow_paths(), [] as [&str; 0]);

    let rejected = allowlist.materialize_resolution(&[], false)?;
    assert_eq!(rejected.data_rights(), DataRights::ClientNda);
    assert_eq!(rejected.default_sensitivity(), Sensitivity::Secret);
    assert!(!rejected.allow_export());
    assert!(rejected.explicit_unmatched_data_rights().is_none());
    Ok(())
}

#[test]
fn case_metrics_optional_fields_round_trip_and_omit_when_absent() -> TestResult {
    let minimal = CaseMetrics {
        event_count: 3,
        tool_calls: 1,
        duration_sec: 10,
        models: vec!["gemini-4-neon".into()],
        total_tokens: None,
        canonical_models: Vec::new(),
        estimated_cost_micros: None,
    };
    let json = serde_json::to_value(&minimal)?;
    assert!(json.get("total_tokens").is_none());
    assert!(json.get("canonical_models").is_none());
    assert!(json.get("estimated_cost_micros").is_none());
    assert_eq!(serde_json::from_value::<CaseMetrics>(json)?, minimal);

    let populated = CaseMetrics {
        total_tokens: Some(42_500),
        canonical_models: vec!["google/gemini-4-neon".into()],
        estimated_cost_micros: Some(125_000),
        ..minimal
    };
    let json = serde_json::to_value(&populated)?;
    assert_eq!(json["total_tokens"], 42_500);
    assert_eq!(
        json["canonical_models"],
        serde_json::json!(["google/gemini-4-neon"])
    );
    assert_eq!(json["estimated_cost_micros"], 125_000);
    assert_eq!(serde_json::from_value::<CaseMetrics>(json)?, populated);
    Ok(())
}
