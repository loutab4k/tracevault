use tv_spec::{CaseCard, CaseManifest, CaseManifestInit, SafeRelPath, SpecError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const LEGACY_MANIFEST: &str =
    include_str!("../../../fixtures/t3-codex-basic/expected/manifest.json");

#[test]
fn v02_readers_and_schemas_accept_optional_model_and_cost_fields() -> TestResult {
    let mut card: serde_json::Value = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/card.json"
    ))?;
    let mut manifest: serde_json::Value = serde_json::from_str(LEGACY_MANIFEST)?;
    manifest["schema_version"] = "0.2".into();
    let original_card: CaseCard = serde_json::from_value(card.clone())?;
    let original_manifest: CaseManifest = serde_json::from_value(manifest.clone())?;

    card["canonical_model_id"] = "provider/model".into();
    card["metrics"]["estimated_cost_usd"] = 0.125.into();
    manifest["provenance"]["canonical_model_id"] = "provider/model".into();
    manifest["estimated_cost_usd"] = 0.125.into();
    assert_eq!(serde_json::from_value::<CaseCard>(card)?, original_card);
    assert_eq!(
        serde_json::from_value::<CaseManifest>(manifest)?,
        original_manifest
    );

    let card_schema = schemars::schema_for!(CaseCard);
    let manifest_schema = schemars::schema_for!(CaseManifest);
    for object in [
        card_schema.as_value(),
        &card_schema.as_value()["$defs"]["CaseMetrics"],
        manifest_schema.as_value(),
        &manifest_schema.as_value()["$defs"]["ProvenanceMetadata"],
    ] {
        assert_eq!(object["type"], "object");
        for key in ["additionalProperties", "unevaluatedProperties"] {
            assert!(object.get(key).is_none_or(|value| value == true));
        }
    }
    Ok(())
}

#[test]
fn manifest_export_veto_survives_round_trip() -> TestResult {
    for (rights, sensitivity, eligible) in [
        ("own_open", "normal", true),
        ("own_private", "normal", true),
        ("own_open", "secret", false),
        ("own_private", "secret", false),
        ("client_nda", "secret", false),
    ] {
        for declared in [None, Some(true), Some(false)] {
            let mut input: serde_json::Value = serde_json::from_str(LEGACY_MANIFEST)?;
            input["data_rights"] = rights.into();
            input["sensitivity"] = sensitivity.into();
            if let Some(flag) = declared {
                input["allow_export"] = flag.into();
            }
            let init: CaseManifestInit = serde_json::from_value(input.clone())?;
            assert_eq!(init.allow_export, declared.unwrap_or(true));
            let manifest = CaseManifest::new(init)?;
            assert_eq!(serde_json::from_value::<CaseManifest>(input)?, manifest);
            assert_eq!(manifest.allow_export(), eligible && declared != Some(false));
            let serialized = serde_json::to_value(&manifest)?;
            if manifest.allow_export() {
                assert!(serialized.get("allow_export").is_none());
            } else {
                assert_eq!(serialized["allow_export"], false);
            }
            assert_eq!(
                serde_json::from_value::<CaseManifest>(serialized)?,
                manifest
            );
        }
    }
    for invalid in [serde_json::Value::Null, "true".into(), 1.into()] {
        let mut input: serde_json::Value = serde_json::from_str(LEGACY_MANIFEST)?;
        input["allow_export"] = invalid;
        assert!(serde_json::from_value::<CaseManifest>(input).is_err());
    }
    Ok(())
}

#[test]
fn manifest_rejects_case_aliases_in_either_digest_map() -> TestResult {
    for field in ["files_sha256", "files_blake3"] {
        let mut input: serde_json::Value = serde_json::from_str(LEGACY_MANIFEST)?;
        input[field] =
            serde_json::json!({"raw/a.json": "a".repeat(64), "raw/A.json": "b".repeat(64)});
        let init: CaseManifestInit = serde_json::from_value(input.clone())?;
        assert!(
            matches!(CaseManifest::new(init), Err(SpecError::InvalidManifest(_))),
            "{field}"
        );
        assert!(serde_json::from_value::<CaseManifest>(input).is_err());
    }
    Ok(())
}

#[test]
fn manifest_rejects_repeated_json_keys_before_digest_map_insertion() -> TestResult {
    let mut input: serde_json::Value = serde_json::from_str(LEGACY_MANIFEST)?;
    input["files_sha256"] = serde_json::json!({});
    input["files_blake3"] = serde_json::json!({});
    let valid = serde_json::to_string(&input)?;
    serde_json::from_str::<CaseManifest>(&valid)?;
    for field in ["files_sha256", "files_blake3"] {
        let duplicate = valid.replace(
            &format!(r#""{field}":{{}}"#),
            &format!(
                r#""{field}":{{"raw/a.json":"{}","raw/\u0061.json":"{}"}}"#,
                "a".repeat(64),
                "b".repeat(64)
            ),
        );
        assert_ne!(valid, duplicate);
        let error = serde_json::from_str::<CaseManifest>(&duplicate)
            .err()
            .ok_or("repeated path accepted")?;
        assert!(error.to_string().contains("duplicate file path"), "{field}");
    }
    Ok(())
}

#[test]
fn relative_paths_reject_control_characters() -> TestResult {
    for control in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}') {
        let path = format!("raw/a{control}.json");
        assert!(SafeRelPath::parse(&path).is_err(), "{path:?}");
        assert!(serde_json::from_value::<SafeRelPath>(path.into()).is_err());
    }
    for valid in [".env", "raw/..notes", "raw/中.😃", "sanitized/a..b"] {
        assert_eq!(SafeRelPath::parse(valid)?.as_str(), valid);
    }
    Ok(())
}
