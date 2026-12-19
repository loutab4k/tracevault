use std::time::Instant;

use proptest::prelude::*;
use tv_redact::{RedactionEngine, Redactor};
use tv_spec::{Classification, DataRights, Sensitivity};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn adversarial_corpus() -> [(&'static str, String, &'static [&'static str]); 15] {
    let pem = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEAv3fakeKeyMaterialLine1234567890",
        "-----END RSA PRIVATE KEY-----",
    ]
    .join("\n");
    let pgp = [
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "lQOYBGZfakePgpKeyBodyLine1234567890abcdef",
        "-----END PGP PRIVATE KEY BLOCK-----",
    ]
    .join("\n");
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    [
        (
            "OPENAI_KEY",
            "key=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890".to_owned(),
            &["sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"],
        ),
        (
            "ANTHROPIC_KEY",
            "sk-ant-api03-AAAABBBBCCCCDDDDEEEEFFFF11112222".to_owned(),
            &["sk-ant-api03-AAAABBBBCCCCDDDDEEEEFFFF11112222"],
        ),
        (
            "GITHUB_TOKEN",
            "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD".to_owned(),
            &["ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"],
        ),
        (
            "AWS_ACCESS_KEY",
            "AKIAIOSFODNN7EXAMPLE".to_owned(),
            &["AKIAIOSFODNN7EXAMPLE"],
        ),
        (
            "AWS_SECRET_KEY",
            r#"{"aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}"#.to_owned(),
            &["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"],
        ),
        (
            "GOOGLE_API_KEY",
            "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQ-".to_owned(),
            &["AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQ-"],
        ),
        (
            "GOOGLE_OAUTH",
            "ya29.a0AfH6SMFakeAccessToken1234567890".to_owned(),
            &["ya29.a0AfH6SMFakeAccessToken1234567890"],
        ),
        (
            "SLACK_TOKEN",
            concat!(
                "xox",
                "b-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
            )
            .to_owned(),
            &[concat!(
                "xox",
                "b-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
            )],
        ),
        (
            "JWT",
            jwt.to_owned(),
            &[
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            ],
        ),
        (
            "AUTH_HEADER",
            r#"{"Authorization": "Basic dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk"}"#.to_owned(),
            &["dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk"],
        ),
        (
            "URL_CRED",
            "postgres://admin:S3cr3tP@ssWord@db.example.com/app".to_owned(),
            &["S3cr3tP", "ssWord"],
        ),
        (
            "ENV_SECRET",
            "$ export STRIPE_API_KEY=live_secret_value_998877".to_owned(),
            &["live_secret_value_998877"],
        ),
        (
            "JSON_SECRET",
            r#"{"stripe_api_key": "live_secret_value_998877"}"#.to_owned(),
            &["live_secret_value_998877"],
        ),
        (
            "PRIVATE_KEY",
            pem,
            &["MIIEowIBAAKCAQEAv3fakeKeyMaterialLine1234567890"],
        ),
        (
            "PRIVATE_KEY",
            pgp,
            &["lQOYBGZfakePgpKeyBodyLine1234567890abcdef"],
        ),
    ]
}

#[test]
fn redacts_adversarial_secret_corpus_with_exact_labels() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for (label, raw, forbidden) in adversarial_corpus() {
        let res = engine.redact(&raw);
        for frag in forbidden {
            assert!(!res.text.contains(frag));
        }
        assert!(res.text.contains(&format!("[REDACTED:{label}]")));
        assert!(!res.escalated_secret);
    }

    let b64_slash = engine.redact("tok=/K9mPq2Xz8RvL4nW7cB1yT5/fH3jD6sG0aE9uV2iO8pQ1r");
    assert!(!b64_slash.text.contains("K9mPq2Xz8RvL4nW7cB1yT5"));
    assert!(b64_slash.text.contains("[REDACTED:HIGH_ENTROPY]"));

    let compact_urls = r#"{"a":"postgres://u:secret1@host1","b":"postgres://u:secret2@host2","email":"bob@example.com"}"#;
    let r_urls = engine.redact(compact_urls);
    assert!(!r_urls.text.contains("secret1"));
    assert!(!r_urls.text.contains("secret2"));
    assert!(r_urls.text.contains("bob@example.com"));

    let compound = engine.redact(r#"{"api_key":"AKIAIOSFODNN7EXAMPLE:my_super_secret_pw"}"#);
    assert!(!compound.text.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!compound.text.contains("my_super_secret_pw"));

    let escaped = engine.redact(r#"{"password":"abc\"myRealSecretPass123"}"#);
    assert!(!escaped.text.contains("myRealSecretPass123"));
    Ok(())
}

#[test]
fn scrubs_unclosed_pem_escalates_and_preserves_paths_and_shas() -> TestResult {
    let engine = RedactionEngine::new(&["CUSTOM-[0-9]{8}".to_owned()])?;

    let unclosed = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type:4,ENCRYPTED\n\n{}\nshortTailKeyBytes123\n",
        "A".repeat(260)
    );
    let res = engine.redact(&unclosed);
    assert!(res.escalated_secret);
    assert!(!res.text.contains("shortTailKeyBytes123"));
    assert!(!res.text.contains("AAAA"));
    let normal = Classification::new(DataRights::OwnPrivate, Sensitivity::Normal);
    assert_eq!(
        res.resolve_classification(normal).sensitivity(),
        Sensitivity::Secret
    );

    let safe = "Commit a7e7b1c0cec90fee1a0f3af290a6d6ecf8b91863 touched /Users/dev/Projects/dotfiles/shared/bin/check-scripts.sh";
    let safe_res = engine.redact(safe);
    assert_eq!(safe_res.text, safe);
    assert!(safe_res.counts.is_empty());

    let custom = engine.redact("ticket=CUSTOM-12345678");
    assert!(!custom.text.contains("CUSTOM-12345678"));
    assert!(custom.text.contains("[REDACTED:CUSTOM_SECRET]"));
    Ok(())
}

#[test]
fn scrubs_headerless_openpgp_json_escaped_pem_age_keys_and_extended_secrets() -> TestResult {
    let engine = RedactionEngine::default_engine()?;

    let openpgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGZheaderlessBodyLine123\nshortTailLine\n\nSafe trailing prose";
    let pgp_res = engine.redact(openpgp);
    assert!(pgp_res.escalated_secret);
    assert!(!pgp_res.text.contains("lQOYBGZheaderlessBodyLine123"));
    assert!(!pgp_res.text.contains("shortTailLine"));
    assert!(pgp_res.text.contains("Safe trailing prose"));

    let json_pem =
        r#"{"msg":"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAbody\nshortTail123"}"#;
    let jpem_res = engine.redact(json_pem);
    assert!(jpem_res.escalated_secret);
    assert!(!jpem_res.text.contains("MIIEowIBAAKCAQEAbody"));
    assert!(!jpem_res.text.contains("shortTail123"));

    let age_classic =
        "key=AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ";
    let age_pq = "AGE-SECRET-KEY-PQ-1ABCDEFGHJKLMNPQRSTUVWXYZ023456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    for raw in [age_classic, age_pq] {
        let r = engine.redact(raw);
        assert!(r.text.contains("[REDACTED:AGE_SECRET_KEY]"));
        assert!(!r.text.contains("AGE-SECRET-KEY-"));
    }

    let redis_url = engine.redact("redis://:my_redis_pass_123@cache.internal:6379");
    assert!(!redis_url.text.contains("my_redis_pass_123"));
    assert!(redis_url.text.contains("[REDACTED:URL_CRED]"));

    let token_url = engine.redact("https://my_secret_token_99@github.com/org/repo.git");
    assert!(!token_url.text.contains("my_secret_token_99"));
    assert!(token_url.text.contains("[REDACTED:URL_CRED]"));

    let multi_env =
        engine.redact("FOO=1 API_KEY=first_secret_val SECOND_TOKEN=second_secret_val ./run");
    assert!(!multi_env.text.contains("first_secret_val"));
    assert!(!multi_env.text.contains("second_secret_val"));

    let escaped_json = engine.redact(
        r#"{"args":"{\"api_key\":\"live_secret_998877\",\"privateKey\":\"camel_secret_5544\",\"password\":\"abc\\\"myRealSecretPass123\",\"token\":\"trail\\\\\"}"}"#,
    );
    assert!(!escaped_json.text.contains("live_secret_998877"));
    assert!(!escaped_json.text.contains("camel_secret_5544"));
    assert!(!escaped_json.text.contains("myRealSecretPass123"));
    assert!(!escaped_json.text.contains("trail"));
    assert!(escaped_json.text.contains(r#"\"}"}"#));
    Ok(())
}

#[test]
fn linear_time_on_100kb_adversarial_payloads() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    let payloads = [
        "a".repeat(100_000),
        "Bearer ".repeat(15_000),
        format!("API_KEY={}", "x".repeat(100_000)),
        format!(r#"{{"api_key":"{}"}}"#, r"\a".repeat(50_000)),
        format!("postgres://u:{}@host", "p".repeat(100_000)),
        format!(
            "{}-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----".repeat(3_700)
        ),
        format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}",
            "Header: value\n".repeat(5_000)
        ),
        "/".repeat(100_000),
    ];

    for payload in payloads {
        let start = Instant::now();
        let _ = engine.redact(&payload);
        assert!(start.elapsed().as_millis() < 500);
    }
    Ok(())
}

proptest! {
    #[test]
    fn prefixed_tokens_never_survive_arbitrary_context(
        prefix in "[a-z0-9 :,=\n]{0,24}",
        suffix in "[a-z0-9 :,=\n]{0,24}",
        body in "[A-Za-z0-9]{24,40}"
    ) {
        if let Ok(engine) = RedactionEngine::default_engine() {
            for token in [
                format!("sk-ant-{body}"),
                format!("sk-proj-{body}"),
                format!("ghp_{body}"),
            ] {
                let text = format!("{prefix} {token} {suffix}");
                let res = engine.redact(&text);
                prop_assert!(!res.text.contains(&token));
            }
        }
    }
}
