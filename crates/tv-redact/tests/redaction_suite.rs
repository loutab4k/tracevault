use std::time::{Duration, Instant};

use proptest::prelude::*;
use tv_redact::{RedactionEngine, RedactionOutcome, Redactor};
use tv_spec::{Classification, DataRights, Sensitivity};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HEX_64: &str = "ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f";

const FIXTURE_OPENAI: &str = concat!("sk-", "proj-FixtureFakeKey0123456789ABCDEF");
const FIXTURE_PASSWORD: &str = concat!("FakePas", "s12345");
const SYNTH_OPENAI: &str = concat!("sk-", "proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
const SYNTH_ANTHROPIC: &str = concat!("sk-", "ant-api03-AAAABBBBCCCCDDDDEEEEFFFF11112222");
const SYNTH_GITHUB: &str = concat!("ghp", "_1234567890abcdefghijklmnopqrstuvwxyzABCD");
const SYNTH_AWS_KEY: &str = concat!("AK", "IAIOSFODNN7EXAMPLE");
const SYNTH_AWS_SECRET: &str = concat!("wJalrXUtnFEMI/", "K7MDENG/bPxRfiCYEXAMPLEKEY");
const SYNTH_GOOGLE_API: &str = concat!("AI", "za", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQ-");
const SYNTH_GOOGLE_OAUTH: &str = concat!("ya29", ".a0AfH6SMFakeAccessToken1234567890");
const SYNTH_SLACK: &str = concat!(
    "xox",
    "b-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
);
const SYNTH_JWT: &str = concat!(
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
);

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

    [
        ("OPENAI_KEY", format!("key={SYNTH_OPENAI}"), &[SYNTH_OPENAI]),
        (
            "ANTHROPIC_KEY",
            SYNTH_ANTHROPIC.to_owned(),
            &[SYNTH_ANTHROPIC],
        ),
        ("GITHUB_TOKEN", SYNTH_GITHUB.to_owned(), &[SYNTH_GITHUB]),
        ("AWS_ACCESS_KEY", SYNTH_AWS_KEY.to_owned(), &[SYNTH_AWS_KEY]),
        (
            "AWS_SECRET_KEY",
            format!(r#"{{"aws_secret_access_key": "{SYNTH_AWS_SECRET}"}}"#),
            &[SYNTH_AWS_SECRET],
        ),
        (
            "GOOGLE_API_KEY",
            SYNTH_GOOGLE_API.to_owned(),
            &[SYNTH_GOOGLE_API],
        ),
        (
            "GOOGLE_OAUTH",
            SYNTH_GOOGLE_OAUTH.to_owned(),
            &[SYNTH_GOOGLE_OAUTH],
        ),
        ("SLACK_TOKEN", SYNTH_SLACK.to_owned(), &[SYNTH_SLACK]),
        ("JWT", SYNTH_JWT.to_owned(), &[SYNTH_JWT]),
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

    let compound = engine.redact(concat!(
        r#"{"api_key":""#,
        "AK",
        "IA",
        r#"IOSFODNN7EXAMPLE:my_super_secret_pw"}"#
    ));
    assert!(!compound.text.contains(SYNTH_AWS_KEY));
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

    let age_classic = concat!(
        "key=AGE-SECRET-",
        "KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
    );
    let age_pq = concat!(
        "AGE-SECRET-",
        "KEY-PQ-1ABCDEFGHJKLMNPQRSTUVWXYZ023456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    );
    for raw in [age_classic, age_pq] {
        let r = engine.redact(raw);
        assert!(r.text.contains("[REDACTED:AGE_SECRET_KEY]"));
        assert!(!r.text.contains(concat!("AGE-SECRET-", "KEY-")));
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

fn check_mask(engine: &RedactionEngine, source: &str, secret: &str, label: &str) {
    let result = engine.redact(source);
    let expected = source.replace(secret, &format!("[REDACTED:{label}]"));
    assert_eq!(result.text, expected);
    assert_eq!(result.counts.len(), 1);
    assert_eq!(result.counts.get(label), Some(&1));
    assert!(!result.escalated_secret);
    let second = engine.redact(&result.text);
    assert_eq!(second.text, expected);
    assert!(second.counts.is_empty());
}

#[test]
fn masks_assignments_at_serialized_command_boundaries() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    let command = format!(r#"{{"command":"TRACEVAULTD_TOKEN={HEX_64} ./run.sh"}}"#);
    check_mask(&engine, &command, HEX_64, "ENV_SECRET");
    for boundary in [
        r"\n", r"\\n", r"\r", r"\t", "\r", "\n", " ", "\t", ";", "|", "&", "'", "(", "[",
    ] {
        let command =
            format!(r#"{{"command":"echo ok{boundary}DB_PASSWORD=super_secret_pw psql"}}"#);
        check_mask(&engine, &command, "super_secret_pw", "ENV_SECRET");
    }
    for end in [
        "\"", "'", "\\", r"\n", r"\r", r"\t", "\n", "\t", " ", "#", ";", "|", "&", "}", ")", "]",
    ] {
        check_mask(
            &engine,
            &format!("DB_PASSWORD=mysecret123{end}tail"),
            "mysecret123",
            "ENV_SECRET",
        );
    }
    Ok(())
}

#[test]
fn masks_http_headers_in_commands_and_json() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for scheme in ["Token", "ApiKey", "Bearer", "Basic"] {
        for header in [
            format!("Authorization: {scheme} short123"),
            format!(r#"{{"Authorization":"{scheme} short123"}}"#),
            format!(r#"{{"args":"{{\"Authorization\":\"{scheme} short123\"}}"}}"#),
        ] {
            check_mask(&engine, &header, "short123", "AUTH_HEADER");
        }
    }
    for header in [
        "X-API-Key",
        "api-key",
        "X-Auth-Token",
        "Client-Secret",
        "ACCESS-TOKEN",
        "Auth-Token",
    ] {
        for sep in [": ", "="] {
            for input in [
                format!("{header}{sep}{HEX_64}"),
                format!(r#"{{"{header}"{sep}"{HEX_64}"}}"#),
                format!(r#"{{"args":"{{\"{header}\"{sep}\"{HEX_64}\"}}"}}"#),
                format!(r#"{{"command":"curl -H '{header}{sep}{HEX_64}' https://example.com"}}"#),
            ] {
                check_mask(&engine, &input, HEX_64, "AUTH_HEADER");
            }
        }
    }
    Ok(())
}

#[test]
fn masks_cli_values_and_preserves_flags_and_placeholders() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for flag in [
        "api-key",
        "token",
        "password",
        "passwd",
        "secret",
        "auth-token",
        "access-token",
        "client-secret",
    ] {
        for sep in ["=", " "] {
            let prefix = format!("publish --{flag}{sep}");
            check_mask(
                &engine,
                &format!("{prefix}mysecret123456 --verbose"),
                "mysecret123456",
                "CLI_SECRET",
            );
            check_mask(
                &engine,
                &format!(r#"{{"command":"{prefix}{HEX_64}"}}"#),
                HEX_64,
                "CLI_SECRET",
            );
            for value in ["$VAR", "${VAR}", "<token>", r#""""#, "''", "--verbose"] {
                let raw = format!("{prefix}{value}");
                let result = engine.redact(&raw);
                assert_eq!(result.text, raw);
                assert!(result.counts.is_empty());
            }
        }
    }
    check_mask(
        &engine,
        "--token --password mysecret123456",
        "mysecret123456",
        "CLI_SECRET",
    );
    Ok(())
}

#[test]
fn masks_curl_user_password_in_plain_and_serialized_commands() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for flag in ["-u ", "--user ", "--user="] {
        let cmd = format!("curl {flag}admin:S3cr3tP4ss https://api.example.com");
        for input in [
            cmd.clone(),
            format!(r#"{{"command":"{cmd}"}}"#),
            format!(r#"{{"command":"echo ok\n{cmd}"}}"#),
        ] {
            check_mask(&engine, &input, "admin:S3cr3tP4ss", "CLI_SECRET");
        }
        let quoted = format!(
            r#"{{"command":"curl -fsS {flag}\"admin:space and !\" https://api.example.com"}}"#
        );
        check_mask(&engine, &quoted, "admin:space and !", "CLI_SECRET");
    }
    check_mask(
        &engine,
        "curl -u admin://not-a-url",
        "admin://not-a-url",
        "CLI_SECRET",
    );
    for input in [
        "curl -H 'Content-Type: application/json; charset=utf-8' -u admin:shortpass",
        r#"{"command":"curl \"https://example.com?x=1&y=2\" --user admin:shortpass"}"#,
        "curl -H 'X-Example: left|right' -u admin:shortpass; git push -u origin main",
    ] {
        check_mask(&engine, input, "admin:shortpass", "CLI_SECRET");
    }
    check_mask(
        &engine,
        r#"curl -H "note: --user admin:secret" -u real:secret https://example.com"#,
        "real:secret",
        "CLI_SECRET",
    );
    for input in [
        r#"curl -u "admin:dG9rZW4="; curl -u real:secret https://example.com"#,
        r#"curl -u "admin:a;"; curl -u real:secret https://example.com"#,
        r"curl -d 'it'\''s' -u real:secret https://example.com",
        r"curl -d 'C:\' -u real:secret https://example.com",
        r"curl -b'a=1; b=2' -u real:secret https://example.com",
        r"curl -H'X-Note: ' -u real:secret https://example.com",
        r"curl https://example.com?a=1\&b=2 -u real:secret",
    ] {
        let out = engine.redact(input);
        assert!(
            !out.text.contains("real:secret"),
            "leaked real:secret for {input} -> {}",
            out.text
        );
    }
    check_mask(
        &engine,
        "curl \"https://example.com?a=1&b=2\" --user 'admin:secret'",
        "admin:secret",
        "CLI_SECRET",
    );
    for text in [
        "curl --user alice https://example.com",
        "git push -u origin main",
        "curl https://example.com && tool --user alice:group",
        "curl 'https://example.com?a=b&c=d'; tool --user alice:group",
        "tool --user alice:group; curl https://example.com",
        "curl -H 'note: -u user:pass' https://example.com",
        "curl -H'note: -u user:pass' https://example.com",
        "curl -H 'x: -u a:b' https://example.com; git push -u origin main",
    ] {
        let result = engine.redact(text);
        assert_eq!(result.text, text);
        assert!(result.counts.is_empty());
    }
    Ok(())
}

#[test]
fn recognizes_escaped_tabs_and_quoted_curl_passwords() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for (input, value, label) in [
        (
            r#"{"command":"tool --token\tprotected42"}"#,
            "protected42",
            "CLI_SECRET",
        ),
        (
            r#"{"command":"curl\t-u\tadmin:protected42"}"#,
            "admin:protected42",
            "CLI_SECRET",
        ),
        (
            r#"{"header":"X-API-Key:\tprotected42"}"#,
            "protected42",
            "AUTH_HEADER",
        ),
        (
            r#"{"header":"Authorization:\tToken\tprotected42"}"#,
            "protected42",
            "AUTH_HEADER",
        ),
        (
            r#"{"command":"curl -u admin:\"pw with space\" https://example.com"}"#,
            r#"admin:\"pw with space\""#,
            "CLI_SECRET",
        ),
        (
            "curl --user admin:'pw with space' https://example.com",
            "admin:'pw with space'",
            "CLI_SECRET",
        ),
    ] {
        check_mask(&engine, input, value, label);
    }
    Ok(())
}

#[test]
fn preserves_quoted_boundaries_and_same_line_neighbors() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for (input, label) in [
        ("TAG=abc DB_PASSWORD='two words' echo ok", "ENV_SECRET"),
        (
            r#"{"command":"DB_PASSWORD=\"two words\" python app.py"}"#,
            "ENV_SECRET",
        ),
        (
            r#"{"command":"tool --api-key=\"two words\" --other"}"#,
            "CLI_SECRET",
        ),
        (
            r#"{"args":"{\"clientSecret\":\"two words\"}"}"#,
            "JSON_SECRET",
        ),
        (r#"{"args":"{\"X-API-Key\":\"two words\"}"}"#, "AUTH_HEADER"),
    ] {
        check_mask(&engine, input, "two words", label);
    }
    let res = engine
        .redact(r#"{"command":"A_SECRET=short1\nB_PASSWORD=short2 --token --password short3"}"#);
    assert_eq!(
        res.text,
        r#"{"command":"A_SECRET=[REDACTED:ENV_SECRET]\nB_PASSWORD=[REDACTED:ENV_SECRET] --token --password [REDACTED:CLI_SECRET]"}"#
    );
    assert_eq!(res.counts.get("ENV_SECRET"), Some(&2));
    assert_eq!(res.counts.get("CLI_SECRET"), Some(&1));
    check_mask(
        &engine,
        "--token=$VAR-with-literal",
        "$VAR-with-literal",
        "CLI_SECRET",
    );
    check_mask(
        &engine,
        "API_KEY=[REDACTED:SECRET]tail",
        "[REDACTED:SECRET]tail",
        "ENV_SECRET",
    );
    Ok(())
}

#[test]
fn masking_url_credentials_is_idempotent() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for (url, secret) in [
        (
            "https://embedded-token-123@github.com/org/repo",
            "embedded-token-123",
        ),
        (
            "https://user:pass@with@sign@github.com/org/repo",
            "pass@with@sign",
        ),
        ("https://:short@host.invalid:8080/", "short"),
    ] {
        check_mask(&engine, url, secret, "URL_CRED");
    }
    Ok(())
}

#[test]
fn distinguishes_hex_secrets_from_public_digests_and_paths() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for (input, label) in [
        (format!("TRACEVAULTD_TOKEN={HEX_64}"), "ENV_SECRET"),
        (format!("X-API-Key: {HEX_64}"), "AUTH_HEADER"),
        (format!("--token {HEX_64}"), "CLI_SECRET"),
        (format!(r#"{{"webhook_secret":"{HEX_64}"}}"#), "JSON_SECRET"),
        (format!("unclassified value: {HEX_64}"), "HIGH_ENTROPY"),
    ] {
        check_mask(&engine, &input, HEX_64, label);
    }
    for text in [
        format!(r#"{{"blob_ref":"{HEX_64}"}}"#),
        format!(r#"{{"blob_sha256":"{HEX_64}","raw_sha256":"{HEX_64}"}}"#),
        format!(r#"{{"base_commit":"{HEX_64}","final_commit":"{HEX_64}"}}"#),
        format!("file_blake3={HEX_64} source_digest={HEX_64}"),
        format!(r#"{{"args":"{{\"digest\":\"{HEX_64}\"}}"}}"#),
        format!("SHA-256 = {HEX_64} BLAKE3: {HEX_64}"),
        format!("sha256:{HEX_64} blake3:{HEX_64}"),
        format!("digest={HEX_64} commit {HEX_64} revision={HEX_64} checksum: {HEX_64}"),
        format!("sanitized/blobs/{HEX_64}.txt"),
        format!("/v1/objects/raw/{HEX_64} objects/sanitized/{HEX_64}"),
        format!("git rev-parse HEAD\n{}", &HEX_64[..40]),
        format!("git rev-parse HEAD\n{HEX_64}"),
        "https://github.com/org/repo".to_owned(),
        "cargo test --locked".to_owned(),
        "git branch -u origin/main".to_owned(),
    ] {
        let out = engine.redact(&text);
        assert_eq!(out.text, text);
        assert!(out.counts.is_empty());
    }
    let mixed = engine.redact(&format!("sha256:{HEX_64} --token {HEX_64}"));
    assert_eq!(
        mixed.text,
        format!("sha256:{HEX_64} --token [REDACTED:CLI_SECRET]")
    );
    Ok(())
}

#[test]
fn preserves_golden_event_payloads_and_exact_counts() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    let events = include_str!("../../../fixtures/t3-codex-basic/expected/events.jsonl");
    let blob = include_str!(
        "../../../fixtures/t3-codex-basic/expected/blobs/ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f.txt"
    );
    for payload in events.lines().chain([blob]) {
        let result = engine.redact(payload);
        assert_eq!(result.text, payload);
        assert!(result.counts.is_empty());
    }
    let t3 = events
        .lines()
        .find(|line| line.contains("[REDACTED:OPENAI_KEY]"))
        .ok_or("missing T3 fixture event")?;
    for (expected, label, value) in [
        (t3, "OPENAI_KEY", FIXTURE_OPENAI),
        (blob, "URL_CRED", FIXTURE_PASSWORD),
    ] {
        let input = expected.replace(&format!("[REDACTED:{label}]"), value);
        let redacted = engine.redact(&input);
        assert_eq!(redacted.text, expected);
        assert_eq!(redacted.counts.len(), 1);
        assert_eq!(redacted.counts.get(label), Some(&1));
    }
    Ok(())
}

#[test]
fn clean_100kb_scans_preserve_text_and_counts() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for (name, sample) in [
        ("prose", "cargo test --locked plain text\n"),
        ("url", "see https://github.com/org/repo\n"),
        ("keyword", "the key to faster performance is simplicity\n"),
        (
            "hex",
            "sha256:ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f\n",
        ),
    ] {
        let text = sample.repeat(100_000_usize.div_ceil(sample.len()));
        let out = stress_scan(&engine, &text, name);
        assert_eq!(out.text, text);
        assert!(out.counts.is_empty());
    }
    Ok(())
}

fn stress_scan(engine: &RedactionEngine, text: &str, name: &str) -> RedactionOutcome {
    let start = Instant::now();
    let result = engine.redact(text);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "{name} took {elapsed:?}"
    );
    result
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
        stress_scan(&engine, &payload, "existing corpus");
    }
    Ok(())
}

#[test]
fn curl_quoted_flags_stay_ignored_and_scale_linearly_on_100kb() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for unit in ["' -u a:b ' ", "\" -u a:b \" "] {
        let repeated = unit.repeat(100_000_usize.div_ceil(unit.len()));
        let quoted_only = format!("curl {repeated}");
        let unchanged = stress_scan(&engine, &quoted_only, unit);
        assert_eq!(unchanged.text, quoted_only);
        assert!(unchanged.counts.is_empty());

        let with_real = format!("{quoted_only} -u real:secret");
        let redacted = stress_scan(&engine, &with_real, unit);
        assert_eq!(
            redacted.text,
            format!("{quoted_only} -u [REDACTED:CLI_SECRET]")
        );
        assert_eq!(redacted.counts.len(), 1);
        assert_eq!(redacted.counts.get("CLI_SECRET"), Some(&1));
    }
    Ok(())
}

#[test]
fn linear_time_on_100kb_repeated_prefixes_and_delimiters() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for unit in [
        "\"",
        "'",
        "\\",
        " ",
        "\t",
        "\r",
        "\n",
        r"\n",
        r"\r",
        r"\t",
        "[",
        "]",
        "(",
        ")",
        "}",
        "#",
        ";",
        "|",
        "&",
        "=",
        ":",
        "--",
        "abcd0123",
        "X-API-Key: ",
        "Api-Key=",
        "X-Auth-Token:",
        "Client-Secret: ",
        "Access-Token: ",
        "Auth-Token=",
        "Authorization: Token ",
        "Authorization: ApiKey ",
        "curl -u ",
        "curl --user ",
        r#"curl\t-u\tadmin:\"pw with space\" ; "#,
        "curl -H 'Content-Type: text/plain; charset=utf-8' -u ",
        "--token=",
        "--password ",
        "--api-key=--flag ",
        "DB_PASSWORD=[REDACTED:",
        r#"\"webhook_secret\":\""#,
        "sha256:0123456789abcdef ",
    ] {
        let run = unit.repeat(100_000_usize.div_ceil(unit.len()));
        let input = format!("{run};\n--password sentinel_at_end");
        let result = stress_scan(&engine, &input, unit);
        assert!(!result.text.contains("sentinel_at_end"), "{unit:?}");
    }
    Ok(())
}

#[test]
fn masks_full_100kb_values_without_leaking_a_tail() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    let secret = "0123456789abcdef".repeat(6_250);
    for (prefix, suffix, category) in [
        (
            r#"{"command":"TRACEVAULTD_TOKEN="#,
            r#" ./run.sh"}"#,
            "ENV_SECRET",
        ),
        (
            r#"{"command":"echo ok\nDB_PASSWORD="#,
            r#" psql"}"#,
            "ENV_SECRET",
        ),
        (
            r#"{"args":"{\"clientSecret\":\""#,
            r#"\"}"}"#,
            "JSON_SECRET",
        ),
        ("Authorization: Token ", "\r\n", "AUTH_HEADER"),
        ("Authorization: ApiKey ", "\r\n", "AUTH_HEADER"),
        ("X-API-Key: ", "\n", "AUTH_HEADER"),
        ("--api-key=", " --verbose", "CLI_SECRET"),
        ("--token ", " --verbose", "CLI_SECRET"),
        ("--password '", "' --verbose", "CLI_SECRET"),
        (r#"{"command":"--access-token \""#, r#"\""}"#, "CLI_SECRET"),
    ] {
        let input = format!("{prefix}{secret}{suffix}");
        let result = stress_scan(&engine, &input, prefix);
        assert_eq!(
            result.text,
            format!("{prefix}[REDACTED:{category}]{suffix}"),
            "{prefix}"
        );
        assert_eq!(result.counts.get(category), Some(&1));
    }
    for flag in ["-u", "--user"] {
        let input = format!("curl {flag} admin:{secret} https://example.com");
        let result = stress_scan(&engine, &input, flag);
        assert_eq!(
            result.text,
            format!("curl {flag} [REDACTED:CLI_SECRET] https://example.com")
        );
    }
    Ok(())
}

#[test]
fn dense_matches_scale_from_25kb_to_100kb() -> TestResult {
    let engine = RedactionEngine::default_engine()?;
    for (unit, label) in [
        (
            r#"{"command":"echo ok\nDB_PASSWORD=pass123 psql"} "#,
            "ENV_SECRET",
        ),
        (
            r#"{"args":"{\"clientSecret\":\"pass123\"}"} "#,
            "JSON_SECRET",
        ),
        ("X-API-Key: pass123\r\n", "AUTH_HEADER"),
        ("Authorization: ApiKey pass123\n", "AUTH_HEADER"),
        ("--token --api-key=pass123 ", "CLI_SECRET"),
        ("curl -u admin:pass123 ; ", "CLI_SECRET"),
        ("curl --user admin:pass123 ; ", "CLI_SECRET"),
        (
            r#"curl "https://example.com?a=1&b=2" -u admin:pass123 ; "#,
            "CLI_SECRET",
        ),
        (
            "ffbb66f3904fba22930b7d2d6439c131e35de658420b3d56bb994faf7336912f ",
            "HIGH_ENTROPY",
        ),
    ] {
        let measure = |size: usize| {
            let copies = size.div_ceil(unit.len());
            let payload = unit.repeat(copies);
            let mut samples = [Duration::ZERO; 3];
            for sample in &mut samples {
                let start = Instant::now();
                let out = engine.redact(&payload);
                *sample = start.elapsed();
                assert_eq!(out.counts.get(label), Some(&copies), "{unit}");
                assert!(!out.text.contains("pass123"));
                assert!(!out.text.contains(HEX_64));
            }
            samples.sort_unstable();
            samples[1]
        };
        let small = measure(25_000);
        let large = measure(100_000);
        assert!(large < Duration::from_millis(500), "{unit} took {large:?}");
        assert!(
            large <= 8 * small + Duration::from_millis(40),
            "{unit} took {small:?} then {large:?}"
        );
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
        let engine = RedactionEngine::default_engine().map_err(|e| TestCaseError::fail(e.to_string()))?;
        for token in [
            format!(concat!("sk-", "ant-{}"), body),
            format!(concat!("sk-", "proj-{}"), body),
            format!(concat!("ghp", "_{}"), body),
        ] {
            let text = format!("{prefix} {token} {suffix}");
            let res = engine.redact(&text);
            prop_assert!(!res.text.contains(&token));
        }
    }

    #[test]
    fn generated_secrets_do_not_survive_shell_or_nested_json(
        prefix in "[A-Z0-9 /:._]{0,24}",
        suffix in "[A-Z0-9 /:._]{0,24}",
        secret in prop_oneof!["[a-f0-9]{64}", "[a-z][A-Za-z0-9_]{11,48}"],
        boundary in prop::sample::select(vec![" ", "\t", "\n", "\r", ";", "&", "|", "(", "[", "\"", "'"]),
        depth in 0_usize..=3,
    ) {
        let engine = RedactionEngine::default_engine().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let inputs = [
            format!("{prefix}{boundary}APP_TOKEN={secret} {suffix}"),
            format!(r#"{prefix}{boundary}DB_PASSWORD="left\" {secret} right" {suffix}"#),
            format!("{prefix}{boundary}--api-key={secret} {suffix}"),
            format!("{prefix}{boundary}--password '{secret}' {suffix}"),
            format!("{prefix}{boundary}curl -u admin:{secret} {suffix}"),
            format!("{prefix}{boundary}curl --user 'admin:{secret}' {suffix}"),
            format!("{prefix}{boundary}X-API-Key: {secret} {suffix}"),
            format!("{prefix}{boundary}Authorization: ApiKey {secret} {suffix}"),
            format!(r#"{{"webhook_secret":"left\"{secret}","id":9}}"#),
        ];
        for mut input in inputs {
            for _ in 0..depth {
                input = format!(r#"{{"command":{input:?}}}"#);
            }
            let result = engine.redact(&input);
            prop_assert!(!result.text.contains(&secret));
            prop_assert!(!result.counts.is_empty());
            let second = engine.redact(&result.text);
            prop_assert_eq!(second.text, result.text);
            prop_assert!(second.counts.is_empty());
        }
    }

    #[test]
    fn quoted_secrets_with_escaped_delimiters_are_removed_in_full(
        pieces in prop::collection::vec(
            prop::sample::select(vec!["\"", "'", "\\", " ", "\t", "\r", "\n", "π", "界", ";", "&", "|", "}", "]", "(", "#"]),
            0..48,
        ),
        depth in 0_usize..=3,
    ) {
        let engine = RedactionEngine::default_engine().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let secret = format!("headCanary{}tailCanary", pieces.concat());
        let credential = format!("admin:{secret}");
        for (prefix, value, suffix, label) in [
            (r#"{"webhook_secret":"#, &secret, r#","ok":1}"#, "JSON_SECRET"),
            ("DB_PASSWORD=", &secret, " psql", "ENV_SECRET"),
            ("tool --token=", &secret, " --verbose", "CLI_SECRET"),
            ("X-Auth-Token: ", &secret, " trailing", "AUTH_HEADER"),
            ("curl --user ", &credential, " https://example.com", "CLI_SECRET"),
        ] {
            let mut input = format!("{prefix}{value:?}{suffix}");
            let mut expected = format!("{prefix}\"[REDACTED:{label}]\"{suffix}");
            for _ in 0..depth {
                input = format!(r#"{{"command":{input:?}}}"#);
                expected = format!(r#"{{"command":{expected:?}}}"#);
            }
            let out = engine.redact(&input);
            prop_assert_eq!(out.text, expected);
            prop_assert_eq!(out.counts.get(label), Some(&1));
        }
    }
}
