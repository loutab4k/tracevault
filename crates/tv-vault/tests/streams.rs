use tv_vault::{
    AgeSanitizedKeyRing, SanitizedKeyRing, VaultError, blake3_of, open_sanitized_object,
    seal_sanitized_object,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn legacy_and_streaming_objects_are_compatible_across_age_chunk_boundaries() -> TestResult {
    let keys = AgeSanitizedKeyRing::generate();
    let mut data = vec![0; 320 * 1024 + 17];
    blake3::Hasher::new().finalize_xof().fill(&mut data);
    for payload in [&[][..], data.as_slice()] {
        let cap = u64::try_from(payload.len())?;
        let (digest, encrypted) = seal_sanitized_object(payload, &keys)?;
        let compressed = keys.decrypt_sanitized(&encrypted)?;
        assert_eq!(zstd::decode_all(compressed.as_ref())?, payload);
        let legacy = keys.encrypt_sanitized(&zstd::encode_all(payload, 3)?)?;
        assert_eq!(
            open_sanitized_object(&digest, &legacy, &keys, cap)?,
            payload
        );
        assert_eq!(
            open_sanitized_object(&digest, &encrypted, &keys, cap)?,
            payload
        );
        let truncated = &encrypted[..encrypted.len() - 1];
        assert!(open_sanitized_object(&digest, truncated, &keys, cap).is_err());
    }
    Ok(())
}

#[test]
fn expansion_limit_covers_multiple_zstd_frames() -> TestResult {
    let keys = AgeSanitizedKeyRing::generate();
    let data = vec![0; 1024 * 1024];
    let (a, b) = data.split_at(1);
    let mut frames = zstd::encode_all(a, 3)?;
    frames.extend(zstd::encode_all(b, 3)?);
    let encrypted = keys.encrypt_sanitized(&frames)?;
    let digest = blake3_of(&data)?;
    let cap = u64::try_from(data.len())?;
    assert_eq!(
        open_sanitized_object(&digest, &encrypted, &keys, cap)?,
        data
    );
    assert!(matches!(
        open_sanitized_object(&digest, &encrypted, &keys, cap - 1),
        Err(VaultError::Crypto(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn identity_save_and_load_refuse_hard_links_and_preserve_the_original() -> TestResult {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::TempDir::new()?;
    let path = dir.path().join("keys/sanitized.agekey");
    let other = dir.path().join("other");
    let keys = AgeSanitizedKeyRing::generate();
    keys.save_file_0600(&path)?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(dir.path().join("keys"))?.permissions().mode() & 0o777,
        0o700
    );
    fs::hard_link(&path, &other)?;
    assert!(AgeSanitizedKeyRing::load_file(&path).is_err());
    assert!(
        AgeSanitizedKeyRing::generate()
            .save_file_0600(&path)
            .is_err()
    );
    fs::remove_file(other)?;
    let original = AgeSanitizedKeyRing::load_file(&path)?;
    assert_eq!(original.recipient_string(), keys.recipient_string());
    Ok(())
}

#[test]
fn seal_accepts_the_exact_restore_boundary_and_rejects_one_byte_over() -> TestResult {
    let keys = AgeSanitizedKeyRing::generate();
    let limit = usize::try_from(tv_vault::DEFAULT_MAX_DECOMPRESSED_BYTES)?;
    let payload = vec![0; limit + 1];
    let (digest, ciphertext) = seal_sanitized_object(&payload[..limit], &keys)?;
    assert!(matches!(
        seal_sanitized_object(&payload, &keys),
        Err(VaultError::Crypto(_))
    ));
    assert!(matches!(
        open_sanitized_object(&digest, &ciphertext, &keys, 1024),
        Err(VaultError::Crypto(_))
    ));
    Ok(())
}
