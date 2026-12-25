use std::fs;

use serde_json::json;
use tempfile::TempDir;

use crate::{
    CASE, NDA, Result, config, seed,
    support::{Server, initialize_request, mcp_session, rpc},
};

#[tokio::test]
async fn mcp_accepts_four_mib_and_rejects_one_byte_over() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let disabled = Server::start(&cfg).await?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let mut body = initialize_request()?;
    body.resize(4 * 1024 * 1024, b' ');
    assert_eq!(server.request("POST", "/mcp", &body).await?.status, 200);
    body.push(b' ');
    assert_eq!(server.request("POST", "/mcp", &body).await?.status, 413);
    assert_eq!(disabled.request("POST", "/mcp", &body).await?.status, 413);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_rejects_redirected_vault_objects_on_cache_miss() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let headers = mcp_session(&server).await?;
    let objects = cfg.vault_dir.join("objects");
    let outside = tmp.path().join("outside");
    fs::rename(&objects, &outside)?;
    std::os::unix::fs::symlink(outside, objects)?;
    let response = rpc(
        &server,
        &headers,
        2,
        "tools/call",
        json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}}),
    )
    .await?;
    assert_eq!(response["error"]["message"], "gateway read failed");
    assert!(response.get("result").is_none());
    Ok(())
}

#[tokio::test]
async fn authenticated_streamable_mcp_excludes_nda_and_wraps_open_case() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    assert_eq!(
        server.request("GET", "/healthz", b"").await?.json()?["mcp_enabled"],
        true
    );
    let headers = mcp_session(&server).await?;
    let list = rpc(&server, &headers, 2, "tools/list", json!({})).await?;
    let tools = list["result"]["tools"].as_array().ok_or("missing tools")?;
    assert_eq!(tools.len(), 2);
    for name in ["search_cases", "read_case"] {
        assert!(tools.iter().any(|tool| tool["name"] == name));
    }
    for (id, name, args) in [
        (3, "search_cases", json!({"query":"provenance"})),
        (4, "read_case", json!({"case_id":CASE,"view":"card"})),
    ] {
        let result = rpc(
            &server,
            &headers,
            id,
            "tools/call",
            json!({"name":name,"arguments":args}),
        )
        .await?;
        let text = result["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing tool payload")?;
        assert!(text.starts_with("<untrusted_case_data "));
        assert!(text.ends_with("</untrusted_case_data>"));
        assert!(text.contains(CASE));
        assert!(text.contains("Fix provenance"));
        assert!(!text.contains(NDA));
    }
    let denied = rpc(
        &server,
        &headers,
        5,
        "tools/call",
        json!({"name":"read_case","arguments":{"case_id":NDA,"view":"card"}}),
    )
    .await?;
    assert_eq!(denied["error"]["message"], "case or object not found");
    assert!(denied.get("result").is_none());
    Ok(())
}

#[tokio::test]
async fn invalid_index_replacement_blocks_cached_reads_until_a_valid_snapshot_returns() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let original = cfg.vault_home.join("original.sqlite");
    fs::copy(&cfg.index_db, &original)?;
    let server = Server::start(&cfg).await?;
    let headers = mcp_session(&server).await?;
    let read = json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}});
    let before = rpc(&server, &headers, 2, "tools/call", read.clone()).await?;
    assert!(before.get("result").is_some());
    let broken = cfg.vault_home.join("broken.sqlite");
    fs::write(&broken, b"not a database")?;
    fs::rename(&broken, &cfg.index_db)?;
    for request_id in [3, 4] {
        let result = rpc(&server, &headers, request_id, "tools/call", read.clone()).await?;
        assert_eq!(result["error"]["message"], "gateway read failed");
        assert!(result.get("result").is_none());
    }
    fs::rename(&cfg.index_db, &broken)?;
    let unavailable = rpc(&server, &headers, 5, "tools/call", read.clone()).await?;
    assert!(unavailable.get("result").is_none());
    fs::rename(&original, &cfg.index_db)?;
    let after = rpc(&server, &headers, 6, "tools/call", read).await?;
    assert_eq!(after["result"], before["result"]);
    Ok(())
}

#[tokio::test]
async fn mcp_reloads_clean_wal_snapshot_when_wal_sidecar_is_removed() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let snapshot = cfg.vault_home.join("clean-snapshot.sqlite");
    fs::copy(&cfg.index_db, &snapshot)?;
    let server = Server::start(&cfg).await?;
    let headers = mcp_session(&server).await?;
    let read = json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}});
    let before = rpc(&server, &headers, 2, "tools/call", read.clone()).await?;
    assert!(before.get("result").is_some());

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = cfg.index_db.as_os_str().to_owned();
        sidecar.push(suffix);
        let _ = fs::remove_file(sidecar);
    }
    fs::rename(&snapshot, &cfg.index_db)?;

    let after = rpc(&server, &headers, 3, "tools/call", read).await?;
    assert_eq!(after["result"], before["result"]);
    let search = rpc(
        &server,
        &headers,
        4,
        "tools/call",
        json!({"name":"search_cases","arguments":{"query":"provenance"}}),
    )
    .await?;
    assert!(search.get("result").is_some());
    Ok(())
}
