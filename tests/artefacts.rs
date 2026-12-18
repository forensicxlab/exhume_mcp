use exhume_mcp::{
    artefacts,
    context::{Context, Limits, Manifest, SourceConfig, SourceKind},
    files,
    types::{Execution, OperationStatus},
};
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn execution() -> Execution {
    Execution {
        operation_id: "synthetic-parser-operation".into(),
        cancellation: CancellationToken::new(),
        progress: None,
    }
}

async fn fixture(indexed: bool, limits: Limits) -> (tempfile::TempDir, Arc<Context>) {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("evidence");
    std::fs::create_dir_all(source.join("Library/LaunchAgents")).unwrap();
    let program = if limits.max_result_bytes == 4096 {
        format!("/synthetic/{}", "long-program-name".repeat(512))
    } else {
        "/usr/bin/true".to_string()
    };
    let plist = format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Label</key><string>org.example.synthetic</string><key>Program</key><string>{program}</string><key>RunAtLoad</key><true/></dict></plist>");
    std::fs::write(source.join("Library/LaunchAgents/example.plist"), plist).unwrap();
    let index = temp.path().join("index.sqlite");
    if indexed {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&index)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        exhume_indexer::ensure_tables(&pool).await.unwrap();
        exhume_indexer::ensure_evidence_row(&pool, 1, source.to_str().unwrap(), true)
            .await
            .unwrap();
        let partition = exhume_indexer::insert_partition(
            &pool,
            1,
            exhume_indexer::PartitionKind::Folder,
            0,
            0,
            512,
            0,
            None,
        )
        .await
        .unwrap();
        exhume_indexer::index_folder(
            1,
            partition,
            source.to_string_lossy().into_owned(),
            &pool,
            None,
            None,
        )
        .await
        .unwrap();
        pool.close().await;
    }
    let context = Context::open(Manifest {
        workspace: temp.path().join("workspace"),
        sources: vec![SourceConfig {
            id: "folder".into(),
            name: "Synthetic folder".into(),
            path: source,
            kind: SourceKind::Folder,
            index_path: indexed.then_some(index),
            evidence_id: "1".into(),
            format: "auto".into(),
            origin_group: None,
        }],
        limits,
        allow_derived_writes: false,
    })
    .await
    .unwrap();
    (temp, context)
}

#[tokio::test]
async fn native_parser_retains_exact_selected_file_provenance_without_an_index() {
    let (_temp, ctx) = fixture(false, Limits::default()).await;
    let e = execution();
    let metadata = files::call(
        &ctx,
        "files.stat",
        json!({"source_id":"folder","path":"/Library/LaunchAgents/example.plist"}),
        &e,
    )
    .await
    .unwrap();
    let reference = &metadata.data["reference"];
    let result = artefacts::call(
        &ctx,
        "artefacts.parse",
        json!({"file":reference,"parser":"macos_launchd"}),
        &e,
    )
    .await
    .unwrap();
    assert_eq!(result.status, OperationStatus::Complete);
    assert_eq!(result.data["parse_status"], "complete");
    assert_eq!(result.data["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        result.data["records"][0]["kind"],
        "macos.persistence.launch_item"
    );
    assert_eq!(
        result.data["records"][0]["json"]["job"]["label"],
        "org.example.synthetic"
    );
    assert_eq!(result.data["file"], *reference);
    assert_eq!(result.data["sha256"].as_str().unwrap().len(), 64);
    assert!(result.data["records"][0]["raw_json"]
        .as_str()
        .unwrap()
        .contains("org.example.synthetic"));
}

#[tokio::test]
async fn discovery_matches_native_catalogue_without_modifying_the_supplied_index() {
    let (temp, ctx) = fixture(true, Limits::default()).await;
    let index = temp.path().join("index.sqlite");
    let before = std::fs::read(&index).unwrap();
    let result = artefacts::call(
        &ctx,
        "artefacts.discover",
        json!({"source_id":"folder","parser":"macos_launchd"}),
        &execution(),
    )
    .await
    .unwrap();
    let rows = result.data["candidates"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["file"]["source_id"], "folder");
    assert!(rows[0]["file"]["file_id"].is_string());
    assert!(rows[0]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["parser"] == "macos_launchd"));
    assert_eq!(std::fs::read(index).unwrap(), before);
}

#[tokio::test]
async fn parser_output_budget_is_partial_rather_than_an_empty_success() {
    let limits = Limits {
        max_result_bytes: 4096,
        ..Limits::default()
    };
    let (_temp, ctx) = fixture(false, limits).await;
    let e = execution();
    let metadata = files::call(
        &ctx,
        "files.stat",
        json!({"source_id":"folder","path":"/Library/LaunchAgents/example.plist"}),
        &e,
    )
    .await
    .unwrap();
    let result = artefacts::call(
        &ctx,
        "artefacts.parse",
        json!({"file":metadata.data["reference"],"parser":"macos_launchd"}),
        &e,
    )
    .await
    .unwrap();
    // The full object includes raw JSON and structured provenance, exceeding this
    // intentionally small response budget. It must not be reported as absence.
    assert_eq!(result.status, OperationStatus::Partial);
    assert!(result.truncated);
    assert!(!result.limitations.is_empty());
}

#[tokio::test]
async fn parser_rejects_unknown_settings_and_cancelled_work() {
    let (_temp, ctx) = fixture(false, Limits::default()).await;
    let file = json!({"source_id":"folder","partition_id":"1","file_id":"1"});
    let e = execution();
    let error = artefacts::call(
        &ctx,
        "artefacts.parse",
        json!({"file":file,"parser":"macos_launchd","options":{"unknown":"never-print-me"}}),
        &e,
    )
    .await
    .unwrap_err();
    assert!(!error.to_string().contains("never-print-me"));
    e.cancellation.cancel();
    assert!(artefacts::call(&ctx, "artefacts.parsers", json!({}), &e)
        .await
        .is_err());
}
