use exhume_mcp::{
    content,
    context::{Context, Limits, Manifest, SourceConfig, SourceKind},
    types::{Execution, OperationStatus},
};
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn execution() -> Execution {
    Execution {
        operation_id: "synthetic-content-operation".into(),
        cancellation: CancellationToken::new(),
        progress: None,
    }
}

async fn fixture() -> (tempfile::TempDir, Arc<Context>) {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("message.txt"), b"first needle\nsecond needle\n").unwrap();
    std::fs::write(source.join("other.txt"), b"unrelated content").unwrap();
    let index = temp.path().join("index.sqlite");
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
    let ctx = Context::open(Manifest {
        workspace: temp.path().join("workspace"),
        sources: vec![SourceConfig {
            id: "folder".into(),
            name: "Synthetic folder".into(),
            path: source,
            kind: SourceKind::Folder,
            index_path: Some(index),
            evidence_id: "1".into(),
            format: "auto".into(),
            origin_group: None,
        }],
        limits: Limits::default(),
        allow_derived_writes: false,
    })
    .await
    .unwrap();
    (temp, ctx)
}

#[tokio::test]
async fn native_content_search_reports_real_byte_offsets_and_preserves_index() {
    let (temp, ctx) = fixture().await;
    let before = std::fs::read(temp.path().join("index.sqlite")).unwrap();
    let result = content::call(
        &ctx,
        "content.search",
        json!({"source_id":"folder","pattern":"needle"}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(result.status, OperationStatus::Complete);
    assert_eq!(result.data["summary"]["hits"], 2);
    let mut offsets = result.data["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["hit"]["offset"].as_u64().unwrap())
        .collect::<Vec<_>>();
    offsets.sort_unstable();
    assert_eq!(offsets, vec![6, 20]);
    assert!(result.data["matches"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["source_view"] == "native"));
    assert!(result.data["matches"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["file"]["source_id"] == "folder" && m["file"]["file_id"].is_string()));
    assert_eq!(
        std::fs::read(temp.path().join("index.sqlite")).unwrap(),
        before
    );
}

#[tokio::test]
async fn bounded_hit_count_is_not_reported_as_a_complete_search() {
    let (_temp, ctx) = fixture().await;
    let result = content::call(
        &ctx,
        "content.search",
        json!({"source_id":"folder","pattern":"needle","max_hits":1}),
        &execution(),
    )
    .await
    .unwrap();
    assert_eq!(result.status, OperationStatus::Partial);
    assert!(result.truncated);
    assert_eq!(result.data["matches"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn invalid_patterns_partitions_and_cancellation_remain_errors() {
    let (_temp, ctx) = fixture().await;
    assert!(content::call(
        &ctx,
        "content.search",
        json!({"source_id":"folder","pattern":"[","mode":"regex"}),
        &execution()
    )
    .await
    .is_err());
    assert!(content::call(
        &ctx,
        "content.search",
        json!({"source_id":"folder","pattern":"needle","partition_ids":["999999"]}),
        &execution()
    )
    .await
    .is_err());
    let e = execution();
    e.cancellation.cancel();
    assert!(content::call(
        &ctx,
        "content.search",
        json!({"source_id":"folder","pattern":"needle"}),
        &e
    )
    .await
    .is_err());
}
