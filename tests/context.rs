use exhume_mcp::{
    context::{Context, Limits, Manifest, SourceConfig, SourceKind},
    Service,
};
use serde_json::json;
use std::path::Path;
use tokio_util::sync::CancellationToken;

fn manifest(root: &Path, id: &str) -> Manifest {
    Manifest {
        workspace: root.join("workspace"),
        sources: vec![SourceConfig {
            id: id.into(),
            name: id.into(),
            path: root.join("evidence"),
            kind: SourceKind::Folder,
            index_path: None,
            evidence_id: "1".into(),
            format: "auto".into(),
            origin_group: None,
        }],
        limits: Limits::default(),
        allow_derived_writes: false,
    }
}

#[tokio::test]
async fn workspace_grants_and_writer_ownership_are_not_reused_for_other_sources() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("evidence")).unwrap();
    let first = Context::open(manifest(root.path(), "first")).await.unwrap();
    assert!(Context::open(manifest(root.path(), "first")).await.is_err());
    assert!(first
        .register_asset("first", "denied", "text/plain", b"must not write".to_vec())
        .await
        .is_err());
    drop(first);
    // Closed pools may retain a lock briefly; the context's own writer lease is synchronous.
    assert!(Context::open(manifest(root.path(), "other-grant"))
        .await
        .is_err());
    let same = Context::open(manifest(root.path(), "first")).await.unwrap();
    let service = Service::new(same);
    let error = service
        .call(
            "evidence.list",
            json!({"unexpected":"secret-must-not-be-recorded"}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(!error.to_string().contains("secret-must-not-be-recorded"));
    let db = root.path().join("workspace/exhume-mcp.sqlite");
    let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", db.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn original_folder_and_foreign_workspace_database_are_not_modified() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("evidence")).unwrap();
    let mut invalid = manifest(root.path(), "source");
    invalid.workspace = root.path().join("evidence/derived");
    assert!(Context::open(invalid).await.is_err());
    assert!(!root.path().join("evidence/derived").exists());
    std::fs::create_dir(root.path().join("workspace")).unwrap();
    let file = root.path().join("workspace/exhume-mcp.sqlite");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&file)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query("CREATE TABLE original(value TEXT)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let before = std::fs::read(&file).unwrap();
    assert!(Context::open(manifest(root.path(), "source"))
        .await
        .is_err());
    assert_eq!(before, std::fs::read(&file).unwrap());
}

#[tokio::test]
async fn exported_resources_are_bounded_and_digest_checked() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("evidence")).unwrap();
    let mut config = manifest(root.path(), "source");
    config.allow_derived_writes = true;
    let context = Context::open(config).await.unwrap();
    let bytes = vec![42u8; 300_000];
    let asset = context
        .register_asset(
            "source",
            "fixture.bin",
            "application/octet-stream",
            bytes.clone(),
        )
        .await
        .unwrap();
    let uri = asset["uri"].as_str().unwrap();
    assert!(context.read_asset(uri).await.is_err());
    let (_, range) = context
        .read_asset(&format!("{uri}?offset=125&length=1024"))
        .await
        .unwrap();
    assert_eq!(range, bytes[125..1149]);
    assert!(context
        .read_asset(&format!("{uri}?offset=0&length=999999"))
        .await
        .is_err());
    let id = uri.rsplit('/').next().unwrap();
    std::fs::write(
        context.workspace.join("assets").join(id),
        vec![43u8; 300_000],
    )
    .unwrap();
    assert!(context
        .read_asset(&format!("{uri}?offset=0&length=1024"))
        .await
        .is_err());
}

#[tokio::test]
async fn restart_marks_cancelling_work_interrupted_instead_of_waiting_forever() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("evidence")).unwrap();
    let context = Context::open(manifest(root.path(), "source"))
        .await
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite:{}",
        context.workspace.join("exhume-mcp.sqlite").display()
    ))
    .await
    .unwrap();
    sqlx::query("INSERT INTO jobs(id,operation_id,tool,status,created_at,updated_at) VALUES('interrupted-test','op','files.hash','cancelling',unixepoch(),unixepoch())").execute(&pool).await.unwrap();
    drop(context);
    let reopened = Context::open(manifest(root.path(), "source"))
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id='interrupted-test'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "interrupted");
    drop(reopened);
}

#[tokio::test]
async fn file_handle_bindings_never_silently_retarget_an_existing_reference() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("evidence")).unwrap();
    let context = Context::open(manifest(root.path(), "source"))
        .await
        .unwrap();
    let reference = exhume_mcp::types::FileRef {
        source_id: "source".into(),
        partition_id: "1".into(),
        file_id: "7".into(),
    };
    context
        .remember_file(&reference, "/first.txt")
        .await
        .unwrap();
    assert!(context
        .remember_file(&reference, "/different-mount.txt")
        .await
        .is_err());
    assert_eq!(
        context
            .remembered_file_path(&reference)
            .await
            .unwrap()
            .as_deref(),
        Some("/first.txt")
    );
}
