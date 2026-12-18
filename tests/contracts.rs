//! Public ingress checks: rejected requests must not become audited executions
//! or queued jobs, and declared secret fields must never enter the journal.
use exhume_mcp::{
    context::{Context, Limits, Manifest, SourceConfig, SourceKind},
    Service,
};
use serde_json::{json, Value};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    SqlitePool,
};
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;

async fn fixture() -> (tempfile::TempDir, Service, SqlitePool) {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(
        source.join("message.txt"),
        b"Synthetic evidence; no credentials.",
    )
    .unwrap();
    let workspace = temp.path().join("workspace");
    let context = Context::open(Manifest {
        workspace: workspace.clone(),
        sources: vec![SourceConfig {
            id: "registered".into(),
            name: "Synthetic source".into(),
            path: source,
            kind: SourceKind::Folder,
            index_path: None,
            evidence_id: "1".into(),
            format: "auto".into(),
            origin_group: None,
        }],
        limits: Limits::default(),
        allow_derived_writes: false,
    })
    .await
    .unwrap();
    let journal = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(workspace.join("exhume-mcp.sqlite"))
                .read_only(true)
                .create_if_missing(false),
        )
        .await
        .unwrap();
    (temp, Service::new(context), journal)
}

async fn assert_no_execution(journal: &SqlitePool) {
    let operations: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operations")
        .fetch_one(journal)
        .await
        .unwrap();
    let jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs")
        .fetch_one(journal)
        .await
        .unwrap();
    assert_eq!(
        operations, 0,
        "A rejected request must not be recorded as an executed operation"
    );
    assert_eq!(jobs, 0, "A rejected request must not create a queued job");
}

#[tokio::test]
async fn schema_rejection_precedes_operation_and_job_creation() {
    let (_temp, service, journal) = fixture().await;
    let requests: [(&str, Value); 8] = [
        ("content.search", json!({"source_id":"registered"})),
        (
            "content.search",
            json!({"source_id":"registered","pattern":"hello","mode":"shell"}),
        ),
        (
            "content.search",
            json!({"source_id":"registered","pattern":"hello","workers":0}),
        ),
        (
            "content.search",
            json!({"source_id":"registered","pattern":"hello","database":"/unregistered/host.sqlite"}),
        ),
        (
            "content.search",
            json!({"source_id":"registered","pattern":"hello","partition_ids":[1]}),
        ),
        (
            "files.read",
            json!({"source_id":"registered","path":"/message.txt","length":0}),
        ),
        (
            "files.read",
            json!({"source_id":"registered","file_id":9007199254740993u64}),
        ),
        (
            "artefacts.parse",
            json!({"file":{"source_id":"registered","partition_id":"1","file_id":"1"},"parser":"macos_launchd","max_records":"invalid-value-must-not-echo"}),
        ),
    ];
    for (name, args) in requests {
        let error = service
            .call(name, args, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("Invalid tool arguments"),
            "Unexpected rejection for {name}: {error}"
        );
        assert!(!error.to_string().contains("invalid-value-must-not-echo"));
        assert_no_execution(&journal).await;
    }
    // The same service still accepts valid operations after rejecting malformed
    // requests; validation is not a blanket denial or an invalid-schema failure.
    let result = service
        .call("evidence.list", json!({}), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result["status"], "complete");
    let operations: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM operations WHERE status='complete'")
            .fetch_one(&journal)
            .await
            .unwrap();
    assert_eq!(operations, 1);
}

#[tokio::test]
async fn declared_parser_secret_is_never_retained_in_errors_or_journal() {
    let (temp, service, journal) = fixture().await;
    let secret = "synthetic-secret-never-retain-729e";
    let error=service.call("artefacts.parse",json!({"file":{"source_id":"registered","partition_id":"1","file_id":"1"},"parser":"desktop_signal","options":{"database_key":secret}}),CancellationToken::new()).await.unwrap_err();
    let message = error.to_string();
    assert!(message.contains("Secret parser inputs"));
    assert!(!message.contains(secret));
    assert_no_execution(&journal).await;
    // Checking live SQLite rows alone would miss plaintext left in free pages
    // or a rollback/WAL record after an accidental insert-and-delete path.
    for name in [
        "exhume-mcp.sqlite",
        "exhume-mcp.sqlite-wal",
        "exhume-mcp.sqlite-shm",
    ] {
        match std::fs::read(temp.path().join("workspace").join(name)) {
            Ok(bytes) => assert!(
                !bytes
                    .windows(secret.len())
                    .any(|part| part == secret.as_bytes()),
                "Rejected secret was retained in {name}"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("Could not inspect synthetic journal: {error}"),
        }
    }
}

#[tokio::test]
async fn derived_write_denial_precedes_job_queue_and_source_access() {
    let (temp, service, journal) = fixture().await;
    let original = std::fs::read(temp.path().join("evidence/message.txt")).unwrap();
    let error = service
        .call(
            "files.export",
            json!({"source_id":"registered","path":"/message.txt"}),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("does not authorize derived"));
    assert_no_execution(&journal).await;
    assert_eq!(
        std::fs::read(temp.path().join("evidence/message.txt")).unwrap(),
        original
    );
    assert_eq!(
        std::fs::read_dir(temp.path().join("workspace/assets"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn every_advertised_tool_has_a_valid_closed_input_schema() {
    let definitions = exhume_mcp::definitions();
    assert!(!definitions.is_empty());
    let mut names = BTreeSet::new();
    let mut families = BTreeSet::new();
    for definition in definitions {
        assert!(
            names.insert(definition.name),
            "Duplicate MCP tool {}",
            definition.name
        );
        assert_eq!(definition.schema["type"], "object");
        assert_eq!(definition.schema["additionalProperties"], false);
        jsonschema::validator_for(&definition.schema)
            .unwrap_or_else(|error| panic!("Invalid schema for {}: {error}", definition.name));
        families.insert(definition.name.split('.').next().unwrap());
    }
    for required in [
        "evidence",
        "storage",
        "files",
        "artefacts",
        "index",
        "records",
        "timeline",
        "relationships",
        "content",
        "jobs",
    ] {
        assert!(
            families.contains(required),
            "Missing requested capability family: {required}"
        );
    }
    assert!(!families.contains("memory"));
}
