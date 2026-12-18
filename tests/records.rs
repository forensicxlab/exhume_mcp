use exhume_mcp::{
    context::{Context, Limits, Manifest, SourceConfig, SourceKind},
    types::Execution,
    Service,
};
use serde_json::{json, Value};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    Row, SqlitePool,
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

fn execution() -> Execution {
    Execution {
        operation_id: uuid::Uuid::new_v4().to_string(),
        cancellation: CancellationToken::new(),
        progress: None,
    }
}
fn config(id: &str, path: &Path, index: Option<&Path>) -> SourceConfig {
    SourceConfig {
        id: id.into(),
        name: id.into(),
        path: path.into(),
        kind: SourceKind::Folder,
        index_path: index.map(Path::to_path_buf),
        evidence_id: "1".into(),
        format: "auto".into(),
        origin_group: None,
    }
}
async fn context(root: &Path, sources: Vec<SourceConfig>, write: bool) -> Arc<Context> {
    Context::open(Manifest {
        workspace: root.join("workspace"),
        sources,
        limits: Limits::default(),
        allow_derived_writes: write,
    })
    .await
    .unwrap()
}
async fn index(path: &Path, source: &Path) -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal),
        )
        .await
        .unwrap();
    exhume_indexer::ensure_tables(&pool).await.unwrap();
    exhume_indexer::ensure_evidence_row(&pool, 1, source.to_str().unwrap(), true)
        .await
        .unwrap();
    sqlx::query("INSERT INTO partitions(id,evidence_id,kind) VALUES(1,1,'folder')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO system_files(id,evidence_id,partition_id,identifier,absolute_path,name,ftype,size,path_key,depth,is_dir,metadata) VALUES(7,1,1,?,'/message.db','message.db','file',1,'/message.db',1,0,'{}')").bind((i64::MAX as u64+6) as i64).execute(&pool).await.unwrap();
    pool
}
async fn record(pool: &SqlitePool, id: i64, kind: &str, time: i64, body: &str) {
    let raw = json!({"schema":"chat.v1","app":{"bundle_id":"signal"},"sender":{"id":"party-a"},"body":body,"timestamps":{"message":{"unix_ms":time}},"conversation":{"participants":[{"id":"party-a"}]}});
    sqlx::query("INSERT INTO artifact_objects(id,evidence_id,partition_id,artifact_id,file_id,parser,kind,text,json) VALUES(?,1,1,1,7,'desktop_signal',?,?,?)").bind(id).bind(kind).bind(body).bind(raw.to_string()).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO timeline_events(id,evidence_id,partition_id,ts,source,event_type,description,file_id,artifact_object_id) VALUES(?,1,1,?,'desktop_signal',?,'event',7,?)").bind(id).bind(time).bind(kind).bind(id).execute(pool).await.unwrap();
}
async fn job(service: &Service, tool: &str, args: Value) -> Value {
    let started = service
        .call(tool, args, CancellationToken::new())
        .await
        .unwrap();
    let id = started["data"]["job_id"].as_str().unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let out = service
                .call(
                    "jobs.result",
                    json!({"job_id":id}),
                    CancellationToken::new(),
                )
                .await
                .unwrap();
            if out["tool"] == tool {
                return out;
            }
            let status = out["data"]["status"].as_str().unwrap_or("");
            assert!(
                !["failed", "cancelled", "interrupted"].contains(&status),
                "job failed: {out}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn counts_and_timeline_filter_before_limit_and_preserve_file_identifiers() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("message.db"), b"synthetic").unwrap();
    let path = root.path().join("index.sqlite");
    let pool = index(&path, &source).await;
    for id in 1..=242 {
        record(
            &pool,
            id,
            "mobile.communication.message",
            if id > 240 { 300_000 + id } else { id },
            "meeting",
        )
        .await;
    }
    let ctx = context(
        root.path(),
        vec![config("phone", &source, Some(&path))],
        false,
    )
    .await;
    let exec = execution();
    let result=exhume_mcp::records::call(&ctx,"records.aggregate",json!({"source_id":"phone","filters":{"kind":"mobile.communication.message","start_ms":300000,"end_ms":400000}}),&exec).await.unwrap();
    assert_eq!(
        result.data["groups"],
        json!([{"label":"desktop_signal","count":"2"}])
    );
    assert!(!result.truncated);
    let first = exhume_mcp::timeline::call(
        &ctx,
        "timeline.query",
        json!({"source_id":"phone","start_ms":300000,"end_ms":400000,"limit":1}),
        &exec,
    )
    .await
    .unwrap();
    assert_eq!(first.data["events"][0]["reference"]["row_id"], "241");
    let next = first.next_cursor.unwrap();
    let second = exhume_mcp::timeline::call(
        &ctx,
        "timeline.query",
        json!({"source_id":"phone","start_ms":300000,"end_ms":400000,"limit":1,"cursor":next}),
        &exec,
    )
    .await
    .unwrap();
    assert_eq!(second.data["events"][0]["reference"]["row_id"], "242");
    assert!(!second.truncated);
    let fetched=exhume_mcp::records::call(&ctx,"records.fetch",json!({"source_id":"phone","references":[{"source_id":"phone","generation":result.data["generation"],"table":"artifact_objects","row_id":"241","partition_id":"1"}]}),&exec).await.unwrap();
    assert_eq!(fetched.data["records"][0]["index_file_id"], "7");
    assert_eq!(
        fetched.data["records"][0]["file_id"],
        (i64::MAX as u64 + 6).to_string()
    );
    assert_eq!(
        fetched.data["records"][0]["reference"]["source_id"],
        "phone"
    );
}

#[tokio::test]
async fn cursors_reject_changed_scope_and_publication() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    let path = root.path().join("index.sqlite");
    let pool = index(&path, &source).await;
    record(&pool, 1, "kind.a", 1, "a").await;
    record(&pool, 2, "kind.b", 2, "b").await;
    let ctx = context(
        root.path(),
        vec![config("phone", &source, Some(&path))],
        false,
    )
    .await;
    let exec = execution();
    let first = exhume_mcp::records::call(
        &ctx,
        "records.aggregate",
        json!({"source_id":"phone","group_by":"kind","limit":1}),
        &exec,
    )
    .await
    .unwrap();
    let cursor = first.next_cursor.unwrap();
    let reference = json!({"source_id":"phone","generation":first.data["generation"],"table":"artifact_objects","row_id":"1","partition_id":"1"});
    let original = exhume_mcp::records::call(
        &ctx,
        "records.fetch",
        json!({"source_id":"phone","references":[reference]}),
        &exec,
    )
    .await
    .unwrap();
    assert_eq!(original.data["records"][0]["reference"], reference);
    let scope_error = exhume_mcp::records::call(
        &ctx,
        "records.aggregate",
        json!({"source_id":"phone","group_by":"partition","limit":1,"cursor":cursor}),
        &exec,
    )
    .await
    .unwrap_err();
    assert!(scope_error.to_string().contains("another query"));
    record(&pool, 3, "kind.c", 3, "c").await;
    let stale_reference = exhume_mcp::records::call(
        &ctx,
        "records.fetch",
        json!({"source_id":"phone","references":[reference]}),
        &exec,
    )
    .await
    .unwrap_err();
    assert!(stale_reference.to_string().contains("publication changed"));
    let mut wrong_source = reference.clone();
    wrong_source["source_id"] = json!("other");
    assert!(exhume_mcp::records::call(
        &ctx,
        "records.fetch",
        json!({"source_id":"phone","references":[wrong_source]}),
        &exec
    )
    .await
    .unwrap_err()
    .to_string()
    .contains("different source"));
    let stale = exhume_mcp::records::call(
        &ctx,
        "records.aggregate",
        json!({"source_id":"phone","group_by":"kind","limit":1,"cursor":cursor}),
        &exec,
    )
    .await
    .unwrap_err();
    assert!(stale.to_string().contains("publication"));
}

#[tokio::test]
async fn derived_retrieval_copies_committed_wal_and_keeps_supplied_index_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    let path = root.path().join("index.sqlite");
    let pool = index(&path, &source).await;
    record(&pool, 1, "mobile.communication.message", 1, "needle-in-wal").await;
    let ctx = context(
        root.path(),
        vec![config("phone", &source, Some(&path))],
        true,
    )
    .await;
    let service = Service::new(ctx.clone());
    let out = job(
        &service,
        "index.build",
        json!({"source_id":"phone","mode":"retrieval"}),
    )
    .await;
    assert_eq!(out["status"], "complete");
    assert_ne!(ctx.index_path(&ctx.source("phone").unwrap()).unwrap(), path);
    let search = service
        .call(
            "records.search",
            json!({"source_id":"phone","query":"needle-in-wal"}),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(!search["data"]["packet"]["passages"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(search["data"]["packet"]["source_id"], "phone");
    assert_eq!(search["data"]["packet"]["evidence_id"], "1");
    assert_eq!(
        search["data"]["packet"]["passages"][0]["reference"]["partition_id"],
        "1"
    );
    let node = search["data"]["packet"]["nodes"][0]["id"].as_str().unwrap();
    assert!(node.starts_with("phone:"));
    let graph = service
        .call(
            "records.traverse",
            json!({"source_id":"phone","seed_ids":[node]}),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(!graph["data"]["packet"]["nodes"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(service
        .call(
            "records.traverse",
            json!({"source_id":"phone","seed_ids":["other:123"]}),
            CancellationToken::new()
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("different source"));
    let originals: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_objects")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(originals, 1);
    let agent_tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'agent_%' OR name='operations'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(agent_tables, 0);
}

#[tokio::test]
async fn source_coverage_and_output_omissions_are_separate_from_exact_counts() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    let path = root.path().join("index.sqlite");
    let pool = index(&path, &source).await;
    record(
        &pool,
        1,
        "mobile.communication.message",
        1,
        "short JSON body",
    )
    .await;
    sqlx::query("UPDATE artifact_objects SET text=? WHERE id=1")
        .bind("x".repeat(100_000))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO index_runs(id,evidence_id,partition_id,status) VALUES(1,1,1,'completed_with_issues')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO index_inventory VALUES(1,1,1)")
        .execute(&pool)
        .await
        .unwrap();
    let ctx = context(
        root.path(),
        vec![config("phone", &source, Some(&path))],
        false,
    )
    .await;
    let service = Service::new(ctx);
    let count = service
        .call(
            "records.aggregate",
            json!({"source_id":"phone"}),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(count["status"], "complete");
    assert_eq!(count["coverage"]["operation_complete"], true);
    assert_eq!(count["coverage"]["truncated"], false);
    assert_eq!(count["coverage"]["source_complete"], false);
    assert_eq!(count["data"]["groups"][0]["count"], "1");
    let fetched=service.call("records.fetch",json!({"source_id":"phone","references":[{"source_id":"phone","generation":count["data"]["generation"],"table":"artifact_objects","row_id":"1","partition_id":"1"}]}),CancellationToken::new()).await.unwrap();
    assert_eq!(fetched["coverage"]["truncated"], true);
    assert!(fetched["data"]["records"][0]["text"].is_null());
    assert!(fetched["data"]["records"][0]["raw_json"].is_string());
}

#[tokio::test]
async fn native_all_pipeline_indexes_folder_and_parses_known_artefact() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    let dir = source.join("Library/LaunchDaemons");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("com.example.test.plist"),b"<?xml version=\"1.0\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>com.example.test</string><key>ProgramArguments</key><array><string>/usr/bin/true</string></array><key>RunAtLoad</key><true/></dict></plist>").unwrap();
    let ctx = context(root.path(), vec![config("folder", &source, None)], true).await;
    let service = Service::new(ctx.clone());
    let built = job(
        &service,
        "index.build",
        json!({"source_id":"folder","mode":"all"}),
    )
    .await;
    assert_eq!(built["tool"], "index.build");
    let records = service
        .call(
            "records.aggregate",
            json!({"source_id":"folder","filters":{"parser":"macos_launchd"}}),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        !records["data"]["groups"].as_array().unwrap().is_empty(),
        "pipeline did not parse launchd: {built}"
    );
    let timeline = service
        .call(
            "timeline.query",
            json!({"source_id":"folder","limit":5}),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(!timeline["data"]["events"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn relationship_comparison_resolves_colliding_ids_from_selected_sources() {
    let root = tempfile::tempdir().unwrap();
    let a = root.path().join("left");
    let b = root.path().join("right");
    std::fs::create_dir(&a).unwrap();
    std::fs::create_dir(&b).unwrap();
    let ia = root.path().join("left.sqlite");
    let ib = root.path().join("right.sqlite");
    let pa = index(&ia, &a).await;
    let pb = index(&ib, &b).await;
    record(
        &pa,
        1,
        "mobile.communication.message",
        1000,
        "shared verified text",
    )
    .await;
    record(
        &pb,
        1,
        "mobile.communication.message",
        1001,
        "shared verified text",
    )
    .await;
    let ctx = context(
        root.path(),
        vec![
            config("left", &a, Some(&ia)),
            config("right", &b, Some(&ib)),
        ],
        false,
    )
    .await;
    let left_generation = exhume_indexer::publication::revision(&pa, 1).await.unwrap();
    let right_generation = exhume_indexer::publication::revision(&pb, 1).await.unwrap();
    let result=exhume_mcp::relationships::call(&ctx,"relationships.compare",json!({"selections":[{"source_id":"left","references":[{"source_id":"left","generation":left_generation,"table":"artifact_objects","row_id":"1","partition_id":"1"}]},{"source_id":"right","references":[{"source_id":"right","generation":right_generation,"table":"artifact_objects","row_id":"1","partition_id":"1"}]}]}),&execution()).await.unwrap();
    assert!(!result.data["matches"].as_array().unwrap().is_empty());
    let sources = result.data["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["reference"]["source_id"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(sources.len(), 2);
    assert!(result.data["matches"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["independent_sources"].is_null()));
    assert_eq!(
        sqlx::query("SELECT id FROM artifact_objects")
            .fetch_one(&pa)
            .await
            .unwrap()
            .get::<i64, _>("id"),
        1
    );
}
