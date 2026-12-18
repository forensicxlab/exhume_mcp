use serde_json::{json, Value};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
};

struct Client {
    child: Child,
    input: ChildStdin,
    output: Lines<BufReader<ChildStdout>>,
    modern: bool,
}
impl Client {
    async fn start(manifest: &Path, modern: bool) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_exhume-mcp"));
        command.arg("--manifest").arg(manifest);
        Self::start_command(command, modern).await
    }
    async fn start_source(source: &Path, workspace: &Path) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_exhume-mcp"));
        command
            .arg("--source")
            .arg(source)
            .arg("--workspace")
            .arg(workspace)
            .arg("--allow-derived-writes");
        Self::start_command(command, true).await
    }
    async fn start_command(mut command: Command, modern: bool) -> Self {
        // Keep cold executable/native-loader startup outside the per-request
        // protocol deadline. This probe cannot open evidence or a workspace.
        let startup = tokio::time::timeout(
            Duration::from_secs(60),
            Command::new(env!("CARGO_BIN_EXE_exhume-mcp"))
                .arg("--version")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(startup.status.success());
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut client = Self {
            child,
            input,
            output,
            modern,
        };
        if modern {
            let discovered = client.call(1, "server/discover", json!({})).await;
            assert!(discovered.get("result").is_some(), "{discovered}");
        } else {
            let initialized=client.call(1,"initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"exhume-integration-test","version":"1"}})).await;
            assert_eq!(initialized["result"]["protocolVersion"], "2025-11-25");
            client
                .input
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
                .await
                .unwrap();
            client.input.flush().await.unwrap();
        }
        client
    }
    async fn call(&mut self, id: i64, method: &str, mut params: Value) -> Value {
        if self.modern {
            params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"exhume-integration-test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}});
        }
        let mut bytes =
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
                .unwrap();
        bytes.push(b'\n');
        self.input.write_all(&bytes).await.unwrap();
        self.input.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let line = self
                    .output
                    .next_line()
                    .await
                    .unwrap()
                    .expect("MCP closed before replying");
                let reply: Value = serde_json::from_str(&line)
                    .expect("stdout must contain only JSON-RPC messages");
                if reply["id"] == id {
                    return reply;
                }
            }
        })
        .await
        .unwrap()
    }
    async fn stop(mut self) {
        self.input.shutdown().await.unwrap();
        drop(self.input);
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }
}

#[tokio::test]
async fn unindexed_source_builds_through_mcp_and_reopens_its_publication() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    let launch_agents = source.join("Library/LaunchAgents");
    std::fs::create_dir_all(&launch_agents).unwrap();
    let plist = launch_agents.join("exhume-demo.plist");
    let original = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>exhume.demo</string><key>ProgramArguments</key><array><string>/usr/bin/true</string></array><key>RunAtLoad</key><true/></dict></plist>"#;
    std::fs::write(&plist, original).unwrap();
    let workspace = root.path().join("derived");
    let mut client = Client::start_source(&source, &workspace).await;
    let initial = client
        .call(
            2,
            "tools/call",
            json!({"name":"index.status","arguments":{"source_id":"evidence"}}),
        )
        .await;
    assert_eq!(
        initial["result"]["structuredContent"]["data"]["index_available"], false,
        "{initial}"
    );
    let accepted = client
        .call(
            3,
            "tools/call",
            json!({"name":"index.build","arguments":{"source_id":"evidence","mode":"all"}}),
        )
        .await;
    assert_ne!(accepted["result"]["isError"], true, "{accepted}");
    let job = accepted["result"]["structuredContent"]["data"]["job_id"]
        .as_str()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        for id in 4.. {
            let status = client
                .call(
                    id,
                    "tools/call",
                    json!({"name":"jobs.status","arguments":{"job_id":job}}),
                )
                .await;
            let status = &status["result"]["structuredContent"]["data"]["status"];
            if status == "completed" {
                break;
            }
            assert!(
                status == "queued" || status == "running",
                "unexpected job state {status}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let result = client
        .call(
            1001,
            "tools/call",
            json!({"name":"jobs.result","arguments":{"job_id":job}}),
        )
        .await;
    assert_ne!(result["result"]["isError"], true, "{result}");
    let count = client.call(1002, "tools/call", json!({"name":"records.aggregate","arguments":{"source_id":"evidence","group_by":"parser"}})).await;
    assert_eq!(
        count["result"]["structuredContent"]["data"]["groups"],
        json!([{"label":"macos_launchd","count":"1"}]),
        "{count}"
    );
    client.stop().await;

    // The host grant still has no supplied index. The workspace recovers its own publication.
    let mut client = Client::start_source(&source, &workspace).await;
    let reopened = client
        .call(
            2,
            "tools/call",
            json!({"name":"index.status","arguments":{"source_id":"evidence"}}),
        )
        .await;
    assert_eq!(
        reopened["result"]["structuredContent"]["data"]["index_available"], true,
        "{reopened}"
    );
    let search = client
        .call(
            3,
            "tools/call",
            json!({"name":"records.search","arguments":{"source_id":"evidence","query":"exhume"}}),
        )
        .await;
    assert_ne!(search["result"]["isError"], true, "{search}");
    assert!(
        !search["result"]["structuredContent"]["data"]["packet"]["passages"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{search}"
    );
    client.stop().await;
    assert_eq!(std::fs::read(&plist).unwrap(), original);
    assert_eq!(std::fs::read_dir(&source).unwrap().count(), 1);
    assert!(!root.path().join("manifest.json").exists());
}

#[tokio::test]
async fn direct_source_requires_an_explicit_derived_write_grant() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("file.txt"), b"original bytes").unwrap();
    let workspace = root.path().join("derived");
    let mut command = Command::new(env!("CARGO_BIN_EXE_exhume-mcp"));
    command
        .arg("--source")
        .arg(&source)
        .arg("--workspace")
        .arg(&workspace);
    let mut client = Client::start_command(command, true).await;
    let result = client
        .call(
            2,
            "tools/call",
            json!({"name":"index.build","arguments":{"source_id":"evidence","mode":"all"}}),
        )
        .await;
    assert_eq!(result["result"]["isError"], true, "{result}");
    let jobs = client
        .call(3, "tools/call", json!({"name":"jobs.list","arguments":{}}))
        .await;
    assert_eq!(
        jobs["result"]["structuredContent"]["data"]["jobs"],
        json!([]),
        "{jobs}"
    );
    client.stop().await;
    assert_eq!(
        std::fs::read_dir(workspace.join("indexes"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        std::fs::read(source.join("file.txt")).unwrap(),
        b"original bytes"
    );
}

async fn fixture(root: &Path) -> std::path::PathBuf {
    let source = root.join("evidence");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("message.txt"), b"forensic fixture").unwrap();
    let db = root.join("source.sqlite");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&db)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    exhume_indexer::ensure_tables(&pool).await.unwrap();
    exhume_indexer::ensure_evidence_row(&pool, 1, source.to_str().unwrap(), true)
        .await
        .unwrap();
    exhume_indexer::insert_partition(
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
    for _ in 0..5 {
        sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,text,json) VALUES(1,1,1,'desktop_signal','mobile.communication.message','synthetic','{}')").execute(&pool).await.unwrap();
    }
    pool.close().await;
    let manifest = root.join("manifest.json");
    std::fs::write(&manifest,serde_json::to_vec(&json!({"workspace":"workspace","sources":[{"id":"laptop","path":"evidence","kind":"folder","index_path":"source.sqlite"}]})).unwrap()).unwrap();
    manifest
}

#[tokio::test]
async fn legacy_and_modern_clients_count_without_an_agent_and_preserve_sources() {
    use sha2::{Digest, Sha256};
    for modern in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let manifest = fixture(root.path()).await;
        let before = Sha256::digest(std::fs::read(root.path().join("source.sqlite")).unwrap());
        let mut client = Client::start(&manifest, modern).await;
        let list = client.call(2, "tools/list", json!({})).await;
        let names = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        for expected in [
            "records.aggregate",
            "index.build",
            "files.read",
            "artefacts.parse",
            "content.search",
            "timeline.query",
            "relationships.compare",
            "jobs.cancel",
        ] {
            assert!(names.contains(&expected), "missing {expected}");
        }
        assert!(names
            .iter()
            .all(|n| !n.contains("memory") && !n.contains("shell") && !n.contains("agent")));
        let count=client.call(3,"tools/call",json!({"name":"records.aggregate","arguments":{"source_id":"laptop","filters":{"kind":"mobile.communication.message"},"group_by":"parser"}})).await;
        assert_ne!(count["result"]["isError"], true, "{count}");
        let result = &count["result"]["structuredContent"];
        assert_eq!(result["status"], "complete");
        assert_eq!(
            result["data"]["groups"],
            json!([{"label":"desktop_signal","count":"5"}])
        );
        assert_eq!(result["coverage"]["truncated"], false);
        assert!(!result["operation_id"].as_str().unwrap().is_empty());
        let invalid=client.call(4,"tools/call",json!({"name":"files.read","arguments":{"source_id":"laptop","path":"../../outside","encoding":"utf8"}})).await;
        assert_eq!(invalid["result"]["isError"], true);
        let scope = client
            .call(
                5,
                "tools/call",
                json!({"name":"evidence.describe","arguments":{"source_id":"not-granted"}}),
            )
            .await;
        assert_eq!(scope["result"]["isError"], true);
        let writes = client
            .call(
                6,
                "tools/call",
                json!({"name":"index.build","arguments":{"source_id":"laptop"}}),
            )
            .await;
        assert_eq!(writes["result"]["isError"], true);
        client.stop().await;
        assert_eq!(
            before,
            Sha256::digest(std::fs::read(root.path().join("source.sqlite")).unwrap())
        );
    }
}
