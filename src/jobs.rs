//! Bounded background work with durable status and explicit interruption on restart.
use crate::{
    context::Context,
    types::{Execution, OperationData, ToolDefinition},
};
use anyhow::{bail, Context as _, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

pub struct JobManager {
    context: Arc<Context>,
    tokens: Arc<Mutex<BTreeMap<String, CancellationToken>>>,
    slots: Arc<Semaphore>,
    fatal: Arc<Mutex<Option<String>>>,
}
impl JobManager {
    pub fn new(context: Arc<Context>) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(context.limits.max_jobs)),
            context,
            tokens: Arc::default(),
            fatal: Arc::default(),
        }
    }
    pub async fn ensure_healthy(&self) -> Result<()> {
        if let Some(error) = self.fatal.lock().await.as_ref() {
            bail!("Journal persistence failed: {error}. Native work stopped; no durable completion is claimed. Repair the workspace before continuing");
        }
        Ok(())
    }

    pub async fn start(&self, tool: String, args: Value, operation_id: String) -> Result<Value> {
        self.ensure_healthy().await?;
        let id = uuid::Uuid::new_v4().to_string();
        let token = CancellationToken::new();
        {
            let mut tokens = self.tokens.lock().await;
            if tokens.len() >= 32 {
                bail!("Host job queue is full");
            }
            sqlx::query("INSERT INTO jobs(id,operation_id,tool,status,created_at,updated_at) VALUES(?,?,?,'queued',unixepoch(),unixepoch())").bind(&id).bind(&operation_id).bind(&tool).execute(&self.context.journal).await?;
            tokens.insert(id.clone(), token.clone());
        }
        let context = self.context.clone();
        let slots = self.slots.clone();
        let tokens = self.tokens.clone();
        let fatal = self.fatal.clone();
        let job_id = id.clone();
        let original_id = operation_id.clone();
        let original_tool = tool.clone();
        tokio::spawn(async move {
            let result = run(
                context.clone(),
                slots,
                job_id.clone(),
                operation_id.clone(),
                tool,
                args,
                token.clone(),
            )
            .await;
            let (status, value, error) = match result {
                Ok(value) => {
                    let status = match value["status"].as_str() {
                        Some("needs_input") => "needs_input",
                        Some("failed") => "failed",
                        Some("cancelled") => "cancelled",
                        _ => "completed",
                    };
                    (status, Some(value), None)
                }
                Err(error) => (
                    if token.is_cancelled() {
                        "cancelled"
                    } else {
                        "failed"
                    },
                    None,
                    Some(error.to_string()),
                ),
            };
            let serialized = value.as_ref().map(serde_json::to_string).transpose();
            let persisted = async {
                let serialized = serialized?;
                let mut transaction = context.journal.begin().await?;
                sqlx::query(
                    "UPDATE jobs SET status=?,result=?,error=?,updated_at=unixepoch() WHERE id=?",
                )
                .bind(status)
                .bind(&serialized)
                .bind(&error)
                .bind(&job_id)
                .execute(&mut *transaction)
                .await?;
                sqlx::query(
                    "UPDATE operations SET status=?,result=?,finished_at=unixepoch() WHERE id=?",
                )
                .bind(status)
                .bind(serialized.or_else(|| error.map(|e| json!({"error":e}).to_string())))
                .bind(&operation_id)
                .execute(&mut *transaction)
                .await?;
                transaction.commit().await?;
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if let Err(error) = persisted {
                *fatal.lock().await = Some(format!("job {job_id}: {error}"));
            }
            tokens.lock().await.remove(&job_id);
        });
        let mut envelope = self
            .context
            .enrich(
                &original_tool,
                &original_id,
                OperationData::new(json!({"job_id":id,"status":"queued"})),
            )
            .await?;
        envelope["status"] = json!("accepted");
        envelope["coverage"]["operation_complete"] = json!(false);
        Ok(envelope)
    }

    pub async fn control(&self, name: &str, args: Value) -> Result<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Args {
            #[serde(default)]
            job_id: Option<String>,
            #[serde(default)]
            limit: Option<usize>,
            #[serde(default)]
            cursor: Option<String>,
        }
        let args: Args = serde_json::from_value(args)?;
        let operation = uuid::Uuid::new_v4().to_string();
        if name == "jobs.list" {
            let limit = args.limit.unwrap_or(20);
            if limit == 0 || limit > self.context.limits.max_rows || args.job_id.is_some() {
                bail!("Invalid job list limit/arguments");
            }
            if let Some(cursor) = &args.cursor {
                uuid::Uuid::parse_str(cursor).context("Invalid jobs cursor")?;
            }
            let rows=sqlx::query("SELECT id,operation_id,tool,status,progress,error,created_at,updated_at FROM jobs WHERE (? IS NULL OR id<?) ORDER BY id DESC LIMIT ?").bind(&args.cursor).bind(&args.cursor).bind((limit+1) as i64).fetch_all(&self.context.journal).await?;
            let truncated = rows.len() > limit;
            let mut values = Vec::new();
            for row in rows.iter().take(limit) {
                values.push(snapshot(row)?);
            }
            let next = if truncated {
                values
                    .last()
                    .and_then(|v| v["job_id"].as_str())
                    .map(str::to_string)
            } else {
                None
            };
            return self
                .context
                .enrich(
                    name,
                    &operation,
                    OperationData {
                        data: json!({"jobs":values}),
                        truncated,
                        next_cursor: next,
                        ..Default::default()
                    },
                )
                .await;
        }
        if args.limit.is_some() || args.cursor.is_some() {
            bail!("Job control accepts only job_id");
        }
        let id = args.job_id.context("job_id is required")?;
        uuid::Uuid::parse_str(&id).context("Invalid job_id")?;
        let row = sqlx::query("SELECT * FROM jobs WHERE id=?")
            .bind(&id)
            .fetch_optional(&self.context.journal)
            .await?
            .context("Job not found in this workspace")?;
        if name == "jobs.cancel" {
            let tokens = self.tokens.lock().await;
            if let Some(token) = tokens.get(&id) {
                token.cancel();
            }
            return self.context.enrich(name,&operation,OperationData::new(json!({"job_id":id,"cancellation_requested":tokens.contains_key(&id),"status":row.get::<String,_>("status")}))).await;
        }
        if name == "jobs.result" {
            if let Some(result) = row.try_get::<Option<String>, _>("result")? {
                let mut value: Value = serde_json::from_str(&result)?;
                value["job_id"] = json!(id);
                return Ok(value);
            }
        } else if name != "jobs.status" {
            bail!("Unknown job operation");
        }
        self.context
            .enrich(name, &operation, OperationData::new(snapshot(&row)?))
            .await
    }

    pub async fn shutdown(&self) {
        for token in self.tokens.lock().await.values() {
            token.cancel();
        }
        // Cooperative workers finish and persist outcomes without aborting blocking reads.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !self.tokens.lock().await.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn snapshot(row: &sqlx::sqlite::SqliteRow) -> Result<Value> {
    let progress = row
        .try_get::<Option<String>, _>("progress")?
        .map(|s| serde_json::from_str::<Value>(&s))
        .transpose()?;
    Ok(
        json!({"job_id":row.get::<String,_>("id"),"operation_id":row.get::<String,_>("operation_id"),"tool":row.get::<String,_>("tool"),"status":row.get::<String,_>("status"),"progress":progress,"error":row.try_get::<Option<String>,_>("error")?,"created_at":row.get::<i64,_>("created_at"),"updated_at":row.get::<i64,_>("updated_at")}),
    )
}

async fn run(
    context: Arc<Context>,
    slots: Arc<Semaphore>,
    id: String,
    operation_id: String,
    tool: String,
    args: Value,
    cancel: CancellationToken,
) -> Result<Value> {
    let _slot = tokio::select! {biased;_=cancel.cancelled()=>bail!("Queued job cancelled"),permit=slots.acquire_owned()=>permit?};
    let source_lock = if tool == "index.build" {
        args.get("source_id")
            .and_then(Value::as_str)
            .and_then(|s| context.source_jobs.get(s))
            .cloned()
    } else {
        None
    };
    let _source_guard = if let Some(lock) = source_lock {
        Some(
            tokio::select! {biased;_=cancel.cancelled()=>bail!("Queued job cancelled"),guard=lock.write_owned()=>guard},
        )
    } else {
        None
    };
    let _read_scope = if _source_guard.is_none() {
        tokio::select! {biased;_=cancel.cancelled()=>bail!("Queued job cancelled"),leases=context.read_scope(&args)=>leases?}
    } else {
        Vec::new()
    };
    sqlx::query("UPDATE jobs SET status='running',updated_at=unixepoch() WHERE id=?")
        .bind(&id)
        .execute(&context.journal)
        .await?;
    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::channel::<crate::types::Progress>(16);
    let execution = Execution {
        operation_id: operation_id.clone(),
        cancellation: cancel.clone(),
        progress: Some(progress_tx),
    };
    let future = crate::dispatch(&context, &tool, args, &execution);
    tokio::pin!(future);
    let deadline = tokio::time::sleep(Duration::from_secs(context.limits.max_job_secs));
    tokio::pin!(deadline);
    let mut stopping: Option<String> = None;
    let result = loop {
        tokio::select! {
            biased;
            _=cancel.cancelled(),if stopping.is_none()=>{
                stopping=Some("Job cancelled; native worker acknowledged cancellation and no completion is claimed".into());
                sqlx::query("UPDATE jobs SET status='cancelling',updated_at=unixepoch() WHERE id=?").bind(&id).execute(&context.journal).await?;
            }
            _=&mut deadline,if stopping.is_none()=>{
                cancel.cancel();stopping=Some("Job exceeded host duration limit; native worker acknowledged cancellation".into());
                sqlx::query("UPDATE jobs SET status='cancelling',updated_at=unixepoch() WHERE id=?").bind(&id).execute(&context.journal).await?;
            }
            value=&mut future=>break if let Some(reason)=stopping{Err(anyhow::anyhow!(reason))}else{value},
            progress=progress_rx.recv()=>if let Some(progress)=progress {sqlx::query("UPDATE jobs SET progress=?,updated_at=unixepoch() WHERE id=?").bind(serde_json::to_string(&progress)?).bind(&id).execute(&context.journal).await?;},
        }
    }?;
    let value = context.enrich(&tool, &operation_id, result).await?;
    if serde_json::to_vec(&value)?.len() > context.limits.max_result_bytes {
        bail!("Job result exceeds host output limit; request fewer records");
    }
    Ok(value)
}

pub fn definitions() -> Vec<ToolDefinition> {
    let mut out = Vec::new();
    for (name, description) in [
        (
            "jobs.status",
            "Read durable status and latest bounded progress.",
        ),
        (
            "jobs.result",
            "Read a completed job result; pending jobs return status.",
        ),
        (
            "jobs.cancel",
            "Request cooperative cancellation; completed results remain available.",
        ),
    ] {
        out.push(ToolDefinition::read(
            name,
            description,
            json!({"job_id":{"type":"string"}}),
            &["job_id"],
        ));
    }
    out.push(ToolDefinition::read(
        "jobs.list",
        "List this workspace's jobs with a bounded cursor.",
        json!({"limit":{"type":"integer","minimum":1},"cursor":{"type":"string"}}),
        &[],
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        context::{Limits, Manifest, SourceConfig, SourceKind},
        Service,
    };

    async fn fixture(limit: usize) -> (tempfile::TempDir, Service) {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("evidence");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("file.txt"), b"native fixture").unwrap();
        let context = Context::open(Manifest {
            workspace: root.path().join("workspace"),
            sources: vec![SourceConfig {
                id: "source".into(),
                name: "source".into(),
                path: source,
                kind: SourceKind::Folder,
                index_path: None,
                evidence_id: "1".into(),
                format: "auto".into(),
                origin_group: None,
            }],
            limits: Limits {
                max_jobs: 1,
                max_result_bytes: limit,
                ..Limits::default()
            },
            allow_derived_writes: false,
        })
        .await
        .unwrap();
        (root, Service::new(context))
    }
    async fn seed(service: &Service, id: &str, status: &str, result: Option<String>) {
        sqlx::query("INSERT INTO jobs(id,operation_id,tool,status,result,created_at,updated_at) VALUES(?,?,'files.hash',?,?,unixepoch(),unixepoch())").bind(id).bind(uuid::Uuid::new_v4().to_string()).bind(status).bind(result).execute(&service.context.journal).await.unwrap();
    }

    #[tokio::test]
    async fn first_job_page_does_not_drop_high_uuid_ids_and_results_obey_current_limits() {
        let (_root, service) = fixture(4096).await;
        let high = "ffffffff-ffff-4fff-8fff-ffffffffffff";
        let low = "11111111-1111-4111-8111-111111111111";
        seed(&service,high,"completed",Some(json!({"schema_version":"exhume-operation-v1","status":"complete","data":"x".repeat(5000)}).to_string())).await;
        seed(&service, low, "completed", None).await;
        let page = service
            .call("jobs.list", json!({"limit":1}), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(page["data"]["jobs"][0]["job_id"], high);
        let next = service
            .call(
                "jobs.list",
                json!({"limit":1,"cursor":page["next_cursor"]}),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(next["data"]["jobs"][0]["job_id"], low);
        let error = service
            .call(
                "jobs.result",
                json!({"job_id":high}),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("output limit"));
        let error = service
            .call(
                "jobs.list",
                json!({"cursor":"x".repeat(70*1024)}),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("64 KiB"));
    }

    #[tokio::test]
    async fn a_queued_job_can_be_cancelled_without_starting_native_work() {
        let (_root, service) = fixture(1024 * 1024).await;
        let permit = service.jobs.slots.clone().acquire_owned().await.unwrap();
        let accepted = service
            .call(
                "files.hash",
                json!({"source_id":"source","path":"/file.txt"}),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let id = accepted["data"]["job_id"].as_str().unwrap();
        service
            .call(
                "jobs.cancel",
                json!({"job_id":id}),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id=?")
                    .bind(id)
                    .fetch_one(&service.context.journal)
                    .await
                    .unwrap();
                if status == "cancelled" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(service.jobs.slots.available_permits(), 0);
        drop(permit);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM assets")
            .fetch_one(&service.context.journal)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn terminal_journal_failure_is_atomic_and_blocks_further_completion_claims() {
        let (_root, service) = fixture(1024 * 1024).await;
        sqlx::query("CREATE TRIGGER reject_terminal BEFORE UPDATE ON jobs WHEN NEW.status='completed' BEGIN SELECT RAISE(ABORT,'synthetic storage failure'); END").execute(&service.context.journal).await.unwrap();
        let started = service
            .call(
                "files.hash",
                json!({"source_id":"source","path":"/file.txt"}),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let id = started["data"]["job_id"].as_str().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if service.jobs.ensure_healthy().await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let error = service
            .call(
                "jobs.status",
                json!({"job_id":id}),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Journal persistence failed"));
        let (job,operation):(String,String)=sqlx::query_as("SELECT jobs.status,operations.status FROM jobs JOIN operations ON operations.id=jobs.operation_id WHERE jobs.id=?").bind(id).fetch_one(&service.context.journal).await.unwrap();
        assert_eq!(job, "running");
        assert_eq!(operation, "running");
    }
}
