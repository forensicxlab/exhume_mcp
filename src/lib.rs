//! Native scoped forensic operations, usable directly or through the stdio MCP server.
//! Source access has no model, agent, Tauri or memory dependency.
pub mod artefacts;
pub mod content;
pub mod context;
pub mod evidence;
pub mod files;
pub mod index;
pub mod jobs;
pub mod records;
pub mod relationships;
pub mod server;
pub mod storage;
pub mod timeline;
pub mod types;

use anyhow::{bail, Context as _, Result};
use context::Context;
use serde_json::{json, Value};
use std::sync::Arc;
use types::{Execution, OperationData, ToolDefinition};

#[derive(Clone)]
pub struct Service {
    pub context: Arc<Context>,
    pub jobs: Arc<jobs::JobManager>,
    validators:
        Arc<tokio::sync::OnceCell<std::collections::BTreeMap<&'static str, jsonschema::Validator>>>,
}

impl Service {
    pub fn new(context: Arc<Context>) -> Self {
        Self {
            context: context.clone(),
            jobs: Arc::new(jobs::JobManager::new(context)),
            validators: Arc::default(),
        }
    }
    pub fn definitions(&self) -> Vec<ToolDefinition> {
        definitions()
    }

    /// Validate a tool's host grant and record an operation before executing it.
    pub async fn call(
        &self,
        name: &str,
        args: Value,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<Value> {
        let definition = definitions()
            .into_iter()
            .find(|d| d.name == name)
            .context("Unknown forensic tool")?;
        if !args.is_object() {
            bail!("Tool arguments must be an object");
        }
        let serialized = serde_json::to_string(&args)?;
        if serialized.len() > 64 * 1024 {
            bail!("Tool arguments exceed 64 KiB");
        }
        let validators = self
            .validators
            .get_or_try_init(|| async {
                definitions()
                    .into_iter()
                    .map(|d| {
                        Ok((
                            d.name,
                            jsonschema::validator_for(&d.schema).map_err(|e| {
                                anyhow::anyhow!("Invalid built-in schema for {}: {e}", d.name)
                            })?,
                        ))
                    })
                    .collect::<Result<std::collections::BTreeMap<_, _>>>()
            })
            .await?;
        if let Some(error) = validators
            .get(name)
            .context("Missing tool contract")?
            .iter_errors(&args)
            .next()
        {
            bail!("Invalid tool arguments at {}", error.instance_path());
        }
        if name == "artefacts.parse" {
            artefacts::validate_public_options(&args)?;
        }
        if definition.writes_derived && !self.context.allow_derived_writes {
            bail!("Host manifest does not authorize derived index/export writes");
        }
        if name != "jobs.cancel" {
            self.jobs.ensure_healthy().await?;
        }
        if name.starts_with("jobs.") {
            return self
                .jobs
                .control(name, args)
                .await
                .and_then(|value| self.check_output(value));
        }
        let operation_id = uuid::Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO operations(id,tool,arguments,status,started_at) VALUES(?,?,?,'running',unixepoch())").bind(&operation_id).bind(name).bind(&serialized).execute(&self.context.journal).await?;
        if definition.job {
            let result = self
                .jobs
                .start(name.to_string(), args, operation_id.clone())
                .await;
            if result.is_err() {
                self.finish_operation(&operation_id, &result).await?;
            }
            return result.and_then(|value| self.check_output(value));
        }
        let execution = Execution {
            operation_id: operation_id.clone(),
            cancellation,
            progress: None,
        };
        let native = async {
            let _scope = self.context.read_scope(&args).await?;
            let data = dispatch(&self.context, name, args, &execution).await?;
            self.context.enrich(name, &operation_id, data).await
        };
        let raw = tokio::time::timeout(
            std::time::Duration::from_secs(self.context.limits.max_job_secs.min(30)),
            native,
        )
        .await;
        let result = match raw {
            Ok(result) => result,
            Err(_) => {
                execution.cancellation.cancel();
                Err(anyhow::anyhow!(
                    "Native operation timed out; no completion is claimed"
                ))
            }
        };
        let result = result.and_then(|value| self.check_output(value));
        self.finish_operation(&operation_id, &result).await?;
        result
    }

    fn check_output(&self, value: Value) -> Result<Value> {
        if serde_json::to_vec(&value)?.len() > self.context.limits.max_result_bytes {
            bail!("Operation result exceeds current host output limit; request a smaller page");
        }
        Ok(value)
    }

    pub(crate) async fn finish_operation(&self, id: &str, result: &Result<Value>) -> Result<()> {
        let (status, result) = match result {
            Ok(value) => (
                value["status"].as_str().unwrap_or("complete").to_string(),
                value.clone(),
            ),
            Err(error) => ("failed".to_string(), json!({"error":error.to_string()})),
        };
        sqlx::query("UPDATE operations SET status=?,result=?,finished_at=unixepoch() WHERE id=?")
            .bind(status)
            .bind(serde_json::to_string(&result)?)
            .bind(id)
            .execute(&self.context.journal)
            .await?;
        Ok(())
    }
}

pub fn definitions() -> Vec<ToolDefinition> {
    let mut definitions = Vec::new();
    definitions.extend(evidence::definitions());
    definitions.extend(storage::definitions());
    definitions.extend(files::definitions());
    definitions.extend(index::definitions());
    definitions.extend(records::definitions());
    definitions.extend(timeline::definitions());
    definitions.extend(relationships::definitions());
    definitions.extend(artefacts::definitions());
    definitions.extend(content::definitions());
    definitions.extend(jobs::definitions());
    definitions.sort_by_key(|d| d.name);
    definitions
}

pub(crate) async fn dispatch(
    context: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    execution.check()?;
    match name.split('.').next().unwrap_or("") {
        "evidence" => evidence::call(context, name, args, execution).await,
        "storage" => storage::call(context, name, args, execution).await,
        "files" => files::call(context, name, args, execution).await,
        "index" => index::call(context, name, args, execution).await,
        "records" => records::call(context, name, args, execution).await,
        "timeline" => timeline::call(context, name, args, execution).await,
        "relationships" => relationships::call(context, name, args, execution).await,
        "artefacts" => artefacts::call(context, name, args, execution).await,
        "content" => content::call(context, name, args, execution).await,
        _ => bail!("Unknown forensic tool"),
    }
}
