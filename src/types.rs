//! Transport-independent operation contracts. Identifiers crossing MCP are strings.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRef {
    pub source_id: String,
    pub partition_id: String,
    pub file_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Progress {
    pub phase: String,
    pub current: u64,
    pub total: Option<u64>,
}

#[derive(Clone)]
pub struct Execution {
    pub operation_id: String,
    pub cancellation: CancellationToken,
    pub progress: Option<mpsc::Sender<Progress>>,
}

impl Execution {
    pub fn check(&self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            bail!("Operation cancelled");
        }
        Ok(())
    }

    pub async fn report(&self, phase: impl Into<String>, current: u64, total: Option<u64>) {
        if let Some(sender) = &self.progress {
            let _ = sender
                .send(Progress {
                    phase: phase.into(),
                    current,
                    total,
                })
                .await;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    #[default]
    Complete,
    Partial,
    NeedsInput,
    Cancelled,
    Failed,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OperationData {
    #[serde(default)]
    pub status: OperationStatus,
    pub data: Value,
    pub source_ids: Vec<String>,
    pub truncated: bool,
    pub source_complete: Option<bool>,
    pub limitations: Vec<String>,
    pub next_cursor: Option<String>,
}

impl OperationData {
    pub fn new(data: Value) -> Self {
        Self {
            data,
            ..Self::default()
        }
    }
    pub fn source(mut self, id: impl Into<String>) -> Self {
        self.source_ids.push(id.into());
        self
    }
    pub fn limitation(mut self, text: impl Into<String>) -> Self {
        self.limitations.push(text.into());
        self
    }
}

#[derive(Clone, Debug)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: Value,
    pub writes_derived: bool,
    pub job: bool,
}

impl ToolDefinition {
    pub fn read(
        name: &'static str,
        description: &'static str,
        properties: Value,
        required: &[&str],
    ) -> Self {
        Self {
            name,
            description,
            schema: json!({"type":"object","additionalProperties":false,"properties":properties,"required":required}),
            writes_derived: false,
            job: false,
        }
    }
    pub fn job(mut self, writes_derived: bool) -> Self {
        self.job = true;
        self.writes_derived = writes_derived;
        self
    }
}

pub fn identifier(value: &str, field: &str) -> Result<i64> {
    let id: i64 = value
        .parse()
        .map_err(|_| anyhow::anyhow!("{field} must be a positive decimal string"))?;
    if id <= 0 || id.to_string() != value {
        bail!("{field} must be a positive decimal string");
    }
    Ok(id)
}

pub fn filesystem_identifier(value: &str) -> Result<u64> {
    let id: u64 = value
        .parse()
        .map_err(|_| anyhow::anyhow!("file_id must be an unsigned decimal string"))?;
    if id.to_string() != value {
        bail!("file_id must be an unsigned decimal string");
    }
    Ok(id)
}
