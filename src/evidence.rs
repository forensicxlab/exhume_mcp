//! Registered-source descriptions and canonical indexing coverage.
use crate::{
    context::{Context, SourceKind},
    types::{Execution, OperationData, ToolDefinition},
};
use anyhow::{bail, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

pub fn definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition::read("evidence.list", "List only sources registered by the host manifest; does not browse arbitrary host files.", json!({}), &[]),
        ToolDefinition::read("evidence.describe", "Describe the selected source's format and registered scope without reading file content.", json!({"source_id":{"type":"string"}}), &["source_id"]),
        ToolDefinition::read("evidence.coverage", "Describe retained inventory/parse coverage separately from operation completeness. Missing coverage never proves absence.", json!({"source_id":{"type":"string"}}), &["source_id"]),
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    source_id: String,
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    execution.check()?;
    if name == "evidence.list" {
        let _: Empty = serde_json::from_value(args)?;
        let mut sources = Vec::new();
        for source in ctx.sources.values() {
            source.validate()?;
            sources.push(json!({"source_id":source.id,"name":source.name,"kind":kind(&source.kind),"evidence_id":source.evidence_id.to_string(),"index_available":ctx.index_path(source).is_ok()}));
        }
        return Ok(OperationData::new(json!({"sources":sources})));
    }
    let args: Args = serde_json::from_value(args)?;
    let source = ctx.source(&args.source_id)?;
    match name {
        "evidence.describe" => {
            let source_for_worker = source.clone();
            let data = tokio::task::spawn_blocking(move || -> Result<Value> {
                if matches!(source_for_worker.kind, SourceKind::Folder) {
                    return Ok(json!({"source_id":source_for_worker.id,"name":source_for_worker.name,"kind":"folder","evidence_id":source_for_worker.evidence_id.to_string(),"format":"folder"}));
                }
                let body = crate::storage::open_body(&source_for_worker)?;
                Ok(json!({"source_id":source_for_worker.id,"name":source_for_worker.name,"kind":kind(&source_for_worker.kind),"evidence_id":source_for_worker.evidence_id.to_string(),"format":body.format_description(),"logical_size_bytes":body.get_image_size().to_string(),"sector_size":body.get_sector_size()}))
            }).await??;
            source.validate()?;
            Ok(OperationData::new(data).source(source.id.clone()).limitation("Source identity checks detect ordinary replacement; acquisition integrity requires independently verified source digests."))
        }
        "evidence.coverage" => {
            if ctx.index_path(&source).is_err() {
                return Ok(OperationData::new(json!({"source_id":source.id,"index_available":false,"indexing_state":"unknown","runs":[]})).source(source.id.clone()).limitation("No canonical index is available. Empty results cannot establish absence from the original evidence."));
            }
            let pool = ctx.index_pool(&source).await?;
            let has_runs: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='index_runs'",
            )
            .fetch_one(&pool)
            .await?;
            if has_runs == 0 {
                return Ok(OperationData::new(json!({"source_id":source.id,"index_available":true,"indexing_state":"unknown","runs":[]})).source(source.id.clone()).limitation("This legacy index has no retained indexing-run coverage report."));
            }
            let rows = sqlx::query("SELECT id,partition_id,status FROM index_runs WHERE evidence_id=? AND id IN (SELECT MAX(id) FROM index_runs WHERE evidence_id=? GROUP BY partition_id) ORDER BY partition_id LIMIT ?")
                .bind(source.evidence_id).bind(source.evidence_id).bind(i64::try_from(ctx.limits.max_rows + 1)?).fetch_all(&pool).await?;
            let truncated = rows.len() > ctx.limits.max_rows;
            let mut runs = Vec::new();
            let mut complete = !rows.is_empty() && !truncated;
            let mut known_gaps = false;
            for row in rows.into_iter().take(ctx.limits.max_rows) {
                let status: String = row.try_get("status")?;
                complete &= status == "complete";
                known_gaps |= status != "complete";
                runs.push(json!({"run_id":row.try_get::<i64,_>("id")?.to_string(),"partition_id":row.try_get::<i64,_>("partition_id")?.to_string(),"status":status}));
            }
            let mut out = OperationData::new(json!({"source_id":source.id,"index_available":true,"indexing_state":if complete {"complete"} else if known_gaps {"partial"} else {"unknown"},"runs":runs})).source(source.id.clone());
            out.truncated = truncated;
            out.source_complete = known_gaps.then_some(false);
            out.limitations.push("Canonical indexing coverage does not establish completeness of the original acquisition or independent source provenance.".into());
            execution.check()?;
            source.validate()?;
            Ok(out)
        }
        _ => bail!("Unknown evidence operation"),
    }
}

fn kind(kind: &SourceKind) -> &'static str {
    match kind {
        SourceKind::Folder => "folder",
        SourceKind::Logical => "logical",
        SourceKind::Disk => "disk",
    }
}
