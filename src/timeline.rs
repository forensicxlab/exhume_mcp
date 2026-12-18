//! Stable, source-qualified timeline pages. Time predicates precede the row cap.
use crate::{
    context::Context,
    records,
    types::{identifier, Execution, OperationData, ToolDefinition},
};
use anyhow::{bail, Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{QueryBuilder, Row, Sqlite};

pub fn definitions() -> Vec<ToolDefinition> {
    vec![ToolDefinition::read("timeline.query","Read indexed temporal events in UTC milliseconds. Filters apply before pagination; missing events do not prove absence in the original evidence.",json!({"source_id":{"type":"string"},"partition_ids":{"type":"array","maxItems":64,"items":{"type":"string"}},"start_ms":{"type":"integer"},"end_ms":{"type":"integer"},"event_type":{"type":"string","maxLength":256},"parser":{"type":"string","maxLength":256},"limit":{"type":"integer","minimum":1,"maximum":200},"cursor":{"type":"string","maxLength":4096}}), &["source_id"])]
}
fn default_limit() -> usize {
    50
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    source_id: String,
    #[serde(default)]
    partition_ids: Vec<String>,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    event_type: Option<String>,
    parser: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
    cursor: Option<String>,
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    if name != "timeline.query" {
        bail!("Unknown timeline operation");
    }
    let a: Args = serde_json::from_value(args)?;
    let limit = records::limit(ctx, a.limit)?;
    execution.check()?;
    if a.partition_ids.len() > 64
        || a.start_ms
            .zip(a.end_ms)
            .is_some_and(|(start, end)| start > end)
        || a.event_type.as_ref().is_some_and(|s| s.len() > 256)
        || a.parser.as_ref().is_some_and(|s| s.len() > 256)
    {
        bail!("Invalid timeline scope");
    }
    let ids = a
        .partition_ids
        .iter()
        .map(|s| identifier(s, "partition_id"))
        .collect::<Result<Vec<_>>>()?;
    let source = ctx.source(&a.source_id)?;
    let pool = ctx.index_pool(&source).await?;
    let revision = records::revision(&pool, &source).await?;
    let scope = records::scope(
        &json!({"source":a.source_id,"partitions":a.partition_ids,"start":a.start_ms,"end":a.end_ms,"event":a.event_type,"parser":a.parser}),
    )?;
    let last = records::resume(a.cursor.as_deref(), &revision, &scope)?;
    let cell_limit = (ctx.limits.max_result_bytes / (limit * 6)).clamp(128, 8192) as i64;
    let mut q=QueryBuilder::<Sqlite>::new("SELECT id,partition_id,ts,file_id,artifact_object_id,CASE WHEN length(CAST(source AS BLOB))<=256 THEN source END source,CASE WHEN length(CAST(event_type AS BLOB))<=256 THEN event_type END event_type,CASE WHEN length(CAST(actor AS BLOB))<=");
    q.push_bind(cell_limit).push(" THEN actor END actor,CASE WHEN length(CAST(description AS BLOB))<=").push_bind(cell_limit).push(" THEN description END description,length(CAST(description AS BLOB)) description_bytes,length(CAST(actor AS BLOB)) actor_bytes FROM timeline_events WHERE evidence_id=").push_bind(source.evidence_id);
    if !ids.is_empty() {
        q.push(" AND partition_id IN (");
        let mut values = q.separated(",");
        for id in ids {
            values.push_bind(id);
        }
        values.push_unseparated(")");
    }
    if let Some(start) = a.start_ms {
        q.push(" AND ts>=").push_bind(start);
    }
    if let Some(end) = a.end_ms {
        q.push(" AND ts<=").push_bind(end);
    }
    if let Some(event) = a.event_type {
        q.push(" AND event_type=").push_bind(event);
    }
    if let Some(parser) = a.parser {
        q.push(" AND source=").push_bind(parser);
    }
    if let Some(last) = last {
        let ts = last
            .get("ts")
            .and_then(Value::as_i64)
            .context("Invalid timeline cursor timestamp")?;
        let id = identifier(
            last.get("id")
                .and_then(Value::as_str)
                .context("Invalid timeline cursor ID")?,
            "row_id",
        )?;
        q.push(" AND (ts>")
            .push_bind(ts)
            .push(" OR (ts=")
            .push_bind(ts)
            .push(" AND id>")
            .push_bind(id)
            .push("))");
    }
    q.push(" ORDER BY ts,id LIMIT ")
        .push_bind((limit + 1) as i64);
    let rows = q.build().fetch_all(&pool).await?;
    execution.check()?;
    let more = rows.len() > limit;
    let mut omitted = false;
    let mut events = Vec::new();
    for row in rows.iter().take(limit) {
        let id = row.try_get::<i64, _>("id")?.to_string();
        let partition = row.try_get::<i64, _>("partition_id")?.to_string();
        let ts: i64 = row.try_get("ts")?;
        let event_type: Option<String> = row.try_get("event_type")?;
        let parser: Option<String> = row.try_get("source")?;
        let desc_bytes: Option<i64> = row.try_get("description_bytes")?;
        omitted |= event_type.is_none()
            || parser.is_none()
            || desc_bytes.is_some_and(|n| n > cell_limit)
            || row
                .try_get::<Option<i64>, _>("actor_bytes")?
                .is_some_and(|n| n > cell_limit);
        events.push(json!({"reference":{"source_id":source.id,"generation":revision,"table":"timeline_events","row_id":id,"partition_id":partition},"ts":ts,"timestamp_unit":"unix_ms","time_precision_ms":null,"parser":parser,"event_type":event_type,"description":row.try_get::<Option<String>,_>("description")?,"description_bytes":desc_bytes,"actor":row.try_get::<Option<String>,_>("actor")?,"index_file_id":row.try_get::<Option<i64>,_>("file_id")?.map(|v|v.to_string()),"artifact_object_id":row.try_get::<Option<i64>,_>("artifact_object_id")?.map(|v|v.to_string())}));
    }
    let cursor = if more {
        events
            .last()
            .map(|v| {
                records::cursor(
                    &json!({"ts":v["ts"],"id":v["reference"]["row_id"]}),
                    &revision,
                    &scope,
                )
            })
            .transpose()?
    } else {
        None
    };
    records::unchanged(&pool, &source, &revision).await?;
    let (complete, mut notes, inventory) = records::coverage(&pool, &source).await?;
    notes.push("Timeline timestamps are stored UTC Unix milliseconds. Original timestamp precision is not asserted; fetch the linked artifact for its original timestamp representation.".into());
    if omitted {
        notes.push("Oversized timeline text fields were omitted, not silently shortened.".into());
    }
    Ok(OperationData {
        data: json!({"generation":revision,"events":events,"index_coverage":inventory}),
        source_ids: vec![source.id.clone()],
        truncated: more || omitted,
        source_complete: complete,
        limitations: notes,
        next_cursor: cursor,
        ..Default::default()
    })
}
