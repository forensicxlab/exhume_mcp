//! Bounded canonical record operations; no model or arbitrary SQL input.
use crate::{
    context::{Context, Source},
    types::{identifier, Execution, OperationData, ToolDefinition},
};
use anyhow::{bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use exhume_indexer::retrieval::{self, Filters, RecordTable, RetrievalRequest};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

pub fn definitions() -> Vec<ToolDefinition> {
    let filters = json!({"type":"object","additionalProperties":false,"properties":{"partition_ids":{"type":"array","maxItems":64,"items":{"type":"string"}},"parser":{"type":"string"},"kind":{"type":"string"},"table":{"enum":["artifact_objects","system_files"]},"start_ms":{"type":"integer"},"end_ms":{"type":"integer"}}});
    let mut result=vec![
        ToolDefinition::read("records.search","Search indexed names, paths and parser text; keyword search needs a built retrieval index. This does not search arbitrary source-file bytes.",json!({"source_id":{"type":"string"},"query":{"type":"string","maxLength":4096},"filters":filters,"limit":{"type":"integer","minimum":1,"maximum":200}}), &["source_id","query"]),
        ToolDefinition::read("records.fetch","Fetch exact source-qualified canonical records, preserving raw JSON separately from interpreted content. Oversized cells are explicitly omitted.",json!({"source_id":{"type":"string"},"references":{"type":"array","minItems":1,"maxItems":200,"items":{"type":"object","additionalProperties":false,"properties":{"source_id":{"type":"string"},"generation":{"type":"string","minLength":1,"maxLength":1024},"table":{"enum":["artifact_objects","system_files"]},"row_id":{"type":"string"},"partition_id":{"type":"string"}},"required":["source_id","generation","table","row_id","partition_id"]}}}), &["source_id","references"]),
        ToolDefinition::read("records.aggregate","Count all matching canonical records, grouped by parser, kind or partition. Time filters select records with indexed timeline events in that interval BEFORE grouping; search samples are never counted.",json!({"source_id":{"type":"string"},"filters":filters,"group_by":{"enum":["parser","kind","partition"]},"limit":{"type":"integer","minimum":1,"maximum":200},"cursor":{"type":"string","maxLength":4096}}), &["source_id"]),
        ToolDefinition::read("records.traverse","Expand source-backed retrieval graph relationships. Relationships are discovery aids and do not establish identity or independence.",json!({"source_id":{"type":"string"},"seed_ids":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"string"}},"partition_ids":{"type":"array","maxItems":64,"items":{"type":"string"}},"hops":{"type":"integer","minimum":1,"maximum":3},"limit":{"type":"integer","minimum":1,"maximum":200}}), &["source_id","seed_ids"]),
    ];
    result.sort_by_key(|d| d.name);
    result
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecordFilters {
    pub partition_ids: Vec<String>,
    pub parser: Option<String>,
    pub kind: Option<String>,
    pub table: Option<RecordTable>,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
}
impl RecordFilters {
    pub fn native(&self) -> Result<Filters> {
        if self.partition_ids.len() > 64
            || self.parser.as_ref().is_some_and(|s| s.len() > 256)
            || self.kind.as_ref().is_some_and(|s| s.len() > 256)
            || self.start_ms.zip(self.end_ms).is_some_and(|(a, b)| a > b)
        {
            bail!("Invalid canonical record filters");
        }
        let partition_ids = self
            .partition_ids
            .iter()
            .map(|s| identifier(s, "partition_id"))
            .collect::<Result<Vec<_>>>()?;
        Ok(Filters {
            partition_ids,
            parser: self.parser.clone(),
            kind: self.kind.clone(),
            table: self.table,
            start_ms: self.start_ms,
            end_ms: self.end_ms,
        })
    }
}
fn default_limit() -> usize {
    50
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    source_id: String,
    query: String,
    #[serde(default)]
    filters: RecordFilters,
    #[serde(default = "default_limit")]
    limit: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRef {
    pub source_id: String,
    pub generation: String,
    pub table: RecordTable,
    pub row_id: String,
    pub partition_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchArgs {
    source_id: String,
    references: Vec<RecordRef>,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Group {
    #[default]
    Parser,
    Kind,
    Partition,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AggregateArgs {
    source_id: String,
    #[serde(default)]
    filters: RecordFilters,
    #[serde(default)]
    group_by: Group,
    #[serde(default = "default_limit")]
    limit: usize,
    cursor: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TraverseArgs {
    source_id: String,
    seed_ids: Vec<String>,
    #[serde(default)]
    partition_ids: Vec<String>,
    #[serde(default = "one")]
    hops: u8,
    #[serde(default = "default_limit")]
    limit: usize,
}
fn one() -> u8 {
    1
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    revision: String,
    scope: String,
    last: Value,
}
pub(crate) fn scope(value: &impl Serialize) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
}
pub(crate) fn cursor(value: &Value, revision: &str, scope: &str) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Cursor {
        revision: revision.into(),
        scope: scope.into(),
        last: value.clone(),
    })?))
}
pub(crate) fn resume(value: Option<&str>, revision: &str, scope: &str) -> Result<Option<Value>> {
    let Some(value) = value else { return Ok(None) };
    if value.len() > 4096 {
        bail!("Cursor exceeds limit");
    }
    let parsed: Cursor = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(value)
            .context("Invalid cursor encoding")?,
    )
    .context("Invalid cursor")?;
    if parsed.revision != revision || parsed.scope != scope {
        bail!("Cursor belongs to another query or index publication; restart the query");
    }
    Ok(Some(parsed.last))
}
pub(crate) fn limit(ctx: &Context, value: usize) -> Result<usize> {
    if value == 0 || value > ctx.limits.max_rows.min(200) {
        bail!("Requested row limit exceeds the configured bound");
    }
    Ok(value)
}
pub(crate) async fn revision(pool: &SqlitePool, source: &Source) -> Result<String> {
    exhume_indexer::publication::revision(pool, source.evidence_id).await
}
pub(crate) async fn unchanged(pool: &SqlitePool, source: &Source, before: &str) -> Result<()> {
    source.validate()?;
    if revision(pool, source).await? != before {
        bail!("Index publication changed during operation; no mixed-generation result accepted");
    }
    Ok(())
}

pub(crate) async fn coverage(
    pool: &SqlitePool,
    source: &Source,
) -> Result<(Option<bool>, Vec<String>, Value)> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_inventory')",
    )
    .fetch_one(pool)
    .await?;
    if !exists {
        return Ok((None,vec!["Indexing coverage is unknown; no retained inventory report exists. Returned counts describe indexed records, not all original evidence.".into()],json!([])));
    }
    let rows=sqlx::query("SELECT ii.partition_id,ii.run_id,ir.status FROM index_inventory ii LEFT JOIN index_runs ir ON ir.id=ii.run_id WHERE ii.evidence_id=? ORDER BY ii.partition_id LIMIT 257").bind(source.evidence_id).fetch_all(pool).await?;
    let mut notes = Vec::new();
    let mut incomplete = rows.is_empty() || rows.len() > 256;
    let mut values = Vec::new();
    for row in rows.iter().take(256) {
        let status: Option<String> = row.try_get("status")?;
        incomplete |= status.as_deref() != Some("complete");
        values.push(json!({"partition_id":row.try_get::<i64,_>("partition_id")?.to_string(),"run_id":row.try_get::<i64,_>("run_id")?.to_string(),"status":status}));
    }
    if incomplete {
        notes.push("Canonical inventory coverage is unknown, incomplete or completed with issues. Exact counts cover retained records only; empty results do not prove absence in original evidence.".into());
    } else {
        notes.push("Published inventory completed; this does not establish that every artifact in the original evidence was decoded.".into());
    }
    Ok((incomplete.then_some(false), notes, Value::Array(values)))
}

/// A selected canonical row fetched by an exact trusted source reference.
pub(crate) async fn fetch_one(
    pool: &SqlitePool,
    source: &Source,
    r: &RecordRef,
    cell_limit: usize,
    expected_revision: &str,
) -> Result<Option<Value>> {
    if r.source_id != source.id {
        bail!("Record reference belongs to a different source");
    }
    if r.generation != expected_revision {
        bail!("Record reference publication changed; retrieve a fresh reference");
    }
    let row = identifier(&r.row_id, "row_id")?;
    let partition = identifier(&r.partition_id, "partition_id")?;
    match r.table {
        RecordTable::ArtifactObjects => {
            let found=sqlx::query("SELECT ao.id,ao.partition_id,ao.artifact_id,ao.file_id,ao.parser,ao.kind,sf.identifier,sf.absolute_path,CASE WHEN length(CAST(ao.json AS BLOB))<=? THEN ao.json END raw_json,length(CAST(ao.json AS BLOB)) json_bytes,length(CAST(ao.text AS BLOB)) text_bytes,CASE WHEN length(CAST(ao.text AS BLOB))<=? THEN ao.text END text FROM artifact_objects ao LEFT JOIN system_files sf ON sf.id=ao.file_id AND sf.evidence_id=ao.evidence_id AND sf.partition_id=ao.partition_id WHERE ao.evidence_id=? AND ao.partition_id=? AND ao.id=?")
                .bind(cell_limit as i64).bind(cell_limit as i64).bind(source.evidence_id).bind(partition).bind(row).fetch_optional(pool).await?;
            found.map(|f|Ok(json!({"reference":{"source_id":source.id,"generation":expected_revision,"table":"artifact_objects","row_id":r.row_id,"partition_id":r.partition_id},"artifact_id":f.try_get::<i64,_>("artifact_id")?.to_string(),"index_file_id":f.try_get::<Option<i64>,_>("file_id")?.map(|v|v.to_string()),"file_id":f.try_get::<Option<i64>,_>("identifier")?.map(|v|(v as u64).to_string()),"path":f.try_get::<Option<String>,_>("absolute_path")?,"parser":f.try_get::<String,_>("parser")?,"kind":f.try_get::<String,_>("kind")?,"raw_json":f.try_get::<Option<String>,_>("raw_json")?,"json_bytes":f.try_get::<i64,_>("json_bytes")?,"text_bytes":f.try_get::<Option<i64>,_>("text_bytes")?,"text":f.try_get::<Option<String>,_>("text")?}))).transpose()
        }
        RecordTable::SystemFiles => {
            let found=sqlx::query("SELECT id,partition_id,identifier,absolute_path,name,ftype,size,created,modified,accessed FROM system_files WHERE evidence_id=? AND partition_id=? AND id=?")
                .bind(source.evidence_id).bind(partition).bind(row).fetch_optional(pool).await?;
            found.map(|f|Ok(json!({"reference":{"source_id":source.id,"generation":expected_revision,"table":"system_files","row_id":r.row_id,"partition_id":r.partition_id},"file_id":(f.try_get::<i64,_>("identifier")? as u64).to_string(),"path":f.try_get::<String,_>("absolute_path")?,"name":f.try_get::<String,_>("name")?,"kind":f.try_get::<String,_>("ftype")?,"size_bytes":f.try_get::<i64,_>("size")?.to_string(),"created":f.try_get::<Option<i64>,_>("created")?,"modified":f.try_get::<Option<i64>,_>("modified")?,"accessed":f.try_get::<Option<i64>,_>("accessed")?}))).transpose()
        }
    }
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    execution.check()?;
    match name {
        "records.search" => {
            let a: SearchArgs = serde_json::from_value(args)?;
            limit(ctx, a.limit)?;
            if a.query.trim().is_empty() || a.query.len() > 4096 {
                bail!("Search query must contain 1–4096 bytes");
            }
            let request = RetrievalRequest::Search {
                query: a.query,
                filters: a.filters.native()?,
                top_k: a.limit,
                mode: Default::default(),
                embedding: None,
            };
            native(ctx, &a.source_id, request, execution).await
        }
        "records.traverse" => {
            let a: TraverseArgs = serde_json::from_value(args)?;
            limit(ctx, a.limit)?;
            if a.seed_ids.is_empty()
                || a.seed_ids.len() > 32
                || a.seed_ids.iter().any(|s| s.len() > 256)
                || !(1..=3).contains(&a.hops)
            {
                bail!("Invalid graph traversal bounds");
            }
            let filters = RecordFilters {
                partition_ids: a.partition_ids,
                ..Default::default()
            }
            .native()?;
            native(
                ctx,
                &a.source_id,
                RetrievalRequest::Traverse {
                    seed_ids: a.seed_ids,
                    filters,
                    hops: a.hops,
                    max_nodes: a.limit,
                },
                execution,
            )
            .await
        }
        "records.fetch" => {
            let a: FetchArgs = serde_json::from_value(args)?;
            if a.references.is_empty() || a.references.len() > ctx.limits.max_rows.min(200) {
                bail!("Invalid exact record selection");
            }
            let source = ctx.source(&a.source_id)?;
            let pool = ctx.index_pool(&source).await?;
            let before = revision(&pool, &source).await?;
            let cell_limit =
                (ctx.limits.max_result_bytes / (a.references.len().max(1) * 4)).clamp(128, 65536);
            let mut records = Vec::new();
            let mut missing = Vec::new();
            let mut truncated = false;
            for r in &a.references {
                execution.check()?;
                match fetch_one(&pool, &source, r, cell_limit, &before).await? {
                    Some(value) => {
                        if ["json_bytes", "text_bytes"].iter().any(|field| {
                            value
                                .get(*field)
                                .and_then(Value::as_i64)
                                .is_some_and(|n| n > cell_limit as i64)
                        }) {
                            truncated = true;
                        }
                        records.push(value);
                    }
                    None => missing.push(serde_json::to_value(r)?),
                };
            }
            unchanged(&pool, &source, &before).await?;
            let (complete, mut notes, inventory) = coverage(&pool, &source).await?;
            if truncated {
                notes.push("Oversized raw record cells were omitted; request fewer records to increase each cell's bounded allowance.".into());
            }
            Ok(OperationData {
                data: json!({"generation":before,"records":records,"not_found":missing,"index_coverage":inventory}),
                source_ids: vec![source.id.clone()],
                truncated,
                source_complete: complete,
                limitations: notes,
                next_cursor: None,
                ..Default::default()
            })
        }
        "records.aggregate" => aggregate(ctx, serde_json::from_value(args)?, execution).await,
        _ => bail!("Unknown records operation"),
    }
}

async fn native(
    ctx: &Context,
    id: &str,
    mut request: RetrievalRequest,
    execution: &Execution,
) -> Result<OperationData> {
    let source = ctx.source(id)?;
    let pool = ctx.index_pool(&source).await?;
    let before = revision(&pool, &source).await?;
    let graph_binding = hex::encode(Sha256::digest(before.as_bytes()));
    let graph_prefix = format!("{}:{}:", source.id, &graph_binding[..16]);
    if let RetrievalRequest::Traverse { seed_ids, .. } = &mut request {
        for id in seed_ids {
            if id.split(':').next() != Some(source.id.as_str()) {
                bail!("Graph seed belongs to a different source");
            }
            let native = id
                .strip_prefix(&graph_prefix)
                .filter(|id| !id.is_empty())
                .context(
                "Graph seed publication changed or is not generation-bound; obtain a fresh seed",
            )?;
            *id = native.to_owned();
        }
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let token = execution.cancellation.clone();
    let watch = tokio::spawn(async move {
        token.cancelled().await;
        flag.store(true, Ordering::Relaxed);
    });
    let result = retrieval::retrieve(
        &pool,
        &ctx.retrieval_path(&source),
        source.evidence_id,
        &request,
        cancelled,
    )
    .await;
    watch.abort();
    let mut packet = result?;
    execution.check()?;
    unchanged(&pool, &source, &before).await?;
    let (complete, notes, inventory) = coverage(&pool, &source).await?;
    packet.coverage.limitations.extend(notes.clone());
    packet.coverage.partial |= complete == Some(false);
    let truncated = packet.truncated;
    let mut packet = serde_json::to_value(packet)?;
    packet["source_id"] = json!(source.id);
    packet["evidence_id"] = json!(source.evidence_id.to_string());
    for collection in ["passages", "nodes", "edges"] {
        if let Some(items) = packet[collection].as_array_mut() {
            for item in items {
                for field in ["id", "source", "target"] {
                    if let Some(id) = item.get(field).and_then(Value::as_str) {
                        item[field] = json!(format!("{graph_prefix}{id}"));
                    }
                }
                if let Some(reference) = item.get_mut("reference") {
                    reference["source_id"] = json!(source.id);
                    reference["generation"] = json!(before);
                    if let Some(id) = reference["partition_id"].as_i64() {
                        reference["partition_id"] = json!(id.to_string());
                    }
                }
            }
        }
    }
    Ok(OperationData {
        data: json!({"packet":packet,"index_coverage":inventory}),
        source_ids: vec![source.id.clone()],
        truncated,
        source_complete: complete,
        limitations: notes,
        next_cursor: None,
        ..Default::default()
    })
}

async fn aggregate(
    ctx: &Context,
    a: AggregateArgs,
    execution: &Execution,
) -> Result<OperationData> {
    let n = limit(ctx, a.limit)?;
    let f = a.filters.native()?;
    let source = ctx.source(&a.source_id)?;
    let pool = ctx.index_pool(&source).await?;
    let before = revision(&pool, &source).await?;
    let table = f.table.unwrap_or(RecordTable::ArtifactObjects);
    if table == RecordTable::SystemFiles && (f.parser.is_some() || f.kind.is_some()) {
        bail!("File inventories do not have parser/kind filters; select artifact_objects");
    }
    let column = match (table, a.group_by) {
        (_, Group::Partition) => "CAST(r.partition_id AS TEXT)",
        (RecordTable::ArtifactObjects, Group::Parser) => "r.parser",
        (RecordTable::ArtifactObjects, Group::Kind) => "r.kind",
        (RecordTable::SystemFiles, Group::Parser) => "'filesystem'",
        (RecordTable::SystemFiles, Group::Kind) => "r.ftype",
    };
    let scope = scope(&json!({"source":source.id,"filters":a.filters,"group":a.group_by}))?;
    let last = resume(a.cursor.as_deref(), &before, &scope)?;
    let last = last
        .as_ref()
        .map(|v| v.as_str().context("Invalid aggregate cursor"))
        .transpose()?;
    let mut q = QueryBuilder::<Sqlite>::new(format!(
        "SELECT {column} AS label,CAST(COUNT(*) AS TEXT) AS count FROM {} r WHERE r.evidence_id=",
        if table == RecordTable::ArtifactObjects {
            "artifact_objects"
        } else {
            "system_files"
        }
    ));
    q.push_bind(source.evidence_id);
    apply_filters(&mut q, &f, table);
    q.push(format!(" GROUP BY {column}"));
    if let Some(last) = last {
        q.push(format!(" HAVING {column} > "))
            .push_bind(last.to_owned());
    }
    q.push(format!(" ORDER BY {column} LIMIT "))
        .push_bind((n + 1) as i64);
    let rows = q.build().fetch_all(&pool).await?;
    execution.check()?;
    let truncated = rows.len() > n;
    let groups=rows.iter().take(n).map(|row|Ok(json!({"label":row.try_get::<String,_>("label")?,"count":row.try_get::<String,_>("count")?}))).collect::<Result<Vec<_>>>()?;
    let next = if truncated {
        groups
            .last()
            .map(|v| cursor(&v["label"], &before, &scope))
            .transpose()?
    } else {
        None
    };
    unchanged(&pool, &source, &before).await?;
    let (complete, mut notes, inventory) = coverage(&pool, &source).await?;
    notes.push("Counts include every matching canonical record in the selected scope, not search hits. Time predicates select records with at least one indexed timeline event in the requested interval.".into());
    Ok(OperationData {
        data: json!({"generation":before,"group_by":a.group_by,"groups":groups,"index_coverage":inventory}),
        source_ids: vec![source.id.clone()],
        truncated,
        source_complete: complete,
        limitations: notes,
        next_cursor: next,
        ..Default::default()
    })
}

pub(crate) fn apply_filters(q: &mut QueryBuilder<'_, Sqlite>, f: &Filters, table: RecordTable) {
    if !f.partition_ids.is_empty() {
        q.push(" AND r.partition_id IN (");
        let mut values = q.separated(",");
        for id in &f.partition_ids {
            values.push_bind(*id);
        }
        values.push_unseparated(")");
    }
    if let Some(parser) = &f.parser {
        q.push(" AND r.parser=").push_bind(parser.clone());
    }
    if let Some(kind) = &f.kind {
        q.push(" AND r.kind=").push_bind(kind.clone());
    }
    if f.start_ms.is_some() || f.end_ms.is_some() {
        q.push(if table==RecordTable::ArtifactObjects{" AND EXISTS(SELECT 1 FROM timeline_events te WHERE te.evidence_id=r.evidence_id AND te.partition_id=r.partition_id AND te.artifact_object_id=r.id"}else{" AND EXISTS(SELECT 1 FROM timeline_events te WHERE te.evidence_id=r.evidence_id AND te.partition_id=r.partition_id AND te.file_id=r.id"});
        if let Some(start) = f.start_ms {
            q.push(" AND te.ts>=").push_bind(start);
        }
        if let Some(end) = f.end_ms {
            q.push(" AND te.ts<=").push_bind(end);
        }
        q.push(")");
    }
}
