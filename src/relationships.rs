//! Repeatable comparisons of explicit, server-resolved canonical references.
use crate::{
    context::Context,
    records::{self, RecordRef},
    types::{Execution, OperationData, ToolDefinition},
};
use anyhow::{bail, Context as _, Result};
use exhume_indexer::{
    correlation::{self, RecordReference},
    retrieval::RecordTable,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub fn definitions() -> Vec<ToolDefinition> {
    vec![ToolDefinition::read("relationships.compare","Compare explicitly selected canonical chat.v1 records across registered sources using native deterministic rules. The server fetches records; caller-supplied observations are not accepted as evidence. Matches are provisional candidates, not identity or independent corroboration.",json!({"selections":{"type":"array","minItems":2,"maxItems":16,"items":{"type":"object","additionalProperties":false,"properties":{"source_id":{"type":"string"},"references":{"type":"array","minItems":1,"maxItems":200,"items":{"type":"object","additionalProperties":false,"properties":{"source_id":{"type":"string"},"generation":{"type":"string","minLength":1,"maxLength":1024},"table":{"enum":["artifact_objects"]},"row_id":{"type":"string"},"partition_id":{"type":"string"}},"required":["source_id","generation","table","row_id","partition_id"]}}},"required":["source_id","references"]}},"window_ms":{"type":"integer","minimum":0,"maximum":86400000},"max_matches":{"type":"integer","minimum":1,"maximum":200}}), &["selections"]).job(false)]
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    source_id: String,
    references: Vec<RecordRef>,
}
fn window() -> u64 {
    300_000
}
fn matches() -> usize {
    100
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    selections: Vec<Selection>,
    #[serde(default = "window")]
    window_ms: u64,
    #[serde(default = "matches")]
    max_matches: usize,
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    if name != "relationships.compare" {
        bail!("Unknown relationships operation");
    }
    let a: Args = serde_json::from_value(args)?;
    records::limit(ctx, a.max_matches)?;
    let total = a
        .selections
        .iter()
        .map(|s| s.references.len())
        .sum::<usize>();
    if a.selections.len() < 2
        || a.selections.len() > 16
        || total == 0
        || total > ctx.limits.max_rows.min(200)
        || a.window_ms > 86_400_000
    {
        bail!("Comparison selection exceeds source, record or time bounds");
    }
    let mut source_ids = BTreeSet::new();
    for selection in &a.selections {
        if selection.references.is_empty() || !source_ids.insert(selection.source_id.clone()) {
            bail!("Select distinct sources and at least one exact record per source");
        }
    }
    let cell_limit = (ctx.limits.max_result_bytes / (total * 4)).clamp(256, 16384);
    let mut observations = Vec::new();
    let mut limitations = Vec::new();
    let mut skipped = Vec::new();
    let mut bindings = Vec::new();
    let mut incomplete = false;
    let mut examined = 0u64;
    for selection in &a.selections {
        execution.check()?;
        let source = ctx.source(&selection.source_id)?;
        let pool = ctx.index_pool(&source).await?;
        let revision = records::revision(&pool, &source).await?;
        let mut seen = BTreeSet::new();
        for reference in &selection.references {
            execution.check()?;
            if reference.table != RecordTable::ArtifactObjects {
                bail!("Relationship rules currently support artifact_objects chat.v1 records only");
            }
            if !seen.insert((&reference.partition_id, &reference.row_id)) {
                bail!("Duplicate selected record reference");
            }
            let Some(row) =
                records::fetch_one(&pool, &source, reference, cell_limit, &revision).await?
            else {
                skipped.push(json!({"source_id":source.id,"reference":reference,"reason":"record_not_found"}));
                continue;
            };
            let Some(raw) = row["raw_json"].as_str() else {
                skipped.push(json!({"source_id":source.id,"reference":reference,"reason":"record_exceeds_bounded_input"}));
                continue;
            };
            let raw: Value =
                serde_json::from_str(raw).context("Canonical artifact JSON is invalid")?;
            if raw["schema"] != "chat.v1" {
                skipped.push(json!({"source_id":source.id,"reference":reference,"reason":"unsupported_record_schema"}));
                continue;
            }
            let native_ref = RecordReference {
                source_id: source.id.clone(),
                evidence_id: source.evidence_id,
                generation: revision.clone(),
                table: "artifact_objects".into(),
                row_id: reference.row_id.clone(),
                partition_id: Some(crate::types::identifier(
                    &reference.partition_id,
                    "partition_id",
                )?),
                file_id: row["file_id"].as_str().map(str::to_owned),
                path: None,
            };
            let mut values =
                correlation::message_observations(native_ref, raw, source.origin_group.clone())?;
            if observations.len() + values.len() > 2000 {
                bail!("Comparison observation expansion exceeds host bound; select fewer records");
            }
            observations.append(&mut values);
            examined += 1;
            execution
                .report("collecting_verified_records", examined, Some(total as u64))
                .await;
        }
        records::unchanged(&pool, &source, &revision).await?;
        let (complete, notes, coverage) = records::coverage(&pool, &source).await?;
        incomplete |= complete == Some(false);
        limitations.extend(notes.into_iter().map(|s| format!("{}: {s}", source.id)));
        bindings
            .push(json!({"source_id":source.id,"generation":revision,"index_coverage":coverage}));
    }
    execution.check()?;
    let token = execution.cancellation.clone();
    let result = correlation::correlate(&observations, a.window_ms, a.max_matches, || {
        token.is_cancelled()
    })?;
    execution.check()?;
    // Verify every source publication again after comparisons, not merely after its collection.
    for binding in &bindings {
        let source = ctx.source(
            binding["source_id"]
                .as_str()
                .context("Missing comparison source")?,
        )?;
        let pool = ctx.index_pool(&source).await?;
        records::unchanged(
            &pool,
            &source,
            binding["generation"]
                .as_str()
                .context("Missing comparison revision")?,
        )
        .await?;
    }
    limitations.push("Only explicitly selected supported records were compared. Empty matches do not establish absence elsewhere in the source indexes.".into());
    limitations.push("Matching identifiers, content or timestamps does not establish a person's identity, transfer direction, causation or independent source lineage. Correlations remain provisional.".into());
    let observation_refs=observations.iter().map(|o|json!({"id":o.id,"reference":{"source_id":o.reference.source_id,"evidence_id":o.reference.evidence_id.to_string(),"generation":o.reference.generation,"table":o.reference.table,"row_id":o.reference.row_id,"partition_id":o.reference.partition_id.map(|v|v.to_string()),"file_id":o.reference.file_id,"path":o.reference.path},"kind":o.kind,"namespace":o.namespace,"value":o.value,"utc_ms":o.utc_ms,"time_precision_ms":o.time_precision_ms,"origin_group":o.origin_group})).collect::<Vec<_>>();
    Ok(OperationData {
        data: json!({"rule_version":correlation::RULE_VERSION,"bindings":bindings,"examined_records":examined,"observations":observation_refs,"matches":result.matches,"comparisons":result.comparisons,"skipped":skipped}),
        source_ids: source_ids.into_iter().collect(),
        truncated: result.truncated || !skipped.is_empty(),
        source_complete: incomplete.then_some(false),
        limitations,
        ..Default::default()
    })
}
