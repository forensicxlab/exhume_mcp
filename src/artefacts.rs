//! Parser discovery and bounded native invocation over registered evidence files.
use crate::{context::Context, files, types::*};
use anyhow::{bail, ensure, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use exhume_artefacts::{
    core::{ParserContext, ParserOptionType, ParserOptionValue, ParserOptions},
    parsers::build_registry,
    CompanionPathRule, CompoundParserInput, ObjectParsed, ParserFileProvider, ParserInput,
    ParserInputError, ParserIssue, ParserSource,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{QueryBuilder, Row, Sqlite};
use std::{cell::Cell, collections::BTreeMap, fmt, io::Write};

pub fn definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition::read("artefacts.parsers", "List native parsers, accepted public settings and companion requirements. Secret values are never accepted through MCP arguments.", json!({"parser":{"type":"string"}}), &[]),
        ToolDefinition::read("artefacts.discover", "Match the embedded forensic artefact catalogue against a registered source inventory. Returns candidates, not proof that parsing succeeded. Cursor pages are bound to source, filters and publication.", json!({"source_id":{"type":"string"},"partition_ids":{"type":"array","items":{"type":"string"}},"parser":{"type":"string"},"limit":{"type":"integer","minimum":1},"cursor":{"type":"string"}}), &["source_id"]),
        ToolDefinition::read("artefacts.parse", "Parse one exact registered file with native parser settings and bounded companion inputs. Returns cited records, diagnostics and explicit missing-input/coverage states; never changes the source index.", json!({"file":{"type":"object","additionalProperties":false,"properties":{"source_id":{"type":"string"},"partition_id":{"type":"string"},"file_id":{"type":"string"}},"required":["source_id","partition_id","file_id"]},"parser":{"type":"string"},"options":{"type":"object","additionalProperties":{"type":["string","boolean","integer"]}},"max_records":{"type":"integer","minimum":1}}), &["file","parser"]).job(false),
    ]
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    execution.check()?;
    match name {
        "artefacts.parsers" => parsers(args),
        "artefacts.discover" => discover(ctx, serde_json::from_value(args)?, execution).await,
        "artefacts.parse" => parse(ctx, serde_json::from_value(args)?, execution).await,
        _ => bail!("Unknown artefact operation"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParserArgs {
    parser: Option<String>,
}

fn parsers(args: Value) -> Result<OperationData> {
    let args: ParserArgs = serde_json::from_value(args)?;
    let registry = build_registry();
    if let Some(name) = &args.parser {
        ensure!(
            registry.contains_key(name.as_str()),
            "Unknown native parser"
        );
    }
    let mut names: Vec<_> = registry.keys().copied().collect();
    names.sort_unstable();
    let mut rows = Vec::new();
    for name in names {
        if args.parser.as_ref().is_some_and(|wanted| wanted != name) {
            continue;
        }
        let parser = &registry[name];
        ParserContext::validate_specs(parser.option_specs())?;
        rows.push(json!({"name":name,"description":parser.description(),"options":parser.option_specs(),"companions":parser.companion_specs(),"requires_source_metadata":parser.requires_source_metadata()}));
    }
    Ok(OperationData::new(
        json!({"parsers":rows,"count":rows.len(),"secrets":"Host-supplied only; secret-dependent parsers return needs_input when credentials are unavailable."}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoverArgs {
    source_id: String,
    #[serde(default)]
    partition_ids: Vec<String>,
    parser: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoverCursor {
    source: String,
    revision: String,
    partitions: Vec<i64>,
    parser: Option<String>,
    after: i64,
}

async fn discover(
    ctx: &Context,
    args: DiscoverArgs,
    execution: &Execution,
) -> Result<OperationData> {
    let source = ctx.source(&args.source_id)?;
    source.validate()?;
    let limit = args.limit.unwrap_or(100).min(ctx.limits.max_rows);
    ensure!(
        limit > 0 && args.limit.unwrap_or(limit) <= ctx.limits.max_rows,
        "Discovery limit exceeds host bounds"
    );
    ensure!(args.partition_ids.len() <= 32, "Too many partitions");
    let mut partitions = args
        .partition_ids
        .iter()
        .map(|id| identifier(id, "partition_id"))
        .collect::<Result<Vec<_>>>()?;
    partitions.sort_unstable();
    partitions.dedup();
    let pool = ctx.index_pool(&source).await?;
    for partition in &partitions {
        let valid: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM partitions WHERE id=? AND evidence_id=?)",
        )
        .bind(partition)
        .bind(source.evidence_id)
        .fetch_one(&pool)
        .await?;
        ensure!(valid, "Partition is outside the registered source");
    }
    let revision = exhume_indexer::publication::revision(&pool, source.evidence_id).await?;
    let after = if let Some(cursor) = &args.cursor {
        ensure!(cursor.len() <= 8192, "Discovery cursor is too long");
        let cursor: DiscoverCursor = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(cursor)
                .context("Invalid discovery cursor")?,
        )?;
        ensure!(
            cursor.source == source.id
                && cursor.revision == revision
                && cursor.partitions == partitions
                && cursor.parser == args.parser
                && cursor.after >= 0,
            "Discovery cursor scope or index publication changed"
        );
        cursor.after
    } else {
        0
    };
    let registry = build_registry();
    if let Some(parser) = &args.parser {
        ensure!(
            registry.contains_key(parser.as_str()),
            "Unknown native parser"
        );
    }
    let catalogue =
        exhume_indexer::artifacts::ArtifactSet::from_yaml_str(exhume_indexer::ARTIFACTS_YAML)?;
    ensure!(
        !catalogue.artifacts.is_empty(),
        "Embedded artefact catalogue is unavailable"
    );
    let mut patterns = Vec::new();
    for entry in catalogue.artifacts {
        if args
            .parser
            .as_ref()
            .is_some_and(|wanted| entry.parser.as_ref() != Some(wanted))
        {
            continue;
        }
        let expressions = entry
            .paths
            .iter()
            .map(|pattern| {
                Regex::new(&pattern.to_regex())
                    .context("Invalid embedded catalogue path expression")
            })
            .collect::<Result<Vec<_>>>()?;
        patterns.push((entry, expressions));
    }
    let scan_limit = ctx.limits.max_rows.saturating_mul(100).clamp(100, 100_000);
    let mut query = QueryBuilder::<Sqlite>::new("SELECT id,identifier,partition_id,absolute_path,name,is_dir FROM system_files WHERE evidence_id=");
    query
        .push_bind(source.evidence_id)
        .push(" AND id>")
        .push_bind(after);
    if !partitions.is_empty() {
        query.push(" AND partition_id IN (");
        let mut separated = query.separated(",");
        for p in &partitions {
            separated.push_bind(*p);
        }
        separated.push_unseparated(")");
    }
    query
        .push(" ORDER BY id LIMIT ")
        .push_bind(i64::try_from(scan_limit.saturating_add(1))?);
    let rows = query.build().fetch_all(&pool).await?;
    let mut candidates = Vec::new();
    let mut last = after;
    let mut scanned = 0usize;
    let mut more = false;
    let mut bytes = 0usize;
    for row in rows {
        execution.check()?;
        if scanned == scan_limit || candidates.len() == limit {
            more = true;
            break;
        }
        let row_id: i64 = row.try_get("id")?;
        let path: String = row.try_get("absolute_path")?;
        let mut matches = Vec::new();
        for (entry, regexes) in &patterns {
            if regexes.iter().any(|regex| regex.is_match(&path)) {
                matches.push(json!({"name":entry.name,"parser":entry.parser,"tag":entry.tag,"category":entry.category}));
            }
        }
        if !matches.is_empty() {
            let partition: i64 = row.try_get("partition_id")?;
            let fsid: i64 = row.try_get("identifier")?;
            let candidate = json!({"file":{"source_id":source.id,"partition_id":partition.to_string(),"file_id":(fsid as u64).to_string()},"system_file_id":row_id.to_string(),"path":path,"name":row.try_get::<String,_>("name")?,"is_directory":row.try_get::<i64,_>("is_dir")?!=0,"matches":matches});
            let size = serde_json::to_vec(&candidate)?.len();
            if bytes.saturating_add(size) > ctx.limits.max_result_bytes / 2 {
                more = true;
                break;
            }
            bytes += size;
            candidates.push(candidate);
        }
        scanned += 1;
        last = row_id;
    }
    let final_revision = exhume_indexer::publication::revision(&pool, source.evidence_id).await?;
    ensure!(
        revision == final_revision,
        "Index publication changed during discovery; retry with a fresh cursor"
    );
    source.validate()?;
    let cursor = if more {
        ensure!(
            last > after,
            "One candidate exceeds the result budget; narrow the parser or partition filter"
        );
        Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&DiscoverCursor {
            source: source.id.clone(),
            revision: revision.clone(),
            partitions,
            parser: args.parser,
            after: last,
        })?))
    } else {
        None
    };
    Ok(OperationData { status:if more {OperationStatus::Partial}else{OperationStatus::Complete},data:json!({"candidates":candidates,"scanned_inventory_rows":scanned,"publication":revision,"semantics":"Catalogue path matches are parsing candidates, not confirmed parsed artefacts."}),source_ids:vec![source.id.clone()],truncated:more,source_complete:None,limitations:vec!["Discovery covers the selected published inventory and catalogue patterns; unindexed files and unsupported artefacts are outside its scope.".into()],next_cursor:cursor })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParseArgs {
    file: FileRef,
    parser: String,
    #[serde(default)]
    options: BTreeMap<String, ParserOptionValue>,
    max_records: Option<usize>,
}

/// Reject declared secrets and invalid public options before the host journals
/// request arguments. Errors deliberately never include supplied values.
pub(crate) fn validate_public_options(args: &Value) -> Result<()> {
    let args: ParseArgs = serde_json::from_value(args.clone())?;
    let registry = build_registry();
    let parser = registry
        .get(args.parser.as_str())
        .context("Unknown native parser")?;
    let options = public_options(&**parser, &args.options)?;
    match ParserContext::new(parser.name(), parser.option_specs(), options) {
        Ok(_) | Err(ParserInputError::NeedsInput { .. }) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn public_options(
    parser: &dyn exhume_artefacts::Parser,
    values: &BTreeMap<String, ParserOptionValue>,
) -> Result<ParserOptions> {
    ensure!(values.len() <= 32, "Too many parser options");
    let mut options = ParserOptions::default();
    for (name, value) in values {
        let spec = parser
            .option_specs()
            .iter()
            .find(|spec| spec.name == name)
            .context("Unknown parser option")?;
        ensure!(
            spec.value_type != ParserOptionType::Secret,
            "Secret parser inputs must be supplied by the host, never MCP arguments"
        );
        ensure!(
            name.len() <= 128
                && !matches!(value, ParserOptionValue::String(text) if text.len() > 4096),
            "Parser option exceeds host bounds"
        );
        options.insert(name.clone(), value.clone())?;
    }
    Ok(options)
}

#[derive(Debug)]
enum ParseStop {
    Limit,
    Cancelled,
}
impl fmt::Display for ParseStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Limit => "Parser output bound reached",
            Self::Cancelled => "Parser cancelled",
        })
    }
}
impl std::error::Error for ParseStop {}

struct BytesProvider {
    files: BTreeMap<(String, String), Vec<u8>>,
}
impl ParserFileProvider for BytesProvider {
    fn copy_to(&mut self, source: &ParserSource, writer: &mut dyn Write) -> Result<()> {
        let bytes = self
            .files
            .get(&(source.role.clone(), source.original_path.clone()))
            .context("Parser requested an undeclared source")?;
        writer.write_all(bytes)?;
        Ok(())
    }
}

fn companion_path(primary: &str, rule: CompanionPathRule) -> Result<String> {
    let primary = primary.replace('\\', "/");
    match rule {
        CompanionPathRule::Suffix(suffix) => Ok(format!("{primary}{suffix}")),
        CompanionPathRule::Sibling(name) => {
            ensure!(
                !name.contains(['/', '\\']) && name != "..",
                "Invalid parser companion filename"
            );
            let parent = primary
                .rsplit_once('/')
                .map(|(parent, _)| parent)
                .unwrap_or("");
            Ok(format!("{parent}/{name}"))
        }
        CompanionPathRule::Extension(extension) => {
            ensure!(
                !extension.contains(['/', '\\']) && extension != "..",
                "Invalid parser companion extension"
            );
            let split = primary.rfind('/').map(|i| i + 1).unwrap_or(0);
            let stem = primary[split..]
                .rfind('.')
                .map(|i| &primary[..split + i])
                .unwrap_or(primary.as_str());
            Ok(format!("{stem}.{extension}"))
        }
    }
}

async fn parse(ctx: &Context, args: ParseArgs, execution: &Execution) -> Result<OperationData> {
    let source = ctx.source(&args.file.source_id)?;
    source.validate()?;
    let registry = build_registry();
    let parser = registry
        .get(args.parser.as_str())
        .cloned()
        .context("Unknown native parser")?;
    let maximum = args.max_records.unwrap_or(100);
    ensure!(
        maximum > 0 && maximum <= ctx.limits.max_rows,
        "Parser record limit exceeds host bounds"
    );
    let options = public_options(&*parser, &args.options)?;
    let max_bytes = usize::try_from(ctx.limits.max_file_bytes)?;
    let primary = files::read_file(ctx, &args.file, max_bytes, execution).await?;
    let primary_source = ParserSource::new(
        "primary",
        primary.path.clone(),
        None,
        None,
        Some(filesystem_identifier(&args.file.file_id)?),
    );
    let primary_hash = primary.sha256.clone();
    let primary_path = primary.path.clone();
    let mut inputs = BTreeMap::from([(
        (primary_source.role.clone(), primary.path.clone()),
        primary.bytes,
    )]);
    let mut bytes = inputs.values().map(Vec::len).sum::<usize>();
    let mut companions = Vec::new();
    let mut companion_report = Vec::new();
    let mut limitations = Vec::new();
    let mut missing_required = false;
    ensure!(
        parser.companion_specs().len() <= 32,
        "Parser companion count exceeds host bounds"
    );
    for spec in parser.companion_specs() {
        execution.check()?;
        let path = companion_path(&primary_path, spec.path_rule)?;
        let result = async {
            let reference =
                files::resolve_path(ctx, &source.id, &args.file.partition_id, &path, execution)
                    .await?;
            let remaining = max_bytes.saturating_sub(bytes);
            ensure!(remaining > 0, "Parser companion byte budget exhausted");
            let file = files::read_file(ctx, &reference, remaining, execution).await?;
            Ok::<_, anyhow::Error>((reference, file))
        }
        .await;
        match result {
            Ok((reference, file)) => {
                bytes = bytes
                    .checked_add(file.bytes.len())
                    .context("Companion byte count overflow")?;
                let metadata = ParserSource::new(
                    spec.role,
                    file.path.clone(),
                    None,
                    None,
                    Some(filesystem_identifier(&reference.file_id)?),
                );
                companion_report.push(json!({"role":spec.role,"file":reference,"path":file.path,"sha256":file.sha256,"status":"present"}));
                inputs.insert(
                    (metadata.role.clone(), metadata.original_path.clone()),
                    file.bytes,
                );
                companions.push(metadata);
            }
            Err(error) => {
                execution.check()?;
                missing_required |= spec.required;
                companion_report.push(json!({"role":spec.role,"path":path,"required":spec.required,"status":"unavailable","error":error.to_string()}));
                limitations.push(format!(
                    "{} companion '{}' was unavailable; its content was not examined.",
                    if spec.required {
                        "Required"
                    } else {
                        "Optional"
                    },
                    spec.role
                ));
            }
        }
    }
    if missing_required {
        return Ok(OperationData {
            status: OperationStatus::NeedsInput,
            data: json!({"parse_status":"missing_companions","parser":args.parser,"file":args.file,"sha256":primary_hash,"records":[],"companions":companion_report}),
            source_ids: vec![source.id.clone()],
            source_complete: None,
            limitations,
            ..Default::default()
        });
    }
    let cancellation = execution.cancellation.clone();
    let payload_budget = ctx.limits.max_result_bytes.saturating_mul(2) / 3;
    let parsed=tokio::task::spawn_blocking(move || {
        let input=ParserInput::Compound(CompoundParserInput{primary:primary_source,companions,provider:Box::new(BytesProvider{files:inputs})});
        let mut records=Vec::new();
        let mut diagnostics=Vec::new();
        let bytes=Cell::new(0usize);
        let mut sink=|object:ObjectParsed|->Result<()> {
            if cancellation.is_cancelled() {return Err(ParseStop::Cancelled.into());}
            if records.len()>=maximum {return Err(ParseStop::Limit.into());}
            let raw_json=serde_json::to_string(&object.json)?;
            let row=json!({"parser":object.parser,"kind":object.kind,"text":object.text,"json":object.json,"raw_json":raw_json});
            let size=serde_json::to_vec(&row)?.len();
            if bytes.get().saturating_add(size)>payload_budget {return Err(ParseStop::Limit.into());}
            bytes.set(bytes.get()+size); records.push(row); Ok(())
        };
        let mut diagnostic=|issue:ParserIssue|->Result<()> {
            if diagnostics.len()>=64 {return Err(ParseStop::Limit.into());}
            let encoded=serde_json::to_vec(&issue)?;
            if encoded.len()>8192 || bytes.get().saturating_add(encoded.len())>payload_budget {return Err(ParseStop::Limit.into());}
            bytes.set(bytes.get()+encoded.len());
            diagnostics.push(serde_json::to_value(issue)?); Ok(())
        };
        let result=exhume_artefacts::run_parser_with_options(&*parser,input,options,&mut sink,&mut diagnostic);
        let mut truncated=false;
        let mut input_request=None;
        match result {
            Ok(())=>{},
            Err(error) if matches!(error.downcast_ref::<ParseStop>(),Some(ParseStop::Limit))=>truncated=true,
            Err(error) if matches!(error.downcast_ref::<ParserInputError>(),Some(ParserInputError::NeedsInput{..}))=>input_request=Some(serde_json::to_value(error.downcast_ref::<ParserInputError>().context("Missing parser input error")?)?),
            Err(error)=>return Err(error),
        }
        Ok::<_,anyhow::Error>((records,diagnostics,truncated,input_request))
    }).await??;
    execution.check()?;
    source.validate()?;
    if parsed.2 {
        limitations.push("Native parser output reached the configured record/byte/diagnostic bound; further records were not examined.".into());
    }
    if !parsed.1.is_empty() {
        limitations.push("The native parser reported recoverable parsing issues; inspect diagnostics before interpreting records.".into());
    }
    if parsed.3.is_some() {
        limitations.push("The native parser requires additional validated host input; no complete parse is claimed.".into());
    }
    let parse_status = if parsed.3.is_some() {
        "needs_input"
    } else if parsed.2 || !limitations.is_empty() {
        "partial"
    } else {
        "complete"
    };
    let status = if parsed.3.is_some() {
        OperationStatus::NeedsInput
    } else if parse_status == "partial" {
        OperationStatus::Partial
    } else {
        OperationStatus::Complete
    };
    Ok(OperationData {
        status,
        data: json!({"parse_status":parse_status,"parser":args.parser,"file":args.file,"path":primary_path,"sha256":primary_hash,"input_bytes":bytes,"records":parsed.0,"diagnostics":parsed.1,"input_request":parsed.3,"companions":companion_report}),
        source_ids: vec![source.id.clone()],
        truncated: parsed.2,
        source_complete: None,
        limitations,
        next_cursor: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalogue_and_parser_specs_are_exposed_without_secret_values() {
        let result = parsers(json!({"parser":"desktop_signal"})).unwrap();
        assert_eq!(result.data["parsers"][0]["name"], "desktop_signal");
        assert!(result.data["parsers"][0]["companions"].is_array());
        assert!(parsers(json!({"parser":"does_not_exist"})).is_err());
    }
    #[test]
    fn companion_paths_preserve_primary_stem_and_evidence_relative_parent() {
        assert_eq!(
            companion_path("/data/messages.sqlite", CompanionPathRule::Suffix("-wal")).unwrap(),
            "/data/messages.sqlite-wal"
        );
        assert_eq!(
            companion_path(
                "C:\\data\\Envelope Index",
                CompanionPathRule::Sibling("Protected Index")
            )
            .unwrap(),
            "C:/data/Protected Index"
        );
        assert_eq!(
            companion_path("/a.b/wallet.kwl", CompanionPathRule::Extension("salt")).unwrap(),
            "/a.b/wallet.salt"
        );
    }
    #[test]
    fn compound_provider_refuses_undeclared_sources() {
        let mut provider = BytesProvider {
            files: BTreeMap::from([(("primary".into(), "/a".into()), b"actual".to_vec())]),
        };
        let mut bytes = Vec::new();
        provider
            .copy_to(
                &ParserSource::new("primary", "/a", None, None, None),
                &mut bytes,
            )
            .unwrap();
        assert_eq!(bytes, b"actual");
        assert!(provider
            .copy_to(
                &ParserSource::new("wal", "/a-wal", None, None, None),
                &mut bytes
            )
            .is_err());
    }

    #[test]
    fn declared_secret_arguments_are_rejected_before_journaling() {
        let result = validate_public_options(
            &json!({"file":{"source_id":"one","partition_id":"1","file_id":"1"},"parser":"desktop_signal","options":{"database_key":"never-print-me"}}),
        );
        assert!(result.is_err());
        let error = result.unwrap_err().to_string();
        assert!(error.contains("Secret parser inputs"));
        assert!(!error.contains("never-print-me"));
        assert!(validate_public_options(&json!({"file":{"source_id":"one","partition_id":"1","file_id":"1"},"parser":"macos_launchd"})).is_ok());
    }
}
