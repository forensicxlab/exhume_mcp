//! Bounded streaming source-file search, separate from indexed text retrieval.
use crate::{context::Context, types::*};
use anyhow::{ensure, Result};
use exhume_grep::{Encoding, MatcherOptions, Mode, Pattern, SearchEvent, SearchRequest, Status};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::sync::mpsc;

pub fn definitions() -> Vec<ToolDefinition> {
    vec![ToolDefinition::read("content.search", "Search actual indexed regular-file bytes with bounded literal or regex matching. Results retain byte offsets and source references; incomplete inventory, skipped bytes and hit limits are explicit. No evidence is extracted or modified.", json!({
        "source_id":{"type":"string"},"pattern":{"type":"string","minLength":1,"maxLength":4096},
        "mode":{"type":"string","enum":["literal","regex"]},"encodings":{"type":"array","items":{"type":"string","enum":["utf8","utf16le","utf16be"]},"minItems":1,"maxItems":3},
        "partition_ids":{"type":"array","items":{"type":"string"},"maxItems":32},"directory":{"type":"string"},
        "include_paths":{"type":"array","items":{"type":"string"},"maxItems":32},"exclude_paths":{"type":"array","items":{"type":"string"},"maxItems":32},
        "max_hits":{"type":"integer","minimum":1},"max_file_bytes":{"type":"integer","minimum":1},"workers":{"type":"integer","minimum":1,"maximum":4},"preview_bytes":{"type":"integer","minimum":0,"maximum":1024}
    }), &["source_id","pattern"]).job(false)]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    source_id: String,
    pattern: String,
    mode: Option<Mode>,
    encodings: Option<Vec<Encoding>>,
    #[serde(default)]
    partition_ids: Vec<String>,
    directory: Option<String>,
    #[serde(default)]
    include_paths: Vec<String>,
    #[serde(default)]
    exclude_paths: Vec<String>,
    max_hits: Option<usize>,
    max_file_bytes: Option<u64>,
    workers: Option<usize>,
    preview_bytes: Option<usize>,
}

struct Captured {
    matches: Vec<Value>,
    diagnostics: Vec<Value>,
    bytes: usize,
    budget: usize,
    truncated: bool,
    stopped_for_budget: bool,
    source_views: BTreeMap<(i64, u64), String>,
}

impl Captured {
    fn event(&mut self, source_id: &str, event: SearchEvent) -> Result<Option<(u64, u64)>> {
        let value = match event {
            SearchEvent::FileStarted { files, source_view } => {
                if self.source_views.len() >= 64 {
                    if let Some(key) = self.source_views.keys().next().copied() {
                        self.source_views.remove(&key);
                    }
                }
                self.source_views.insert(
                    (files.file.partition_id, files.file.identifier),
                    source_view,
                );
                None
            }
            SearchEvent::FileFinished { files, .. } => {
                self.source_views
                    .remove(&(files.file.partition_id, files.file.identifier));
                None
            }
            SearchEvent::Match { files, hit } => Some((
                true,
                json!({"file":{"source_id":source_id,"partition_id":files.file.partition_id.to_string(),"file_id":files.file.identifier.to_string()},"system_file_id":files.file.id.to_string(),"path":files.file.path,"generation":files.file.generation.map(|g|g.to_string()),"source_view":self.source_views.get(&(files.file.partition_id,files.file.identifier)).map(String::as_str).unwrap_or("unknown"),"hit":hit}),
            )),
            SearchEvent::FileError { file, message } => Some((
                false,
                json!({"kind":"file_error","file":{"source_id":source_id,"partition_id":file.partition_id.to_string(),"file_id":file.identifier.to_string()},"path":file.path,"message":message}),
            )),
            SearchEvent::SourceError { message, .. } => {
                Some((false, json!({"kind":"source_error","message":message})))
            }
            SearchEvent::SkippedRange { files, range } => Some((
                false,
                json!({"kind":"skipped_range","file":{"source_id":source_id,"partition_id":files.file.partition_id.to_string(),"file_id":files.file.identifier.to_string()},"range":range}),
            )),
            SearchEvent::Progress {
                bytes_read,
                scanned_files,
                ..
            } => return Ok(Some((bytes_read, scanned_files))),
            _ => None,
        };
        if let Some((is_match, value)) = value {
            let size = serde_json::to_vec(&value)?.len();
            if self.bytes.saturating_add(size) > self.budget
                || (!is_match && self.diagnostics.len() >= 64)
            {
                self.truncated = true;
                if is_match {
                    self.stopped_for_budget = true;
                }
            } else {
                self.bytes += size;
                if is_match {
                    self.matches.push(value)
                } else {
                    self.diagnostics.push(value)
                }
            }
        }
        Ok(None)
    }
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    ensure!(name == "content.search", "Unknown content operation");
    execution.check()?;
    let args: Args = serde_json::from_value(args)?;
    ensure!(
        !args.pattern.is_empty() && args.pattern.len() <= 4096,
        "Search pattern must contain 1..=4096 bytes"
    );
    ensure!(
        args.partition_ids.len() <= 32
            && args.include_paths.len() <= 32
            && args.exclude_paths.len() <= 32,
        "Search path/partition count exceeds host bounds"
    );
    ensure!(
        args.include_paths
            .iter()
            .chain(&args.exclude_paths)
            .all(|p| p.len() <= 4096),
        "Search path expression exceeds host bounds"
    );
    if let Some(directory) = &args.directory {
        ensure!(
            directory.len() <= 4096 && !directory.replace('\\', "/").split('/').any(|p| p == ".."),
            "Invalid evidence-relative search directory"
        );
    }
    let max_hits = args.max_hits.unwrap_or(ctx.limits.max_rows);
    let max_file_bytes = args.max_file_bytes.unwrap_or(ctx.limits.max_file_bytes);
    let workers = args.workers.unwrap_or(1);
    let preview_bytes = args.preview_bytes.unwrap_or(0);
    ensure!(
        max_hits > 0
            && max_hits <= ctx.limits.max_rows
            && max_file_bytes > 0
            && max_file_bytes <= ctx.limits.max_file_bytes
            && (1..=4).contains(&workers)
            && preview_bytes <= 1024,
        "Search resource request exceeds host bounds"
    );
    let encodings = args.encodings.unwrap_or_else(|| vec![Encoding::Utf8]);
    ensure!(
        !encodings.is_empty() && encodings.len() <= 3,
        "Select 1..=3 search encodings"
    );
    let source = ctx.source(&args.source_id)?;
    source.validate()?;
    let pool = ctx.index_pool(&source).await?;
    let revision = exhume_indexer::publication::revision(&pool, source.evidence_id).await?;
    drop(pool);
    let database = ctx.index_path(&source)?;
    let matcher = MatcherOptions {
        mode: args.mode.unwrap_or(Mode::Literal),
        patterns: vec![Pattern {
            id: "query".into(),
            expression: args.pattern,
        }],
        encodings,
        chunk_size: 64 * 1024,
        max_line_bytes: 64 * 1024,
        preview_bytes,
        show_line: false,
        line_bytes: 1024,
    };
    let mut request = SearchRequest::new(database, source.evidence_id, matcher);
    request.source = Some(source.path.clone());
    request.partition_ids = args
        .partition_ids
        .iter()
        .map(|value| identifier(value, "partition_id"))
        .collect::<Result<Vec<_>>>()?;
    request.directory = args.directory;
    request.include_paths = args.include_paths;
    request.exclude_paths = args.exclude_paths;
    request.max_size = Some(max_file_bytes);
    request.workers = workers;
    request.max_hits = Some(u64::try_from(max_hits)?);
    request.max_hits_per_file = Some(u64::try_from(max_hits)?);
    let (sender, mut receiver) = mpsc::channel(32);
    let cancel = Arc::new(AtomicBool::new(false));
    let mut search = Box::pin(exhume_grep::search_with_options(
        request,
        source.body_options.clone(),
        sender,
        cancel.clone(),
    ));
    let mut captured = Captured {
        matches: Vec::new(),
        diagnostics: Vec::new(),
        bytes: 0,
        budget: ctx.limits.max_result_bytes / 2,
        truncated: false,
        stopped_for_budget: false,
        source_views: BTreeMap::new(),
    };
    let mut cancellation_requested = false;
    let summary = loop {
        tokio::select! {
            result=&mut search=>{
                let summary=result?;
                while let Ok(event)=receiver.try_recv(){captured.event(&source.id,event)?;}
                break summary;
            },
            event=receiver.recv()=>{
                if let Some(event)=event {
                    if let Some((bytes,files))=captured.event(&source.id,event)? {execution.report(format!("Searched {files} indexed files"),bytes,None).await;}
                    if captured.stopped_for_budget {cancel.store(true,Ordering::Relaxed);}
                }
            },
            _=execution.cancellation.cancelled(), if !cancellation_requested=>{
                cancellation_requested=true;cancel.store(true,Ordering::Relaxed);
            }
        }
    };
    source.validate()?;
    let pool = ctx.index_pool(&source).await?;
    let final_revision = exhume_indexer::publication::revision(&pool, source.evidence_id).await?;
    drop(pool);
    ensure!(revision==final_revision,"Index publication changed during source-file search; no current-generation result is claimed");
    let mut limitations=vec![format!("Search is limited to indexed regular files at most {max_file_bytes} bytes in the selected scope; unindexed files are not searched."),"Byte matches are discovery observations, not proof of identity, intent, or absence elsewhere.".into()];
    let index_complete = if summary.index_coverage.is_empty() {
        None
    } else {
        Some(summary.index_coverage.iter().all(|c| {
            c.run_status == "complete" && c.discovery_status == "complete" && c.issues == 0
        }))
    };
    if index_complete != Some(true) {
        limitations.push("Published inventory coverage is unknown or incomplete; zero matches do not establish absence from the original evidence.".into());
    }
    if summary.failed_files > 0 || summary.skipped_ranges > 0 || summary.limited_files > 0 {
        limitations.push("Some source files or byte ranges were not fully searched; consult native summary and diagnostics.".into());
    }
    if captured.truncated {
        limitations.push("Result or diagnostic output reached the host byte/count bound; omitted output is not an exhaustive match list.".into());
    }
    if captured.stopped_for_budget {
        limitations.push("The native scan was stopped after the result budget was reached; native cancelled status reflects that output limit.".into());
    }
    let status = if cancellation_requested {
        OperationStatus::Cancelled
    } else if summary.status != Status::Complete
        || captured.truncated
        || summary.failed_files > 0
        || summary.skipped_ranges > 0
        || summary.limited_files > 0
    {
        OperationStatus::Partial
    } else {
        OperationStatus::Complete
    };
    let truncated = captured.truncated || summary.status == Status::Limited;
    Ok(OperationData {
        status,
        data: json!({"matches":captured.matches,"diagnostics":captured.diagnostics,"summary":summary,"publication":revision,"scoped_max_file_bytes":max_file_bytes}),
        source_ids: vec![source.id.clone()],
        truncated,
        source_complete: index_complete,
        limitations,
        next_cursor: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arguments_refuse_host_paths_and_unbounded_extra_fields() {
        assert!(serde_json::from_value::<Args>(
            json!({"source_id":"one","pattern":"abc","database":"/host/other.sqlite"})
        )
        .is_err());
        assert!(serde_json::from_value::<Args>(
            json!({"source_id":"one","pattern":"abc","mode":"shell"})
        )
        .is_err());
    }
    #[test]
    fn native_progress_does_not_consume_the_result_budget() {
        let mut captured = Captured {
            matches: vec![],
            diagnostics: vec![],
            bytes: 0,
            budget: 32,
            truncated: false,
            stopped_for_budget: false,
            source_views: BTreeMap::new(),
        };
        assert_eq!(
            captured
                .event(
                    "one",
                    SearchEvent::Progress {
                        bytes_read: 1024,
                        scanned_files: 2,
                        hits: 0
                    }
                )
                .unwrap(),
            Some((1024, 2))
        );
        assert_eq!(captured.bytes, 0);
        assert!(!captured.truncated);
    }
}
