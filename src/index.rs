//! Index jobs publish new derived snapshots; supplied evidence indexes remain read-only.
use crate::{
    context::{Context, Source, SourceKind},
    records,
    storage::PartitionSelection,
    types::{identifier, Execution, OperationData, OperationStatus, ToolDefinition},
};
use anyhow::{bail, Context as _, Result};
use exhume_filesystem::{
    detected_fs::{detect_filesystem, DetectedFs, ImageStream},
    folder_impl::FolderFS,
};
use exhume_indexer::{
    report::{run_reported_phase, IndexPhase},
    retrieval::{self, BuildOptions},
    IndexerEvent, IndexerEventType,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    Row,
};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

pub fn definitions() -> Vec<ToolDefinition> {
    vec![
    ToolDefinition::read("index.status","Describe the canonical inventory and derived search publication without modifying the source or index.",json!({"source_id":{"type":"string"}}), &["source_id"]),
    ToolDefinition::read("index.build","Build a new workspace-owned index snapshot and retrieval sidecar. inventory indexes filesystem metadata; all also identifies signatures and parses known artefacts; retrieval consistently copies an existing index including committed WAL content. Original sources and supplied indexes are never modified.",json!({"source_id":{"type":"string"},"mode":{"enum":["inventory","all","retrieval"]},"partition_ids":{"type":"array","maxItems":64,"items":{"type":"string"}},"max_records":{"type":"integer","minimum":1,"maximum":2000000},"max_passages":{"type":"integer","minimum":1,"maximum":4000000}}), &["source_id"]).job(true),
]
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    source_id: String,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Inventory,
    #[default]
    All,
    Retrieval,
}
fn max_records() -> usize {
    500_000
}
fn max_passages() -> usize {
    1_000_000
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildArgs {
    source_id: String,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    partition_ids: Vec<String>,
    #[serde(default = "max_records")]
    max_records: usize,
    #[serde(default = "max_passages")]
    max_passages: usize,
}

pub async fn call(
    ctx: &Context,
    name: &str,
    args: Value,
    execution: &Execution,
) -> Result<OperationData> {
    execution.check()?;
    match name {
        "index.status" => {
            let a: StatusArgs = serde_json::from_value(args)?;
            let source = ctx.source(&a.source_id)?;
            if ctx.index_path(&source).is_err() {
                return Ok(OperationData::new(json!({"index_available":false,"search_available":false,"reason":"No index is registered or published; index.build creates a derived copy when permitted."})).source(source.id.clone()).limitation("No indexed content is available; this is not evidence that the source has no relevant records."));
            }
            let pool = ctx.index_pool(&source).await?;
            let revision = records::revision(&pool, &source).await?;
            let status =
                retrieval::status(&pool, &ctx.retrieval_path(&source), source.evidence_id).await?;
            let (complete, notes, coverage) = records::coverage(&pool, &source).await?;
            records::unchanged(&pool, &source, &revision).await?;
            Ok(OperationData {
                data: json!({"index_available":true,"generation":revision,"retrieval":status,"index_coverage":coverage}),
                source_ids: vec![source.id.clone()],
                source_complete: complete,
                limitations: notes,
                ..Default::default()
            })
        }
        "index.build" => build(ctx, serde_json::from_value(args)?, execution).await,
        _ => bail!("Unknown index operation"),
    }
}

pub(crate) async fn clone_index(ctx: &Context, source: &Source, target: &Path) -> Result<()> {
    if target.exists() {
        bail!("Derived index destination already exists");
    }
    let pool = ctx.index_pool(source).await?;
    // SQLite creates one consistent snapshot, including committed WAL pages.
    sqlx::query("VACUUM main INTO ?")
        .bind(target.to_str().context("Derived path is not UTF-8")?)
        .execute(&pool)
        .await?;
    Ok(())
}

struct CancellationBridge {
    flag: Arc<AtomicBool>,
    watch: tokio::task::JoinHandle<()>,
}
impl CancellationBridge {
    fn new(execution: &Execution) -> Self {
        let flag = Arc::new(AtomicBool::new(false));
        let target = flag.clone();
        let token = execution.cancellation.clone();
        let watch = tokio::spawn(async move {
            token.cancelled().await;
            target.store(true, Ordering::Relaxed);
        });
        Self { flag, watch }
    }
}
impl Drop for CancellationBridge {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Relaxed);
        self.watch.abort();
    }
}

async fn build(ctx: &Context, a: BuildArgs, execution: &Execution) -> Result<OperationData> {
    if !ctx.allow_derived_writes {
        bail!("Derived writes are disabled in this manifest");
    }
    if a.partition_ids.len() > 64
        || a.max_records == 0
        || a.max_records > 2_000_000
        || a.max_passages == 0
        || a.max_passages > 4_000_000
    {
        bail!("Invalid indexing resource bounds");
    }
    let selected = a
        .partition_ids
        .iter()
        .map(|id| identifier(id, "partition_id"))
        .collect::<Result<Vec<_>>>()?;
    if a.mode == Mode::Retrieval && !selected.is_empty() {
        bail!("Retrieval projection copies the complete registered index; partition selection is not supported in this mode");
    }
    let source = ctx.source(&a.source_id)?;
    let parent = ctx
        .managed_index_path(&source.id)
        .parent()
        .context("Derived index path has no parent")?
        .to_path_buf();
    let staged = parent.join(format!("{}-{}.sqlite", source.id, uuid::Uuid::new_v4()));
    let sidecar = ctx.retrieval_path_for(&source, &staged);
    let bridge = CancellationBridge::new(execution);
    let result=async {
        let existing_partitions=if a.mode!=Mode::Retrieval&&ctx.index_path(&source).is_ok(){
            let pool=ctx.index_pool(&source).await?;let rows=sqlx::query("SELECT id,first_byte_addr,size_bytes,sector_size,description FROM partitions WHERE evidence_id=? ORDER BY id LIMIT 257").bind(source.evidence_id).fetch_all(&pool).await?;
            if rows.len()>256{bail!("Partition inventory exceeds this operation's bound");}
            let mut out=Vec::new();for row in rows {let id:i64=row.try_get("id")?;let offset:i64=row.try_get("first_byte_addr")?;let length:i64=row.try_get("size_bytes")?;let sector:i64=row.try_get("sector_size")?;if id<=0||offset<0||length<0||sector<=0{bail!("Invalid indexed partition extent");}out.push(PartitionSelection{id,offset:offset as u64,length:length as u64,sector_size:sector as u64,description:row.try_get("description")?});}Some(out)
        }else{None};
        if a.mode==Mode::Retrieval{clone_index(ctx,&source,&staged).await?;}
        let worker_source=source.clone();let worker_path=staged.clone();let worker_projection=sidecar.clone();let flag=bridge.flag.clone();let exec=execution.clone();let timeout=ctx.limits.max_job_secs;let mode=a.mode;
        let reports=tokio::task::spawn_blocking(move||->Result<Value>{
            let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            runtime.block_on(async {
                exec.check()?;worker_source.validate()?;
                let pool=SqlitePoolOptions::new().max_connections(2).connect_with(SqliteConnectOptions::new().filename(&worker_path).create_if_missing(mode!=Mode::Retrieval).journal_mode(sqlx::sqlite::SqliteJournalMode::Delete)).await?;
                let work=async {
                    exhume_indexer::ensure_tables(&pool).await?;
                    let mut reports=Vec::new();let mut requests=Vec::new();
                    if mode!=Mode::Retrieval{
                        exhume_indexer::ensure_evidence_row(&pool,worker_source.evidence_id,&worker_source.path.to_string_lossy(),worker_source.kind==SourceKind::Folder).await?;
                        let mut parts=match existing_partitions { Some(parts) => parts, None => crate::storage::discover_extents(&worker_source)? };
                        if !selected.is_empty(){if selected.iter().any(|id|!parts.iter().any(|part|part.id==*id)){bail!("Requested partition is not in this source's validated inventory");}parts.retain(|p|selected.contains(&p.id));}
                        if parts.is_empty()||parts.len()>256{bail!("No supported partitions found, or partition bound exceeded");}
                        let source_size=if worker_source.kind==SourceKind::Folder{None}else{Some(crate::storage::open_body(&worker_source)?.get_image_size())};
                        for partition in parts {
                            exec.check()?;if source_size.is_some_and(|size|partition.offset.checked_add(partition.length).is_none_or(|end|end>size))||partition.sector_size==0{bail!("Indexed partition extent lies outside source evidence");}
                            sqlx::query("INSERT INTO partitions(id,evidence_id,kind,first_byte_addr,size_sectors,sector_size,size_bytes,description) VALUES(?,?,?,?,?,?,?,?)").bind(partition.id).bind(worker_source.evidence_id).bind(if worker_source.kind==SourceKind::Folder{"folder"}else{"logical"}).bind(i64::try_from(partition.offset)?).bind(i64::try_from(partition.length/partition.sector_size)?).bind(i64::try_from(partition.sector_size)?).bind(i64::try_from(partition.length)?).bind(&partition.description).execute(&pool).await?;
                            let mut fs:DetectedFs<ImageStream>=if worker_source.kind==SourceKind::Folder {DetectedFs::Folder(FolderFS::new(worker_source.path.clone()))} else {let body=crate::storage::open_body(&worker_source)?;detect_filesystem(&body,partition.offset,partition.length,None).map_err(|e|anyhow::anyhow!(e.to_string()))?};
                            let (tx,mut rx)=tokio::sync::mpsc::channel::<IndexerEvent>(64);let progress_exec=exec.clone();let monitor=tokio::spawn(async move{while let Some(event)=rx.recv().await{if let IndexerEventType::Progress{current,total}=event.event_type{progress_exec.report("indexing",current,Some(total)).await;}}});
                            let mut report=exhume_indexer::report::index_filesystem_with_report(&mut fs,worker_source.evidence_id,partition.id,&pool,Some(tx.clone()),Some(flag.clone()),if worker_source.kind==SourceKind::Folder{worker_source.path.to_str()}else{None}).await.map_err(|e|anyhow::anyhow!(e.to_string()))?;
                            exec.check()?;
                            if mode==Mode::All {
                                run_reported_phase(&pool,&mut report,IndexPhase::FileSignature,Some(tx.clone()),Some(flag.clone()),|sender|async {exhume_indexer::identification::identify_file_types_with_cancellation(&mut fs,worker_source.evidence_id,partition.id,&pool,Some(sender),Some(flag.clone())).await;}).await.map_err(|e|anyhow::anyhow!(e.to_string()))?;
                                exec.check()?;
                                run_reported_phase(&pool,&mut report,IndexPhase::ArtifactIdentification,Some(tx.clone()),Some(flag.clone()),|sender|async {exhume_indexer::artifacts::identify_artefacts(worker_source.evidence_id,partition.id,&pool,Some(sender),None).await;}).await.map_err(|e|anyhow::anyhow!(e.to_string()))?;
                                let registry=exhume_artefacts::parsers::build_registry();let mut session=exhume_indexer::recovery::RecoverySession::default();
                                let recovery=exhume_indexer::recovery::run_reported_recovery(&pool,&mut fs,&registry,&mut session,&mut report,None,true,Some(tx.clone()),flag.clone()).await?;
                                requests.extend(recovery.requests());
                            }
                            exhume_indexer::populate_filesystem_timeline(worker_source.evidence_id,partition.id,&pool).await?;
                            drop(tx);monitor.await?;reports.push(report);exec.check()?;
                        }
                    }
                    exec.report("building_search_projection",0,None).await;
                    let options=BuildOptions{max_records:a.max_records,max_passages:a.max_passages,timeout_secs:timeout.min(7200)};
                    let status=retrieval::build(&pool,&worker_projection,worker_source.evidence_id,&options,flag.clone(),None).await?;
                    exec.check()?;worker_source.validate()?;
                    Ok::<Value,anyhow::Error>(json!({"mode":match mode{Mode::Inventory=>"inventory",Mode::All=>"all",Mode::Retrieval=>"retrieval"},"inventory_reports":reports,"credential_requests":requests,"retrieval":status}))
                }.await;
                pool.close().await;work
            })
        }).await.context("Native indexing worker stopped")??;
        execution.check()?;source.validate()?;ctx.publish_index(&source,staged.clone()).await?;
        let incomplete=reports["retrieval"]["partial"]==true||reports["inventory_reports"].as_array().is_some_and(|rs|rs.iter().any(|r|r["status"]!="complete"));let needs_input=reports["credential_requests"].as_array().is_some_and(|requests|!requests.is_empty());
        let mut output=OperationData::new(reports).source(source.id.clone());output.source_complete=incomplete.then_some(false);output.truncated=output.data["retrieval"]["partial"]==true;
        if needs_input{output.status=OperationStatus::NeedsInput;output.limitations.push("Some encrypted/recovery targets need host-supplied credentials; no credential prompt or external machine tool was executed.".into());}
        if incomplete{output.limitations.push("The published derived index has incomplete coverage or recorded issues. Consult inventory reports before making absence claims.".into());}
        output.limitations.push("The new publication is a derived index snapshot; successful indexing does not establish acquisition integrity or complete artifact decoding.".into());Ok(output)
    }.await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&staged).await;
        let _ = tokio::fs::remove_file(&sidecar).await;
    }
    result
}
